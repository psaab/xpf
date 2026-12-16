// Tests for nat64.rs — relocated from inline
// `#[cfg(test)] mod tests` to keep nat64.rs under the modularity-discipline
// LOC threshold. Loaded as a sibling submodule via
// `#[path = "nat64_tests.rs"]` from nat64.rs.

use super::*;
use crate::afxdp::frame::map_ipv4_identification;
// #7899: the fragment-association cache moved to `crate::fragment_assoc`. The
// 55 frag tests in this file were NOT moved with it -- they are interleaved with
// 119 non-frag NAT64 tests across 7000 lines, and extracting them is a separate
// change with its own risk (a mis-placed insertion between a doc comment and its
// `fn` silently steals the `#[test]` attribute). Imported here instead so the
// move stays motion-only and no guard changes.
use crate::fragment_assoc::{
    FRAG_CAP_PER_SESSION_PER_SHARD, FRAG_CAP_PER_SHARD, FRAG_CAP_PER_ZONE_PER_SHARD,
    FRAG_MAX_LIFETIME_EVICTIONS, FRAG_QUOTA_REFUSALS,
    FRAG_MAX_LIFETIME_NS, FRAG_SHARDS, FRAG_TTL_NS, FragAssoc, FragAuthority, FragKey,
    NAT64_FRAG_CROSS_DOMAIN_MISSES, NAT64_FRAG_PROTOCOL_ALIAS_MISSES, first_fragment_key,
    frag_shard_index, frag_shard_index_seeded, nonfirst_fragment_key,
};

/// #5798: a fixed ingress authority for fragment-key tests that are not ABOUT
/// the authority. `frag_other_authority` mints a DIFFERENT domain so a test can
/// assert the cross-domain miss.
fn frag_test_authority() -> FragAuthority {
    FragAuthority {
        ingress_ifindex: 11,
        ingress_vlan_id: 0,
        ingress_inner_vlan_id: 0,
        ingress_zone: 3,
        routing_table: 0,
    }
}

/// #5798: an authority for a DIFFERENT ingress domain (a second logical
/// interface in a second zone) — the neighbouring domain's view.
fn frag_other_authority() -> FragAuthority {
    FragAuthority {
        ingress_ifindex: 22,
        ingress_vlan_id: 0,
        ingress_inner_vlan_id: 0,
        ingress_zone: 9,
        routing_table: 0,
    }
}

fn well_known_prefix() -> NAT64RuleSnapshot {
    NAT64RuleSnapshot {
        name: "nat64-wkp".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string(), "198.51.100.2".to_string()],
        no_v6_frag_header: false,
        ..Default::default()
    }
}

#[test]
fn parse_well_known_prefix() {
    let state = Nat64State::from_snapshots(&[well_known_prefix()]);
    assert!(state.is_active());
    assert_eq!(state.prefixes.len(), 1);
    assert_eq!(
        state.prefixes[0].prefix_bytes,
        [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(state.prefixes[0].pool_v4.len(), 2);
}

#[test]
fn match_ipv6_dest_extracts_v4() {
    let state = Nat64State::from_snapshots(&[well_known_prefix()]);
    // 64:ff9b::198.51.100.50 = 64:ff9b::c633:6432
    let dst: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let (idx, v4) = state.match_ipv6_dest(dst).expect("should match");
    assert_eq!(idx, 0);
    assert_eq!(v4, Ipv4Addr::new(198, 51, 100, 50));
}

#[test]
fn match_ipv6_dest_no_match() {
    let state = Nat64State::from_snapshots(&[well_known_prefix()]);
    let dst: Ipv6Addr = "2001:db8::1".parse().unwrap();
    assert!(state.match_ipv6_dest(dst).is_none());
}

#[test]
fn pool_allocation_round_robin() {
    let state = Nat64State::from_snapshots(&[well_known_prefix()]);
    let a1 = state.allocate_v4_source(0).expect("alloc1");
    let a2 = state.allocate_v4_source(0).expect("alloc2");
    let a3 = state.allocate_v4_source(0).expect("alloc3");
    assert_eq!(a1, Ipv4Addr::new(198, 51, 100, 1));
    assert_eq!(a2, Ipv4Addr::new(198, 51, 100, 2));
    assert_eq!(a3, Ipv4Addr::new(198, 51, 100, 1)); // wraps
}

#[test]
fn empty_pool_returns_none() {
    let state = Nat64State::from_snapshots(&[NAT64RuleSnapshot {
        name: "no-pool".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec![],
        no_v6_frag_header: false,
            ..Default::default()
    }]);
    assert!(state.allocate_v4_source(0).is_none());
}

// #4559 mode-2 (NAPT64) RED-on-revert: a NAT64 rule whose source pool carries
// `port deterministic` with an enforced IPv6 host builds a deterministic prefix
// and `allocate_source` maps each IPv6 subscriber to its FIXED external IPv4 +
// port block — NOT round-robin. Neutralizing the `deterministic_v6` gate in
// `allocate_source` (falling back to `allocate_nat64_pool_port`) turns this RED:
// the first flow would round-robin to a cursor-start port (1024), outside the
// subscriber's computed block [3584,4095], and subscriber B would not land on
// its own computed pool IP.
#[test]
fn napt64_deterministic_v6_routes_through_block_allocator() {
    let det_snap = NAT64RuleSnapshot {
        name: "napt64-cgn".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec![
            "198.51.100.1".to_string(),
            "198.51.100.2".to_string(),
            "198.51.100.3".to_string(),
            "198.51.100.4".to_string(),
        ],
        no_v6_frag_header: false,
        // NAT64 fixed range 1024..=65535 => 64512 ports; block 512 => bpi 126.
        deterministic_block_size: 512,
        deterministic_blocks_per_ip: 126,
        deterministic_host_prefix_len: 32,
        deterministic_host_base_v6: "2001:db8::".to_string(),
        port_low: 0,
        port_high: 0,
        pool_unusable: false,
        pool_unusable_reason: String::new(),
    ..Default::default()
    };
    let state = Nat64State::from_snapshots(&[det_snap]);
    assert!(
        state.prefixes[0].deterministic_v6.is_some(),
        "an enforced IPv6-host deterministic NAT64 snapshot must build a deterministic prefix"
    );

    let dst_v4 = Ipv4Addr::new(203, 0, 113, 9);
    let alloc = |src: &str, sport: u16| -> (Ipv4Addr, u16) {
        state
            .allocate_source(0, PROTO_TCP, src.parse().expect("src"), dst_v4, sport, 443, 0)
            .expect("deterministic NAPT64 allocation")
    };

    // Subscriber A = 2001:db8:0:5:: -> word 5 -> ip_idx 0, block_idx 5,
    // block [3584,4095], pool[0] (198.51.100.1).
    let (a_ip, a_port) = alloc("2001:db8:0:5::", 40001);
    assert_eq!(a_ip, Ipv4Addr::new(198, 51, 100, 1), "subscriber A -> deterministic pool IP");
    assert!(
        (3584..=4095).contains(&a_port),
        "subscriber A port {a_port} must fall in its deterministic block [3584,4095] (RED under round-robin)"
    );

    // Same subscriber, a distinct flow -> same IP + block, distinct port.
    let (a2_ip, a2_port) = alloc("2001:db8:0:5::", 40002);
    assert_eq!(a2_ip, a_ip, "same subscriber keeps its deterministic pool IP");
    assert!((3584..=4095).contains(&a2_port), "second flow stays in block");
    assert_ne!(a_port, a2_port, "two flows in one block get distinct ports");

    // Subscriber B = 2001:db8:0:100:: -> word 256 -> ip_idx 2, block_idx 4,
    // block [3072,3583], pool[2] (198.51.100.3).
    let (b_ip, b_port) = alloc("2001:db8:0:100::", 50001);
    assert_eq!(b_ip, Ipv4Addr::new(198, 51, 100, 3), "subscriber B -> a DIFFERENT deterministic pool IP");
    assert!(
        (3072..=3583).contains(&b_port),
        "subscriber B port {b_port} must fall in its deterministic block [3072,3583]"
    );
}

// #4559 companion: a NAT64 rule whose source pool has NO `port deterministic`
// stanza builds a NON-deterministic prefix (`deterministic_v6 == None`) and
// round-robins as before — guards the gate so mode 2 never engages for a plain
// NAT64 pool.
#[test]
fn napt64_without_deterministic_stays_round_robin() {
    let state = Nat64State::from_snapshots(&[well_known_prefix()]);
    assert!(
        state.prefixes[0].deterministic_v6.is_none(),
        "a NAT64 pool without `port deterministic` must not build a deterministic prefix"
    );
    // Non-deterministic allocate_source hands out a pool member and a keyed
    // PAT port (#16011 RFC 6056) inside the NAT64 port range rather than a
    // fixed deterministic block.
    let (ip, port) = state
        .allocate_source(0, PROTO_TCP, "2001:db8::1".parse().unwrap(), Ipv4Addr::new(203, 0, 113, 9), 40001, 443, 0)
        .expect("round-robin allocation");
    assert!(
        [Ipv4Addr::new(198, 51, 100, 1), Ipv4Addr::new(198, 51, 100, 2)].contains(&ip),
        "round-robin picks a pool member"
    );
    assert!(
        (NAT64_PORT_LOW..=NAT64_PORT_HIGH).contains(&port),
        "non-deterministic PAT allocates within the NAT64 port range, got {port}"
    );
    let (ip2, port2) = state
        .allocate_source(0, PROTO_TCP, "2001:db8::2".parse().unwrap(), Ipv4Addr::new(203, 0, 113, 9), 40002, 443, 1)
        .expect("second non-deterministic allocation");
    assert!(
        [Ipv4Addr::new(198, 51, 100, 1), Ipv4Addr::new(198, 51, 100, 2)].contains(&ip2),
        "second flow picks a pool member"
    );
    assert!(
        (NAT64_PORT_LOW..=NAT64_PORT_HIGH).contains(&port2),
        "second flow allocates within the NAT64 port range, got {port2}"
    );
    assert_ne!(
        (ip2, port2),
        (ip, port),
        "distinct non-deterministic flows must get distinct translated tuples"
    );
}

/// #7413: serialises the two tests that assert on `DETERMINISTIC_V6_DOWNGRADE_COUNT`.
///
/// That counter is PRODUCTION state (`nat64.rs`, bumped on the real
/// downgrade path), not test-only, so the `thread_local!` pattern
/// `docs/engineering-style.md` gives for test-only globals does NOT apply here
/// — making it thread-local would break the product, because the increment
/// happens on whichever thread compiles the snapshot and a status reader on
/// another thread would see zero. The settled pattern for a genuinely shared
/// global is this: a poison-tolerant serial guard held for the whole body by
/// every test that touches it.
///
/// Both tests already read a RELATIVE delta (`before + 1`), which is correct in
/// isolation and still wrong concurrently: each sees the other's increment and
/// asserts `left: 2, right: 1`. Reproduced 6 of 6 runs at `--test-threads=2`.
///
/// EXACTLY TWO tests bump the counter, established by running all 4549 tests in
/// the binary alone and watching for the paired operator warning rather than by
/// reading call sites — so this guard covers the whole population, not the part
/// that was easy to find.
fn deterministic_v6_downgrade_test_lock() -> std::sync::MutexGuard<'static, ()> {
    use std::sync::Mutex;
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

// #4559: an IPv6-host deterministic NAT64 snapshot with an UNSUPPORTED prefix
// length (only /32 and /64 map to a 32-bit subscriber word) does NOT build a
// deterministic prefix — it round-robins (the commit-time advisory covers it).
#[test]
fn napt64_deterministic_v6_unsupported_prefix_len_falls_back() {
    let _downgrade_serial = deterministic_v6_downgrade_test_lock();
    let before = DETERMINISTIC_V6_DOWNGRADE_COUNT.load(Ordering::Relaxed);
    let state = Nat64State::from_snapshots(&[NAT64RuleSnapshot {
        name: "napt64-bad-prefix".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string()],
        no_v6_frag_header: false,
        deterministic_block_size: 512,
        deterministic_blocks_per_ip: 126,
        deterministic_host_prefix_len: 48, // unsupported
        deterministic_host_base_v6: "2001:db8::".to_string(),
        port_low: 0,
        port_high: 0,
        pool_unusable: false,
        pool_unusable_reason: String::new(),
        ..Default::default()
    }]);
    assert!(
        state.prefixes[0].deterministic_v6.is_none(),
        "an unsupported subscriber-prefix length must not build a deterministic prefix"
    );
    assert_eq!(
        DETERMINISTIC_V6_DOWNGRADE_COUNT.load(Ordering::Relaxed),
        before + 1,
        "#6227 item 1: a requested-but-failed deterministic build must bump the \
         downgrade counter, not silently round-robin"
    );
}

// #6227 item 1, RED-on-revert: `build_deterministic_v6`'s `host_count =
// num_pool_ips.checked_mul(blocks_per_ip)` overflows `u32` when the pool is
// large enough relative to the per-IP block count, returning `None` exactly
// like every other "not deterministic" case — a subscriber's mapping silently
// stops being deterministic. Before the #6227 fix this was unobservable
// (silent round-robin fallback, no signal at all); the fix bumps
// `DETERMINISTIC_V6_DOWNGRADE_COUNT` (and emits a paired `eprintln!`) whenever
// the rule DID request deterministic mapping but the build failed. Reverting
// just the new `if deterministic_v6.is_none() && ...` guard in
// `from_snapshots_with_previous` turns this RED: the prefix still round-robins
// (silently), but the counter no longer moves.
#[test]
fn napt64_deterministic_v6_host_count_overflow_warns_operator() {
    let _downgrade_serial = deterministic_v6_downgrade_test_lock();
    let before = DETERMINISTIC_V6_DOWNGRADE_COUNT.load(Ordering::Relaxed);
    // blocks_per_ip at its u16 max; a 70_000-entry pool makes
    // `num_pool_ips * blocks_per_ip` (70_000 * 65_535 ≈ 4.59e9) exceed
    // `u32::MAX` (≈4.29e9) — `checked_mul` returns `None`. The entries
    // must be DISTINCT addresses: since #14624 the pool parser keeps
    // only the first occurrence of each address, so 70_000 copies of
    // one address would dedupe to a one-address pool and never overflow.
    let pool_addresses: Vec<String> = (0..70_000u32)
        .map(|i| format!("10.{}.{}.{}", (i >> 16) & 0xff, (i >> 8) & 0xff, i & 0xff))
        .collect();
    let state = Nat64State::from_snapshots(&[NAT64RuleSnapshot {
        name: "napt64-overflow".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses,
        no_v6_frag_header: false,
        deterministic_block_size: 512,
        deterministic_blocks_per_ip: u16::MAX,
        deterministic_host_prefix_len: 32,
        deterministic_host_base_v6: "2001:db8::".to_string(),
        port_low: 0,
        port_high: 0,
        pool_unusable: false,
        pool_unusable_reason: String::new(),
        ..Default::default()
    }]);
    assert!(
        state.prefixes[0].deterministic_v6.is_none(),
        "a host_count u32 overflow must not build a deterministic prefix"
    );
    assert_eq!(
        DETERMINISTIC_V6_DOWNGRADE_COUNT.load(Ordering::Relaxed),
        before + 1,
        "#6227 item 1: a checked_mul overflow must be counted/warned, not silent"
    );
}

#[test]
fn nat64_pool_with_cidr_mask_yields_nonempty_pool() {
    // #2123: a range-form source pool (`address A to B`) is expanded by the
    // Go compiler into per-IP /32 entries. Ipv4Addr::from_str rejects the
    // mask, so pre-fix the filter_map discarded every entry, leaving pool_v4
    // empty and allocate_v4_source returning None. The parse must strip the
    // /32 mask. This test FAILS on the unfixed code.
    let state = Nat64State::from_snapshots(&[NAT64RuleSnapshot {
        name: "nat64-range".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec![
            "100.64.0.1/32".to_string(),
            "100.64.0.2/32".to_string(),
        ],
        no_v6_frag_header: false,
            ..Default::default()
    }]);
    assert!(state.is_active());
    assert_eq!(
        state.prefixes[0].pool_v4.len(),
        2,
        "range-expanded /32 pool addresses must parse, not be dropped"
    );
    // Round-robin allocation must now succeed (was None pre-fix).
    let a1 = state.allocate_v4_source(0).expect("alloc1");
    let a2 = state.allocate_v4_source(0).expect("alloc2");
    let a3 = state.allocate_v4_source(0).expect("alloc3 wraps");
    assert_eq!(a1, Ipv4Addr::new(100, 64, 0, 1));
    assert_eq!(a2, Ipv4Addr::new(100, 64, 0, 2));
    assert_eq!(a3, Ipv4Addr::new(100, 64, 0, 1));
}

#[test]
fn nat64_pool_mixed_bare_and_masked() {
    // Discrete bare-IP `address` lines and range-expanded /32 entries must
    // coexist: stripping the mask must not break the bare-IP parse.
    let state = Nat64State::from_snapshots(&[NAT64RuleSnapshot {
        name: "nat64-mixed".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec![
            "198.51.100.1".to_string(),
            "198.51.100.5/32".to_string(),
        ],
        no_v6_frag_header: false,
            ..Default::default()
    }]);
    assert_eq!(state.prefixes[0].pool_v4.len(), 2);
    assert!(state.prefixes[0].pool_v4.contains(&Ipv4Addr::new(198, 51, 100, 1)));
    assert!(state.prefixes[0].pool_v4.contains(&Ipv4Addr::new(198, 51, 100, 5)));
}

// #14624 (Y23-03): a tolerated load (legacy / mixed-version / lenient
// configstore) can carry the SAME pool address twice — once bare and once
// with the canonical /32 host mask Go range-expansion stamps (#2123).
// `parse_pool_v4` accepts both spellings, so without a first-occurrence
// seen-set each duplicate became its own pool position with an INDEPENDENT
// occupancy bitmap, and round-robin placement minted the same (X, port)
// BIB for two IPv6 subscribers (RFC 6146 §3.5; the #10700 class, which
// fixed only the SNAT `expand.rs` path). The strict message at
// compiler_validate_strict_nat.go ("the dataplane keeps only the first
// occurrence … on tolerated loads") and the overlap.rs "parser stores
// each pool address only once (#10700)" comment were both false for
// NAT64. FAIL-ON-REVERT: drop the seen-set in either NAT64 pool loop and
// this test goes RED — pool_v4 keeps both positions (len 2) and the 16
// subscribers below collide on duplicated (addr, port) tuples.
#[test]
fn nat64_14624_duplicate_member_unique_tuples() {
    let dup_snap = NAT64RuleSnapshot {
        name: "nat64-dup".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec![
            "203.0.113.1".to_string(),
            "203.0.113.1/32".to_string(),
        ],
        no_v6_frag_header: false,
        ..Default::default()
    };
    let state = Nat64State::from_snapshots(&[dup_snap.clone()]);
    assert_eq!(
        state.prefixes[0].pool_v4,
        vec![Ipv4Addr::new(203, 0, 113, 1)],
        "a duplicate pool member (bare + /32 spellings) must keep only the \
         first occurrence — one address, one allocator slot (#14624)"
    );
    // The phase-1 reuse key must dedupe IDENTICALLY, or it would never
    // match the built pool (allocator wrongly not reused / wrongly
    // reused, and the #6982 charge would count the duplicate).
    // #17059: one parser serves both, so this pins the parser's own
    // dedupe against the installed prefix.
    let identity = parse_nat64_rule(&dup_snap).expect("a valid rule must parse");
    assert_eq!(
        identity.pool_v4, state.prefixes[0].pool_v4,
        "the reuse-key identity pool must equal the built pool (#14624)"
    );

    // 16 distinct subscribers, same remote: every translated tuple unique.
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let mut seen = std::collections::HashSet::new();
    for i in 1..=16u32 {
        let src: Ipv6Addr = format!("2001:db8::{i}").parse().unwrap();
        let tuple = state
            .allocate_source(0, PROTO_TCP, src, dst_v4, 40000 + i as u16, 443, 0)
            .expect("each subscriber must allocate");
        assert!(
            seen.insert(tuple),
            "subscriber {src} got duplicate translated tuple {tuple:?} — \
             two subscribers share one BIB (#14624)"
        );
    }
    assert_eq!(seen.len(), 16, "16 subscribers must hold 16 distinct tuples");

    // Control: a genuinely two-address pool is unchanged — both members
    // kept, first-seen order, and allocation still spans both.
    let control = Nat64State::from_snapshots(&[well_known_prefix()]);
    assert_eq!(
        control.prefixes[0].pool_v4,
        vec![Ipv4Addr::new(198, 51, 100, 1), Ipv4Addr::new(198, 51, 100, 2)],
        "the distinct-member control pool must be untouched by dedupe"
    );
    let mut control_seen = std::collections::HashSet::new();
    for i in 1..=16u32 {
        let src: Ipv6Addr = format!("2001:db8::{i}").parse().unwrap();
        let tuple = control
            .allocate_source(0, PROTO_TCP, src, dst_v4, 40000 + i as u16, 443, 0)
            .expect("control subscriber must allocate");
        assert!(control_seen.insert(tuple), "control tuple {tuple:?} duplicated");
    }
    assert_eq!(control_seen.len(), 16);
}

// #14624: the deterministic NAPT64 arm over a duplicated list. The
// deterministic params derive `host_count = pool_len * blocks_per_ip`
// from the parsed pool, so a duplicate member inflates the subscriber
// space and shifts ip_idx placement (subscriber word / blocks_per_ip).
// After dedupe the duplicated spelling must behave EXACTLY as the
// single-address pool: same DeterministicV6 (host_count included), and
// a subscriber whose index only fits the inflated count fails closed.
// FAIL-ON-REVERT: without the seen-set, host_count doubles (252 vs 126),
// subscriber word 200 maps onto the duplicate position instead of
// failing closed, and this test goes RED.
#[test]
fn nat64_14624_deterministic_duplicate_pool_matches_single() {
    let mk = |pool: Vec<String>| NAT64RuleSnapshot {
        name: "napt64-dup".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: pool,
        no_v6_frag_header: false,
        // NAT64 fixed range 1024..=65535 => 64512 ports; block 512 => bpi 126.
        deterministic_block_size: 512,
        deterministic_blocks_per_ip: 126,
        deterministic_host_prefix_len: 32,
        deterministic_host_base_v6: "2001:db8::".to_string(),
        port_low: 0,
        port_high: 0,
        pool_unusable: false,
        pool_unusable_reason: String::new(),
    ..Default::default()
    };
    let dup = Nat64State::from_snapshots(&[mk(vec![
        "198.51.100.1".to_string(),
        "198.51.100.1/32".to_string(),
    ])]);
    let single = Nat64State::from_snapshots(&[mk(vec!["198.51.100.1".to_string()])]);
    assert_eq!(
        dup.prefixes[0].pool_v4,
        vec![Ipv4Addr::new(198, 51, 100, 1)],
        "deterministic pool must dedupe to the first occurrence (#14624)"
    );
    assert_eq!(
        dup.prefixes[0].deterministic_v6, single.prefixes[0].deterministic_v6,
        "deterministic params (host_count = deduped pool_len * blocks_per_ip) \
         must match the single-address pool exactly (#14624)"
    );
    assert_eq!(
        dup.prefixes[0].deterministic_v6.expect("deterministic built").host_count,
        126,
        "host_count must be 1 * 126, not the duplicated 2 * 126 (#14624)"
    );

    let dst_v4 = Ipv4Addr::new(203, 0, 113, 9);
    // In-range subscriber (word 5 -> ip_idx 0, block 5): identical tuple
    // from the duplicated and single pools.
    let alloc = |state: &Nat64State, src: &str| {
        state.allocate_source(
            0,
            PROTO_TCP,
            src.parse().expect("src"),
            dst_v4,
            40001,
            443,
            0,
        )
    };
    assert_eq!(
        alloc(&dup, "2001:db8:0:5::").expect("in-range subscriber allocates"),
        alloc(&single, "2001:db8:0:5::").expect("in-range subscriber allocates"),
        "an in-range subscriber must land on the same tuple either way"
    );
    // Subscriber word 200 fits ONLY the inflated duplicated host_count
    // (252): pre-fix it maps onto duplicate position ip_idx 1 and mints;
    // post-fix it is past the real capacity and fails closed.
    assert!(
        alloc(&dup, "2001:db8:0:c8::").is_err(),
        "a subscriber past the deduped pool capacity must fail closed, \
         not alias onto the duplicate pool position (#14624)"
    );
    assert!(alloc(&single, "2001:db8:0:c8::").is_err());
}

#[test]
fn nat64_pool_genuinely_invalid_skips_rule() {
    // #2212/#3888: a genuinely-malformed pool address SKIPS the WHOLE rule
    // (all-or-nothing), NOT narrowing the pool to just the good entries and NOT
    // aborting the whole forwarding rebuild. Skipping the whole rule preserves
    // #2212's anti-silent-narrowing intent — the surviving `100.64.0.7` must
    // NOT install a pool-of-one — while #3888 scopes the blast radius to this
    // one rule.
    //
    // FAIL-ON-REVERT: reverting #3888 restores the fallible
    // `try_from_snapshots -> Result` that returns `Err(Nat64UnparseableRule)`;
    // the infallible `from_snapshots` wrapper then `.expect()`-PANICS on this
    // bad rule, so this test PANICS (RED). Reverting further to the pre-#2212
    // `filter_map` would install pool_v4 == [100.64.0.7] (pool-of-one) — the
    // `prefixes.is_empty()` assert FAILS.
    let state = Nat64State::from_snapshots(&[NAT64RuleSnapshot {
        name: "nat64-bad".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec![
            "not-an-ip".to_string(),
            "100.64.0.7/32".to_string(),
        ],
        no_v6_frag_header: false,
            ..Default::default()
    }]);
    assert!(
        !state.is_active() && state.prefixes.is_empty(),
        "a malformed pool address must skip the WHOLE rule, not narrow the pool"
    );
}

#[test]
fn nat64_pool_non_host_mask_skips_rule() {
    // #2212/#3888: a non-host mask or garbage suffix on a pool address SKIPS
    // the WHOLE rule (fail-scoped), not narrowing it to the valid /32 alongside
    // and not aborting the rebuild. Each malformed form independently skips.
    for bad in [
        "100.64.0.1/24",      // non-host prefix
        "100.64.0.2/notanum", // non-numeric mask
        "100.64.0.3/",        // empty mask
        "100.64.0.4//32",     // double slash
    ] {
        let state = Nat64State::from_snapshots(&[NAT64RuleSnapshot {
            name: "nat64-bad-mask".to_string(),
            prefix: "64:ff9b::/96".to_string(),
            pool_addresses: vec![bad.to_string(), "100.64.0.9/32".to_string()],
            no_v6_frag_header: false,
                    ..Default::default()
        }]);
        assert!(
            !state.is_active() && state.prefixes.is_empty(),
            "malformed pool entry {bad:?} must skip the whole rule, got {} prefixes",
            state.prefixes.len()
        );
    }
    // Verify the canonical /32-only pool DOES install (the good path still works).
    let ok = Nat64State::from_snapshots(&[NAT64RuleSnapshot {
        name: "nat64-good-mask".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["100.64.0.9/32".to_string()],
        no_v6_frag_header: false,
            ..Default::default()
    }]);
    assert_eq!(ok.prefixes[0].pool_v4, vec![Ipv4Addr::new(100, 64, 0, 9)]);
}

#[test]
fn invalid_prefix_length_skips_rule() {
    // #2212/#3888: a non-/96 prefix length SKIPS the rule (fail-scoped),
    // leaving it absent at the dataplane WITHOUT aborting the whole rebuild.
    let state = Nat64State::from_snapshots(&[NAT64RuleSnapshot {
        name: "bad".to_string(),
        prefix: "64:ff9b::/64".to_string(),
        pool_addresses: vec!["1.2.3.4".to_string()],
        no_v6_frag_header: false,
            ..Default::default()
    }]);
    assert!(
        !state.is_active() && state.prefixes.is_empty(),
        "a non-/96 prefix must skip the rule, got {} prefixes",
        state.prefixes.len()
    );
}

#[test]
fn empty_prefix_skips_rule() {
    // #2212/#3888: an empty prefix is anomalous (the Go side never emits one)
    // and SKIPS the rule rather than aborting the whole rebuild.
    let state = Nat64State::from_snapshots(&[NAT64RuleSnapshot {
        name: "empty-prefix".to_string(),
        prefix: String::new(),
        pool_addresses: vec!["198.51.100.1".to_string()],
        no_v6_frag_header: false,
            ..Default::default()
    }]);
    assert!(
        !state.is_active() && state.prefixes.is_empty(),
        "an empty prefix must skip the rule, got {} prefixes",
        state.prefixes.len()
    );
}

#[test]
fn malformed_prefix_address_skips_rule() {
    // #2212/#3888: a /96-masked but unparseable prefix address SKIPS the rule
    // (was silently `continue`d pre-#2212, aborted the rebuild #2212..#3888).
    let state = Nat64State::from_snapshots(&[NAT64RuleSnapshot {
        name: "bad-addr".to_string(),
        prefix: "not:an:ipv6::garbage::x/96".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string()],
        no_v6_frag_header: false,
            ..Default::default()
    }]);
    assert!(!state.is_active() && state.prefixes.is_empty());
}

#[test]
fn extra_slash_prefix_skips_rule() {
    // #3888 backstop hardening (Copilot): the corrupt/lenient-snapshot parse
    // must require EXACTLY `<ipv6>/96`. A prefix with an EXTRA slash —
    // "64:ff9b::/96/garbage" → split('/') = ["64:ff9b::", "96", "garbage"] —
    // must be SKIPPED as malformed, NOT accepted with the trailing garbage
    // silently ignored (parts[1]=="96" parses fine, parts[0]=="64:ff9b::"
    // parses fine).
    //
    // FAIL-ON-REVERT: reverting the `parts.len() != 2` check makes the old
    // `parts.get(1)`-only match accept this as a valid /96 → 1 published
    // prefix, so `prefixes.is_empty()` FAILS (RED).
    let state = Nat64State::from_snapshots(&[NAT64RuleSnapshot {
        name: "extra-slash".to_string(),
        prefix: "64:ff9b::/96/garbage".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string()],
        no_v6_frag_header: false,
            ..Default::default()
    }]);
    assert!(
        !state.is_active() && state.prefixes.is_empty(),
        "an extra-slash prefix must skip the rule, got {} prefixes",
        state.prefixes.len()
    );
    // Control: the well-formed exact-2-parts prefix still publishes.
    let ok = Nat64State::from_snapshots(&[NAT64RuleSnapshot {
        name: "good".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string()],
        no_v6_frag_header: false,
            ..Default::default()
    }]);
    assert!(ok.is_active() && ok.prefixes.len() == 1);
}

#[test]
fn valid_nat64_rule_still_applies() {
    // #2212/#3888 companion: a wholly valid NAT64 config must still apply
    // cleanly through the infallible path (the fail-scoped skip does not
    // over-drop a valid rule).
    let state = Nat64State::from_snapshots(&[well_known_prefix()]);
    assert!(state.is_active());
    assert_eq!(state.prefixes.len(), 1);
    assert_eq!(state.prefixes[0].pool_v4.len(), 2);
    // And it translates a forward packet (proves the rule reached the
    // translator, not just parsed).
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let (idx, dst_v4) = state.match_ipv6_dest(dst_v6).expect("dst must match prefix");
    let snat = state.allocate_v4_source(idx).expect("pool must allocate");
    let pkt = make_ipv6_tcp_packet(src_v6, dst_v6, 12345, 80, b"ok");
    let v4 = translate_v6_to_v4(&pkt, snat, dst_v4, false).expect("forward translate");
    assert_eq!(v4[0], 0x45);
    assert_eq!(checksum16(&v4[..20]), 0, "header checksum must verify");
}

#[test]
fn nat64_mixed_good_bad_good_publishes_good_rules() {
    // #3888 RED-ON-REVERT GUARD: a snapshot of [good, BAD, good] NAT64 rules
    // must build the TWO good rules and SKIP the one bad rule — a bad NAT64
    // rule is a NAT64-only degradation, not a total forwarding freeze. The bad
    // rule leaves no gap: the survivors keep their relative order.
    //
    // FAIL-ON-REVERT: reverting #3888 restores the fallible
    // `try_from_snapshots -> Result` returning `Err(Nat64UnparseableRule)` on
    // the bad rule; the infallible `from_snapshots` wrapper then
    // `.expect()`-PANICS, so this test PANICS (RED) instead of observing the
    // two published prefixes. This is the direct analogue of the whole-rebuild
    // abort the fix removes (`Nat64State::from_snapshots` is called
    // unconditionally inside `build_reconcile_forwarding`; a returned Err there
    // froze every other rule type and every later commit).
    let good_a = NAT64RuleSnapshot {
        name: "good-a".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string()],
        no_v6_frag_header: false,
            ..Default::default()
    };
    let bad = NAT64RuleSnapshot {
        name: "bad".to_string(),
        prefix: "64:ff9b:1::/64".to_string(), // non-/96 => skipped
        pool_addresses: vec!["198.51.100.2".to_string()],
        no_v6_frag_header: false,
            ..Default::default()
    };
    let good_b = NAT64RuleSnapshot {
        name: "good-b".to_string(),
        prefix: "2001:db8:64::/96".to_string(),
        pool_addresses: vec!["203.0.113.9".to_string()],
        no_v6_frag_header: false,
            ..Default::default()
    };
    let state = Nat64State::from_snapshots(&[good_a, bad, good_b]);
    assert!(state.is_active());
    assert_eq!(
        state.prefixes.len(),
        2,
        "the two good NAT64 rules must publish; the bad one is skipped"
    );
    // The survivors are the two good rules, in order — the bad rule left no gap.
    assert_eq!(
        state.prefixes[0].prefix_bytes,
        [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(
        state.prefixes[0].pool_v4,
        vec![Ipv4Addr::new(198, 51, 100, 1)]
    );
    assert_eq!(
        state.prefixes[1].pool_v4,
        vec![Ipv4Addr::new(203, 0, 113, 9)]
    );
}

// --- Packet translation tests ---

fn make_ipv6_tcp_packet(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let tcp_len = 20 + payload.len();
    let mut pkt = vec![0u8; 40 + tcp_len];
    // IPv6 header
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
    pkt[6] = PROTO_TCP;
    pkt[7] = 64; // hop limit
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    // TCP header (minimal)
    pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
    pkt[52] = 0x50; // data offset = 5 (20 bytes)
    pkt[53] = 0x02; // SYN
    pkt[54..56].copy_from_slice(&1024u16.to_be_bytes()); // window
                                                         // Copy payload
    pkt[60..60 + payload.len()].copy_from_slice(payload);
    // Compute TCP checksum
    pkt[56..58].copy_from_slice(&[0, 0]);
    let sum = checksum16_ipv6_pseudo(src, dst, PROTO_TCP, &pkt[40..]);
    pkt[56..58].copy_from_slice(&sum.to_be_bytes());
    pkt
}

fn make_ipv4_tcp_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let tcp_len = 20 + payload.len();
    let total_len = 20 + tcp_len;
    let mut pkt = vec![0u8; total_len];
    // IPv4 header
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    pkt[8] = 64; // TTL
    pkt[9] = PROTO_TCP;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    // TCP header
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[32] = 0x50; // data offset = 5
    pkt[33] = 0x12; // SYN+ACK
    pkt[34..36].copy_from_slice(&1024u16.to_be_bytes());
    pkt[40..40 + payload.len()].copy_from_slice(payload);
    // Compute checksums
    pkt[10..12].copy_from_slice(&[0, 0]);
    let ip_sum = checksum16(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    pkt[36..38].copy_from_slice(&[0, 0]);
    let tcp_sum = checksum16_ipv4_pseudo(src, dst, PROTO_TCP, &pkt[20..]);
    pkt[36..38].copy_from_slice(&tcp_sum.to_be_bytes());
    pkt
}

#[test]
fn translate_v6_to_v4_tcp() {
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 50);

    let ipv6_pkt = make_ipv6_tcp_packet(src_v6, dst_v6, 12345, 80, b"hello");
    let ipv4_pkt = translate_v6_to_v4(&ipv6_pkt, snat_v4, dst_v4, false).expect("translate");

    // Verify IPv4 header.
    assert_eq!(ipv4_pkt[0], 0x45);
    assert_eq!(ipv4_pkt[8], 63); // TTL = 64-1
    assert_eq!(ipv4_pkt[9], PROTO_TCP);
    assert_eq!(&ipv4_pkt[12..16], &snat_v4.octets());
    assert_eq!(&ipv4_pkt[16..20], &dst_v4.octets());

    // Verify size: IPv6 was 40+25=65, IPv4 should be 20+25=45.
    assert_eq!(ipv4_pkt.len(), 45);

    // Verify TCP ports preserved.
    assert_eq!(u16::from_be_bytes([ipv4_pkt[20], ipv4_pkt[21]]), 12345);
    assert_eq!(u16::from_be_bytes([ipv4_pkt[22], ipv4_pkt[23]]), 80);

    // Verify IPv4 header checksum.
    assert_eq!(checksum16(&ipv4_pkt[..20]), 0);

    // Verify TCP checksum.
    let tcp_payload = &ipv4_pkt[20..];
    let src = Ipv4Addr::new(ipv4_pkt[12], ipv4_pkt[13], ipv4_pkt[14], ipv4_pkt[15]);
    let dst = Ipv4Addr::new(ipv4_pkt[16], ipv4_pkt[17], ipv4_pkt[18], ipv4_pkt[19]);
    assert_eq!(checksum16_ipv4_pseudo(src, dst, PROTO_TCP, tcp_payload), 0);
}

// ---------------------------------------------------------------------------
// #5625: RFC 7915 §5.1 translation-eligibility gate. A v6→v4 NAT64 forward
// translation MUST NOT silently strip/translate an Authentication Header (AH),
// an ACTIVE Routing header (Segments Left > 0), or a Mobility / HIP / Shim6
// header. These tests pin the fail-closed reject (and, as the over-reject
// guard, that Hop-by-Hop / Destination Options / Routing-SL0 / plain packets
// STILL translate). They go RED if the gate in `write_v6_to_v4_into` is removed
// (the walker would then resolve the inner L4 and translation would proceed).
// ---------------------------------------------------------------------------

/// Build an L3 IPv6 packet: fixed header (Next Header = `first_ext`) followed by
/// one extension-header block `ext` (whose own byte[0] Next Header MUST point at
/// the TCP that follows) and then a minimal TCP segment. Used by the #5625
/// eligibility tests.
fn make_ipv6_ext_then_tcp(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    first_ext: u8,
    ext: &[u8],
) -> Vec<u8> {
    let payload = b"hi";
    let tcp_len = 20 + payload.len();
    let total = 40 + ext.len() + tcp_len;
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&((ext.len() + tcp_len) as u16).to_be_bytes());
    pkt[6] = first_ext;
    pkt[7] = 64; // hop limit
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    // Extension-header block (its byte[0] chains to TCP).
    pkt[40..40 + ext.len()].copy_from_slice(ext);
    // Minimal TCP header + payload.
    let t = 40 + ext.len();
    pkt[t..t + 2].copy_from_slice(&12345u16.to_be_bytes());
    pkt[t + 2..t + 4].copy_from_slice(&80u16.to_be_bytes());
    pkt[t + 12] = 0x50; // data offset = 5
    pkt[t + 13] = 0x02; // SYN
    pkt[t + 14..t + 16].copy_from_slice(&1024u16.to_be_bytes());
    pkt[t + 20..t + 20 + payload.len()].copy_from_slice(payload);
    // Valid TCP checksum over the TCP region (IPv6 pseudo-header).
    pkt[t + 16..t + 18].copy_from_slice(&[0, 0]);
    let sum = checksum16_ipv6_pseudo(src, dst, PROTO_TCP, &pkt[t..]);
    pkt[t + 16..t + 18].copy_from_slice(&sum.to_be_bytes());
    pkt
}

fn nat64_test_addrs() -> (Ipv6Addr, Ipv6Addr, Ipv4Addr, Ipv4Addr) {
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 50);
    (src_v6, dst_v6, snat_v4, dst_v4)
}

/// (a) An AH-bearing v6 packet to a NAT64 prefix is DROPPED (not translated).
/// RFC 7915 §5.1.1: a packet whose header chain includes AH "SHOULD be dropped
/// and logged" — AH's ICV covers IP fields NAT64 rewrites, so a translated
/// packet carries a broken ICV. RED if the gate is removed (the walker skips
/// AH per RFC 4302 length math and resolves the inner TCP → translated).
#[test]
fn nat64_5625_ah_bearing_v6_is_dropped_not_translated() {
    let (src_v6, dst_v6, snat_v4, dst_v4) = nat64_test_addrs();
    // AH (proto 51): [next=TCP, payload_len=1, resv, SPI(4), Seq(4)] = 12 bytes.
    let ah: [u8; 12] = [PROTO_TCP, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    let pkt = make_ipv6_ext_then_tcp(src_v6, dst_v6, 51, &ah);
    assert!(
        translate_v6_to_v4(&pkt, snat_v4, dst_v4, false).is_none(),
        "AH-bearing v6 packet must be dropped, not translated (RFC 7915 §5.1.1)"
    );
    assert!(
        nat64_v6_translation_ineligible(&pkt),
        "AH chain must be classified translation-ineligible"
    );
}

/// (b) A Routing header with Segments Left > 0 (an active, not-yet-delivered
/// source route) is DROPPED. RFC 7915 §5.1: "If a Routing header with a
/// non-zero Segments Left field is present, then the packet MUST NOT be
/// translated". RED if the gate is removed.
#[test]
fn nat64_5625_active_routing_header_is_dropped() {
    let (src_v6, dst_v6, snat_v4, dst_v4) = nat64_test_addrs();
    // Routing (43): [next=TCP, hdr_ext_len=0, routing_type=0, segments_left=1, ...].
    let rh: [u8; 8] = [PROTO_TCP, 0, 0, 1, 0, 0, 0, 0];
    let pkt = make_ipv6_ext_then_tcp(src_v6, dst_v6, 43, &rh);
    assert!(
        translate_v6_to_v4(&pkt, snat_v4, dst_v4, false).is_none(),
        "active Routing header (SL>0) must be dropped, not translated (RFC 7915 §5.1)"
    );
    assert!(nat64_v6_translation_ineligible(&pkt));
}

/// (c) Mobility (135) / HIP (139) / Shim6 (140) headers — active end-to-end
/// extension semantics with NO IPv4 equivalent — are DROPPED, not translated
/// (which would silently strip them). RED if the gate is removed (the #4517
/// parity walker skips them and resolves the inner TCP).
#[test]
fn nat64_5625_active_extension_headers_are_dropped() {
    let (src_v6, dst_v6, snat_v4, dst_v4) = nat64_test_addrs();
    for proto in [135u8, 139u8, 140u8] {
        // 8-byte generic ext block chaining to TCP.
        let ext: [u8; 8] = [PROTO_TCP, 0, 0, 0, 0, 0, 0, 0];
        let pkt = make_ipv6_ext_then_tcp(src_v6, dst_v6, proto, &ext);
        assert!(
            translate_v6_to_v4(&pkt, snat_v4, dst_v4, false).is_none(),
            "ext header {proto} (Mobility/HIP/Shim6) must be dropped, not translated"
        );
        assert!(
            nat64_v6_translation_ineligible(&pkt),
            "ext header {proto} must be classified translation-ineligible"
        );
    }
}

/// (d) A Routing header with Segments Left == 0 is INERT (reached its final
/// destination) and STILL translates. RFC 7915 §5.1: such a header "MUST be
/// ignored ... and the packet translated normally." Guards against over-reject.
#[test]
fn nat64_5625_routing_header_sl0_still_translates() {
    let (src_v6, dst_v6, snat_v4, dst_v4) = nat64_test_addrs();
    // Routing (43) with segments_left = 0.
    let rh: [u8; 8] = [PROTO_TCP, 0, 0, 0, 0, 0, 0, 0];
    let pkt = make_ipv6_ext_then_tcp(src_v6, dst_v6, 43, &rh);
    assert!(
        !nat64_v6_translation_ineligible(&pkt),
        "Routing SL==0 is inert — must not be flagged ineligible"
    );
    let v4 = translate_v6_to_v4(&pkt, snat_v4, dst_v4, false)
        .expect("Routing SL==0 must still translate (RFC 7915 §5.1)");
    assert_eq!(v4[9], PROTO_TCP, "translated protocol must be the inner TCP");
}

/// (e) Hop-by-Hop (0) and Destination Options (60) headers STILL translate.
/// RFC 7915 §5.1: they "MUST be ignored ... and the packet translated
/// normally." Guards against over-reject.
#[test]
fn nat64_5625_hopbyhop_and_destopts_still_translate() {
    let (src_v6, dst_v6, snat_v4, dst_v4) = nat64_test_addrs();
    for proto in [0u8, 60u8] {
        let ext: [u8; 8] = [PROTO_TCP, 0, 0, 0, 0, 0, 0, 0];
        let pkt = make_ipv6_ext_then_tcp(src_v6, dst_v6, proto, &ext);
        assert!(
            !nat64_v6_translation_ineligible(&pkt),
            "ext header {proto} (HBH/Dest-Opts) must not be flagged ineligible"
        );
        let v4 = translate_v6_to_v4(&pkt, snat_v4, dst_v4, false)
            .unwrap_or_else(|| panic!("ext header {proto} must still translate"));
        assert_eq!(v4[9], PROTO_TCP);
    }
}

/// (f) A plain no-extension-header v6 TCP packet STILL translates (the common
/// fast path is unchanged by the eligibility gate).
#[test]
fn nat64_5625_plain_no_exthdr_still_translates() {
    let (src_v6, dst_v6, snat_v4, dst_v4) = nat64_test_addrs();
    let pkt = make_ipv6_tcp_packet(src_v6, dst_v6, 12345, 80, b"hello");
    assert!(!nat64_v6_translation_ineligible(&pkt));
    let v4 = translate_v6_to_v4(&pkt, snat_v4, dst_v4, false).expect("plain packet must translate");
    assert_eq!(v4[9], PROTO_TCP);
}

/// The TX-dispatcher SSOT predicate `frame_is_nat64_exthdr_ineligible` mirrors
/// the translator guard: an AH-bearing L2 frame on the forward (`AF_INET6`)
/// path is attributed, an eligible plain frame is not, and the reverse
/// (`AF_INET`) path never attributes (IPv4 has no extension headers).
#[test]
fn nat64_5625_frame_predicate_attributes_exthdr_drop() {
    let (src_v6, dst_v6, _snat, _dst) = nat64_test_addrs();
    let ah: [u8; 12] = [PROTO_TCP, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    let l3_ah = make_ipv6_ext_then_tcp(src_v6, dst_v6, 51, &ah);
    let l3_plain = make_ipv6_tcp_packet(src_v6, dst_v6, 12345, 80, b"hello");
    // Prepend a 14-byte Ethernet header (EtherType 0x86DD = IPv6) so the
    // predicate's `frame_l3_offset` resolves the L3 start like a real frame.
    let mut frame_ah = vec![0u8; 14];
    frame_ah[12..14].copy_from_slice(&0x86DDu16.to_be_bytes());
    frame_ah.extend_from_slice(&l3_ah);
    let mut frame_plain = vec![0u8; 14];
    frame_plain[12..14].copy_from_slice(&0x86DDu16.to_be_bytes());
    frame_plain.extend_from_slice(&l3_plain);

    assert!(
        frame_is_nat64_exthdr_ineligible(&frame_ah, libc::AF_INET6),
        "AH frame on the forward path must be attributed to the ext-header counter"
    );
    assert!(
        !frame_is_nat64_exthdr_ineligible(&frame_plain, libc::AF_INET6),
        "an eligible plain frame must not be attributed"
    );
    assert!(
        !frame_is_nat64_exthdr_ineligible(&frame_ah, libc::AF_INET),
        "reverse v4→v6 path has no IPv6 extension headers — never attribute"
    );
}

/// #4499 A5: NAT64 translation preserves the L4 ports, so the `AppCatalog`
/// application resolution — which keys ONLY on (protocol, src_port, dst_port)
/// and is deliberately address-agnostic — yields the SAME application for the
/// original IPv6 flow and its NAT64-translated IPv4 flow. A v6 SYN to tcp/80
/// (an `junos-http`-shaped catalog entry) is translated to v4; the destination
/// service port is read back FROM the translated packet bytes and fed to
/// `AppCatalog::lookup_forward`, which must still resolve `junos-http`.
///
/// This composes `nat64::translate_v6_to_v4` (the port-copy) with
/// `policy::AppCatalog::lookup_forward` (the port-keyed resolution) as the A5
/// finding asks. Because the service port is read out of the translated frame
/// rather than hard-coded, a regression that corrupted the L4 port during
/// translation would make the lookup miss (app_id 0 / UNKNOWN) and turn this
/// RED — the exact "port not preserved across translation" failure. A no-match
/// control (a non-80 dst) and the pre-translation v6 lookup (same app, proving
/// address-independence) round out the pin.
#[test]
fn nat64_translation_preserves_port_for_appcatalog_lookup_4499() {
    const HTTP_APP_ID: u16 = 42;
    // A `junos-http`-shaped catalog: tcp, destination port 80 only.
    let catalog = crate::policy::AppCatalog::from_snapshot(&[crate::AppCatalogEntry {
        app_id: HTTP_APP_ID,
        protocol: PROTO_TCP,
        dst_port_low: 80,
        dst_port_high: 80,
        src_port_low: 0,
        src_port_high: 0,
    }]);

    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 50);
    let client_port = 12345u16;
    let http_port = 80u16;

    // Pre-translation: the IPv6 flow resolves to junos-http purely by port
    // (the catalog never sees an address), establishing the baseline.
    assert_eq!(
        catalog.lookup_forward(PROTO_TCP, client_port, http_port),
        HTTP_APP_ID,
        "the original v6 flow to tcp/80 resolves junos-http"
    );

    let ipv6_pkt = make_ipv6_tcp_packet(src_v6, dst_v6, client_port, http_port, b"GET /");
    let ipv4_pkt = translate_v6_to_v4(&ipv6_pkt, snat_v4, dst_v4, false).expect("translate");

    // Read the L4 ports back out of the TRANSLATED v4 frame (TCP header at
    // offset 20): src at 20..22, dst at 22..24. If translation corrupted them
    // the lookup below misses.
    let xlated_src_port = u16::from_be_bytes([ipv4_pkt[20], ipv4_pkt[21]]);
    let xlated_dst_port = u16::from_be_bytes([ipv4_pkt[22], ipv4_pkt[23]]);
    assert_eq!(xlated_src_port, client_port, "NAT64 preserves the source port");
    assert_eq!(xlated_dst_port, http_port, "NAT64 preserves the dst service port");

    // Post-translation: the SAME application resolves from the translated
    // ports — the NAT64'd IPv4 flow is still classified junos-http.
    assert_eq!(
        catalog.lookup_forward(PROTO_TCP, xlated_src_port, xlated_dst_port),
        HTTP_APP_ID,
        "#4499 A5: the NAT64-translated v4 flow resolves the same app (port preserved)"
    );

    // Control: a translated flow to a NON-80 port must NOT resolve junos-http
    // (proves the assertion above is port-sensitive, not a constant pass).
    assert_eq!(
        catalog.lookup_forward(PROTO_TCP, xlated_src_port, 8080),
        0,
        "a non-80 translated dst must not spuriously resolve junos-http"
    );
}

#[test]
fn translate_v4_to_v6_tcp() {
    let src_v4 = Ipv4Addr::new(198, 51, 100, 50);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let src_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap(); // server→client reply
    let dst_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();

    let ipv4_pkt = make_ipv4_tcp_packet(src_v4, dst_v4, 80, 12345, b"world");
    let ipv6_pkt = translate_v4_to_v6(&ipv4_pkt, src_v6, dst_v6).expect("translate");

    // Verify IPv6 header.
    assert_eq!(ipv6_pkt[0] >> 4, 6);
    assert_eq!(ipv6_pkt[6], PROTO_TCP);
    assert_eq!(ipv6_pkt[7], 63); // hop limit = 64-1
    assert_eq!(&ipv6_pkt[8..24], &src_v6.octets());
    assert_eq!(&ipv6_pkt[24..40], &dst_v6.octets());

    // Verify size: IPv4 was 20+25=45, IPv6 should be 40+25=65.
    assert_eq!(ipv6_pkt.len(), 65);

    // Verify TCP ports preserved.
    assert_eq!(u16::from_be_bytes([ipv6_pkt[40], ipv6_pkt[41]]), 80);
    assert_eq!(u16::from_be_bytes([ipv6_pkt[42], ipv6_pkt[43]]), 12345);

    // Verify TCP checksum.
    let src6 = Ipv6Addr::from(<[u8; 16]>::try_from(&ipv6_pkt[8..24]).unwrap());
    let dst6 = Ipv6Addr::from(<[u8; 16]>::try_from(&ipv6_pkt[24..40]).unwrap());
    assert_eq!(
        checksum16_ipv6_pseudo(src6, dst6, PROTO_TCP, &ipv6_pkt[40..]),
        0
    );
}

#[test]
fn translate_v6_to_v4_udp() {
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);

    // Build IPv6 + UDP.
    let dns_query = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00";
    let udp_len = 8 + dns_query.len();
    let mut pkt = vec![0u8; 40 + udp_len];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[6] = PROTO_UDP;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src_v6.octets());
    pkt[24..40].copy_from_slice(&dst_v6.octets());
    pkt[40..42].copy_from_slice(&12345u16.to_be_bytes());
    pkt[42..44].copy_from_slice(&53u16.to_be_bytes());
    pkt[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[48..48 + dns_query.len()].copy_from_slice(dns_query);
    // UDP checksum
    pkt[46..48].copy_from_slice(&[0, 0]);
    let sum = checksum16_ipv6_pseudo(src_v6, dst_v6, PROTO_UDP, &pkt[40..]);
    pkt[46..48].copy_from_slice(&sum.to_be_bytes());

    let v4 = translate_v6_to_v4(&pkt, snat_v4, dst_v4, false).expect("translate");
    assert_eq!(v4[9], PROTO_UDP);
    assert_eq!(checksum16(&v4[..20]), 0);
}

#[test]
fn translate_v6_to_v4_icmp_echo() {
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);

    // Build ICMPv6 Echo Request.
    let icmp_len = 8; // type(1) + code(1) + checksum(2) + id(2) + seq(2)
    let mut pkt = vec![0u8; 40 + icmp_len];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
    pkt[6] = PROTO_ICMPV6;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src_v6.octets());
    pkt[24..40].copy_from_slice(&dst_v6.octets());
    pkt[40] = ICMPV6_ECHO_REQUEST;
    pkt[41] = 0; // code
    pkt[44..46].copy_from_slice(&0x1234u16.to_be_bytes()); // id
    pkt[46..48].copy_from_slice(&0x0001u16.to_be_bytes()); // seq
                                                           // ICMPv6 checksum
    pkt[42..44].copy_from_slice(&[0, 0]);
    let sum = checksum16_ipv6_pseudo(src_v6, dst_v6, PROTO_ICMPV6, &pkt[40..]);
    pkt[42..44].copy_from_slice(&sum.to_be_bytes());

    let v4 = translate_v6_to_v4(&pkt, snat_v4, dst_v4, false).expect("translate");
    assert_eq!(v4[9], PROTO_ICMP);
    assert_eq!(v4[20], ICMP_ECHO_REQUEST); // type mapped
    assert_eq!(checksum16(&v4[..20]), 0);
    // ICMPv4 checksum: no pseudo-header.
    assert_eq!(checksum16(&v4[20..]), 0);
}

#[test]
fn translate_v4_to_v6_icmp_echo_reply() {
    let src_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let src_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let dst_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();

    // Build ICMPv4 Echo Reply.
    let icmp_len = 8;
    let total = 20 + icmp_len;
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = PROTO_ICMP;
    pkt[12..16].copy_from_slice(&src_v4.octets());
    pkt[16..20].copy_from_slice(&dst_v4.octets());
    pkt[10..12].copy_from_slice(&[0, 0]);
    let ip_sum = checksum16(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    pkt[20] = ICMP_ECHO_REPLY;
    pkt[21] = 0;
    pkt[24..26].copy_from_slice(&0x1234u16.to_be_bytes());
    pkt[26..28].copy_from_slice(&0x0001u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&[0, 0]);
    let icmp_sum = checksum16(&pkt[20..]);
    pkt[22..24].copy_from_slice(&icmp_sum.to_be_bytes());

    let v6 = translate_v4_to_v6(&pkt, src_v6, dst_v6).expect("translate");
    assert_eq!(v6[6], PROTO_ICMPV6);
    assert_eq!(v6[40], ICMPV6_ECHO_REPLY); // type mapped
                                           // ICMPv6 checksum verification.
    let s6 = Ipv6Addr::from(<[u8; 16]>::try_from(&v6[8..24]).unwrap());
    let d6 = Ipv6Addr::from(<[u8; 16]>::try_from(&v6[24..40]).unwrap());
    assert_eq!(checksum16_ipv6_pseudo(s6, d6, PROTO_ICMPV6, &v6[40..]), 0);
}

#[test]
fn packet_size_delta() {
    // IPv6 packet: 40 header + 20 TCP header + 5 payload = 65 bytes
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let pkt = make_ipv6_tcp_packet(src_v6, dst_v6, 1025, 80, b"hello");
    assert_eq!(pkt.len(), 65); // 40 + 20 + 5

    let v4 = translate_v6_to_v4(
        &pkt,
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(198, 51, 100, 50),
        false,
    )
    .expect("translate");
    assert_eq!(v4.len(), 45); // 20 + 20 + 5
    assert_eq!(pkt.len() - v4.len(), 20); // IPv6→IPv4 shrinks by 20 bytes
}

#[test]
fn forward_decision_sets_nat64_flag() {
    // #4381: forward_decision now carries the unique translated source port in
    // rewrite_src_port.
    let d = Nat64State::forward_decision(
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        40000,
    );
    assert!(d.nat64);
    assert_eq!(
        d.rewrite_src,
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)))
    );
    assert_eq!(d.rewrite_dst, Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    assert_eq!(d.rewrite_src_port, Some(40000));
    assert_eq!(d.rewrite_dst_port, None);
}

#[test]
fn frame_building_v6_to_v4() {
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();

    // Build Ethernet + IPv6 frame.
    let pkt = make_ipv6_tcp_packet(src_v6, dst_v6, 12345, 80, b"test");
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0xaa; 6]); // dst mac
    frame.extend_from_slice(&[0xbb; 6]); // src mac
    frame.extend_from_slice(&0x86ddu16.to_be_bytes());
    frame.extend_from_slice(&pkt);

    let result = build_nat64_v6_to_v4_frame(
        &frame,
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(198, 51, 100, 50),
        [0x11; 6],
        [0x22; 6],
        0,
        false,
    )
    .expect("build");

    // Should be 14 (eth) + 44 (20 ipv4 + 20 tcp + 4 payload)
    assert_eq!(result.len(), 14 + 44);
    // Check Ethernet type is IPv4.
    assert_eq!(u16::from_be_bytes([result[12], result[13]]), 0x0800);
}

#[test]
fn frame_building_v4_to_v6() {
    let src_v4 = Ipv4Addr::new(198, 51, 100, 50);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 1);

    let pkt = make_ipv4_tcp_packet(src_v4, dst_v4, 80, 12345, b"resp");
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0xaa; 6]);
    frame.extend_from_slice(&[0xbb; 6]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(&pkt);

    let src_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let dst_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();

    let result =
        build_nat64_v4_to_v6_frame(&frame, src_v6, dst_v6, [0x11; 6], [0x22; 6], 0).expect("build");

    // Should be 14 (eth) + 64 (40 ipv6 + 20 tcp + 4 payload)
    assert_eq!(result.len(), 14 + 64);
    // Check Ethernet type is IPv6.
    assert_eq!(u16::from_be_bytes([result[12], result[13]]), 0x86dd);
}

#[test]
fn ttl_expired_returns_none() {
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let mut pkt = make_ipv6_tcp_packet(src_v6, dst_v6, 1025, 80, b"x");
    pkt[7] = 1; // hop limit = 1
                // Need to recompute TCP checksum after modifying hop limit
                // (hop limit isn't in pseudo-header so checksum is still valid).
    assert!(
        translate_v6_to_v4(&pkt, Ipv4Addr::new(1, 2, 3, 4), Ipv4Addr::new(5, 6, 7, 8), false).is_none()
    );
}

#[test]
fn frame_building_v6_to_v4_with_vlan() {
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();

    let pkt = make_ipv6_tcp_packet(src_v6, dst_v6, 12345, 80, b"vlan");
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0xaa; 6]);
    frame.extend_from_slice(&[0xbb; 6]);
    frame.extend_from_slice(&0x86ddu16.to_be_bytes());
    frame.extend_from_slice(&pkt);

    let result = build_nat64_v6_to_v4_frame(
        &frame,
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(198, 51, 100, 50),
        [0x11; 6],
        [0x22; 6],
        100, // VLAN 100
        false,
    )
    .expect("build");

    // 18 (eth+vlan) + 44 (20 ipv4 + 20 tcp + 4 payload)
    assert_eq!(result.len(), 18 + 44);
    // VLAN tag
    assert_eq!(u16::from_be_bytes([result[12], result[13]]), 0x8100);
    assert_eq!(u16::from_be_bytes([result[16], result[17]]), 0x0800);
}

// #2844: SSOT eth-header fail-on-revert.
//
// The NAT64 frame builders must emit their Ethernet header through the
// shared `crate::afxdp::write_eth_header_slice`, not a private
// hardcoded copy. These tests pin the EXACT L2 header bytes the SSOT
// writer produces for both translation directions, tagged and
// untagged, so the assertions are byte-identical to the intended
// frame. They go RED if the builder reverts to a private writer that
// emits the wrong ethertype (e.g. 0x86dd on the v6→v4 IPv4 frame),
// the wrong TPID, or the wrong dst/src MAC / VLAN placement.
#[test]
fn nat64_eth_header_is_ssot_byte_identical() {
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let eth_dst = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66];
    let eth_src = [0xaau8, 0xbb, 0xcc, 0xdd, 0xee, 0xff];

    // --- v6→v4, untagged: ethertype must be IPv4 (0x0800). ---
    let pkt = make_ipv6_tcp_packet(src_v6, dst_v6, 12345, 80, b"ssot");
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x01; 6]);
    frame.extend_from_slice(&[0x02; 6]);
    frame.extend_from_slice(&0x86ddu16.to_be_bytes());
    frame.extend_from_slice(&pkt);
    let out = build_nat64_v6_to_v4_frame(
        &frame,
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(198, 51, 100, 50),
        eth_dst,
        eth_src,
        0, // untagged
        false,
    )
    .expect("build v6->v4 untagged");
    // Reference: the SSOT writer applied to a fresh buffer.
    let mut want = [0u8; 14];
    crate::afxdp::write_eth_header_slice(&mut want, eth_dst, eth_src, 0, 0x0800)
        .expect("ssot ref");
    assert_eq!(&out[..14], &want, "v6->v4 untagged L2 header must match SSOT");
    // Explicit field pins so the intent is RED-obvious on revert.
    assert_eq!(&out[0..6], &eth_dst, "dst MAC");
    assert_eq!(&out[6..12], &eth_src, "src MAC");
    assert_eq!(u16::from_be_bytes([out[12], out[13]]), 0x0800, "ethertype IPv4");

    // --- v6→v4, tagged VLAN 100: TPID 0x8100, then VID, then 0x0800. ---
    let out_t = build_nat64_v6_to_v4_frame(
        &frame,
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(198, 51, 100, 50),
        eth_dst,
        eth_src,
        100,
        false,
    )
    .expect("build v6->v4 tagged");
    let mut want_t = [0u8; 18];
    crate::afxdp::write_eth_header_slice(&mut want_t, eth_dst, eth_src, 100, 0x0800)
        .expect("ssot ref tagged");
    assert_eq!(&out_t[..18], &want_t, "v6->v4 tagged L2 header must match SSOT");
    assert_eq!(u16::from_be_bytes([out_t[12], out_t[13]]), 0x8100, "TPID");
    assert_eq!(u16::from_be_bytes([out_t[14], out_t[15]]), 100, "VID");
    assert_eq!(u16::from_be_bytes([out_t[16], out_t[17]]), 0x0800, "ethertype IPv4");

    // --- v4→v6, untagged: ethertype must be IPv6 (0x86dd). ---
    let v4src = Ipv4Addr::new(198, 51, 100, 50);
    let v4dst = Ipv4Addr::new(198, 51, 100, 1);
    let v4pkt = make_ipv4_tcp_packet(v4src, v4dst, 80, 12345, b"ssot");
    let mut frame4 = Vec::new();
    frame4.extend_from_slice(&[0x03; 6]);
    frame4.extend_from_slice(&[0x04; 6]);
    frame4.extend_from_slice(&0x0800u16.to_be_bytes());
    frame4.extend_from_slice(&v4pkt);
    let out4 = build_nat64_v4_to_v6_frame(&frame4, src_v6, dst_v6, eth_dst, eth_src, 0)
        .expect("build v4->v6 untagged");
    let mut want4 = [0u8; 14];
    crate::afxdp::write_eth_header_slice(&mut want4, eth_dst, eth_src, 0, 0x86dd)
        .expect("ssot ref v4->v6");
    assert_eq!(&out4[..14], &want4, "v4->v6 untagged L2 header must match SSOT");
    assert_eq!(u16::from_be_bytes([out4[12], out4[13]]), 0x86dd, "ethertype IPv6");
}

// ---------------------------------------------------------------------------
// Regression tests for #1641: translate_v4_to_v6 must trim the L4 payload to
// the IPv4 Total Length field, not the end of the input slice. The caller
// passes the whole L3-onward frame, which can carry Ethernet padding when the
// reply is shorter than the 60/64-byte minimum frame size. Before the fix the
// padding was copied into the IPv6 packet, inflating payload_len and poisoning
// the L4 checksum so the receiver dropped the reply.
// ---------------------------------------------------------------------------

#[test]
fn translate_v4_to_v6_trims_ethernet_padding_tcp() {
    let src_v4 = Ipv4Addr::new(198, 51, 100, 50);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let src_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let dst_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();

    // A minimal TCP segment with no L4 payload: 20B IP + 20B TCP = 40B on the
    // wire (make_ipv4_tcp_packet sets SYN+ACK flags; the exact flag bits are
    // irrelevant to the padding bug). The NIC/driver pads the frame to the
    // 60-byte L2 minimum, so the L3-onward slice the caller hands us is 46
    // bytes (40B real + 6B zero padding).
    let mut packet = make_ipv4_tcp_packet(src_v4, dst_v4, 80, 12345, b"");
    assert_eq!(packet.len(), 40, "unpadded segment should be 40 bytes");
    let real_len = packet.len();
    packet.extend_from_slice(&[0u8; 6]); // simulate trailing Ethernet padding
    assert_eq!(packet.len(), 46);

    let ipv6_pkt = translate_v4_to_v6(&packet, src_v6, dst_v6).expect("translate");

    // payload_len must reflect the real L4 length (20B TCP), NOT the padded
    // slice length. Before the fix this was 26 (20 + 6 padding bytes).
    let payload_len = u16::from_be_bytes([ipv6_pkt[4], ipv6_pkt[5]]) as usize;
    assert_eq!(payload_len, 20, "payload_len must exclude Ethernet padding");
    // Total translated length = 40B IPv6 header + 20B TCP, with no padding.
    assert_eq!(ipv6_pkt.len(), 40 + (real_len - 20));
    assert_eq!(ipv6_pkt.len(), 60);

    // The L4 checksum must verify over the trimmed payload. A padding-poisoned
    // checksum (the pre-fix bug) leaves a non-zero residual here.
    let src6 = Ipv6Addr::from(<[u8; 16]>::try_from(&ipv6_pkt[8..24]).unwrap());
    let dst6 = Ipv6Addr::from(<[u8; 16]>::try_from(&ipv6_pkt[24..40]).unwrap());
    assert_eq!(
        checksum16_ipv6_pseudo(src6, dst6, PROTO_TCP, &ipv6_pkt[40..]),
        0,
        "TCP checksum must verify over the unpadded payload"
    );
}

#[test]
fn translate_v4_to_v6_trims_ethernet_padding_udp_dns() {
    // Short UDP/DNS reply (the canonical Ethernet-padded case). Build a 12B
    // DNS-ish payload: 20B IP + 8B UDP + 12B = 40B real, padded to 46B.
    let src_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let src_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let dst_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();

    let dns = b"\x00\x01\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00";
    let udp_len = 8 + dns.len();
    let total_len = 20 + udp_len;
    let mut packet = vec![0u8; total_len];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = PROTO_UDP;
    packet[12..16].copy_from_slice(&src_v4.octets());
    packet[16..20].copy_from_slice(&dst_v4.octets());
    packet[10..12].copy_from_slice(&[0, 0]);
    let ip_sum = checksum16(&packet[..20]);
    packet[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    packet[20..22].copy_from_slice(&53u16.to_be_bytes()); // src port
    packet[22..24].copy_from_slice(&12345u16.to_be_bytes()); // dst port
    packet[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    packet[28..28 + dns.len()].copy_from_slice(dns);
    packet[26..28].copy_from_slice(&[0, 0]);
    let udp_sum = checksum16_ipv4_pseudo(src_v4, dst_v4, PROTO_UDP, &packet[20..]);
    packet[26..28].copy_from_slice(&udp_sum.to_be_bytes());

    assert_eq!(packet.len(), 40);
    packet.extend_from_slice(&[0u8; 6]); // Ethernet padding to 46B L3 slice

    let v6 = translate_v4_to_v6(&packet, src_v6, dst_v6).expect("translate");
    let payload_len = u16::from_be_bytes([v6[4], v6[5]]) as usize;
    assert_eq!(payload_len, udp_len, "payload_len must exclude padding");
    assert_eq!(v6.len(), 40 + udp_len);

    let s6 = Ipv6Addr::from(<[u8; 16]>::try_from(&v6[8..24]).unwrap());
    let d6 = Ipv6Addr::from(<[u8; 16]>::try_from(&v6[24..40]).unwrap());
    assert_eq!(
        checksum16_ipv6_pseudo(s6, d6, PROTO_UDP, &v6[40..]),
        0,
        "UDP checksum must verify over the unpadded payload"
    );
}

#[test]
fn translate_v4_to_v6_total_len_larger_than_slice_returns_none() {
    // Malformed Total Length advertising more bytes than we received: must be
    // rejected safely (no panic, no out-of-bounds), not trusted.
    let src_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let dst_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let mut packet = make_ipv4_tcp_packet(
        Ipv4Addr::new(198, 51, 100, 50),
        Ipv4Addr::new(198, 51, 100, 1),
        80,
        12345,
        b"hi",
    );
    // Advertise a Total Length 100 bytes beyond the actual slice.
    let bogus = (packet.len() + 100) as u16;
    packet[2..4].copy_from_slice(&bogus.to_be_bytes());
    assert!(
        translate_v4_to_v6(&packet, src_v6, dst_v6).is_none(),
        "oversized total_len must be rejected"
    );
}

// ---------------------------------------------------------------------------
// #1662: NAT64 must copy the IP traffic class (DSCP + ECN) across translation
// in BOTH directions. Before the fix the IPv4 TOS byte / IPv6 traffic class was
// hard-zeroed, so DiffServ marking and end-to-end ECN were lost across the
// translator. RFC 7915 §4/§5 default is a verbatim full-byte copy (DSCP copied,
// ECN copied verbatim) — NAT64 is stateless translation, not RFC 6040 tunnel
// encapsulation.
//
// All cases use TOS/TC = 0xBA = (DSCP 46 EF << 2) | ECN 0b10 (ECT(0)). The
// non-zero ECN nibble means a DSCP-only implementation that dropped ECN would
// also fail these assertions.
// ---------------------------------------------------------------------------

/// DSCP 46 (EF) in bits 7:2, ECN 0b10 (ECT(0)) in bits 1:0 → 0xBA.
const TC_EF_ECT0: u8 = (46u8 << 2) | 0b10;

#[test]
fn translate_v6_to_v4_copies_traffic_class() {
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 50);

    let mut ipv6_pkt = make_ipv6_tcp_packet(src_v6, dst_v6, 12345, 80, b"qos");
    // Set the IPv6 traffic class to 0xBA across bytes 0-1 (preserving version
    // nibble and flow label). TC[7:4] in byte0 low nibble, TC[3:0] in byte1
    // high nibble. (TCP checksum does not cover the TC byte, so no recompute.)
    ipv6_pkt[0] = (ipv6_pkt[0] & 0xf0) | (TC_EF_ECT0 >> 4);
    ipv6_pkt[1] = (ipv6_pkt[1] & 0x0f) | ((TC_EF_ECT0 & 0x0f) << 4);
    // Sanity: reconstruct and confirm the input really carries 0xBA.
    let in_tc = ((ipv6_pkt[0] & 0x0f) << 4) | (ipv6_pkt[1] >> 4);
    assert_eq!(in_tc, TC_EF_ECT0);

    let v4 = translate_v6_to_v4(&ipv6_pkt, snat_v4, dst_v4, false).expect("translate");

    // IPv4 TOS byte must equal the source traffic class exactly (DSCP+ECN).
    assert_eq!(v4[1], TC_EF_ECT0, "IPv4 TOS must copy the IPv6 traffic class");
    // IPv4 header checksum must still verify with the non-zero TOS byte.
    assert_eq!(checksum16(&v4[..20]), 0, "IPv4 header checksum must verify");
}

#[test]
fn translate_v4_to_v6_copies_traffic_class() {
    let src_v4 = Ipv4Addr::new(198, 51, 100, 50);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let src_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let dst_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();

    let mut ipv4_pkt = make_ipv4_tcp_packet(src_v4, dst_v4, 80, 12345, b"qos");
    // Set the IPv4 TOS byte to 0xBA and recompute the IPv4 header checksum
    // (the header checksum DOES cover the TOS byte).
    ipv4_pkt[1] = TC_EF_ECT0;
    ipv4_pkt[10..12].copy_from_slice(&[0, 0]);
    let ip_sum = checksum16(&ipv4_pkt[..20]);
    ipv4_pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    let v6 = translate_v4_to_v6(&ipv4_pkt, src_v6, dst_v6).expect("translate");

    // Reconstruct the IPv6 traffic class from bytes 0-1 and compare exactly.
    let out_tc = ((v6[0] & 0x0f) << 4) | (v6[1] >> 4);
    assert_eq!(
        out_tc, TC_EF_ECT0,
        "IPv6 traffic class must copy the IPv4 TOS byte"
    );
    // Version nibble must remain 6.
    assert_eq!(v6[0] >> 4, 6, "IPv6 version nibble must be preserved");
    // Flow label (low nibble of byte 1 + bytes 2-3) must stay 0.
    assert_eq!(v6[1] & 0x0f, 0, "flow-label high nibble must be 0");
    assert_eq!(v6[2], 0, "flow label must be 0");
    assert_eq!(v6[3], 0, "flow label must be 0");
}

#[test]
fn nat64_traffic_class_round_trips() {
    // v6 → v4 → v6: the traffic class survives a full round trip.
    let client_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 50);

    let mut ipv6_pkt = make_ipv6_tcp_packet(client_v6, dst_v6, 12345, 80, b"rt");
    ipv6_pkt[0] = (ipv6_pkt[0] & 0xf0) | (TC_EF_ECT0 >> 4);
    ipv6_pkt[1] = (ipv6_pkt[1] & 0x0f) | ((TC_EF_ECT0 & 0x0f) << 4);

    let v4 = translate_v6_to_v4(&ipv6_pkt, snat_v4, dst_v4, false).expect("v6->v4");
    assert_eq!(v4[1], TC_EF_ECT0);

    // Translate the IPv4 packet back to IPv6 (reply direction reuses the same
    // helper). The TOS byte carried by v4 must reappear in the IPv6 TC.
    let v6 = translate_v4_to_v6(&v4, dst_v6, client_v6).expect("v4->v6");
    let rt_tc = ((v6[0] & 0x0f) << 4) | (v6[1] >> 4);
    assert_eq!(rt_tc, TC_EF_ECT0, "traffic class must survive round trip");
    assert_eq!(v6[0] >> 4, 6);

    // v4 → v6 → v4: the traffic class also survives the opposite round trip.
    let server_v4 = Ipv4Addr::new(198, 51, 100, 50);
    let client_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let server_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let client_v6_reverse: Ipv6Addr = "2001:db8::1".parse().unwrap();

    let mut ipv4_pkt = make_ipv4_tcp_packet(server_v4, client_v4, 80, 12345, b"rt2");
    ipv4_pkt[1] = TC_EF_ECT0;
    ipv4_pkt[10..12].copy_from_slice(&[0, 0]);
    let ip_sum = checksum16(&ipv4_pkt[..20]);
    ipv4_pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    let v6_reverse = translate_v4_to_v6(&ipv4_pkt, server_v6, client_v6_reverse).expect("v4->v6");
    let v6_reverse_tc = ((v6_reverse[0] & 0x0f) << 4) | (v6_reverse[1] >> 4);
    assert_eq!(v6_reverse_tc, TC_EF_ECT0);

    let v4_reverse = translate_v6_to_v4(&v6_reverse, server_v4, client_v4, false).expect("v6->v4");
    assert_eq!(
        v4_reverse[1], TC_EF_ECT0,
        "traffic class must survive v4->v6->v4 round trip"
    );
    assert_eq!(
        checksum16(&v4_reverse[..20]),
        0,
        "IPv4 header checksum must verify"
    );
}

#[test]
fn translate_v4_to_v6_total_len_below_ihl_returns_none() {
    // Total Length shorter than the IPv4 header is nonsensical: reject it.
    let src_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let dst_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let mut packet = make_ipv4_tcp_packet(
        Ipv4Addr::new(198, 51, 100, 50),
        Ipv4Addr::new(198, 51, 100, 1),
        80,
        12345,
        b"hi",
    );
    packet[2..4].copy_from_slice(&10u16.to_be_bytes()); // < 20B IHL
    assert!(
        translate_v4_to_v6(&packet, src_v6, dst_v6).is_none(),
        "total_len below the IPv4 header length must be rejected"
    );
}

// ---------------------------------------------------------------------------
// #2008 H16: the `security nat natv6v4 no-v6-frag-header` override reaches the
// IPv6-to-IPv4 translator. The RFC 7915 §5.1 default is size-keyed: translated
// IPv4 packets up to 1260 bytes are fragmentable; larger header-less packets
// are atomic. The option remains an explicit local override that clears DF
// even above that threshold. Real IPv6 Fragment Header fields always come from
// the packet and preserve the mapped fragment geometry.
//
// Every DF-clear output carries a generated non-zero Identification, as
// required for fragmentable datagrams by RFC 7915 §5.1 / RFC 6864 §4.1.
// ---------------------------------------------------------------------------

/// Helper: read the IPv4 flags + fragment-offset word from a translated L3
/// packet (bytes 6-7).
fn ipv4_frag_word(pkt: &[u8]) -> u16 {
    u16::from_be_bytes([pkt[6], pkt[7]])
}

/// Helper: read the IPv4 Identification field (bytes 4-5) from a translated L3
/// packet.
fn ipv4_identification(pkt: &[u8]) -> u16 {
    u16::from_be_bytes([pkt[4], pkt[5]])
}

#[test]
fn translate_v6_to_v4_default_clears_df_below_size_threshold() {
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 50);

    let ipv6_pkt = make_ipv6_tcp_packet(src_v6, dst_v6, 12345, 80, b"df");
    let v4 = translate_v6_to_v4(&ipv6_pkt, snat_v4, dst_v4, false).expect("translate");

    assert_eq!(ipv4_frag_word(&v4), 0, "small default output must clear DF");
    assert_ne!(
        ipv4_identification(&v4),
        0,
        "fragmentable default output must use a generated Identification"
    );
    assert_eq!(checksum16(&v4[..20]), 0, "IPv4 header checksum must verify");
}

#[test]
fn translate_v6_to_v4_no_v6_frag_header_overrides_size_keyed_df() {
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 50);

    let ipv6_pkt = make_ipv6_tcp_packet(src_v6, dst_v6, 12345, 80, &vec![0x5a; 1221]);
    let v4 =
        translate_v6_to_v4(&ipv6_pkt, snat_v4, dst_v4, true).expect("translate with option");
    let v4_default =
        translate_v6_to_v4(&ipv6_pkt, snat_v4, dst_v4, false).expect("default translation");

    assert_eq!(v4.len(), 1261);
    assert_eq!(
        ipv4_frag_word(&v4),
        0,
        "no-v6-frag-header remains an explicit DF-clear override above 1260 bytes"
    );
    assert_ne!(ipv4_identification(&v4), 0);
    assert_eq!(ipv4_frag_word(&v4_default), 0x4000);
    assert_eq!(ipv4_identification(&v4_default), 0);
    assert_eq!(checksum16(&v4[..20]), 0);

    // Only the IPv4 fragmentation fields and their dependent checksum differ.
    assert_eq!(v4[8], v4_default[8], "TTL unchanged");
    assert_eq!(v4[9], v4_default[9], "protocol unchanged");
    assert_eq!(&v4[12..20], &v4_default[12..20], "src/dst addresses unchanged");
    assert_eq!(&v4[20..], &v4_default[20..], "L4 payload unchanged");
}

#[test]
fn translate_v6_to_v4_no_v6_frag_header_identification_is_unique() {
    // RFC 6864 4.1: a source emitting non-atomic (DF=0) datagrams MUST NOT
    // repeat the Identification for a given src/dst/proto tuple within one MDL.
    // The shared generator advances on fragmentable outputs, so successive
    // DF=0 translations must carry DISTINCT non-zero IDs.
    //
    // This test is DETERMINISTIC and robust to the shared counter's start value
    // (it does not assume the generator begins at any particular raw value): it
    // exercises the shared pure mapping `map_ipv4_identification` over a CONTROLLED consecutive
    // sequence that crosses the 0/1 boundary AND a full 16-bit wrap, and
    // asserts the cycle invariants directly. The old test passed only by
    // accident — other tests advanced the shared atomic before it ran, so it
    // FAILED in isolation (`cargo test <name> -- --exact`).
    //
    // Mutation check: the pre-fix mapping `if raw==0 {1} else {raw as u16}`
    // maps BOTH raw=0 and raw=1 to 1, so the raw=0->raw=1 step below produces a
    // consecutive duplicate and the no-repeat assertion fails.
    let mut prev: Option<u16> = None;
    // 0..=65536 covers the first two values (raw=0,1 — the boundary that the
    // pre-fix remap collided), the top of the cycle (raw=65534 -> 65535), and
    // the wrap (raw=65535 -> 1, raw=65536 -> 2). Iterating one full period plus
    // a step proves there is no consecutive duplicate ANYWHERE, including the
    // 65535 -> 1 jump.
    for raw in 0u32..=65536 {
        let id = map_ipv4_identification(raw);
        assert_ne!(id, 0, "Identification must be non-zero (raw={raw})");
        assert!(
            (1..=65535).contains(&id),
            "Identification must lie in 1..=65535 (raw={raw}, id={id})"
        );
        if let Some(p) = prev {
            assert_ne!(
                p, id,
                "successive Identifications must differ (RFC 6864 4.1 no-repeat): \
                 raw={raw} produced {id} == previous {p}"
            );
        }
        prev = Some(id);
    }
    // Spot-check the boundary and wrap values the pre-fix mapping got wrong.
    assert_eq!(map_ipv4_identification(0), 1);
    assert_eq!(map_ipv4_identification(1), 2, "raw=1 must NOT collide with raw=0 (the bug)");
    assert_eq!(map_ipv4_identification(65534), 65535, "top of the cycle");
    assert_eq!(map_ipv4_identification(65535), 1, "wrap is a jump 65535 -> 1, not a repeat");
    assert_eq!(map_ipv4_identification(65536), 2);

    // End-to-end smoke: two back-to-back fragmentable translations both carry
    // non-zero IDs and stay DF=0 with valid checksums. (The no-consecutive-dup
    // proof lives in the deterministic loop above; this only confirms the
    // generator is actually wired into the DF=0 translation path.)
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 50);
    let ipv6_pkt = make_ipv6_tcp_packet(src_v6, dst_v6, 12345, 80, b"uniq");
    let a = translate_v6_to_v4(&ipv6_pkt, snat_v4, dst_v4, true).expect("translate a");
    let b = translate_v6_to_v4(&ipv6_pkt, snat_v4, dst_v4, true).expect("translate b");
    assert_ne!(ipv4_identification(&a), 0, "first fragmentable ID must be non-zero");
    assert_ne!(ipv4_identification(&b), 0, "second fragmentable ID must be non-zero");
    assert_ne!(
        ipv4_identification(&a),
        ipv4_identification(&b),
        "two back-to-back fragmentable translations must use distinct IDs"
    );
    assert_eq!(ipv4_frag_word(&a), 0x0000);
    assert_eq!(ipv4_frag_word(&b), 0x0000);
    assert_eq!(checksum16(&a[..20]), 0, "header checksum must verify (a)");
    assert_eq!(checksum16(&b[..20]), 0, "header checksum must verify (b)");
}

#[test]
fn build_nat64_v6_to_v4_frame_honors_no_v6_frag_header() {
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();

    let pkt = make_ipv6_tcp_packet(src_v6, dst_v6, 12345, 80, b"frame");
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0xaa; 6]);
    frame.extend_from_slice(&[0xbb; 6]);
    frame.extend_from_slice(&0x86ddu16.to_be_bytes());
    frame.extend_from_slice(&pkt);

    // no_v6_frag_header = true: the inner IPv4 header (after the 14B Ethernet
    // header) must carry DF=0.
    let result = build_nat64_v6_to_v4_frame(
        &frame,
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(198, 51, 100, 50),
        [0x11; 6],
        [0x22; 6],
        0,
        true,
    )
    .expect("build");
    let ipv4 = &result[14..];
    assert_eq!(
        ipv4_frag_word(ipv4),
        0x0000,
        "frame builder must thread no-v6-frag-header into the IPv4 framing"
    );
}

#[test]
fn nat64_state_threads_no_v6_frag_header_from_snapshot() {
    // The flag rides on the per-rule snapshot (the Go side stamps the global
    // natv6v4 option onto every rule). from_snapshots must surface it.
    let mut snap = well_known_prefix();
    assert!(
        !Nat64State::from_snapshots(&[snap.clone()]).no_v6_frag_header,
        "default snapshot must leave no_v6_frag_header unset"
    );
    snap.no_v6_frag_header = true;
    assert!(
        Nat64State::from_snapshots(&[snap]).no_v6_frag_header,
        "from_snapshots must surface the no_v6_frag_header flag"
    );
}

// ---------------------------------------------------------------------------
// #2150: NAT64 L2 offset must agree with the canonical contract on a single
// 0x88a8 (802.1ad) tag. Pre-fix `frame_l3_offset` matched only 0x8100, so a
// 0x88a8-tagged frame was treated as untagged (l3=14) and the IP header was
// read 4 bytes into the VLAN tag → corrupted translation. This canary FAILS on
// pre-fix code (l3=14) and passes after (l3=18).
// ---------------------------------------------------------------------------

#[test]
fn nat64_l2_offset_canary() {
    // dst+src MAC, then the outer ethertype slot.
    let mut frame = vec![0u8; 14];
    frame[12] = 0x88;
    frame[13] = 0xa8; // 802.1ad
    frame.extend_from_slice(&0x0064u16.to_be_bytes()); // TCI VID 100
    frame.extend_from_slice(&0x86ddu16.to_be_bytes()); // inner ethertype
    frame.extend_from_slice(&[0u8; 64]); // body

    // Single 0x88a8 tag → l3 at 18, matching frame/inspect::frame_l3_offset.
    assert_eq!(frame_l3_offset(&frame), Some(18));

    // 0x8100 still maps to 18.
    frame[12] = 0x81;
    frame[13] = 0x00;
    assert_eq!(frame_l3_offset(&frame), Some(18));

    // Untagged (inner ethertype directly at 12..14) → l3 at 14.
    let untagged = {
        let mut f = vec![0u8; 14];
        f[12] = 0x86;
        f[13] = 0xdd;
        f.extend_from_slice(&[0u8; 64]);
        f
    };
    assert_eq!(frame_l3_offset(&untagged), Some(14));

    // #19587/#20224: NAT64 delegates L2 tag parsing to the canonical stacked-tag
    // parser (`afxdp::frame::qinq::parse_ethernet_tags`), so a QinQ double tag
    // (outer TPID + inner 0x8100) resolves to L3 offset 22.
    let mut qinq = vec![0u8; 12];
    qinq.extend_from_slice(&0x8100u16.to_be_bytes()); // outer TPID
    qinq.extend_from_slice(&0x0064u16.to_be_bytes()); // outer TCI VID 100
    qinq.extend_from_slice(&0x8100u16.to_be_bytes()); // inner TPID
    qinq.extend_from_slice(&0x00c8u16.to_be_bytes()); // inner TCI VID 200
    qinq.extend_from_slice(&0x0800u16.to_be_bytes()); // payload ethertype
    qinq.extend_from_slice(&[0u8; 64]);
    assert_eq!(frame_l3_offset(&qinq), Some(22));
}

#[test]
fn nat64_v4_to_v6_frame_reads_ip_at_offset_18_under_8021ad() {
    // End-to-end proof: a 0x88a8-tagged IPv4 frame fed to the reverse NAT64
    // builder reads the IPv4 header at offset 18 (not 14). Pre-fix the
    // builder offset the IP read into the VLAN tag and translate_v4_to_v6
    // would see a corrupted (version != 4) header.
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let inner = make_ipv4_tcp_packet(
        Ipv4Addr::new(198, 51, 100, 50),
        Ipv4Addr::new(198, 51, 100, 1),
        80,
        12345,
        b"x",
    );

    let mut frame = Vec::new();
    frame.extend_from_slice(&[0xaa; 6]); // dst
    frame.extend_from_slice(&[0xbb; 6]); // src
    frame.extend_from_slice(&0x88a8u16.to_be_bytes()); // 802.1ad TPID
    frame.extend_from_slice(&0x0064u16.to_be_bytes()); // TCI VID 100
    frame.extend_from_slice(&0x0800u16.to_be_bytes()); // inner: IPv4
    frame.extend_from_slice(&inner);

    let out = build_nat64_v4_to_v6_frame(
        &frame,
        src_v6,
        dst_v6,
        [0x11; 6],
        [0x22; 6],
        100, // emit a VLAN-tagged output
    )
    .expect("v4->v6 build must succeed for an 0x88a8-tagged input");

    // The output IPv6 header (after the rebuilt eth+vlan = 18 bytes) must be
    // a valid IPv6 header (version nibble 6), proving the inner IPv4 was read
    // from offset 18, not from inside the VLAN tag.
    assert_eq!(u16::from_be_bytes([out[12], out[13]]), 0x8100);
    assert_eq!(u16::from_be_bytes([out[16], out[17]]), 0x86dd);
    assert_eq!(out[18] >> 4, 6, "translated payload must be a valid IPv6 header");
}

// ---------------------------------------------------------------------------
// #2211: the NAT64 transit translate path must NOT heap-allocate per packet.
// The old path allocated an intermediate L3 `Vec`, a pseudo-header `Vec` per
// checksum, and a second full output `Vec` — copying the L4 payload at least
// twice. The `write_*_into` cores now translate directly into a caller-provided
// buffer with the pseudo-header checksum STREAMED (no Vec). These tests assert:
//   1. zero heap allocations across many translations into a reused buffer; and
//   2. the `_into` output is BYTE-IDENTICAL to the legacy Vec translator, so
//      the optimization is on-the-wire equivalent (correctness preserved).
// ---------------------------------------------------------------------------

#[test]
fn write_v6_to_v4_into_writes_caller_buffer_without_realloc() {
    // #2211: the `_into` core translates straight into a caller-provided buffer.
    // Translating thousands of packets into ONE reused buffer must NOT
    // reallocate it: the buffer's backing pointer and capacity stay fixed,
    // proving the translator does not grow/replace the caller's allocation
    // (the same hot-path-discipline proof the WG scratch-buffer test uses).
    // It cannot internally `vec![]` an L3 packet either, because that
    // intermediate buffer no longer exists — translation writes header bytes,
    // the L4 payload (one copy), and a streamed checksum directly into `out`.
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 50);
    let ipv6_tcp = make_ipv6_tcp_packet(src_v6, dst_v6, 12345, 80, b"hello-nat64-payload");

    let mut out = vec![0u8; 2048];
    let initial_ptr = out.as_ptr();
    let initial_cap = out.capacity();
    let mut written = 0usize;
    for i in 0..4096 {
        let no_frag = i % 2 == 0;
        written = write_v6_to_v4_into(&mut out, &ipv6_tcp, snat_v4, dst_v4, no_frag)
            .expect("translate into reused buffer");
    }
    assert_eq!(written, 20 + 20 + b"hello-nat64-payload".len());
    assert_eq!(
        out.as_ptr(),
        initial_ptr,
        "v6->v4 translate-into must not reallocate the caller buffer (#2211)"
    );
    assert_eq!(
        out.capacity(),
        initial_cap,
        "v6->v4 translate-into must not change the caller buffer capacity (#2211)"
    );
}

#[test]
fn write_v4_to_v6_into_writes_caller_buffer_without_realloc() {
    // #2211 reverse-direction twin of the above.
    let src_v4 = Ipv4Addr::new(198, 51, 100, 50);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let src_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let dst_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let ipv4_tcp = make_ipv4_tcp_packet(src_v4, dst_v4, 80, 12345, b"reverse-nat64-payload");

    let mut out = vec![0u8; 2048];
    let initial_ptr = out.as_ptr();
    let initial_cap = out.capacity();
    let mut written = 0usize;
    for _ in 0..4096 {
        written = write_v4_to_v6_into(&mut out, &ipv4_tcp, src_v6, dst_v6)
            .expect("translate into reused buffer");
    }
    assert_eq!(written, 40 + 20 + b"reverse-nat64-payload".len());
    assert_eq!(
        out.as_ptr(),
        initial_ptr,
        "v4->v6 translate-into must not reallocate the caller buffer (#2211)"
    );
    assert_eq!(
        out.capacity(),
        initial_cap,
        "v4->v6 translate-into must not change the caller buffer capacity (#2211)"
    );
}

#[test]
fn build_nat64_frame_into_reuses_caller_buffer_13267() {
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    // Above the translator's 1260-byte fragmentation threshold the output
    // uses DF=1 and ID=0, making the allocating reference deterministic.
    let payload = vec![0x5a; 1300];
    let pkt = make_ipv6_tcp_packet(src_v6, dst_v6, 12345, 80, &payload);
    let mut frame = vec![0xaa; 12];
    frame.extend_from_slice(&0x86ddu16.to_be_bytes());
    frame.extend_from_slice(&pkt);
    let legacy = build_nat64_v6_to_v4_frame(
        &frame,
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(198, 51, 100, 50),
        [0x11; 6], [0x22; 6], 0, false,
    ).expect("legacy reference");

    let mut out = Vec::with_capacity(2048);
    out.resize(2048, 0xEE);
    let ptr = out.as_ptr();
    let capacity = out.capacity();
    let written = build_nat64_v6_to_v4_frame_into(
        &mut out, &frame,
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(198, 51, 100, 50),
        [0x11; 6], [0x22; 6], 0, false,
    ).expect("into build");
    out.truncate(written);
    assert_eq!(written, legacy.len());
    assert_eq!(&out[..], &legacy[..]);
    assert_eq!(out.as_ptr(), ptr);
    assert_eq!(out.capacity(), capacity);

    // A second build over the same allocation must report only its written
    // prefix; stale bytes beyond the frame length are never transmitted.
    out.resize(capacity, 0xEE);
    let (second_result, allocs) = crate::test_alloc::count_allocs(|| {
        build_nat64_v6_to_v4_frame_into(
            &mut out, &frame,
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(198, 51, 100, 50),
            [0x11; 6], [0x22; 6], 0, false,
        )
    });
    let second_written = second_result.expect("reused build");
    assert_eq!(allocs, 0, "warmed caller-buffer translation allocates");
    assert_eq!(second_written, written);
    assert_eq!(&out[..second_written], &legacy[..]);
    assert!(build_nat64_v6_to_v4_frame_into(
        &mut out[..8], &frame,
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(198, 51, 100, 50),
        [0x11; 6], [0x22; 6], 0, false,
    ).is_none());
    drop(out);
}


// Source guard for the streamed pseudo-header checksum (#2211): the two
// `checksum16_*_pseudo` helpers must NOT build an intermediate `Vec` per call
// (the old code did, allocating 12+payload / 40+payload bytes on every L4
// checksum). The bodies are uniquely delimited, so a precise body scan FAILS if
// a future edit reintroduces a per-checksum buffer.
#[test]
fn pseudo_header_checksum_helpers_have_no_per_packet_vec() {
    let src = include_str!("nat64/checksum.rs");
    for fn_name in ["fn checksum16_ipv4_pseudo", "fn checksum16_ipv6_pseudo"] {
        let start = src.find(fn_name).unwrap_or_else(|| panic!("{fn_name} must exist"));
        // The body ends at the function's column-0 closing brace `\n}`. Each
        // helper is a short free function, so the FIRST `\n}` after the opener
        // is its terminator.
        let after = &src[start + fn_name.len()..];
        let body_end = after.find("\n}").unwrap_or(after.len());
        let body = &after[..body_end];
        for needle in ["vec![", "Vec::with_capacity", "Vec::new(", "extend_from_slice"] {
            assert!(
                !body.contains(needle),
                "{fn_name} must stream the checksum with NO per-packet {needle:?} (#2211)"
            );
        }
    }
}

#[test]
fn write_v6_to_v4_into_byte_identical_to_vec_translator() {
    // Differential: the allocation-free `_into` core must produce EXACTLY the
    // same L3 bytes as the legacy Vec translator for an output above the
    // 1260-byte threshold, comparing default DF=1 with the explicit DF=0
    // override. The fragmentable run draws a fresh Identification each call, so
    // mask that field and its dependent checksum; the atomic runs match in full.
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);

    let cases: Vec<(Ipv6Addr, Vec<u8>, Ipv4Addr)> = vec![(
        "64:ff9b::c633:6432".parse().unwrap(),
        make_ipv6_tcp_packet(
            src_v6,
            "64:ff9b::c633:6432".parse().unwrap(),
            12345,
            80,
            &vec![0x5a; 1221],
        ),
        Ipv4Addr::new(198, 51, 100, 50),
    )];
    for (_dst6, pkt, dst_v4) in cases {
        // DF=1 (atomic): full byte-identity, including Identification (=0).
        let mut buf = vec![0u8; 2048];
        let n = write_v6_to_v4_into(&mut buf, &pkt, snat_v4, dst_v4, false).expect("into");
        let vec_out = translate_v6_to_v4(&pkt, snat_v4, dst_v4, false).expect("vec");
        assert_eq!(
            &buf[..n],
            vec_out.as_slice(),
            "DF=1 translate-into must be byte-identical to the Vec translator"
        );
        assert_eq!(checksum16(&vec_out[..20]), 0, "vec header checksum verifies");
        assert_eq!(checksum16(&buf[..20]), 0, "into header checksum verifies");

        // DF=0 (fragmentable): everything EXCEPT the Identification (bytes 4-5)
        // and the header checksum (bytes 10-11, which covers the ID) must match.
        let mut buf2 = vec![0u8; 2048];
        let n2 = write_v6_to_v4_into(&mut buf2, &pkt, snat_v4, dst_v4, true).expect("into df0");
        let vec_out2 = translate_v6_to_v4(&pkt, snat_v4, dst_v4, true).expect("vec df0");
        assert_eq!(n2, vec_out2.len());
        // Mask Identification + header checksum before comparing.
        let mut a = buf2[..n2].to_vec();
        let mut b = vec_out2.clone();
        for p in [&mut a, &mut b] {
            p[4] = 0;
            p[5] = 0;
            p[10] = 0;
            p[11] = 0;
        }
        assert_eq!(
            a, b,
            "DF=0 translate-into must match the Vec translator outside the per-call ID"
        );
        // Both still carry a non-zero ID and a verifying header checksum.
        assert_ne!(u16::from_be_bytes([buf2[4], buf2[5]]), 0);
        assert_eq!(checksum16(&buf2[..20]), 0);
    }
}

#[test]
fn write_v4_to_v6_into_byte_identical_to_vec_translator() {
    let src_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let dst_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    // Cover TCP, UDP-with-padding, and ICMP plus a non-zero traffic class.
    let mut tcp = make_ipv4_tcp_packet(
        Ipv4Addr::new(198, 51, 100, 50),
        Ipv4Addr::new(198, 51, 100, 1),
        80,
        12345,
        b"world",
    );
    // Set a non-zero TOS and refresh the header checksum so the TC-copy path is
    // exercised in the differential.
    tcp[1] = (46u8 << 2) | 0b10;
    tcp[10..12].copy_from_slice(&[0, 0]);
    let s = checksum16(&tcp[..20]);
    tcp[10..12].copy_from_slice(&s.to_be_bytes());

    // A padded short reply (the #1641 trim path).
    let mut padded = make_ipv4_tcp_packet(
        Ipv4Addr::new(198, 51, 100, 50),
        Ipv4Addr::new(198, 51, 100, 1),
        80,
        12345,
        b"",
    );
    padded.extend_from_slice(&[0u8; 8]); // simulate Ethernet padding

    for pkt in [tcp, padded] {
        let mut buf = vec![0u8; 2048];
        let n = write_v4_to_v6_into(&mut buf, &pkt, src_v6, dst_v6).expect("into");
        let vec_out = translate_v4_to_v6(&pkt, src_v6, dst_v6).expect("vec");
        assert_eq!(
            &buf[..n],
            vec_out.as_slice(),
            "translate-into must be byte-identical to the Vec translator"
        );
        // L4 checksum must verify over the trimmed payload in BOTH outputs.
        let s6 = Ipv6Addr::from(<[u8; 16]>::try_from(&buf[8..24]).unwrap());
        let d6 = Ipv6Addr::from(<[u8; 16]>::try_from(&buf[24..40]).unwrap());
        assert_eq!(
            checksum16_ipv6_pseudo(s6, d6, PROTO_TCP, &buf[40..n]),
            0,
            "translated L4 checksum must verify"
        );
    }
}

#[test]
fn streamed_pseudo_header_checksum_matches_contiguous_buffer() {
    // The pseudo-header checksum is now STREAMED (no per-packet Vec). Prove the
    // streamed result equals the historical "build a contiguous pseudo+payload
    // buffer then checksum16" computation, so no checksum drift was introduced.
    let src4 = Ipv4Addr::new(198, 51, 100, 7);
    let dst4 = Ipv4Addr::new(8, 8, 8, 8);
    let src6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    for payload_len in [0usize, 1, 7, 8, 15, 16, 40, 1500] {
        let payload: Vec<u8> = (0..payload_len).map(|i| ((i * 37 + 11) & 0xff) as u8).collect();

        // IPv4 reference: contiguous pseudo-header + payload.
        let mut buf4 = Vec::with_capacity(12 + payload.len());
        buf4.extend_from_slice(&src4.octets());
        buf4.extend_from_slice(&dst4.octets());
        buf4.push(0);
        buf4.push(PROTO_UDP);
        buf4.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        buf4.extend_from_slice(&payload);
        assert_eq!(
            checksum16_ipv4_pseudo(src4, dst4, PROTO_UDP, &payload),
            checksum16(&buf4),
            "streamed IPv4 pseudo-header checksum must match the contiguous buffer (len={payload_len})"
        );

        // IPv6 reference: contiguous pseudo-header + payload.
        let mut buf6 = Vec::with_capacity(40 + payload.len());
        buf6.extend_from_slice(&src6.octets());
        buf6.extend_from_slice(&dst6.octets());
        buf6.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        buf6.extend_from_slice(&[0, 0, 0, PROTO_TCP]);
        buf6.extend_from_slice(&payload);
        assert_eq!(
            checksum16_ipv6_pseudo(src6, dst6, PROTO_TCP, &payload),
            checksum16(&buf6),
            "streamed IPv6 pseudo-header checksum must match the contiguous buffer (len={payload_len})"
        );
    }
}

// ---------------------------------------------------------------------------
// #2219: ICMP ERROR-message translation (Dest-Unreachable, Time-Exceeded,
// Packet-Too-Big <-> Fragmentation-Needed, Parameter-Problem) across NAT64.
//
// Pre-fix the ICMP type translators handled ONLY echo (128/129, 8/0) and
// returned None for every error type, which aborted the whole frame build
// (`?` on the translator) — so PMTUD and traceroute were blackholed. These
// tests are FAIL-ON-REVERT: each asserts the outer ICMP type/code/checksum AND
// the EMBEDDED translated IP header (addresses NAT64-mapped, lengths/checksums
// correct), with an independent oracle for both checksums. Reverting the fix
// (translators return None for errors) drops the packet -> `expect("translate")`
// panics, failing the test.
//
// ICMP error message layout: type(1) code(1) checksum(2) rest-of-header(4) then
// the quoted original packet (IP header + leading L4 bytes).
// ---------------------------------------------------------------------------

const PROTO_ICMP_C: u8 = 1;
const PROTO_ICMPV6_C: u8 = 58;

/// Build an IPv4 packet (header + given L4 bytes) with a valid header checksum.
/// Used to construct the embedded/quoted original packet inside an ICMP error.
fn build_v4_with_l4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, ttl: u8, l4: &[u8]) -> Vec<u8> {
    let total = 20 + l4.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    p[8] = ttl;
    p[9] = proto;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    let s = checksum16(&p[..20]);
    p[10..12].copy_from_slice(&s.to_be_bytes());
    p[20..].copy_from_slice(l4);
    p
}

/// Build an IPv6 packet (header + given L4 bytes).
fn build_v6_with_l4(src: Ipv6Addr, dst: Ipv6Addr, nh: u8, hl: u8, l4: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 40 + l4.len()];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&(l4.len() as u16).to_be_bytes());
    p[6] = nh;
    p[7] = hl;
    p[8..24].copy_from_slice(&src.octets());
    p[24..40].copy_from_slice(&dst.octets());
    p[40..].copy_from_slice(l4);
    p
}

/// Wrap a quoted packet as an ICMPv4 error message: type/code/rest + quote.
/// Computes a correct ICMPv4 checksum so the input is well-formed.
fn build_icmpv4_error(typ: u8, code: u8, rest: [u8; 4], quote: &[u8]) -> Vec<u8> {
    let mut m = vec![0u8; 8 + quote.len()];
    m[0] = typ;
    m[1] = code;
    m[4..8].copy_from_slice(&rest);
    m[8..].copy_from_slice(quote);
    let s = checksum16(&m);
    m[2..4].copy_from_slice(&s.to_be_bytes());
    m
}

/// Wrap a quoted packet as an ICMPv6 error message (checksum filled by caller
/// via the IPv6 pseudo-header).
fn build_icmpv6_error(typ: u8, code: u8, rest: [u8; 4], quote: &[u8]) -> Vec<u8> {
    let mut m = vec![0u8; 8 + quote.len()];
    m[0] = typ;
    m[1] = code;
    m[4..8].copy_from_slice(&rest);
    m[8..].copy_from_slice(quote);
    m
}

// === v4 -> v6 reverse direction (the PMTUD / traceroute return path) =========

#[test]
fn nat64_v4_to_v6_time_exceeded_translates_outer_and_embedded() {
    // Topology: v6 client 2001:db8::1 reached v4 server 192.0.2.5 via the WKP.
    // SNAT pool source 198.51.100.1. A v4 hop (203.0.113.9) returns ICMPv4
    // Time Exceeded quoting the original forward v4 packet
    // (198.51.100.1 -> 192.0.2.5). The reverse translation rewrites the outer
    // addresses from the session reverse-info (src_v6 = prefix::server,
    // dst_v6 = client).
    let client_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let server_v4 = Ipv4Addr::new(192, 0, 2, 5);
    let server_v6: Ipv6Addr = "64:ff9b::c000:0205".parse().unwrap(); // prefix::192.0.2.5
    let pool_v4 = Ipv4Addr::new(198, 51, 100, 1);

    // Embedded = original forward v4 packet, quoting IP header + 8 L4 bytes.
    let inner_l4 = [0x30u8, 0x39, 0x00, 0x50, 0xaa, 0xbb, 0xcc, 0xdd]; // src/dst ports + seq
    let embedded = build_v4_with_l4(pool_v4, server_v4, PROTO_TCP, 1, &inner_l4);
    let icmp = build_icmpv4_error(11, 0, [0, 0, 0, 0], &embedded);
    let v4_pkt = build_v4_with_l4(
        Ipv4Addr::new(203, 0, 113, 9),
        pool_v4,
        PROTO_ICMP_C,
        64,
        &icmp,
    );

    // Reverse builder args: src_v6 = orig_dst (prefix::server), dst_v6 = client.
    let v6 = translate_v4_to_v6(&v4_pkt, server_v6, client_v6)
        .expect("ICMPv4 Time-Exceeded must translate, not drop");

    // Outer IPv6 header.
    assert_eq!(v6[6], PROTO_ICMPV6_C, "outer next-header must be ICMPv6");
    assert_eq!(&v6[8..24], &server_v6.octets(), "outer src = prefix::server");
    assert_eq!(&v6[24..40], &client_v6.octets(), "outer dst = client");
    // Outer ICMPv6 type/code: Time Exceeded (3), code preserved (0).
    assert_eq!(v6[40], 3, "ICMPv6 Time Exceeded type");
    assert_eq!(v6[41], 0, "code preserved");
    // Outer ICMPv6 checksum valid (independent oracle: pseudo-header sum == 0).
    let s6 = Ipv6Addr::from(<[u8; 16]>::try_from(&v6[8..24]).unwrap());
    let d6 = Ipv6Addr::from(<[u8; 16]>::try_from(&v6[24..40]).unwrap());
    assert_eq!(
        checksum16_ipv6_pseudo(s6, d6, PROTO_ICMPV6_C, &v6[40..]),
        0,
        "outer ICMPv6 checksum must verify"
    );

    // EMBEDDED translated IPv6 header begins at v6[48] (40 outer IP + 8 ICMP).
    let emb = &v6[48..];
    assert_eq!(emb[0] >> 4, 6, "embedded must be IPv6");
    assert_eq!(emb[6], PROTO_TCP, "embedded protocol preserved");
    // Embedded src (was pool_v4) -> original v6 client.
    assert_eq!(&emb[8..24], &client_v6.octets(), "embedded src = client");
    // Embedded dst (was server_v4) -> prefix::server.
    assert_eq!(&emb[24..40], &server_v6.octets(), "embedded dst = prefix::server");
    // Embedded TTL copied verbatim (NOT decremented — it's a quote).
    assert_eq!(emb[7], 1, "embedded hop limit copied verbatim");
    // Embedded quoted L4 bytes preserved.
    assert_eq!(&emb[40..48], &inner_l4, "embedded quoted L4 preserved");
    // Embedded payload length consistent.
    assert_eq!(
        u16::from_be_bytes([emb[4], emb[5]]) as usize,
        inner_l4.len(),
        "embedded payload length"
    );
}

#[test]
fn nat64_v4_to_v6_frag_needed_becomes_packet_too_big_with_mtu() {
    // ICMPv4 Dest-Unreachable / Fragmentation-Needed (3/4) carrying Next-Hop
    // MTU 1400 in bytes 6-7 -> ICMPv6 Packet-Too-Big (2/0) with MTU 1420
    // (1400 + 20, the NAT64 header delta), clamped to the v6 minimum (1280).
    let client_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let server_v4 = Ipv4Addr::new(192, 0, 2, 5);
    let server_v6: Ipv6Addr = "64:ff9b::c000:0205".parse().unwrap();
    let pool_v4 = Ipv4Addr::new(198, 51, 100, 1);

    let inner_l4 = [0x30u8, 0x39, 0x00, 0x50, 0x11, 0x22, 0x33, 0x44];
    let embedded = build_v4_with_l4(pool_v4, server_v4, PROTO_TCP, 60, &inner_l4);
    // RFC 1191: Frag-Needed rest-of-header = [unused(2)][next-hop MTU(2)].
    let rest = [0u8, 0, (1400u16 >> 8) as u8, 1400u16 as u8];
    let icmp = build_icmpv4_error(3, 4, rest, &embedded);
    let v4_pkt = build_v4_with_l4(server_v4, pool_v4, PROTO_ICMP_C, 64, &icmp);

    let v6 = translate_v4_to_v6(&v4_pkt, server_v6, client_v6)
        .expect("ICMPv4 Frag-Needed must translate to Packet-Too-Big, not drop");

    assert_eq!(v6[40], 2, "ICMPv6 Packet Too Big type");
    assert_eq!(v6[41], 0, "PTB code 0");
    // MTU is the full 32-bit rest-of-header word (bytes 4-7 of the ICMPv6 msg).
    let mtu = u32::from_be_bytes([v6[44], v6[45], v6[46], v6[47]]);
    assert_eq!(mtu, 1420, "PTB MTU must be v4 next-hop MTU + 20");
    // Checksum oracle.
    let s6 = Ipv6Addr::from(<[u8; 16]>::try_from(&v6[8..24]).unwrap());
    let d6 = Ipv6Addr::from(<[u8; 16]>::try_from(&v6[24..40]).unwrap());
    assert_eq!(checksum16_ipv6_pseudo(s6, d6, PROTO_ICMPV6_C, &v6[40..]), 0);

    // Embedded check: addresses mapped.
    let emb = &v6[48..];
    assert_eq!(&emb[8..24], &client_v6.octets(), "embedded src = client");
    assert_eq!(&emb[24..40], &server_v6.octets(), "embedded dst = prefix::server");
}

#[test]
fn nat64_v4_to_v6_frag_needed_mtu_clamped_to_v6_minimum() {
    // A tiny advertised v4 MTU (e.g. 1000) + 20 = 1020 < 1280; clamp to 1280
    // so the v6 client is never told to go below the IPv6 minimum link MTU.
    let client_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let server_v6: Ipv6Addr = "64:ff9b::c000:0205".parse().unwrap();
    let pool_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let server_v4 = Ipv4Addr::new(192, 0, 2, 5);

    let embedded = build_v4_with_l4(pool_v4, server_v4, PROTO_UDP, 60, &[0u8; 8]);
    let rest = [0u8, 0, (1000u16 >> 8) as u8, 1000u16 as u8];
    let icmp = build_icmpv4_error(3, 4, rest, &embedded);
    let v4_pkt = build_v4_with_l4(server_v4, pool_v4, PROTO_ICMP_C, 64, &icmp);

    let v6 = translate_v4_to_v6(&v4_pkt, server_v6, client_v6).expect("translate");
    let mtu = u32::from_be_bytes([v6[44], v6[45], v6[46], v6[47]]);
    assert_eq!(mtu, 1280, "MTU must clamp to the IPv6 minimum link MTU");
}

#[test]
fn nat64_v4_to_v6_frag_needed_zero_mtu_uses_plateau_15252() {
    // #15252 (A78-01): a pre-RFC 1191 router sends Frag-Needed with the
    // Next-Hop MTU field zero. RFC 7915 §4.2 then requires the greatest
    // RFC 1191 plateau below the quoted datagram's Total Length, floored
    // at 1280 — here the quote is a 1500-byte datagram, so 1492, not the
    // 1280 the old `0 + 20 .max(1280)` produced.
    let client_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let server_v6: Ipv6Addr = "64:ff9b::c000:0205".parse().unwrap();
    let pool_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let server_v4 = Ipv4Addr::new(192, 0, 2, 5);

    // Quoted original: Total Length 1500 (20-byte header + 1480 payload).
    let embedded = build_v4_with_l4(pool_v4, server_v4, PROTO_TCP, 60, &[0u8; 1480]);
    assert_eq!(u16::from_be_bytes([embedded[2], embedded[3]]), 1500);
    let icmp = build_icmpv4_error(3, 4, [0, 0, 0, 0], &embedded);
    let v4_pkt = build_v4_with_l4(server_v4, pool_v4, PROTO_ICMP_C, 64, &icmp);

    let v6 = translate_v4_to_v6(&v4_pkt, server_v6, client_v6)
        .expect("zero-MTU Frag-Needed must translate to Packet-Too-Big, not drop");
    assert_eq!(v6[40], 2, "ICMPv6 Packet Too Big type");
    assert_eq!(v6[41], 0, "PTB code 0");
    let mtu = u32::from_be_bytes([v6[44], v6[45], v6[46], v6[47]]);
    assert_eq!(
        mtu, 1492,
        "MTU=0 with a 1500-byte quote must yield the RFC 1191 plateau 1492"
    );
    let s6 = Ipv6Addr::from(<[u8; 16]>::try_from(&v6[8..24]).unwrap());
    let d6 = Ipv6Addr::from(<[u8; 16]>::try_from(&v6[24..40]).unwrap());
    assert_eq!(checksum16_ipv6_pseudo(s6, d6, PROTO_ICMPV6_C, &v6[40..]), 0);
}

#[test]
fn nat64_v4_to_v6_frag_needed_zero_mtu_plateau_edges_15252() {
    // #15252: plateau edges through the same translate path. The helper is
    // exercised end-to-end (not unit-called) so a wiring regression that
    // stops consulting the quote fails here too.
    let client_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let server_v6: Ipv6Addr = "64:ff9b::c000:0205".parse().unwrap();
    let pool_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let server_v4 = Ipv4Addr::new(192, 0, 2, 5);

    let ptb_mtu = |total_len: u16| -> u32 {
        // build_v4_with_l4 derives Total Length from the payload size.
        let payload_len = (total_len as usize).saturating_sub(20);
        let embedded = build_v4_with_l4(pool_v4, server_v4, PROTO_TCP, 60, &vec![0u8; payload_len]);
        let icmp = build_icmpv4_error(3, 4, [0, 0, 0, 0], &embedded);
        let v4_pkt = build_v4_with_l4(server_v4, pool_v4, PROTO_ICMP_C, 64, &icmp);
        let v6 = translate_v4_to_v6(&v4_pkt, server_v6, client_v6).expect("translate");
        u32::from_be_bytes([v6[44], v6[45], v6[46], v6[47]])
    };

    // Strictly below: Total Length exactly 1492 cannot use plateau 1492.
    assert_eq!(ptb_mtu(1492), 1280, "length == plateau must step below it, then floor");
    assert_eq!(ptb_mtu(1493), 1492);
    assert_eq!(ptb_mtu(2003), 2002);
    assert_eq!(ptb_mtu(9000), 8166);
    // Nothing >= 1280 below the length: floor, never below the v6 minimum.
    assert_eq!(ptb_mtu(1280), 1280);
    assert_eq!(ptb_mtu(576), 1280);
    // Control: a non-zero MTU is untouched by the plateau (1400 -> 1420 is
    // asserted by nat64_v4_to_v6_frag_needed_becomes_packet_too_big_with_mtu).
}

#[test]
fn nat64_v4_to_v6_dest_unreachable_port_maps() {
    // ICMPv4 Dest-Unreachable / Port-Unreachable (3/3) -> ICMPv6
    // Dest-Unreachable / Port-Unreachable (1/4).
    let client_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let server_v6: Ipv6Addr = "64:ff9b::c000:0205".parse().unwrap();
    let pool_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let server_v4 = Ipv4Addr::new(192, 0, 2, 5);

    let inner_l4 = [0x00u8, 0x35, 0x12, 0x34, 0xde, 0xad, 0xbe, 0xef];
    let embedded = build_v4_with_l4(pool_v4, server_v4, PROTO_UDP, 60, &inner_l4);
    let icmp = build_icmpv4_error(3, 3, [0, 0, 0, 0], &embedded);
    let v4_pkt = build_v4_with_l4(server_v4, pool_v4, PROTO_ICMP_C, 64, &icmp);

    let v6 = translate_v4_to_v6(&v4_pkt, server_v6, client_v6)
        .expect("ICMPv4 Port-Unreachable must translate, not drop");
    assert_eq!(v6[40], 1, "ICMPv6 Destination Unreachable type");
    assert_eq!(v6[41], 4, "ICMPv6 Port Unreachable code");
    let s6 = Ipv6Addr::from(<[u8; 16]>::try_from(&v6[8..24]).unwrap());
    let d6 = Ipv6Addr::from(<[u8; 16]>::try_from(&v6[24..40]).unwrap());
    assert_eq!(checksum16_ipv6_pseudo(s6, d6, PROTO_ICMPV6_C, &v6[40..]), 0);
    let emb = &v6[48..];
    assert_eq!(&emb[8..24], &client_v6.octets());
    assert_eq!(&emb[24..40], &server_v6.octets());
    assert_eq!(emb[6], PROTO_UDP, "embedded protocol preserved");
    assert_eq!(&emb[40..48], &inner_l4, "embedded quoted L4 preserved");
}

// === v6 -> v4 forward direction =============================================

#[test]
fn nat64_v6_to_v4_packet_too_big_becomes_frag_needed_with_mtu() {
    // ICMPv6 Packet-Too-Big (type 2) MTU 1500 -> ICMPv4 Dest-Unreachable /
    // Fragmentation-Needed (3/4), next-hop MTU 1480 (1500 - 20).
    let client_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap(); // prefix::8.8.8.8
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);

    // Embedded = original v6 forward packet (client -> prefix::8.8.8.8).
    let inner_l4 = [0x30u8, 0x39, 0x00, 0x50, 0x01, 0x02, 0x03, 0x04];
    let embedded = build_v6_with_l4(client_v6, dst_v6, PROTO_TCP, 1, &inner_l4);
    // ICMPv6 PTB rest-of-header = the 32-bit MTU.
    let icmp = build_icmpv6_error(2, 0, 1500u32.to_be_bytes(), &embedded);
    // Wrap as a v6 packet from a v6 hop back toward dst_v6 with valid checksum.
    let hop_v6: Ipv6Addr = "2001:db8:ffff::1".parse().unwrap();
    let mut v6_pkt = build_v6_with_l4(hop_v6, client_v6, PROTO_ICMPV6_C, 64, &icmp);
    // Fix the outer ICMPv6 checksum for the input.
    let icmp_off = 40;
    v6_pkt[icmp_off + 2..icmp_off + 4].copy_from_slice(&[0, 0]);
    let s = checksum16_ipv6_pseudo(hop_v6, client_v6, PROTO_ICMPV6_C, &v6_pkt[icmp_off..]);
    v6_pkt[icmp_off + 2..icmp_off + 4].copy_from_slice(&s.to_be_bytes());

    let v4 = translate_v6_to_v4(&v6_pkt, snat_v4, dst_v4, false)
        .expect("ICMPv6 Packet-Too-Big must translate to Frag-Needed, not drop");

    assert_eq!(v4[9], PROTO_ICMP_C, "outer protocol ICMPv4");
    assert_eq!(v4[20], 3, "ICMPv4 Destination Unreachable type");
    assert_eq!(v4[21], 4, "ICMPv4 Fragmentation Needed code");
    // Next-hop MTU in bytes 26-27 (ICMP rest-of-header word, low 16 bits).
    let mtu = u16::from_be_bytes([v4[26], v4[27]]);
    assert_eq!(mtu, 1480, "next-hop MTU = v6 MTU - 20");
    // Outer IPv4 + ICMPv4 checksums valid (oracle).
    assert_eq!(checksum16(&v4[..20]), 0, "outer IPv4 header checksum");
    assert_eq!(checksum16(&v4[20..]), 0, "outer ICMPv4 checksum");

    // EMBEDDED translated IPv4 header begins at v4[28] (20 IP + 8 ICMP).
    let emb = &v4[28..];
    assert_eq!(emb[0], 0x45, "embedded IPv4 header");
    assert_eq!(emb[9], PROTO_TCP, "embedded protocol preserved");
    // Embedded src (was client_v6) -> dst_v4 (the mapped embedded src).
    assert_eq!(&emb[12..16], &dst_v4.octets(), "embedded src mapped to dst_v4");
    // Embedded dst (was prefix::8.8.8.8) -> snat_v4 (mapped embedded dst).
    assert_eq!(&emb[16..20], &snat_v4.octets(), "embedded dst mapped to snat_v4");
    // Embedded IPv4 header checksum valid (oracle).
    assert_eq!(checksum16(&emb[..20]), 0, "embedded IPv4 header checksum");
    assert_eq!(&emb[20..28], &inner_l4, "embedded quoted L4 preserved");
}

#[test]
fn nat64_v6_to_v4_ptb_fragment_quote_uses_delta28_16666() {
    // #16666 / RFC 7915 §5.2 FAIL-ON-REVERT: an ICMPv6 Packet-Too-Big
    // (MTU 1400) quoting a translated IPv6 FIRST fragment (Fragment
    // Header, offset 0, MF=1) must become Frag-Needed with Next-Hop
    // MTU 1372 (1400 - 28), not 1380 (1400 - 20). The translated
    // fragment is `v4_len + 28` (20-byte header delta + 8-byte
    // Fragment Header); advertising 1380 leaves every retry 8 bytes
    // over the 1400 bottleneck — a non-converging PMTUD black hole.
    // Reverting the PTB arm to the unconditional -20 makes this
    // assert 1380 and fails.
    let client_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);

    // Embedded = original v6 forward packet as a first fragment:
    // Fragment Header (44) wrapping TCP, offset 0, MF=1.
    let inner_l4 = [0x30u8, 0x39, 0x00, 0x50, 0x01, 0x02, 0x03, 0x04];
    let embedded = make_ipv6_frag_tcp_quote(client_v6, dst_v6, &inner_l4, 0, true, 0x1666);
    let icmp = build_icmpv6_error(2, 0, 1400u32.to_be_bytes(), &embedded);
    let hop_v6: Ipv6Addr = "2001:db8:ffff::1".parse().unwrap();
    let mut v6_pkt = build_v6_with_l4(hop_v6, client_v6, PROTO_ICMPV6_C, 64, &icmp);
    v6_pkt[42..44].copy_from_slice(&[0, 0]);
    let s = checksum16_ipv6_pseudo(hop_v6, client_v6, PROTO_ICMPV6_C, &v6_pkt[40..]);
    v6_pkt[42..44].copy_from_slice(&s.to_be_bytes());

    let v4 = translate_v6_to_v4(&v6_pkt, snat_v4, dst_v4, false)
        .expect("PTB quoting a first fragment must translate to Frag-Needed");
    assert_eq!(v4[20], 3, "ICMPv4 Destination Unreachable type");
    assert_eq!(v4[21], 4, "ICMPv4 Fragmentation Needed code");
    let mtu = u16::from_be_bytes([v4[26], v4[27]]);
    assert_eq!(mtu, 1372, "fragment quote: next-hop MTU = v6 MTU - 28");
    assert_eq!(checksum16(&v4[..20]), 0, "outer IPv4 header checksum");
    assert_eq!(checksum16(&v4[20..]), 0, "outer ICMPv4 checksum");
    // The embedded quote keeps its first-fragment geometry (MF copied).
    let emb = &v4[28..];
    assert_eq!(emb[0], 0x45, "embedded IPv4 header");
    assert_eq!(emb[9], PROTO_TCP, "embedded protocol preserved");
    assert_eq!(
        u16::from_be_bytes([emb[6], emb[7]]) & 0x2000,
        0x2000,
        "embedded MF copied from the quoted Fragment Header"
    );
    assert_eq!(checksum16(&emb[..20]), 0, "embedded IPv4 header checksum");
}

#[test]
fn nat64_v6_to_v4_ptb_atomic_fragment_quote_uses_delta28_16666() {
    // #16666: an ATOMIC fragment quote (Fragment Header, offset 0,
    // MF=0, RFC 6946) also carries the Fragment Header on the wire,
    // so RFC 7915 §5.2's "whether or not the packet in error includes
    // a Fragment Header" still selects the 28-byte delta.
    let client_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);

    let inner_l4 = [0x30u8, 0x39, 0x00, 0x50, 0x01, 0x02, 0x03, 0x04];
    let embedded = make_ipv6_frag_tcp_quote(client_v6, dst_v6, &inner_l4, 0, false, 0x1667);
    let icmp = build_icmpv6_error(2, 0, 1400u32.to_be_bytes(), &embedded);
    let hop_v6: Ipv6Addr = "2001:db8:ffff::1".parse().unwrap();
    let mut v6_pkt = build_v6_with_l4(hop_v6, client_v6, PROTO_ICMPV6_C, 64, &icmp);
    v6_pkt[42..44].copy_from_slice(&[0, 0]);
    let s = checksum16_ipv6_pseudo(hop_v6, client_v6, PROTO_ICMPV6_C, &v6_pkt[40..]);
    v6_pkt[42..44].copy_from_slice(&s.to_be_bytes());

    let v4 = translate_v6_to_v4(&v6_pkt, snat_v4, dst_v4, false)
        .expect("PTB quoting an atomic fragment must translate");
    let mtu = u16::from_be_bytes([v4[26], v4[27]]);
    assert_eq!(mtu, 1372, "atomic fragment quote: next-hop MTU = v6 MTU - 28");
}

#[test]
fn nat64_v6_to_v4_ptb_unfragmented_quote_keeps_delta20_16666() {
    // #16666 control: the unfragmented quote keeps the plain 20-byte
    // delta (1400 -> 1380). The pre-existing 1500 -> 1480 cell
    // (nat64_v6_to_v4_packet_too_big_becomes_frag_needed_with_mtu)
    // covers the same arm at a second MTU.
    let client_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);

    let inner_l4 = [0x30u8, 0x39, 0x00, 0x50, 0x01, 0x02, 0x03, 0x04];
    let embedded = build_v6_with_l4(client_v6, dst_v6, PROTO_TCP, 1, &inner_l4);
    let icmp = build_icmpv6_error(2, 0, 1400u32.to_be_bytes(), &embedded);
    let hop_v6: Ipv6Addr = "2001:db8:ffff::1".parse().unwrap();
    let mut v6_pkt = build_v6_with_l4(hop_v6, client_v6, PROTO_ICMPV6_C, 64, &icmp);
    v6_pkt[42..44].copy_from_slice(&[0, 0]);
    let s = checksum16_ipv6_pseudo(hop_v6, client_v6, PROTO_ICMPV6_C, &v6_pkt[40..]);
    v6_pkt[42..44].copy_from_slice(&s.to_be_bytes());

    let v4 = translate_v6_to_v4(&v6_pkt, snat_v4, dst_v4, false)
        .expect("PTB quoting an unfragmented packet must translate");
    let mtu = u16::from_be_bytes([v4[26], v4[27]]);
    assert_eq!(mtu, 1380, "unfragmented quote: next-hop MTU = v6 MTU - 20");
}

/// Build an IPv6 packet carrying a Fragment Header (44) wrapping the
/// given TCP bytes, with explicit offset/M/Identification — the quoted
/// packet shape for the #16666 PTB tests.
fn make_ipv6_frag_tcp_quote(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    l4: &[u8],
    offset_units: u16,
    more: bool,
    frag_id: u32,
) -> Vec<u8> {
    let mut frag = vec![0u8; 8 + l4.len()];
    frag[0] = PROTO_TCP;
    let word = (offset_units << 3) | u16::from(more);
    frag[2..4].copy_from_slice(&word.to_be_bytes());
    frag[4..8].copy_from_slice(&frag_id.to_be_bytes());
    frag[8..].copy_from_slice(l4);
    let mut pkt = vec![0u8; 40 + frag.len()];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(frag.len() as u16).to_be_bytes());
    pkt[6] = 44;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    pkt[40..].copy_from_slice(&frag);
    pkt
}

#[test]
fn nat64_v6_to_v4_time_exceeded_translates() {
    // ICMPv6 Time Exceeded (3) -> ICMPv4 Time Exceeded (11), code preserved.
    let client_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);

    let inner_l4 = [0x30u8, 0x39, 0x00, 0x50, 0x09, 0x08, 0x07, 0x06];
    let embedded = build_v6_with_l4(client_v6, dst_v6, PROTO_UDP, 1, &inner_l4);
    let icmp = build_icmpv6_error(3, 0, [0, 0, 0, 0], &embedded);
    let hop_v6: Ipv6Addr = "2001:db8:ffff::1".parse().unwrap();
    let mut v6_pkt = build_v6_with_l4(hop_v6, client_v6, PROTO_ICMPV6_C, 64, &icmp);
    v6_pkt[42..44].copy_from_slice(&[0, 0]);
    let s = checksum16_ipv6_pseudo(hop_v6, client_v6, PROTO_ICMPV6_C, &v6_pkt[40..]);
    v6_pkt[42..44].copy_from_slice(&s.to_be_bytes());

    let v4 = translate_v6_to_v4(&v6_pkt, snat_v4, dst_v4, false)
        .expect("ICMPv6 Time-Exceeded must translate, not drop");
    assert_eq!(v4[20], 11, "ICMPv4 Time Exceeded type");
    assert_eq!(v4[21], 0, "code preserved");
    assert_eq!(checksum16(&v4[..20]), 0);
    assert_eq!(checksum16(&v4[20..]), 0);
    let emb = &v4[28..];
    assert_eq!(&emb[12..16], &dst_v4.octets());
    assert_eq!(&emb[16..20], &snat_v4.octets());
    assert_eq!(checksum16(&emb[..20]), 0);
}

#[test]
fn nat64_v6_to_v4_dest_unreachable_admin_maps() {
    // ICMPv6 Dest-Unreachable / admin-prohibited (1/1) -> ICMPv4
    // Dest-Unreachable / comm-administratively-prohibited (3/10).
    let client_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);

    let embedded = build_v6_with_l4(client_v6, dst_v6, PROTO_TCP, 1, &[0u8; 8]);
    let icmp = build_icmpv6_error(1, 1, [0, 0, 0, 0], &embedded);
    let hop_v6: Ipv6Addr = "2001:db8:ffff::1".parse().unwrap();
    let mut v6_pkt = build_v6_with_l4(hop_v6, client_v6, PROTO_ICMPV6_C, 64, &icmp);
    v6_pkt[42..44].copy_from_slice(&[0, 0]);
    let s = checksum16_ipv6_pseudo(hop_v6, client_v6, PROTO_ICMPV6_C, &v6_pkt[40..]);
    v6_pkt[42..44].copy_from_slice(&s.to_be_bytes());

    let v4 = translate_v6_to_v4(&v6_pkt, snat_v4, dst_v4, false)
        .expect("ICMPv6 admin-prohibited must translate, not drop");
    assert_eq!(v4[20], 3, "ICMPv4 Destination Unreachable type");
    assert_eq!(v4[21], 10, "ICMPv4 comm admin prohibited code");
    assert_eq!(checksum16(&v4[20..]), 0);
}

// === regression: echo still works (no behavior change) ======================

#[test]
fn nat64_icmp_echo_unaffected_by_error_path() {
    // The echo path must remain byte-correct after the error-path refactor.
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let mut icmp = vec![0u8; 8];
    icmp[0] = ICMPV6_ECHO_REQUEST;
    icmp[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    icmp[6..8].copy_from_slice(&0x0001u16.to_be_bytes());
    let mut pkt = build_v6_with_l4(src_v6, dst_v6, PROTO_ICMPV6_C, 64, &icmp);
    let s = checksum16_ipv6_pseudo(src_v6, dst_v6, PROTO_ICMPV6_C, &pkt[40..]);
    pkt[42..44].copy_from_slice(&s.to_be_bytes());

    let v4 = translate_v6_to_v4(&pkt, snat_v4, dst_v4, false).expect("echo translate");
    assert_eq!(v4[20], ICMP_ECHO_REQUEST);
    assert_eq!(v4.len(), 20 + 8, "echo length unchanged");
    assert_eq!(checksum16(&v4[20..]), 0);
}

#[test]
fn nat64_truncated_icmp_error_header_dropped_not_panicked() {
    // A Packet-Too-Big / Frag-Needed message with a truncated rest-of-header
    // (< 8 ICMP bytes) must be dropped, never panic on an out-of-bounds index
    // of the attacker-controlled MTU word.
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    // ICMPv6 PTB header truncated to 6 bytes (no full MTU word).
    let icmp = vec![2u8, 0, 0, 0, 0, 0];
    let mut pkt = build_v6_with_l4(src_v6, dst_v6, PROTO_ICMPV6_C, 64, &icmp);
    let s = checksum16_ipv6_pseudo(src_v6, dst_v6, PROTO_ICMPV6_C, &pkt[40..]);
    pkt[42..44].copy_from_slice(&s.to_be_bytes());
    assert!(
        translate_v6_to_v4(&pkt, snat_v4, dst_v4, false).is_none(),
        "truncated ICMPv6 PTB must be dropped"
    );

    // ICMPv4 Frag-Needed header truncated to 6 bytes.
    let server_v4 = Ipv4Addr::new(192, 0, 2, 5);
    let server_v6: Ipv6Addr = "64:ff9b::c000:0205".parse().unwrap();
    let client_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let pool_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let icmp4 = vec![3u8, 4, 0, 0, 0, 0]; // 6 bytes, no next-hop MTU word
    let mut p4 = build_v4_with_l4(server_v4, pool_v4, PROTO_ICMP_C, 64, &icmp4);
    let s4 = checksum16(&p4[20..]);
    p4[22..24].copy_from_slice(&s4.to_be_bytes());
    assert!(
        translate_v4_to_v6(&p4, server_v6, client_v6).is_none(),
        "truncated ICMPv4 Frag-Needed must be dropped"
    );
}

#[test]
fn nat64_unsupported_icmpv6_type_still_dropped() {
    // A link-local-only ICMPv6 type (e.g. Neighbor Solicitation 135) has no
    // IPv4 mapping and must still be dropped (None), not mistranslated.
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let icmp = vec![135u8, 0, 0, 0, 0, 0, 0, 0]; // Neighbor Solicitation
    let mut pkt = build_v6_with_l4(src_v6, dst_v6, PROTO_ICMPV6_C, 64, &icmp);
    let s = checksum16_ipv6_pseudo(src_v6, dst_v6, PROTO_ICMPV6_C, &pkt[40..]);
    pkt[42..44].copy_from_slice(&s.to_be_bytes());
    assert!(
        translate_v6_to_v4(&pkt, snat_v4, dst_v4, false).is_none(),
        "unmappable ICMPv6 type must be dropped"
    );
}

// ===========================================================================
// #6472: flowless NAT64 ICMP-error translation — embedded-quote L4
// port/identifier restoration. The quote must read back as the tuple the
// ERROR RECEIVER carries for the flow: v4→v6 the ORIGINAL v6 client
// source port/echo id (the wire quote holds the translated pool value);
// v6→v4 the TRANSLATED pool destination port/echo id (the wire quote holds
// the original client value). Without the restore the error is delivered
// but unassociable — PMTUD dead, the exact defect class of the issue.
// ===========================================================================

#[test]
fn nat64_v4_to_v6_icmp_error_restores_embedded_src_port_6472() {
    // v6 client 2001:db8::1 :12345 -> 64:ff9b::c000:0205 :443, translated on
    // the v4 wire to pool 198.51.100.1 :40000. A v4 hop (203.0.113.9) sends
    // Time-Exceeded quoting the FORWARD wire packet (pool:40000 -> server:443).
    let client_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let server_v4 = Ipv4Addr::new(192, 0, 2, 5);
    let server_v6: Ipv6Addr = "64:ff9b::c000:0205".parse().unwrap();
    let pool_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let router_v4 = Ipv4Addr::new(203, 0, 113, 9);
    // The translated error's outer src = Pref64 :: router (RFC 7915 §6
    // stateless mapping of the error's sender).
    let router_v6: Ipv6Addr = "64:ff9b::cb00:7109".parse().unwrap();

    let inner_l4 = [0x9Cu8, 0x40, 0x01, 0xBB, 0xaa, 0xbb, 0xcc, 0xdd]; // 40000 -> 443
    let embedded = build_v4_with_l4(pool_v4, server_v4, PROTO_TCP, 1, &inner_l4);
    let icmp = build_icmpv4_error(11, 0, [0, 0, 0, 0], &embedded);
    let v4_pkt = build_v4_with_l4(router_v4, pool_v4, PROTO_ICMP_C, 64, &icmp);

    let mut buf = vec![0u8; v4_pkt.len() + 64];
    let written = write_v4_to_v6_icmp_error_into(
        &mut buf,
        &v4_pkt,
        router_v6,
        client_v6,
        Some(12345),
    )
    .expect("ICMPv4 Time-Exceeded must translate");
    let v6 = &buf[..written];

    assert_eq!(&v6[8..24], &router_v6.octets(), "outer src = Pref64::router");
    assert_eq!(&v6[24..40], &client_v6.octets(), "outer dst = v6 client");
    assert_eq!(v6[40], 3, "ICMPv6 Time Exceeded type");
    // Embedded quote (v6 header at v6[48..88], L4 at 88..): reads back as the
    // ORIGINAL client tuple — the source port is RESTORED to 12345.
    let emb = &v6[48..];
    assert_eq!(&emb[8..24], &client_v6.octets(), "embedded src = client");
    assert_eq!(&emb[24..40], &server_v6.octets(), "embedded dst = Pref64::server");
    assert_eq!(
        &emb[40..42],
        &12345u16.to_be_bytes(),
        "quote src port must be restored to the ORIGINAL client port"
    );
    assert_eq!(
        &emb[42..44],
        &443u16.to_be_bytes(),
        "quote dst port untouched"
    );
    // The outer ICMPv6 checksum covers the restored bytes (pseudo-header oracle).
    let s6 = Ipv6Addr::from(<[u8; 16]>::try_from(&v6[8..24]).unwrap());
    let d6 = Ipv6Addr::from(<[u8; 16]>::try_from(&v6[24..40]).unwrap());
    assert_eq!(
        checksum16_ipv6_pseudo(s6, d6, PROTO_ICMPV6_C, &v6[40..]),
        0,
        "outer ICMPv6 checksum must verify over the restored quote"
    );

    // RED-on-revert pin: the None / data-packet entry leaves the TRANSLATED
    // pool port verbatim (the pre-#6472, unassociable behavior).
    let mut buf2 = vec![0u8; v4_pkt.len() + 64];
    let w2 = write_v4_to_v6_into(&mut buf2, &v4_pkt, router_v6, client_v6)
        .expect("data-packet entry translates");
    assert_eq!(
        &buf2[48 + 40..48 + 42],
        &40000u16.to_be_bytes(),
        "None port map must leave the translated pool port (revert of #6472 keeps this RED)"
    );
    // ... and the icmp_error entry with None is byte-identical to it.
    let mut buf3 = vec![0u8; v4_pkt.len() + 64];
    let w3 = write_v4_to_v6_icmp_error_into(&mut buf3, &v4_pkt, router_v6, client_v6, None)
        .expect("icmp-error entry with None translates");
    assert_eq!(&buf2[..w2], &buf3[..w3], "None == data-packet entry, byte-for-byte");
}

#[test]
fn nat64_v4_to_v6_icmp_error_restores_embedded_echo_id_6472() {
    // Same topology as the TCP case, but the quoted packet is an ICMPv4 echo
    // request (pool:xlated_id -> server). The client's echo identifier is
    // restored at the L4 identifier offset (bytes 4-6 of the quoted L4).
    let client_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let server_v4 = Ipv4Addr::new(192, 0, 2, 5);
    let pool_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let router_v4 = Ipv4Addr::new(203, 0, 113, 9);
    let router_v6: Ipv6Addr = "64:ff9b::cb00:7109".parse().unwrap();

    let inner_l4 = [8u8, 0, 0xAA, 0xBB, 0x9C, 0x40, 0x00, 0x01]; // echo req, csum, id 40000, seq
    let embedded = build_v4_with_l4(pool_v4, server_v4, PROTO_ICMP_C, 1, &inner_l4);
    let icmp = build_icmpv4_error(11, 0, [0, 0, 0, 0], &embedded);
    let v4_pkt = build_v4_with_l4(router_v4, pool_v4, PROTO_ICMP_C, 64, &icmp);

    let mut buf = vec![0u8; v4_pkt.len() + 64];
    let written =
        write_v4_to_v6_icmp_error_into(&mut buf, &v4_pkt, router_v6, client_v6, Some(12345))
            .expect("echo-quoting error must translate");
    let v6 = &buf[..written];
    let emb = &v6[48..];
    assert_eq!(emb[6], PROTO_ICMPV6_C, "embedded proto maps ICMP -> ICMPv6");
    assert_eq!(emb[40], 128, "embedded echo request maps to ICMPv6 echo request");
    assert_eq!(
        &emb[44..46],
        &12345u16.to_be_bytes(),
        "embedded echo id must be restored to the ORIGINAL client id"
    );
    let s6 = Ipv6Addr::from(<[u8; 16]>::try_from(&v6[8..24]).unwrap());
    let d6 = Ipv6Addr::from(<[u8; 16]>::try_from(&v6[24..40]).unwrap());
    assert_eq!(checksum16_ipv6_pseudo(s6, d6, PROTO_ICMPV6_C, &v6[40..]), 0);
}

#[test]
fn nat64_v6_to_v4_icmp_error_restores_embedded_dst_port_6472() {
    // The session's translated REPLY (64:ff9b::808:808:443 -> client:12345)
    // dies at a v6 hop (2001:db8:ffff::1), which returns Time-Exceeded
    // addressed to the synthetic source. The translated ICMPv4 error must
    // quote (8.8.8.8:443 -> pool:40000) — the DESTINATION port restored to
    // the TRANSLATED value the v4 server replied to — or the server cannot
    // associate the error with its socket.
    let client_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap(); // Pref64::8.8.8.8
    let pool_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let server_v4 = Ipv4Addr::new(8, 8, 8, 8);

    let inner_l4 = [0x01u8, 0xBB, 0x30, 0x39, 0x01, 0x02, 0x03, 0x04]; // 443 -> 12345
    let embedded = build_v6_with_l4(dst_v6, client_v6, PROTO_TCP, 1, &inner_l4);
    let icmp = build_icmpv6_error(3, 0, [0, 0, 0, 0], &embedded);
    let hop_v6: Ipv6Addr = "2001:db8:ffff::1".parse().unwrap();
    let mut v6_pkt = build_v6_with_l4(hop_v6, dst_v6, PROTO_ICMPV6_C, 64, &icmp);
    v6_pkt[42..44].copy_from_slice(&[0, 0]);
    let s = checksum16_ipv6_pseudo(hop_v6, dst_v6, PROTO_ICMPV6_C, &v6_pkt[40..]);
    v6_pkt[42..44].copy_from_slice(&s.to_be_bytes());

    let mut buf = vec![0u8; v6_pkt.len() + 64];
    let written = write_v6_to_v4_icmp_error_into(
        &mut buf,
        &v6_pkt,
        pool_v4,
        server_v4,
        false,
        Some(40000),
    )
    .expect("ICMPv6 Time-Exceeded must translate");
    let v4 = &buf[..written];

    assert_eq!(&v4[12..16], &pool_v4.octets(), "outer src = translator pool address");
    assert_eq!(&v4[16..20], &server_v4.octets(), "outer dst = v4 server");
    assert_eq!(v4[20], 11, "ICMPv4 Time Exceeded type");
    // Embedded quote (v4 header at v4[28..48], L4 at 48..): reads back as the
    // v4 reply the server sent — dst port RESTORED to the translated value.
    let emb = &v4[28..];
    assert_eq!(&emb[12..16], &server_v4.octets(), "embedded src = server");
    assert_eq!(&emb[16..20], &pool_v4.octets(), "embedded dst = pool");
    assert_eq!(
        &emb[20..22],
        &443u16.to_be_bytes(),
        "quote src port untouched"
    );
    assert_eq!(
        &emb[22..24],
        &40000u16.to_be_bytes(),
        "quote dst port must be restored to the TRANSLATED pool port"
    );
    // Checksum oracles cover the restored bytes.
    assert_eq!(checksum16(&v4[..20]), 0, "outer IPv4 header checksum");
    assert_eq!(checksum16(&v4[20..]), 0, "outer ICMPv4 checksum");
    assert_eq!(checksum16(&emb[..20]), 0, "embedded IPv4 header checksum");

    // RED-on-revert pin: the data-packet entry leaves the ORIGINAL client
    // port verbatim (unassociable — the pre-#6472 behavior).
    let mut buf2 = vec![0u8; v6_pkt.len() + 64];
    let _w2 = write_v6_to_v4_into(&mut buf2, &v6_pkt, pool_v4, server_v4, false)
        .expect("data-packet entry translates");
    assert_eq!(
        &buf2[28 + 22..28 + 24],
        &12345u16.to_be_bytes(),
        "None port map must leave the original client port (revert of #6472 keeps this RED)"
    );
}

#[test]
fn nat64_v6_to_v4_icmp_error_restores_embedded_echo_id_6472() {
    // The quoted reply is an ICMPv6 echo REPLY (Pref64::server -> client) —
    // its identifier is the ORIGINAL client id on the v6 side; the v4 server
    // only associates the TRANSLATED id it echoed back. Restore at the L4
    // identifier offset.
    let client_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let pool_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let server_v4 = Ipv4Addr::new(8, 8, 8, 8);

    let inner_l4 = [129u8, 0, 0xAA, 0xBB, 0x30, 0x39, 0x00, 0x01]; // echo reply, csum, id 12345, seq
    let embedded = build_v6_with_l4(dst_v6, client_v6, PROTO_ICMPV6_C, 1, &inner_l4);
    let icmp = build_icmpv6_error(3, 0, [0, 0, 0, 0], &embedded);
    let hop_v6: Ipv6Addr = "2001:db8:ffff::1".parse().unwrap();
    let mut v6_pkt = build_v6_with_l4(hop_v6, dst_v6, PROTO_ICMPV6_C, 64, &icmp);
    v6_pkt[42..44].copy_from_slice(&[0, 0]);
    let s = checksum16_ipv6_pseudo(hop_v6, dst_v6, PROTO_ICMPV6_C, &v6_pkt[40..]);
    v6_pkt[42..44].copy_from_slice(&s.to_be_bytes());

    let mut buf = vec![0u8; v6_pkt.len() + 64];
    let written = write_v6_to_v4_icmp_error_into(
        &mut buf,
        &v6_pkt,
        pool_v4,
        server_v4,
        false,
        Some(40000),
    )
    .expect("echo-reply-quoting error must translate");
    let v4 = &buf[..written];
    let emb = &v4[28..];
    assert_eq!(emb[9], PROTO_ICMP_C, "embedded proto maps ICMPv6 -> ICMP");
    assert_eq!(emb[20], 0, "embedded echo reply maps to ICMPv4 echo reply");
    assert_eq!(
        &emb[24..26],
        &40000u16.to_be_bytes(),
        "embedded echo id must be restored to the TRANSLATED id"
    );
    assert_eq!(checksum16(&v4[20..]), 0);
}

// ===========================================================================
// #2290: IPv6 extension-header walk in the v6->v4 translator.
//
// Pre-fix the translator read packet[6] as the L4 protocol and assumed L4 at
// byte 40, so any packet carrying a Hop-by-Hop / Routing / Dest-Opts / AH /
// Fragment header before its transport header was dropped as "unsupported
// protocol". These tests are FAIL-ON-REVERT: each builds a valid v6 packet
// with an extension header before TCP/UDP and asserts it TRANSLATES (not
// dropped). Reverting the fix (fixed offset 40 + raw next-header) reads the
// ext-header type as the L4 protocol -> `expect("translate")` panics.
// ===========================================================================

/// Build an IPv6 packet carrying ONE extension header (`ext_type`, given
/// option bytes) before the terminal L4 (`l4_proto`, `l4` bytes). The ext
/// header is `Type-Length-Optiondata` per RFC 8200: byte 0 = next-header
/// (the L4 proto), byte 1 = Hdr Ext Len in 8-octet units NOT counting the
/// first 8 octets. `ext_payload` is the option data AFTER the 2-byte
/// type/len; its length must make the ext header a multiple of 8 octets.
fn build_v6_with_ext_then_l4(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    ext_type: u8,
    ext_payload: &[u8],
    l4_proto: u8,
    hl: u8,
    l4: &[u8],
) -> Vec<u8> {
    // ext header = [next_header, hdr_ext_len, ext_payload...]
    let ext_len_bytes = 2 + ext_payload.len();
    assert_eq!(ext_len_bytes % 8, 0, "ext header must be a multiple of 8");
    let hdr_ext_len = (ext_len_bytes / 8 - 1) as u8;
    let mut p = vec![0u8; 40 + ext_len_bytes + l4.len()];
    p[0] = 0x60;
    // IPv6 payload_len covers ext header + L4.
    p[4..6].copy_from_slice(&((ext_len_bytes + l4.len()) as u16).to_be_bytes());
    p[6] = ext_type; // first next-header points at the ext header
    p[7] = hl;
    p[8..24].copy_from_slice(&src.octets());
    p[24..40].copy_from_slice(&dst.octets());
    // Extension header.
    p[40] = l4_proto; // ext's next-header = terminal L4
    p[41] = hdr_ext_len;
    p[42..42 + ext_payload.len()].copy_from_slice(ext_payload);
    // L4.
    let l4_off = 40 + ext_len_bytes;
    p[l4_off..l4_off + l4.len()].copy_from_slice(l4);
    p
}

#[test]
fn ipv6_l4_offset_walks_dest_opts_then_tcp() {
    // Dest-Opts (60) 8 bytes, then TCP at offset 48.
    let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let pkt = build_v6_with_ext_then_l4(src, dst, 60, &[0u8; 6], PROTO_TCP, 64, &[0u8; 20]);
    let (off, proto) = ipv6_l4_offset_and_protocol(&pkt).expect("walk must find L4");
    assert_eq!(off, 48, "TCP starts after the 8-byte Dest-Opts header");
    assert_eq!(proto, PROTO_TCP);
}

#[test]
fn ipv6_l4_offset_walks_hop_by_hop_then_udp() {
    let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let pkt = build_v6_with_ext_then_l4(src, dst, 0, &[0u8; 6], PROTO_UDP, 64, &[0u8; 8]);
    let (off, proto) = ipv6_l4_offset_and_protocol(&pkt).expect("walk must find L4");
    assert_eq!(off, 48);
    assert_eq!(proto, PROTO_UDP);
}

#[test]
fn translate_v6_to_v4_tcp_behind_dest_opts() {
    // FAIL-ON-REVERT: a Dest-Opts header before TCP. Pre-fix this read
    // next_header=60 (Dest-Opts) as the protocol -> `_ => return None` drop.
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 50);

    // Minimal TCP header (20 bytes) + 5-byte payload, ports 12345 -> 80.
    let mut tcp = vec![0u8; 25];
    tcp[0..2].copy_from_slice(&12345u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
    tcp[12] = 0x50; // data offset 5
    tcp[13] = 0x02; // SYN
    tcp[20..25].copy_from_slice(b"hello");

    let ipv6_pkt =
        build_v6_with_ext_then_l4(src_v6, dst_v6, 60, &[0u8; 6], PROTO_TCP, 64, &tcp);
    let v4 = translate_v6_to_v4(&ipv6_pkt, snat_v4, dst_v4, false)
        .expect("TCP behind Dest-Opts must translate, not drop");

    assert_eq!(v4[0], 0x45);
    assert_eq!(v4[9], PROTO_TCP, "protocol must be the terminal L4, not 60");
    assert_eq!(&v4[12..16], &snat_v4.octets());
    assert_eq!(&v4[16..20], &dst_v4.octets());
    // The ext header is stripped: IPv4 length = 20 + 25 (NOT 20 + 8 + 25).
    assert_eq!(v4.len(), 20 + 25, "Dest-Opts header stripped from output");
    // TCP ports preserved at the IPv4 L4 offset.
    assert_eq!(u16::from_be_bytes([v4[20], v4[21]]), 12345);
    assert_eq!(u16::from_be_bytes([v4[22], v4[23]]), 80);
    assert_eq!(checksum16(&v4[..20]), 0, "IPv4 header checksum valid");
}

#[test]
fn translate_v6_to_v4_udp_behind_hop_by_hop() {
    // FAIL-ON-REVERT: UDP behind a Hop-by-Hop (0) header.
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);

    let mut udp = vec![0u8; 8 + 4];
    udp[0..2].copy_from_slice(&5353u16.to_be_bytes());
    udp[2..4].copy_from_slice(&53u16.to_be_bytes());
    udp[4..6].copy_from_slice(&(12u16).to_be_bytes()); // UDP length
    udp[8..12].copy_from_slice(b"data");

    let ipv6_pkt = build_v6_with_ext_then_l4(src_v6, dst_v6, 0, &[0u8; 6], PROTO_UDP, 64, &udp);
    let v4 = translate_v6_to_v4(&ipv6_pkt, snat_v4, dst_v4, false)
        .expect("UDP behind Hop-by-Hop must translate, not drop");

    assert_eq!(v4[9], PROTO_UDP, "protocol must be the terminal L4, not 0");
    assert_eq!(v4.len(), 20 + 12, "Hop-by-Hop header stripped");
    assert_eq!(u16::from_be_bytes([v4[20], v4[21]]), 5353);
    assert_eq!(u16::from_be_bytes([v4[22], v4[23]]), 53);
}

#[test]
fn translate_v6_to_v4_udp_behind_mobility_header() {
    // #4517 kept the NAT64 walker in PARITY with the canonical afxdp walkers so
    // it RESOLVES the terminal L4 past a Mobility (135) header. #5625 preserves
    // that L4-resolution parity for the forwarding/screen paths but ADDS a
    // NAT64 translate-path RFC 7915 §5.1 eligibility reject: Mobility has no
    // IPv4 equivalent, so translating would silently strip it. The walker still
    // resolves the inner UDP (parity intact), but the TRANSLATOR now DROPS the
    // packet instead of emitting a stripped IPv4 datagram. This test therefore
    // pins BOTH invariants and goes RED if either regresses (walker stops
    // resolving, or the translate-path reject is removed).
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);

    let mut udp = vec![0u8; 8 + 4];
    udp[0..2].copy_from_slice(&5353u16.to_be_bytes());
    udp[2..4].copy_from_slice(&53u16.to_be_bytes());
    udp[4..6].copy_from_slice(&(12u16).to_be_bytes()); // UDP length
    udp[8..12].copy_from_slice(b"data");

    let ipv6_pkt = build_v6_with_ext_then_l4(src_v6, dst_v6, 135, &[0u8; 6], PROTO_UDP, 64, &udp);

    // #4517 parity preserved: the shared L4-resolution walker STILL traverses
    // the 8-byte Mobility header to the terminal UDP (unchanged behavior the
    // forwarding/screen paths depend on).
    assert_eq!(
        ipv6_l4_offset_and_protocol(&ipv6_pkt),
        Some((40 + 8, PROTO_UDP)),
        "walker must still resolve the terminal UDP past Mobility (parity intact)"
    );

    // #5625: the NAT64 translate path now REJECTS it (fail-closed drop) — a
    // Mobility header cannot be represented in IPv4 (RFC 7915 §5.1).
    assert!(
        translate_v6_to_v4(&ipv6_pkt, snat_v4, dst_v4, false).is_none(),
        "Mobility-header packet must be dropped by NAT64 translation (RFC 7915 §5.1)"
    );
    assert!(
        nat64_v6_translation_ineligible(&ipv6_pkt),
        "Mobility chain must be classified translation-ineligible"
    );
}

#[test]
fn translate_v6_to_v4_non_first_fragment_dropped() {
    // A non-first fragment carries no L4 header. The walker must NOT read its
    // payload bytes as a transport header — fail closed (drop).
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);

    // Fragment header (44), 8 bytes: next-header=TCP, frag-offset != 0.
    // bytes: [nh, reserved, frag_off_hi, frag_off_lo|flags, id(4)].
    // Set fragment offset to 0x0010 (>0) in the upper 13 bits.
    let mut frag = vec![0u8; 8 + 16]; // frag header + 16 "payload" bytes
    frag[0] = PROTO_TCP; // next-header
    frag[2..4].copy_from_slice(&0x0010u16.to_be_bytes()); // frag offset != 0
    let mut pkt = vec![0u8; 40 + frag.len()];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(frag.len() as u16).to_be_bytes());
    pkt[6] = 44; // first next-header = Fragment
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src_v6.octets());
    pkt[24..40].copy_from_slice(&dst_v6.octets());
    pkt[40..].copy_from_slice(&frag);

    assert!(
        ipv6_is_non_first_fragment(&pkt),
        "predicate must flag the non-first fragment"
    );
    assert!(
        translate_v6_to_v4(&pkt, snat_v4, dst_v4, false).is_none(),
        "non-first fragment must be dropped, not translated from payload bytes"
    );
}

// ===========================================================================
// #4435: the NAT64 private ext-header walkers must share the canonical
// forwarding/screen bound `MAX_IPV6_EXT_HEADERS` (8), not a stale 6. Before
// #4435 a valid 7-ext-header packet to a NAT64 prefix was DROPPED here while
// the forwarding path accepted it. These are FAIL-ON-REVERT: reverting the
// bound to 6 makes the 7-header packet surrender (`ipv6_l4_offset_and_protocol`
// returns the non-terminal ext-header type -> the translator's `_ => None`),
// so the walk assertion / `expect("translate")` below panics.
// ===========================================================================

/// Build an IPv6 packet carrying `n` back-to-back 8-byte Destination-Options
/// (60) extension headers before the terminal L4 (`l4_proto` / `l4` bytes).
/// Each Dest-Opts header is the minimum 8 octets (Hdr Ext Len = 0). Used to
/// drive the walk bound: the walkers resolve up to `MAX_IPV6_EXT_HEADERS`
/// headers and fail closed beyond it.
fn build_v6_with_n_ext_then_l4(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    n: usize,
    l4_proto: u8,
    hl: u8,
    l4: &[u8],
) -> Vec<u8> {
    let ext_total = n * 8;
    let mut p = vec![0u8; 40 + ext_total + l4.len()];
    p[0] = 0x60;
    // IPv6 payload_len covers the whole ext-header chain + L4.
    p[4..6].copy_from_slice(&((ext_total + l4.len()) as u16).to_be_bytes());
    p[6] = if n == 0 { l4_proto } else { 60 }; // base next-header
    p[7] = hl;
    p[8..24].copy_from_slice(&src.octets());
    p[24..40].copy_from_slice(&dst.octets());
    // Chain of Dest-Opts headers; each next-header points at the following
    // ext header, and the LAST points at the terminal L4.
    for i in 0..n {
        let off = 40 + i * 8;
        p[off] = if i + 1 == n { l4_proto } else { 60 }; // next-header
        p[off + 1] = 0; // Hdr Ext Len = 0 -> minimal 8-byte header
        // off+2..off+8 are option/padding bytes (left zero).
    }
    let l4_off = 40 + ext_total;
    p[l4_off..l4_off + l4.len()].copy_from_slice(l4);
    p
}

fn nat64_probe_udp() -> Vec<u8> {
    let mut udp = vec![0u8; 8 + 4];
    udp[0..2].copy_from_slice(&5353u16.to_be_bytes());
    udp[2..4].copy_from_slice(&53u16.to_be_bytes());
    udp[4..6].copy_from_slice(&12u16.to_be_bytes()); // UDP length
    udp[8..12].copy_from_slice(b"data");
    udp
}

#[test]
fn nat64_v6_to_v4_seven_ext_headers_translates() {
    // #4435 FAIL-ON-REVERT: a chain of 7 resolvable ext headers before UDP.
    // The canonical bound MAX_IPV6_EXT_HEADERS (8) resolves 7 ext headers +
    // the terminal L4 (the 8th loop iteration consumes the terminal). On the
    // stale 6-bound the walk surrenders after 6 headers -> protocol=60 (the
    // 7th, unconsumed) -> `_ => return None` drop.
    assert!(
        MAX_IPV6_EXT_HEADERS >= 8,
        "canonical bound must resolve a 7-ext-header chain"
    );
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let udp = nat64_probe_udp();

    let pkt = build_v6_with_n_ext_then_l4(src_v6, dst_v6, 7, PROTO_UDP, 64, &udp);

    // The walk resolves the terminal UDP after 7 8-byte ext headers.
    let (off, proto) = ipv6_l4_offset_and_protocol(&pkt).expect("walk must find L4");
    assert_eq!(off, 40 + 7 * 8, "UDP starts after 7 8-byte ext headers");
    assert_eq!(proto, PROTO_UDP);

    let v4 = translate_v6_to_v4(&pkt, snat_v4, dst_v4, false)
        .expect("UDP behind 7 ext headers must translate, not drop (#4435)");
    assert_eq!(v4[9], PROTO_UDP, "protocol must be the terminal L4");
    assert_eq!(
        v4.len(),
        20 + udp.len(),
        "all 7 ext headers stripped from output"
    );
    assert_eq!(u16::from_be_bytes([v4[20], v4[21]]), 5353);
    assert_eq!(u16::from_be_bytes([v4[22], v4[23]]), 53);
    assert_eq!(checksum16(&v4[..20]), 0, "IPv4 header checksum valid");
}

#[test]
fn nat64_v6_to_v4_oversized_ext_chain_fails_closed() {
    // #4435: a chain LONGER than MAX_IPV6_EXT_HEADERS must still fail closed
    // (drop), matching the canonical parser's cap. After the bound the walk is
    // still on an ext header, so it fails closed at the post-loop (`None`) —
    // the fix widens the accepted chain to 8, it does not remove the cap.
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let udp = nat64_probe_udp();

    let pkt = build_v6_with_n_ext_then_l4(
        src_v6,
        dst_v6,
        MAX_IPV6_EXT_HEADERS + 1,
        PROTO_UDP,
        64,
        &udp,
    );

    // The walk fails closed at the bound — it never returns an L4 tuple.
    assert!(
        ipv6_l4_offset_and_protocol(&pkt).is_none(),
        "oversized chain must fail closed at the walk (None), never resolve an L4"
    );
    assert!(
        translate_v6_to_v4(&pkt, snat_v4, dst_v4, false).is_none(),
        "oversized ext-header chain must fail closed (drop), matching the canonical cap"
    );
}

#[test]
fn nat64_v6_to_v4_exactly_max_ext_headers_parity_both_drop() {
    // #4435 cap parity (locks the residual the const-share alone left): a chain
    // of EXACTLY MAX_IPV6_EXT_HEADERS ext headers must fail closed on BOTH the
    // NAT64 private walker AND the canonical forwarding walker. Before the
    // post-loop `None` change, nat64 RESOLVED this (post-loop `Some`) while the
    // canonical walker (inspect.rs, #2292) DROPPED it — a one-header skew at the
    // bound, merely moved from the old 6-bound to the 8-bound. The 9-header
    // `oversized` test does not exercise this exact boundary.
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let udp = nat64_probe_udp();

    let pkt =
        build_v6_with_n_ext_then_l4(src_v6, dst_v6, MAX_IPV6_EXT_HEADERS, PROTO_UDP, 64, &udp);

    // NAT64 private walker: fail closed at the bound (post-loop `None`).
    assert!(
        ipv6_l4_offset_and_protocol(&pkt).is_none(),
        "nat64 walker must drop an exactly-MAX_IPV6_EXT_HEADERS chain"
    );
    // Canonical forwarding walker: SAME verdict — the parity this test locks.
    assert!(
        crate::afxdp::packet_rel_l4_offset_and_protocol_for_test(&pkt, libc::AF_INET6 as u8)
            .is_none(),
        "canonical walker must ALSO drop it — true cap parity, no m=8 skew"
    );
    // End to end: the translator drops the datagram.
    assert!(
        translate_v6_to_v4(&pkt, snat_v4, dst_v4, false).is_none(),
        "exactly-MAX_IPV6_EXT_HEADERS chain must be NAT64-dropped"
    );
}

#[test]
fn nat64_v6_to_v4_two_ext_headers_unaffected() {
    // #4435 sanity: a normal short chain (2 ext headers) resolves identically
    // under the 6- and 8-bound — the fix must not perturb the common case.
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let udp = nat64_probe_udp();

    let pkt = build_v6_with_n_ext_then_l4(src_v6, dst_v6, 2, PROTO_UDP, 64, &udp);
    let (off, proto) = ipv6_l4_offset_and_protocol(&pkt).expect("walk finds L4");
    assert_eq!(off, 40 + 2 * 8);
    assert_eq!(proto, PROTO_UDP);
    let v4 = translate_v6_to_v4(&pkt, snat_v4, dst_v4, false).expect("2-ext-header UDP translates");
    assert_eq!(v4[9], PROTO_UDP);
    assert_eq!(v4.len(), 20 + udp.len());
}

#[test]
fn nat64_v6_to_v4_embedded_icmp_seven_ext_headers_translates() {
    // #4435 FAIL-ON-REVERT (embedded-ICMP path): an ICMPv6 Time-Exceeded whose
    // quoted original packet carries 7 ext headers before TCP. The embedded
    // translator reuses `ipv6_l4_offset_and_protocol`; on the stale 6-bound it
    // surrenders at the 7th header and drops the whole error (traceroute/PMTUD
    // blackhole). With the shared bound the quoted packet is translated.
    let client_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);

    // Quoted original = v6 packet with 7 ext headers then 8 bytes of TCP.
    let inner_l4 = [0x30u8, 0x39, 0x00, 0x50, 0x09, 0x08, 0x07, 0x06];
    let embedded = build_v6_with_n_ext_then_l4(client_v6, dst_v6, 7, PROTO_TCP, 1, &inner_l4);
    let icmp = build_icmpv6_error(3, 0, [0, 0, 0, 0], &embedded);
    let hop_v6: Ipv6Addr = "2001:db8:ffff::1".parse().unwrap();
    let mut v6_pkt = build_v6_with_l4(hop_v6, client_v6, PROTO_ICMPV6_C, 64, &icmp);
    v6_pkt[42..44].copy_from_slice(&[0, 0]);
    let s = checksum16_ipv6_pseudo(hop_v6, client_v6, PROTO_ICMPV6_C, &v6_pkt[40..]);
    v6_pkt[42..44].copy_from_slice(&s.to_be_bytes());

    let v4 = translate_v6_to_v4(&v6_pkt, snat_v4, dst_v4, false)
        .expect("ICMPv6 error quoting 7-ext-header TCP must translate, not drop (#4435)");
    assert_eq!(v4[20], 11, "outer ICMPv4 Time Exceeded type");
    assert_eq!(checksum16(&v4[..20]), 0);
    // Embedded translated IPv4 header starts at v4[28] (20 outer IP + 8 ICMP).
    let emb = &v4[28..];
    assert_eq!(emb[9], PROTO_TCP, "embedded protocol = TCP, ext headers stripped");
    assert_eq!(&emb[12..16], &dst_v4.octets(), "embedded src mapped to dst_v4");
    assert_eq!(&emb[16..20], &snat_v4.octets(), "embedded dst mapped to snat_v4");
    assert_eq!(checksum16(&emb[..20]), 0, "embedded IPv4 header checksum valid");
}

#[test]
fn translate_v6_to_v4_first_fragment_still_translates() {
    // A FIRST fragment (offset 0) carries the real L4 header and must still
    // translate — the non-first-fragment guard must not over-reject.
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);

    let mut udp = vec![0u8; 8];
    udp[0..2].copy_from_slice(&1111u16.to_be_bytes());
    udp[2..4].copy_from_slice(&2222u16.to_be_bytes());
    udp[4..6].copy_from_slice(&8u16.to_be_bytes());
    let checksum = checksum16_ipv6_pseudo(src_v6, dst_v6, PROTO_UDP, &udp);
    udp[6..8].copy_from_slice(&if checksum == 0 {
        0xFFFFu16.to_be_bytes()
    } else {
        checksum.to_be_bytes()
    });

    // Fragment header with offset 0 (first fragment), MF can be set.
    let mut frag = vec![0u8; 8 + udp.len()];
    frag[0] = PROTO_UDP;
    frag[2..4].copy_from_slice(&0x0001u16.to_be_bytes()); // offset 0, MF=1
    frag[8..].copy_from_slice(&udp);
    let mut pkt = vec![0u8; 40 + frag.len()];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(frag.len() as u16).to_be_bytes());
    pkt[6] = 44;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src_v6.octets());
    pkt[24..40].copy_from_slice(&dst_v6.octets());
    pkt[40..].copy_from_slice(&frag);

    assert!(!ipv6_is_non_first_fragment(&pkt), "first fragment is not non-first");
    let v4 = translate_v6_to_v4(&pkt, snat_v4, dst_v4, false)
        .expect("first fragment must translate");
    assert_eq!(v4[9], PROTO_UDP);
    assert_eq!(u16::from_be_bytes([v4[20], v4[21]]), 1111);
    // #2488 FAIL-ON-REVERT: a real first fragment (IPv6 Fragment Header offset
    // 0, M=1) must translate to IPv4 with MF=1 and offset 0 — derived from THE
    // PACKET (RFC 7915 §5), NOT the no-v6-frag-header config. Master emits the
    // atomic 0x4000 (DF=1, MF=0) here, which delivers a truncated first
    // fragment as if it were a complete datagram.
    assert_eq!(
        ipv4_frag_word(&v4),
        0x2000,
        "first fragment must set MF=1, DF=0, offset=0 (RFC 7915 §5), not atomic"
    );
    // Identification = low 16 bits of the IPv6 Fragment Header id (0 here).
    assert_eq!(ipv4_identification(&v4), 0, "ID = low16 of the v6 Fragment id");
    assert_eq!(checksum16(&v4[..20]), 0, "IPv4 header checksum must verify");
}

/// #10860: RFC 7915 §5.1.1's drop posture prevents corrupting the byte geometry
/// when a Fragment Header's Next Header names an extension header. The first
/// fragment would strip those bytes while later fragment offsets still include
/// them; a tail can also be mistaken for the extension header by the L4 walker.
#[test]
fn nat64_10860_drops_post_fragment_extension_headers_only() {
    let (src_v6, dst_v6, snat_v4, dst_v4) = nat64_test_addrs();
    // The first fragment has the required header-complete shape: 8-byte
    // Destination Options + full 24-byte TCP segment. Its fragmentable length
    // is 32 bytes, so the next fragment's offset is 4 units.
    let tcp = make_ipv6_tcp_packet(src_v6, dst_v6, 12345, 80, b"data");
    let tcp_segment = &tcp[40..];
    let ident = 0x1234_5678u32;

    let mut first = vec![0u8; 40 + 8 + 8 + tcp_segment.len()];
    first[0] = 0x60;
    first[4..6].copy_from_slice(&((8 + 8 + tcp_segment.len()) as u16).to_be_bytes());
    first[6] = 44;
    first[7] = 64;
    first[8..24].copy_from_slice(&src_v6.octets());
    first[24..40].copy_from_slice(&dst_v6.octets());
    first[40] = 60; // Fragment Header Next Header = Destination Options.
    first[42..44].copy_from_slice(&1u16.to_be_bytes()); // offset 0, M=1.
    first[44..48].copy_from_slice(&ident.to_be_bytes());
    first[48] = PROTO_TCP; // Destination Options Next Header = TCP.
    first[56..].copy_from_slice(tcp_segment);

    assert!(nat64_v6_translation_ineligible(&first));
    assert!(
        translate_v6_to_v4(&first, snat_v4, dst_v4, false).is_none(),
        "first fragment with Destination Options after Fragment must drop"
    );

    // The tail's bytes are ordinary fragment payload, not a Destination
    // Options header. They deliberately resemble one so the former walker
    // accepted the tail with an empty translated payload.
    let mut tail = vec![0u8; 40 + 8 + 8];
    tail[0] = 0x60;
    tail[4..6].copy_from_slice(&16u16.to_be_bytes());
    tail[6] = 44;
    tail[7] = 64;
    tail[8..24].copy_from_slice(&src_v6.octets());
    tail[24..40].copy_from_slice(&dst_v6.octets());
    tail[40] = 60; // Same Fragment Header Next Header as the first fragment.
    tail[42..44].copy_from_slice(&(4u16 << 3).to_be_bytes()); // offset 32 bytes.
    tail[44..48].copy_from_slice(&ident.to_be_bytes());
    tail[48..56].copy_from_slice(&[PROTO_TCP, 0, 0, 0, 0, 0, 0, 0]);

    assert!(nat64_v6_translation_ineligible(&tail));
    let mut translated_tail = vec![0u8; tail.len()];
    assert!(
        write_v6_to_v4_nonfirst_into(&mut translated_tail, &tail, snat_v4, dst_v4).is_none(),
        "non-first fragment with Destination Options after Fragment must drop"
    );

    // Destination Options before Fragment is in the unfragmentable part and
    // does not shift the fragmentable payload's geometry; keep that traffic
    // eligible.
    let mut before = vec![0u8; 40 + 8 + 8 + tcp_segment.len()];
    before[0] = 0x60;
    before[4..6].copy_from_slice(&((8 + 8 + tcp_segment.len()) as u16).to_be_bytes());
    before[6] = 60;
    before[7] = 64;
    before[8..24].copy_from_slice(&src_v6.octets());
    before[24..40].copy_from_slice(&dst_v6.octets());
    before[40] = 44; // Pre-Fragment Destination Options Next Header = Fragment.
    before[48] = PROTO_TCP;
    before[50..52].copy_from_slice(&1u16.to_be_bytes()); // offset 0, M=1.
    before[52..56].copy_from_slice(&ident.to_be_bytes());
    before[56..].copy_from_slice(tcp_segment);
    assert!(!nat64_v6_translation_ineligible(&before));
    let translated = translate_v6_to_v4(&before, snat_v4, dst_v4, false)
        .expect("pre-Fragment DestOpts remain eligible");
    assert_eq!(translated[9], PROTO_TCP);
    assert_eq!(ipv4_frag_word(&translated), 0x2000);
}

// ---------------------------------------------------------------------------
// #2488: RFC 7915 fragment translation. The IPv4 fragmentation fields (and, in
// the v4->v6 direction, the presence of an IPv6 Fragment Header) must be
// derived from THE PACKET, not the no-v6-frag-header config. Non-first
// fragments are dropped both directions (the round-robin SNAT pool and
// port-keyed sessions cannot consistently map a port-less fragment to its
// datagram) — only first/atomic fragments translate.
// ---------------------------------------------------------------------------

/// Build a v6 packet carrying a Fragment Header (next-header 44) wrapping a
/// complete UDP datagram (valid v6 UDP checksum), with the given fragment
/// offset (8-byte units), M flag and 32-bit Identification.
fn make_ipv6_frag_udp(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    sport: u16,
    dport: u16,
    data: &[u8],
    offset_units: u16,
    more: bool,
    frag_id: u32,
) -> Vec<u8> {
    let udp_len = 8 + data.len();
    let mut udp = vec![0u8; udp_len];
    udp[0..2].copy_from_slice(&sport.to_be_bytes());
    udp[2..4].copy_from_slice(&dport.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(data);
    let csum = checksum16_ipv6_pseudo(src, dst, PROTO_UDP, &udp);
    let csum = if csum == 0 { 0xFFFF } else { csum };
    udp[6..8].copy_from_slice(&csum.to_be_bytes());

    let mut frag = vec![0u8; 8 + udp_len];
    frag[0] = PROTO_UDP;
    let word = (offset_units << 3) | u16::from(more);
    frag[2..4].copy_from_slice(&word.to_be_bytes());
    frag[4..8].copy_from_slice(&frag_id.to_be_bytes());
    frag[8..].copy_from_slice(&udp);

    let mut pkt = vec![0u8; 40 + frag.len()];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(frag.len() as u16).to_be_bytes());
    pkt[6] = 44;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    pkt[40..].copy_from_slice(&frag);
    pkt
}

/// Build a v4 UDP packet with explicit fragmentation fields (MF flag, 13-bit
/// offset in 8-byte units, 16-bit Identification), valid checksums.
fn make_ipv4_frag_udp(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    data: &[u8],
    offset_units: u16,
    more: bool,
    ident: u16,
) -> Vec<u8> {
    let udp_len = 8 + data.len();
    let total = 20 + udp_len;
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&ident.to_be_bytes());
    let word = (offset_units & 0x1FFF) | if more { 0x2000 } else { 0 };
    pkt[6..8].copy_from_slice(&word.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = PROTO_UDP;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[28..28 + data.len()].copy_from_slice(data);
    let csum = checksum16_ipv4_pseudo(src, dst, PROTO_UDP, &pkt[20..]);
    let csum = if csum == 0 { 0xFFFF } else { csum };
    pkt[26..28].copy_from_slice(&csum.to_be_bytes());
    let ip = checksum16(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip.to_be_bytes());
    pkt
}

// ---------------------------------------------------------------------------
// #2562: fail-closed ICMP/ICMPv6 fragment drop. A REAL fragment (Fragment
// Header present with MF=1 OR offset>0) carrying ICMP/ICMPv6 cannot be
// translated — the ICMP checksum covers the WHOLE datagram, so translating a
// single fragment's bytes emits a first fragment with a WRONG checksum the
// receiver discards. An ATOMIC fragment (MF=0, offset 0) carries the complete
// message and still translates; a non-fragmented ICMP is unchanged. The
// stateful frag-association cache (#3291 stage 4) is the deferred principled
// fix.
// ---------------------------------------------------------------------------

/// Build a v6 packet carrying a Fragment Header (next-header 44) wrapping an
/// ICMPv6 Echo Request, with the given fragment offset (8-byte units), M flag
/// and 32-bit Identification.
fn make_ipv6_frag_icmpv6(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    offset_units: u16,
    more: bool,
    frag_id: u32,
) -> Vec<u8> {
    let mut icmp = vec![0u8; 8];
    icmp[0] = ICMPV6_ECHO_REQUEST;
    icmp[1] = 0; // code
    icmp[4..6].copy_from_slice(&0x1234u16.to_be_bytes()); // id
    icmp[6..8].copy_from_slice(&0x0001u16.to_be_bytes()); // seq
    let csum = checksum16_ipv6_pseudo(src, dst, PROTO_ICMPV6, &icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());

    let mut frag = vec![0u8; 8 + icmp.len()];
    frag[0] = PROTO_ICMPV6;
    let word = (offset_units << 3) | u16::from(more);
    frag[2..4].copy_from_slice(&word.to_be_bytes());
    frag[4..8].copy_from_slice(&frag_id.to_be_bytes());
    frag[8..].copy_from_slice(&icmp);

    let mut pkt = vec![0u8; 40 + frag.len()];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(frag.len() as u16).to_be_bytes());
    pkt[6] = 44;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    pkt[40..].copy_from_slice(&frag);
    pkt
}

/// Build a v4 ICMP Echo Reply with explicit fragmentation fields.
fn make_ipv4_frag_icmp(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    offset_units: u16,
    more: bool,
    ident: u16,
) -> Vec<u8> {
    let icmp_len = 8usize;
    let total = 20 + icmp_len;
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&ident.to_be_bytes());
    let word = (offset_units & 0x1FFF) | if more { 0x2000 } else { 0 };
    pkt[6..8].copy_from_slice(&word.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = PROTO_ICMP;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt[20] = ICMP_ECHO_REPLY;
    pkt[21] = 0;
    pkt[24..26].copy_from_slice(&0x1234u16.to_be_bytes());
    pkt[26..28].copy_from_slice(&0x0001u16.to_be_bytes());
    let icmp_sum = checksum16(&pkt[20..]);
    pkt[22..24].copy_from_slice(&icmp_sum.to_be_bytes());
    let ip = checksum16(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip.to_be_bytes());
    pkt
}

/// Prepend a bare (non-VLAN) Ethernet header so an L3 packet becomes an L2
/// frame for the frame-level predicate. `frame_l3_offset` only special-cases
/// VLAN TPIDs, so any other ethertype yields l3=14.
fn l2_frame(l3: &[u8], ethertype: u16) -> Vec<u8> {
    let mut f = vec![0u8; 14 + l3.len()];
    f[12..14].copy_from_slice(&ethertype.to_be_bytes());
    f[14..].copy_from_slice(l3);
    f
}

#[test]
fn nat64_v6_to_v4_real_fragment_icmpv6_dropped() {
    // FAIL-ON-REVERT: a REAL v6 fragment (Fragment Header, MF=1, offset 0)
    // carrying ICMPv6 must be DROPPED. On revert (no guard) the first fragment
    // translates to Some(_) with an ICMPv4 checksum computed over only this
    // fragment's bytes — a wrong checksum the receiver discards.
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c000:0201".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(192, 0, 2, 1);

    // First fragment (MF=1, offset 0).
    let first = make_ipv6_frag_icmpv6(src_v6, dst_v6, 0, true, 0xDEAD_BEEF);
    assert!(
        translate_v6_to_v4(&first, snat_v4, dst_v4, false).is_none(),
        "a real first ICMPv6 fragment must be dropped, not forwarded with a wrong checksum"
    );
    // Non-first fragment (offset > 0) — dropped by the pre-existing non-first
    // guard, and also flagged by the fragment predicate.
    let nonfirst = make_ipv6_frag_icmpv6(src_v6, dst_v6, 2, false, 0xDEAD_BEEF);
    assert!(
        translate_v6_to_v4(&nonfirst, snat_v4, dst_v4, false).is_none(),
        "a non-first ICMPv6 fragment must be dropped"
    );
}

#[test]
fn nat64_v6_to_v4_atomic_fragment_icmpv6_translates() {
    // NO-OVER-DROP: an ATOMIC fragment (Fragment Header, MF=0, offset 0)
    // carries the complete ICMPv6 message and MUST still translate.
    let src_v6: Ipv6Addr = "2001:db8::2".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c000:0202".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 2);
    let dst_v4 = Ipv4Addr::new(192, 0, 2, 2);

    let atomic = make_ipv6_frag_icmpv6(src_v6, dst_v6, 0, false, 0x0000_1234);
    let v4 = translate_v6_to_v4(&atomic, snat_v4, dst_v4, false)
        .expect("atomic ICMPv6 fragment must still translate");
    assert_eq!(v4[9], PROTO_ICMP, "translated to ICMPv4");
    assert_eq!(v4[20], ICMP_ECHO_REQUEST, "type mapped");
    assert_eq!(checksum16(&v4[..20]), 0, "IPv4 header checksum verifies");
    assert_eq!(checksum16(&v4[20..]), 0, "ICMPv4 checksum verifies (complete message)");
}

#[test]
fn nat64_v4_to_v6_real_fragment_icmp_dropped() {
    // FAIL-ON-REVERT (reverse direction): a REAL v4 fragment (MF=1, offset 0)
    // carrying ICMP must be DROPPED. On revert the first fragment translates
    // with an ICMPv6 checksum over only this fragment's bytes.
    let src_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let src_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let dst_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();

    let first = make_ipv4_frag_icmp(src_v4, dst_v4, 0, true, 0x4321);
    assert!(
        translate_v4_to_v6(&first, src_v6, dst_v6).is_none(),
        "a real first ICMP fragment must be dropped, not forwarded with a wrong checksum"
    );
    let nonfirst = make_ipv4_frag_icmp(src_v4, dst_v4, 2, false, 0x4321);
    assert!(
        translate_v4_to_v6(&nonfirst, src_v6, dst_v6).is_none(),
        "a non-first ICMP fragment must be dropped"
    );
}

#[test]
fn nat64_v4_to_v6_atomic_fragment_icmp_translates() {
    // NO-OVER-DROP: an atomic v4 fragment (MF=0, offset 0) carrying a complete
    // ICMP message MUST still translate.
    let src_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let src_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let dst_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();

    let atomic = make_ipv4_frag_icmp(src_v4, dst_v4, 0, false, 0x4321);
    let v6 = translate_v4_to_v6(&atomic, src_v6, dst_v6)
        .expect("atomic ICMP fragment must still translate");
    assert_eq!(v6[6], PROTO_ICMPV6, "translated to ICMPv6");
    assert_eq!(v6[40], ICMPV6_ECHO_REPLY, "type mapped");
    let s6 = Ipv6Addr::from(<[u8; 16]>::try_from(&v6[8..24]).unwrap());
    let d6 = Ipv6Addr::from(<[u8; 16]>::try_from(&v6[24..40]).unwrap());
    assert_eq!(
        checksum16_ipv6_pseudo(s6, d6, PROTO_ICMPV6, &v6[40..]),
        0,
        "ICMPv6 checksum verifies (complete message)"
    );
}

#[test]
fn nat64_non_fragmented_icmp_unchanged_by_frag_guard() {
    // NO-REGRESSION: a non-fragmented ICMP echo still translates both
    // directions (the fragment guard only fires when a Fragment Header / MF /
    // offset says the datagram is a real fragment).
    let src_v6: Ipv6Addr = "2001:db8::9".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 9);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    // v6→v4 (no Fragment Header at all).
    let mut v6 = vec![0u8; 48];
    v6[0] = 0x60;
    v6[4..6].copy_from_slice(&8u16.to_be_bytes());
    v6[6] = PROTO_ICMPV6;
    v6[7] = 64;
    v6[8..24].copy_from_slice(&src_v6.octets());
    v6[24..40].copy_from_slice(&dst_v6.octets());
    v6[40] = ICMPV6_ECHO_REQUEST;
    v6[44..46].copy_from_slice(&0x1234u16.to_be_bytes());
    v6[46..48].copy_from_slice(&0x0001u16.to_be_bytes());
    let s = checksum16_ipv6_pseudo(src_v6, dst_v6, PROTO_ICMPV6, &v6[40..]);
    v6[42..44].copy_from_slice(&s.to_be_bytes());
    assert!(
        translate_v6_to_v4(&v6, snat_v4, dst_v4, false).is_some(),
        "non-fragmented ICMPv6 must translate"
    );
    // v4→v6 (atomic, DF, no MF/offset).
    let v4 = make_ipv4_frag_icmp(dst_v4, snat_v4, 0, false, 0);
    assert!(
        translate_v4_to_v6(&v4, dst_v6, src_v6).is_some(),
        "non-fragmented ICMP must translate"
    );
}

#[test]
fn nat64_fragment_drop_predicates_match_guards() {
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c000:0201".parse().unwrap();
    let src_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 1);

    // v6→v4 predicate.
    let icmp_first = make_ipv6_frag_icmpv6(src_v6, dst_v6, 0, true, 1);
    let icmp_nonfirst = make_ipv6_frag_icmpv6(src_v6, dst_v6, 3, false, 1);
    let icmp_atomic = make_ipv6_frag_icmpv6(src_v6, dst_v6, 0, false, 1);
    let udp_first = make_ipv6_frag_udp(src_v6, dst_v6, 5, 6, b"x", 0, true, 1);
    let udp_nonfirst = make_ipv6_frag_udp(src_v6, dst_v6, 5, 6, b"x", 3, false, 1);
    assert!(v6_to_v4_is_fragment_drop(&icmp_first), "real ICMPv6 first fragment drops");
    assert!(v6_to_v4_is_fragment_drop(&icmp_nonfirst), "ICMPv6 non-first drops");
    assert!(!v6_to_v4_is_fragment_drop(&icmp_atomic), "atomic ICMPv6 keeps");
    assert!(!v6_to_v4_is_fragment_drop(&udp_first), "UDP first fragment translates (keep)");
    assert!(v6_to_v4_is_fragment_drop(&udp_nonfirst), "UDP non-first drops (any protocol)");

    // v4→v6 predicate.
    let v4_icmp_first = make_ipv4_frag_icmp(src_v4, dst_v4, 0, true, 1);
    let v4_icmp_atomic = make_ipv4_frag_icmp(src_v4, dst_v4, 0, false, 1);
    let v4_udp_first = make_ipv4_frag_udp(src_v4, dst_v4, 5, 6, b"x", 0, true, 1);
    let v4_udp_nonfirst = make_ipv4_frag_udp(src_v4, dst_v4, 5, 6, b"x", 3, false, 1);
    assert!(v4_to_v6_is_fragment_drop(&v4_icmp_first), "real ICMP first fragment drops");
    assert!(!v4_to_v6_is_fragment_drop(&v4_icmp_atomic), "atomic ICMP keeps");
    assert!(!v4_to_v6_is_fragment_drop(&v4_udp_first), "UDP first fragment translates (keep)");
    assert!(v4_to_v6_is_fragment_drop(&v4_udp_nonfirst), "UDP non-first drops (any protocol)");

    // Frame-level predicate (with an Ethernet header) — the attribution point.
    assert!(frame_is_nat64_fragment_drop(
        &l2_frame(&icmp_first, 0x86dd),
        libc::AF_INET6
    ));
    assert!(!frame_is_nat64_fragment_drop(
        &l2_frame(&icmp_atomic, 0x86dd),
        libc::AF_INET6
    ));
    assert!(frame_is_nat64_fragment_drop(
        &l2_frame(&v4_icmp_first, 0x0800),
        libc::AF_INET
    ));
    assert!(!frame_is_nat64_fragment_drop(
        &l2_frame(&v4_icmp_atomic, 0x0800),
        libc::AF_INET
    ));
    // Wrong/unknown family → not attributed.
    assert!(!frame_is_nat64_fragment_drop(&l2_frame(&icmp_first, 0x86dd), 0));
}

#[test]
fn nat64_v6_to_v4_fragmented_udp_zero_checksum_drops_13696() {
    let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst: Ipv6Addr = "64:ff9b::c000:0201".parse().unwrap();
    let snat = Ipv4Addr::new(198, 51, 100, 1);
    let dst4 = Ipv4Addr::new(192, 0, 2, 1);
    let mut pkt = make_ipv6_frag_udp(src, dst, 5000, 6000, b"fragment", 0, true, 0xDEAD);
    pkt[54..56].copy_from_slice(&[0, 0]);
    let mut out = [0u8; 256];
    // FAIL-ON-MASTER: master translates this first fragment after applying an
    // address delta to the illegal zero checksum instead of dropping it.
    assert!(translate_v6_to_v4(&pkt, snat, dst4, false).is_none());
    assert!(write_v6_to_v4_into(&mut out, &pkt, snat, dst4, false).is_none());
    assert_eq!(
        out, [0u8; 256],
        "#13696: reject before writing a partial IPv4 packet"
    );
    assert!(v6_to_v4_is_fragment_drop(&pkt));
    assert!(frame_is_nat64_fragment_drop(
        &l2_frame(&pkt, 0x86dd),
        libc::AF_INET6
    ));
    assert!(v6_to_v4_output_len(&pkt).is_none());

    // An atomic fragment contains the complete UDP datagram: recompute a valid
    // checksum instead of applying an incremental delta to the zero baseline.
    let mut atomic = make_ipv6_frag_udp(src, dst, 5000, 6000, b"atomic", 0, false, 0x1234);
    atomic[54..56].copy_from_slice(&[0, 0]);
    let translated = translate_v6_to_v4(&atomic, snat, dst4, false).expect("atomic fragment");
    assert_ne!(&translated[26..28], &[0, 0]);
    assert_eq!(
        checksum16_ipv4_pseudo(snat, dst4, PROTO_UDP, &translated[20..]),
        0
    );
}

#[test]
fn nat64_v6_to_v4_zero_checksum_fragment_guard_preserves_siblings_13696() {
    let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst: Ipv6Addr = "64:ff9b::c000:0201".parse().unwrap();
    let snat = Ipv4Addr::new(198, 51, 100, 1);
    let dst4 = Ipv4Addr::new(192, 0, 2, 1);
    let udp = make_ipv6_frag_udp(src, dst, 5000, 6000, b"fragment", 0, true, 0xDEAD);
    let translated = translate_v6_to_v4(&udp, snat, dst4, false).expect("non-zero UDP checksum");
    assert_eq!(
        checksum16_ipv4_pseudo(snat, dst4, PROTO_UDP, &translated[20..]),
        0
    );
    assert!(!v6_to_v4_is_fragment_drop(&udp));

    // Construct a valid UDP datagram whose computed IPv6 checksum is exactly
    // zero; RFC 768 requires transmitting that result as 0xFFFF.
    let mut udp_zero_sum = [0u8; 10];
    udp_zero_sum[0..2].copy_from_slice(&5000u16.to_be_bytes());
    udp_zero_sum[2..4].copy_from_slice(&6000u16.to_be_bytes());
    udp_zero_sum[4..6].copy_from_slice(&10u16.to_be_bytes());
    let zero_sum_payload = (0..=u16::MAX)
        .find(|word| {
            udp_zero_sum[8..10].copy_from_slice(&word.to_be_bytes());
            checksum16_ipv6_pseudo(src, dst, PROTO_UDP, &udp_zero_sum) == 0
        })
        .expect("one's-complement checksum has a zero-result payload word")
        .to_be_bytes();
    let udp_ffff = make_ipv6_frag_udp(src, dst, 5000, 6000, &zero_sum_payload, 0, true, 0xBEEF);
    assert_eq!(&udp_ffff[54..56], &[0xff, 0xff]);
    let translated = translate_v6_to_v4(&udp_ffff, snat, dst4, false)
        .expect("computed-zero checksum encoded as 0xFFFF still translates");
    assert_eq!(
        checksum16_ipv4_pseudo(snat, dst4, PROTO_UDP, &translated[20..]),
        0
    );

    // TCP 0x0000 is a legal checksum value; it is not UDP's no-checksum marker.
    let mut tcp = vec![0u8; 20];
    tcp[0..2].copy_from_slice(&5000u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&6000u16.to_be_bytes());
    tcp[12] = 0x50;
    let mut frag = vec![0u8; 8 + tcp.len()];
    frag[0] = PROTO_TCP;
    frag[2..4].copy_from_slice(&1u16.to_be_bytes());
    frag[8..].copy_from_slice(&tcp);
    let mut pkt = vec![0u8; 40 + frag.len()];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(frag.len() as u16).to_be_bytes());
    pkt[6] = 44;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    pkt[40..].copy_from_slice(&frag);
    assert!(translate_v6_to_v4(&pkt, snat, dst4, false).is_some());
    assert!(!v6_to_v4_is_fragment_drop(&pkt));
}

#[test]
fn nat64_v6_to_v4_first_fragment_mf_and_id_from_packet() {
    // FAIL-ON-REVERT: a v6 first fragment (Fragment Header offset 0, M=1) must
    // become IPv4 MF=1, offset 0, DF=0, Identification = low16 of the v6
    // Fragment id — derived from THE PACKET (RFC 7915 §5), NOT no-v6-frag-header.
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c000:0201".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(192, 0, 2, 1);

    let pkt = make_ipv6_frag_udp(src_v6, dst_v6, 5000, 6000, b"hello-frag", 0, true, 0xDEAD_BEEF);

    // The config value MUST be ignored for a real fragment: try both.
    for cfg in [false, true] {
        let v4 = translate_v6_to_v4(&pkt, snat_v4, dst_v4, cfg)
            .unwrap_or_else(|| panic!("first fragment must translate (cfg={cfg})"));
        assert_eq!(
            ipv4_frag_word(&v4),
            0x2000,
            "MF=1, DF=0, offset=0 from the packet (cfg={cfg}); master emits atomic 0x4000"
        );
        assert_eq!(
            ipv4_identification(&v4),
            0xBEEF,
            "ID = low 16 bits of the v6 Fragment id (cfg={cfg})"
        );
        assert_eq!(v4[9], PROTO_UDP, "protocol UDP (cfg={cfg})");
        assert_eq!(checksum16(&v4[..20]), 0, "IPv4 header checksum verifies (cfg={cfg})");
        // L4 fully present here -> incremental adjust must equal a from-scratch
        // v4 UDP checksum (verify == 0 over pseudo + L4 incl. checksum field).
        assert_eq!(
            checksum16_ipv4_pseudo(snat_v4, dst_v4, PROTO_UDP, &v4[20..]),
            0,
            "translated v4 UDP fragment checksum verifies (cfg={cfg})"
        );
    }
}

#[test]
fn nat64_v6_to_v4_atomic_fragment_header_df_clear_id_from_packet() {
    // An IPv6 atomic fragment (Fragment Header present, offset 0, M=0) is whole
    // but fragmentable: RFC 7915 §5.1.1 -> IPv4 DF=0, MF=0, offset 0, and the
    // Identification copied from the Fragment Header (low 16 bits), regardless
    // of the no-v6-frag-header config.
    let src_v6: Ipv6Addr = "2001:db8::2".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c000:0202".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 2);
    let dst_v4 = Ipv4Addr::new(192, 0, 2, 2);

    let pkt = make_ipv6_frag_udp(src_v6, dst_v6, 7000, 8000, b"atomic", 0, false, 0x0000_1234);
    let v4 = translate_v6_to_v4(&pkt, snat_v4, dst_v4, false).expect("translate");
    assert_eq!(ipv4_frag_word(&v4), 0x0000, "atomic fragment -> DF=0, MF=0, offset=0");
    assert_eq!(ipv4_identification(&v4), 0x1234, "ID from the Fragment Header");
    assert_eq!(checksum16(&v4[..20]), 0);
}

#[test]
fn translate_v6_to_v4_size_keys_df_at_1260_octets() {
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 50);

    // 40-byte IPv6 header + 1240-byte payload becomes a 1260-byte IPv4 packet.
    let at_limit = make_ipv6_tcp_packet(src_v6, dst_v6, 12345, 80, &vec![0x5a; 1220]);
    let v4_at_limit =
        translate_v6_to_v4(&at_limit, snat_v4, dst_v4, false).expect("translate at limit");
    assert_eq!(v4_at_limit.len(), 1260);
    assert_eq!(
        ipv4_frag_word(&v4_at_limit),
        0,
        "translated IPv4 size 1260 must be fragmentable (DF clear)"
    );
    assert_ne!(
        ipv4_identification(&v4_at_limit),
        0,
        "fragmentable packet must have a generated non-zero identification"
    );
    assert_eq!(checksum16(&v4_at_limit[..20]), 0);

    // One more byte crosses the RFC threshold and becomes atomic (DF set).
    let over_limit = make_ipv6_tcp_packet(src_v6, dst_v6, 12345, 80, &vec![0x5a; 1221]);
    let v4_over_limit =
        translate_v6_to_v4(&over_limit, snat_v4, dst_v4, false).expect("translate over limit");
    assert_eq!(v4_over_limit.len(), 1261);
    assert_eq!(ipv4_frag_word(&v4_over_limit), 0x4000);
    assert_eq!(ipv4_identification(&v4_over_limit), 0);
    assert_eq!(checksum16(&v4_over_limit[..20]), 0);
    let option_override =
        translate_v6_to_v4(&over_limit, snat_v4, dst_v4, true).expect("translate with override");
    assert_eq!(ipv4_frag_word(&option_override), 0);
    assert_ne!(ipv4_identification(&option_override), 0);
}

#[test]
fn nat64_v6_to_v4_output_len_rejects_nonfirst_icmpv6_fragment_13698() {
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let packet = make_ipv6_frag_icmpv6(src_v6, dst_v6, 3, true, 0x1234_5678);
    // #4617: fragmented ICMPv6 is untranslatable (its checksum covers the
    // whole datagram), so the non-first builder drops it; the length-only
    // MTU preflight must agree instead of returning Some(28).
    let mut out = vec![0u8; packet.len()];
    assert_eq!(
        write_v6_to_v4_nonfirst_into(
            &mut out,
            &packet,
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(198, 51, 100, 50),
        ),
        None,
        "guarded twin must drop a non-first ICMPv6 fragment"
    );
    assert_eq!(v6_to_v4_output_len(&packet), None);
}

#[test]
fn nat64_v6_to_v4_output_len_rejects_truncated_nonfirst_fragment_13698() {
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();

    // Non-first UDP fragment whose declared payload_len (2000) overruns the
    // captured bytes: the builder's payload slice fails, so preflight must
    // not invent Some(2012) and trigger a spurious Packet Too Big.
    let mut udp = make_ipv6_frag_udp(src_v6, dst_v6, 5000, 6000, b"12345678", 3, true, 0x42);
    udp[4..6].copy_from_slice(&2000u16.to_be_bytes());
    assert_eq!(v6_to_v4_output_len(&udp), None);

    // Same truncation on a non-first ICMPv6 fragment (payload_len 9000).
    let mut icmp = make_ipv6_frag_icmpv6(src_v6, dst_v6, 3, true, 0x1234_5678);
    icmp[4..6].copy_from_slice(&9000u16.to_be_bytes());
    assert_eq!(v6_to_v4_output_len(&icmp), None);

    // Positive control: an intact non-first TCP/UDP fragment still reports
    // its translated length (20-byte IPv4 header plus opaque payload).
    let intact = make_ipv6_frag_udp(src_v6, dst_v6, 5000, 6000, b"12345678", 3, true, 0x42);
    assert_eq!(v6_to_v4_output_len(&intact), Some(36));
}
#[test]
fn nat64_v6_to_v4_output_len_rejects_nonfirst_unsupported_protocol() {
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let mut packet = make_ipv6_frag_icmpv6(src_v6, dst_v6, 3, true, 0x1234_5678);
    packet[40] = 50; // ESP is not a supported NAT64 fragment protocol.
    assert_eq!(v6_to_v4_output_len(&packet), None);
}

#[test]
fn nat64_v6_to_v4_output_len_matches_large_icmp_error_quote() {
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let hop_v6: Ipv6Addr = "2001:db8:ffff::1".parse().unwrap();
    let embedded_l4 = vec![0x5a; 2000];
    let embedded = build_v6_with_l4(src_v6, dst_v6, PROTO_TCP, 64, &embedded_l4);
    let icmp = build_icmpv6_error(1, 0, [0; 4], &embedded);
    let mut outer = build_v6_with_l4(hop_v6, src_v6, PROTO_ICMPV6_C, 64, &icmp);
    let checksum = checksum16_ipv6_pseudo(hop_v6, src_v6, PROTO_ICMPV6_C, &outer[40..]);
    outer[42..44].copy_from_slice(&checksum.to_be_bytes());

    let translated = translate_v6_to_v4(
        &outer,
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(198, 51, 100, 50),
        false,
    )
    .expect("translate ICMPv6 error");
    assert_eq!(v6_to_v4_output_len(&outer), Some(translated.len()));
}

#[test]
fn nat64_v4_to_v6_first_fragment_inserts_fragment_header() {
    // FAIL-ON-REVERT: a v4 first fragment (MF=1, offset 0) must become an IPv6
    // packet WITH a Fragment Header (next-header 44): offset copied, M mapped,
    // Identification = v4 id zero-extended, payload-length += 8. Master emits a
    // plain 40-byte IPv6 header with NO Fragment Header.
    let src_v6: Ipv6Addr = "64:ff9b::c000:0204".parse().unwrap();
    let dst_v6: Ipv6Addr = "2001:db8::4".parse().unwrap();
    let v4_src = Ipv4Addr::new(192, 0, 2, 4);
    let v4_dst = Ipv4Addr::new(198, 51, 100, 4);

    let data = b"v4-frag-payload";
    let pkt = make_ipv4_frag_udp(v4_src, v4_dst, 4444, 5555, data, 0, true, 0x4321);
    let v6 = translate_v4_to_v6(&pkt, src_v6, dst_v6).expect("translate");

    assert_eq!(v6[6], 44, "base IPv6 next-header must point at the Fragment Header");
    assert_eq!(v6[40], PROTO_UDP, "Fragment Header next-header = UDP");
    let frag_word = u16::from_be_bytes([v6[42], v6[43]]);
    assert_eq!(frag_word & 0x0001, 0x0001, "M flag mapped from IPv4 MF");
    assert_eq!(frag_word >> 3, 0, "fragment offset 0 copied");
    assert_eq!(
        u32::from_be_bytes([v6[44], v6[45], v6[46], v6[47]]),
        0x0000_4321,
        "Identification = v4 id zero-extended to 32 bits"
    );
    let udp_len = 8 + data.len();
    assert_eq!(
        u16::from_be_bytes([v6[4], v6[5]]) as usize,
        8 + udp_len,
        "payload-length includes the 8-byte Fragment Header"
    );
    assert_eq!(u16::from_be_bytes([v6[48], v6[49]]), 4444, "UDP src port at L4 offset 48");
    // L4 fully present -> incremental adjust equals a from-scratch v6 recompute.
    assert_eq!(
        checksum16_ipv6_pseudo(src_v6, dst_v6, PROTO_UDP, &v6[48..]),
        0,
        "translated v6 UDP fragment checksum verifies"
    );
}

#[test]
fn nat64_v4_to_v6_unfragmented_has_no_fragment_header() {
    // NO-REGRESSION: an unfragmented v4 packet (MF=0, offset 0) stays a plain
    // IPv6 packet with NO Fragment Header — byte-identical to pre-#2488.
    let src_v6: Ipv6Addr = "64:ff9b::c000:0205".parse().unwrap();
    let dst_v6: Ipv6Addr = "2001:db8::5".parse().unwrap();
    let v4_src = Ipv4Addr::new(192, 0, 2, 5);
    let v4_dst = Ipv4Addr::new(198, 51, 100, 5);

    let pkt = make_ipv4_frag_udp(v4_src, v4_dst, 4000, 5000, b"plain-reply", 0, false, 0x9999);
    let v6 = translate_v4_to_v6(&pkt, src_v6, dst_v6).expect("translate");
    assert_eq!(v6[6], PROTO_UDP, "base next-header = UDP, no Fragment Header");
    assert_eq!(u16::from_be_bytes([v6[48 - 8], v6[48 - 7]]), 4000, "UDP at L4 offset 40");
    assert_eq!(checksum16_ipv6_pseudo(src_v6, dst_v6, PROTO_UDP, &v6[40..]), 0);
}

#[test]
fn nat64_v4_to_v6_non_first_fragment_dropped() {
    // A non-first v4 fragment (offset > 0) carries no L4 header and is dropped,
    // symmetric with the v6->v4 non-first-fragment drop.
    let src_v6: Ipv6Addr = "64:ff9b::c000:0206".parse().unwrap();
    let dst_v6: Ipv6Addr = "2001:db8::6".parse().unwrap();
    let v4_src = Ipv4Addr::new(192, 0, 2, 6);
    let v4_dst = Ipv4Addr::new(198, 51, 100, 6);
    let pkt = make_ipv4_frag_udp(v4_src, v4_dst, 1, 2, &[0u8; 16], 0x0002, true, 0x1111);
    assert!(
        translate_v4_to_v6(&pkt, src_v6, dst_v6).is_none(),
        "non-first v4 fragment must be dropped"
    );
}

#[test]
fn nat64_v4_to_v6_udp_fragment_zero_checksum_dropped() {
    // RFC 7915 §4.5: a v4 UDP fragment with checksum 0 cannot be translated
    // (the mandatory v6 UDP checksum cannot be computed from one fragment).
    let src_v6: Ipv6Addr = "64:ff9b::c000:0207".parse().unwrap();
    let dst_v6: Ipv6Addr = "2001:db8::7".parse().unwrap();
    let v4_src = Ipv4Addr::new(192, 0, 2, 7);
    let v4_dst = Ipv4Addr::new(198, 51, 100, 7);
    let mut pkt = make_ipv4_frag_udp(v4_src, v4_dst, 3, 4, b"data", 0, true, 0x2222);
    pkt[26..28].copy_from_slice(&[0, 0]); // zero the UDP checksum
    let ip = checksum16(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip.to_be_bytes());
    assert!(
        translate_v4_to_v6(&pkt, src_v6, dst_v6).is_none(),
        "v4 UDP fragment with zero checksum must be dropped"
    );
}

#[test]
fn nat64_v6_to_v4_non_first_fragment_still_dropped() {
    // NO-REGRESSION of the #2290 drop: a v6 non-first fragment is still dropped
    // (offset > 0, no L4 header).
    let src_v6: Ipv6Addr = "2001:db8::8".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c000:0208".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 8);
    let dst_v4 = Ipv4Addr::new(192, 0, 2, 8);
    let pkt = make_ipv6_frag_udp(src_v6, dst_v6, 9, 10, &[0u8; 16], 0x0040, false, 0x3333);
    assert!(
        translate_v6_to_v4(&pkt, snat_v4, dst_v4, false).is_none(),
        "v6 non-first fragment must be dropped"
    );
}

#[test]
fn nat64_v6_to_v4_time_exceeded_quoting_ext_headered_tcp_translates() {
    // FAIL-ON-REVERT (#2290 embedded path): an ICMPv6 Time-Exceeded whose
    // quoted original packet carries a Dest-Opts header before TCP. Pre-fix
    // the embedded translator read quote[6]=60 as the protocol and dropped
    // the whole error -> PMTUD/traceroute blackhole. Now it walks the quoted
    // ext-header chain and translates the embedded packet.
    let client_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);

    // Quoted original = v6 packet with Dest-Opts then 8 bytes of TCP.
    let inner_l4 = [0x30u8, 0x39, 0x00, 0x50, 0x09, 0x08, 0x07, 0x06];
    let embedded =
        build_v6_with_ext_then_l4(client_v6, dst_v6, 60, &[0u8; 6], PROTO_TCP, 1, &inner_l4);
    let icmp = build_icmpv6_error(3, 0, [0, 0, 0, 0], &embedded);
    let hop_v6: Ipv6Addr = "2001:db8:ffff::1".parse().unwrap();
    let mut v6_pkt = build_v6_with_l4(hop_v6, client_v6, PROTO_ICMPV6_C, 64, &icmp);
    v6_pkt[42..44].copy_from_slice(&[0, 0]);
    let s = checksum16_ipv6_pseudo(hop_v6, client_v6, PROTO_ICMPV6_C, &v6_pkt[40..]);
    v6_pkt[42..44].copy_from_slice(&s.to_be_bytes());

    let v4 = translate_v6_to_v4(&v6_pkt, snat_v4, dst_v4, false)
        .expect("ICMPv6 error quoting ext-headered TCP must translate, not drop");
    assert_eq!(v4[20], 11, "outer ICMPv4 Time Exceeded type");
    assert_eq!(checksum16(&v4[..20]), 0);
    // Embedded translated IPv4 header starts at v4[28] (20 outer IP + 8 ICMP).
    let emb = &v4[28..];
    assert_eq!(emb[9], PROTO_TCP, "embedded protocol = TCP, ext header stripped");
    assert_eq!(&emb[12..16], &dst_v4.octets(), "embedded src mapped to dst_v4");
    assert_eq!(&emb[16..20], &snat_v4.octets(), "embedded dst mapped to snat_v4");
    assert_eq!(checksum16(&emb[..20]), 0, "embedded IPv4 header checksum valid");
}

#[test]
fn nat64_v6_to_v4_ext_header_path_unaffects_plain_tcp() {
    // Regression: a PLAIN TCP packet (no ext header) must still translate
    // byte-identically after the walk was added — the walk returns offset 40
    // for a packet whose first next-header is already the L4.
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let pkt = make_ipv6_tcp_packet(src_v6, dst_v6, 12345, 80, b"hello");
    let (off, proto) = ipv6_l4_offset_and_protocol(&pkt).expect("plain walk");
    assert_eq!(off, 40, "no ext header -> L4 at byte 40");
    assert_eq!(proto, PROTO_TCP);
    let v4 = translate_v6_to_v4(
        &pkt,
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(198, 51, 100, 50),
        false,
    )
    .expect("plain TCP translate");
    assert_eq!(v4.len(), 45, "plain TCP length unchanged (20 + 25)");
    assert_eq!(v4[9], PROTO_TCP);
}

// ===========================================================================
// #2291: fail-closed tri-state NAT64 lookup. A matched prefix with no usable
// source pool must drop, not fall through to IPv6 routing on the synthetic
// destination.
// ===========================================================================

#[test]
fn classify_no_prefix_match_continues_ipv6_routing() {
    let state = Nat64State::from_snapshots(&[well_known_prefix()]);
    let dst: Ipv6Addr = "2001:db8::1".parse().unwrap(); // not the NAT64 prefix
    assert_eq!(state.classify_ipv6_dest(dst), Nat64Match::NoPrefixMatch);
}

#[test]
fn classify_match_ready_when_pool_has_source() {
    let state = Nat64State::from_snapshots(&[well_known_prefix()]);
    let dst: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap(); // ::198.51.100.50
    match state.classify_ipv6_dest(dst) {
        // #4381: MatchReady no longer pre-allocates a source; it just confirms
        // the prefix matched and a pool exists. The `(snat_v4, port)` is
        // allocated per-flow at the Permit branch via `allocate_source`.
        Nat64Match::MatchReady {
            prefix_idx,
            dst_v4,
            dst_v6,
        } => {
            assert_eq!(prefix_idx, 0);
            assert_eq!(dst_v4, Ipv4Addr::new(198, 51, 100, 50));
            assert_eq!(dst_v6, dst);
        }
        other => panic!("expected MatchReady, got {other:?}"),
    }
}

#[test]
fn classify_match_unavailable_on_empty_pool_fails_closed() {
    // The exact #2291 wire state: a configured NAT64 prefix with an empty
    // (no-source) pool. The lookup MUST report MatchUnavailable so the caller
    // drops, NOT NoPrefixMatch (which would continue IPv6 routing on the
    // synthetic destination — the pre-fix fail-open).
    let state = Nat64State::from_snapshots(&[NAT64RuleSnapshot {
        name: "no-pool".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec![],
        no_v6_frag_header: false,
            ..Default::default()
    }]);
    let dst: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();

    // Sanity: the prefix DOES match, and the source allocation DOES fail.
    assert!(state.match_ipv6_dest(dst).is_some(), "prefix must match");
    assert!(state.allocate_v4_source(0).is_none(), "empty pool yields no source");

    let result = state.classify_ipv6_dest(dst);
    assert_eq!(
        result,
        Nat64Match::MatchUnavailable,
        "empty-pool match must fail closed (drop), not fall through to IPv6 routing"
    );
    // Counter-factual: the pre-fix chain collapsed this to None ==
    // NoPrefixMatch, which the caller treats as "route as IPv6". Assert the
    // new result is NOT that fail-open value.
    assert_ne!(
        result,
        Nat64Match::NoPrefixMatch,
        "must NOT be treated as no-match (would IPv6-route the synthetic dest)"
    );
}

// ===========================================================================
// #4381: RFC 6146 BIB — NAT64 allocates a UNIQUE translated source port / ICMP
// identifier per flow, reusing the pool-mode SNAT PortAllocator, so two v6
// clients hidden behind ONE pool v4 address never collide on the reverse
// (v4->v6) tuple. Pre-#4381 `forward_decision` set `rewrite_src_port = None`
// and the source was a bare round-robin over the pool with no (addr, port)
// uniqueness, so two clients sharing a source port produced an identical
// reverse tuple and the second install collided.
// ===========================================================================

fn single_addr_prefix() -> NAT64RuleSnapshot {
    NAT64RuleSnapshot {
        name: "nat64-single".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        // A one-address pool is the sharpest collision case: every client maps
        // to the SAME snat_v4, so ONLY the translated port can disambiguate.
        pool_addresses: vec!["198.51.100.1".to_string()],
        no_v6_frag_header: false,
        ..Default::default()
    }
}

// FAIL-ON-REVERT: reverting the per-flow port allocation (forward_decision
// carrying no translated port) lets two clients that share a source port map to
// the SAME (snat_v4, port), producing an identical reverse tuple — the
// distinct-port assertion goes RED.
#[test]
fn nat64_4381_shared_src_port_gets_distinct_translated_ports() {
    let state = Nat64State::from_snapshots(&[single_addr_prefix()]);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let c1: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let c2: Ipv6Addr = "2001:db8::2".parse().unwrap();
    // Both clients: source port 5000 -> server 443. One-address pool, so the
    // snat_v4 is identical and the translated PORTS must differ.
    let (s1, p1) = state
        .allocate_source(0, crate::ip_proto::PROTO_TCP, c1, dst_v4, 5000, 443, 1)
        .expect("alloc c1");
    let (s2, p2) = state
        .allocate_source(0, crate::ip_proto::PROTO_TCP, c2, dst_v4, 5000, 443, 1)
        .expect("alloc c2");
    assert_eq!(s1, Ipv4Addr::new(198, 51, 100, 1));
    assert_eq!(s2, s1, "single-address pool => same snat_v4");
    assert_ne!(
        p1, p2,
        "#4381: two clients sharing a source port MUST get distinct translated ports"
    );
    // The reverse tuples (server, snat_v4, server_port, translated_port) differ.
    assert_ne!((s1, 443u16, p1), (s2, 443u16, p2));
    // Translated ports come from the configured 1024..=65535 range.
    assert!(p1 >= 1024 && p2 >= 1024, "translated ports in ephemeral range");
}

// Idempotency: re-allocating the SAME forward flow returns the SAME mapping (a
// retransmit before the session installs must not consume a second port).
#[test]
fn nat64_4381_same_flow_reuses_mapping() {
    let state = Nat64State::from_snapshots(&[single_addr_prefix()]);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let c: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let a = state
        .allocate_source(0, crate::ip_proto::PROTO_TCP, c, dst_v4, 5000, 443, 1)
        .unwrap();
    let b = state
        .allocate_source(0, crate::ip_proto::PROTO_TCP, c, dst_v4, 5000, 443, 1)
        .unwrap();
    assert_eq!(a, b, "same flow reuses its translated mapping");
}

// RFC 6146 §3.5.2: a BIB mapping is independent of the remote endpoint.
#[test]
fn nat64_13946_same_transport_address_reuses_mapping_across_destinations() {
    let state = Nat64State::from_snapshots(&[single_addr_prefix()]);
    let client: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let first = state
        .allocate_source(
            0,
            crate::ip_proto::PROTO_TCP,
            client,
            Ipv4Addr::new(8, 8, 8, 8),
            5000,
            443,
            1,
        )
        .unwrap();
    let other_remote = state
        .allocate_source(
            0,
            crate::ip_proto::PROTO_TCP,
            client,
            Ipv4Addr::new(1, 1, 1, 1),
            5000,
            443,
            2,
        )
        .unwrap();
    assert_eq!(first, other_remote, "#13946: transport binding must be independent of destination");
}

#[test]
fn nat64_13946_synced_flows_join_endpoint_independent_binding() {
    let state = Nat64State::from_snapshots(&[single_addr_prefix()]);
    let allocator = &state.prefixes[0].port_allocator;
    let flow = |dst_ip| crate::nat::SourceNatFlowKey {
        protocol: crate::ip_proto::PROTO_TCP,
        src_ip: IpAddr::V6("2001:db8::1".parse().unwrap()),
        dst_ip: IpAddr::V4(dst_ip),
        src_port: 5000,
        dst_port: 443,
        routing_scope: 0,
    };
    let first = flow(Ipv4Addr::new(8, 8, 8, 8));
    let second = flow(Ipv4Addr::new(1, 1, 1, 1));
    let snat = Ipv4Addr::new(198, 51, 100, 1);
    for flow in [first, second] {
        assert!(crate::nat::reserve_nat64_pool_port(
            allocator,
            flow,
            snat,
            1024,
            0,
            None,
            1,
            crate::nat::NatHolder::Untracked,
        ));
    }
    let permit = crate::nat::PersistentNatPermit::AnyRemoteHost;
    assert_eq!(
        allocator
            .debug_persistent_lease_for_flow(&first, permit)
            .unwrap()
            .active_flows,
        2,
        "both synchronized remotes must join one active BIB lease"
    );
    for flow in [first, second] {
        assert!(crate::nat::release_nat64_pool_port(
            allocator,
            flow,
            snat,
            1024,
            2,
            false,
            crate::nat::NatHolder::Untracked,
        ));
    }
    assert_eq!(
        allocator
            .debug_persistent_lease_for_flow(&first, permit)
            .unwrap()
            .active_flows,
        0,
        "the BIB lease must become idle only after every synchronized flow releases"
    );
}

// Release removes the active flow reference but retains the idle BIB mapping.
#[test]
fn nat64_4381_release_untracks_flow() {
    let state = Nat64State::from_snapshots(&[single_addr_prefix()]);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let c: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let (snat, pa) = state
        .allocate_source(0, crate::ip_proto::PROTO_TCP, c, dst_v4, 5000, 443, 1)
        .unwrap();
    let key = crate::session::SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: crate::ip_proto::PROTO_TCP,
        src_ip: IpAddr::V6(c),
        dst_ip: IpAddr::V6("64:ff9b::0808:0808".parse().unwrap()),
        src_port: 5000,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    release_nat64_allocation(
        &state,
        &key,
        Nat64State::forward_decision(snat, dst_v4, pa),
        false,
        2,
    );
    assert_eq!(
        state
            .allocate_source(
                0,
                crate::ip_proto::PROTO_TCP,
                c,
                Ipv4Addr::new(1, 1, 1, 1),
                5000,
                443,
                3,
            )
            .unwrap(),
        (snat, pa),
        "release must preserve the idle BIB binding for a different destination"
    );
}

// A NAT64 forward flow's reverse entry (is_reverse == true) must NOT trigger a
// release — only the forward entry owns the allocation.
#[test]
fn nat64_4381_reverse_entry_release_is_noop() {
    let state = Nat64State::from_snapshots(&[single_addr_prefix()]);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let c: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let (snat, pa) = state
        .allocate_source(0, crate::ip_proto::PROTO_TCP, c, dst_v4, 5000, 443, 1)
        .unwrap();
    let key = crate::session::SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: crate::ip_proto::PROTO_TCP,
        src_ip: IpAddr::V6(c),
        dst_ip: IpAddr::V6("64:ff9b::0808:0808".parse().unwrap()),
        src_port: 5000,
        dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
    };
    // is_reverse == true: no-op, so the mapping stays live and idempotent.
    release_nat64_allocation(
        &state,
        &key,
        Nat64State::forward_decision(snat, dst_v4, pa),
        true,
        2,
    );
    assert_eq!(
        state
            .allocate_source(0, crate::ip_proto::PROTO_TCP, c, dst_v4, 5000, 443, 3)
            .unwrap(),
        (snat, pa),
        "reverse-entry release must not free the forward flow's port"
    );
}

// === #4512: cross-node HA-failover port-reservation sync ===
//
// The synthetic v6 destination the forward NAT64 session key carries; the
// reserve/allocate flow key uses the TRANSLATED v4 destination
// (`nat.rewrite_dst`) instead, so this exact value is not load-bearing.
fn nat64_synced_key(client: &str) -> crate::session::SessionKey {
    crate::session::SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: crate::ip_proto::PROTO_TCP,
        src_ip: IpAddr::V6(client.parse().unwrap()),
        dst_ip: IpAddr::V6("64:ff9b::0808:0808".parse().unwrap()),
        src_port: 5000,
        dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
    }
}

fn nat64_synced_flow(client: &str) -> SourceNatFlowKey {
    SourceNatFlowKey {
        protocol: crate::ip_proto::PROTO_TCP,
        src_ip: IpAddr::V6(client.parse().unwrap()),
        dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        src_port: 5000,
        dst_port: 443,
        routing_scope: 0,
    }
}

// A fresh local NAT64 flow from a distinct client to 8.8.8.8, used to probe
// whether a prior reservation forced the sequential allocator to skip a port.
fn nat64_probe_alloc(state: &Nat64State) -> (Ipv4Addr, u16) {
    state
        .allocate_source(
            0,
            crate::ip_proto::PROTO_TCP,
            "2001:db8::2".parse().unwrap(),
            Ipv4Addr::new(8, 8, 8, 8),
            5000,
            443,
            1,
        )
        .expect("probe flow allocates")
}

// #4512 FAIL-ON-REVERT: a peer-synced NAT64 forward flow's translated pool port
// must be RESERVED in the standby's LOCAL NAT64 allocator, so a post-failover
// local `allocate_source` cannot hand the SAME (snat_v4, port) to a new flow —
// two forward flows colliding on one translated source, the RFC 6146 BIB
// violation (#4381) reappearing across a cross-node failover.
//
// The standby imports the active node's pre-computed NAT64 decision but never
// runs `allocate_source`, so before the fix its allocator had no record that
// (snat_v4, port) was in use and a fresh local flow reused it. Reverting
// `reserve_synced_nat64_allocation` (or its call site at `handle_upsert_synced`)
// makes the "new flow must NOT get the synced port" assertion RED.
#[test]
fn nat64_4512_synced_session_reserves_translated_port() {
    // Two-port range (1024..=1025) keeps the skip check deterministic under
    // #16011 keyed PAT allocation: reserving 1024 leaves 1025 as the only free
    // port, and a third source must exhaust the pool.
    let mut snap = single_addr_prefix();
    snap.port_low = 1024;
    snap.port_high = 1025;
    let state = Nat64State::from_snapshots(&[snap]);
    let snat = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);

    let key = nat64_synced_key("2001:db8::1");
    let synced = Nat64State::forward_decision(snat, dst_v4, 1024);
    reserve_synced_nat64_allocation(&state, &key, synced, false, 0);
    assert!(
        state.prefixes[0]
            .port_allocator
            .debug_is_port_occupied(0, 1024),
        "synced reservation must occupy port 1024 in the local NAT64 allocator"
    );

    // A NEW local flow (different client) allocates from the same one-address,
    // two-port pool: it MUST skip the reserved 1024 and hand out 1025.
    let (snat2, port2) = nat64_probe_alloc(&state);
    assert_eq!(snat2, snat, "single-address pool => same snat_v4");
    assert_eq!(
        port2, 1025,
        "a post-failover local flow must NOT reuse the synced session's \
         reserved port 1024 (#4512 collision)"
    );
    assert_eq!(
        state.allocate_source(
            0,
            crate::ip_proto::PROTO_TCP,
            "2001:db8::3".parse().unwrap(),
            dst_v4,
            5000,
            443,
            2,
        ),
        Err(crate::nat::SourceNatFailureReason::AllocatorExhausted),
        "pool must be exhausted once synced 1024 and local 1025 are both occupied"
    );
}

// #10788-F1: release drops the active reference but preserves the persistent
// BIB lease. An adopted worker still holds its reference until its own release.
#[test]
fn nat64_10788_untracked_release_leaves_idle_bib_lease() {
    let mut snap = single_addr_prefix();
    snap.port_low = 1024;
    snap.port_high = 1025;
    let state = Nat64State::from_snapshots(&[snap]);
    let key = nat64_synced_key("2001:db8::1");
    let flow = nat64_synced_flow("2001:db8::1");
    let nat = Nat64State::forward_decision(
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        1024,
    );
    let allocator = &state.prefixes[0].port_allocator;
    let permit = crate::nat::PersistentNatPermit::AnyRemoteHost;

    assert!(reserve_synced_nat64_allocation(&state, &key, nat, false, 0));
    release_synced_nat64_allocation_untracked(&state, &key, nat, false, 1);
    assert_eq!(
        allocator
            .debug_persistent_lease_for_flow(&flow, permit)
            .unwrap()
            .active_flows,
        0
    );
    assert!(allocator.debug_is_port_occupied(0, 1024));
    assert_eq!(
        nat64_probe_alloc(&state).1,
        1025,
        "a new source must not claim a port held by an idle BIB lease"
    );
    assert_eq!(
        state.allocate_source(
            0,
            crate::ip_proto::PROTO_TCP,
            "2001:db8::3".parse().unwrap(),
            Ipv4Addr::new(8, 8, 8, 8),
            5000,
            443,
            2,
        ),
        Err(crate::nat::SourceNatFailureReason::AllocatorExhausted),
        "pool must be exhausted while 1024 is held by the idle BIB lease and 1025 by flow 2"
    );
}

#[test]
fn nat64_10788_untracked_release_preserves_adopted_worker_holder() {
    let state = Nat64State::from_snapshots(&[single_addr_prefix()]);
    let key = nat64_synced_key("2001:db8::1");
    let flow = nat64_synced_flow("2001:db8::1");
    let nat = Nat64State::forward_decision(
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        1024,
    );
    let allocator = &state.prefixes[0].port_allocator;
    let permit = crate::nat::PersistentNatPermit::AnyRemoteHost;

    assert!(reserve_synced_nat64_allocation(&state, &key, nat, false, 0));
    assert!(reserve_synced_nat64_allocation_for_worker(
        &state, &key, nat, false, 1, 7
    ));
    release_synced_nat64_allocation_untracked(&state, &key, nat, false, 2);
    assert_eq!(
        allocator
            .debug_persistent_lease_for_flow(&flow, permit)
            .unwrap()
            .active_flows,
        1,
        "the coordinator cannot retire the worker's active BIB reference"
    );

    release_nat64_allocation_for_worker(&state, &key, nat, false, 3, 7);
    assert_eq!(
        allocator
            .debug_persistent_lease_for_flow(&flow, permit)
            .unwrap()
            .active_flows,
        0
    );
    assert!(
        allocator.debug_is_port_occupied(0, 1024),
        "the last active release leaves the BIB's idle port lease"
    );
}

// #4512: a peer-synced REVERSE entry carries the destination rewrite, not the
// translated source port, and must reserve nothing (mirrors the is_reverse
// guard on the release path). On a 1-port pool (1024..=1024), port 1024 stays
// free and a fresh flow claims it cleanly under #16011 keyed PAT.
#[test]
fn nat64_4512_reverse_entry_reserves_nothing() {
    let mut snap = single_addr_prefix();
    snap.port_low = 1024;
    snap.port_high = 1024;
    let state = Nat64State::from_snapshots(&[snap]);
    let snat = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let key = nat64_synced_key("2001:db8::1");
    // is_reverse = true: the reserve is a no-op.
    let synced = Nat64State::forward_decision(snat, dst_v4, 1024);
    reserve_synced_nat64_allocation(&state, &key, synced, true, 0);
    assert!(
        !state.prefixes[0]
            .port_allocator
            .debug_is_port_occupied(0, 1024),
        "a reverse synced entry must not occupy port 1024"
    );
    assert_eq!(state.prefixes[0].port_allocator.live_flow_count(), 0);
    let (_, port) = nat64_probe_alloc(&state);
    assert_eq!(port, 1024, "a reverse synced entry must not reserve a port");
}

// #4512: a non-NAT64 synced decision (e.g. a pool-mode source-NAT session,
// whose port is reserved via `reserve_synced_source_nat_allocation`) must NOT
// touch the NAT64 allocator — the `nat.nat64` guard keeps the two allocators
// disjoint even when the source-NAT pool address happens to match a NAT64 pool.
#[test]
fn nat64_4512_non_nat64_decision_reserves_nothing() {
    let mut snap = single_addr_prefix();
    snap.port_low = 1024;
    snap.port_high = 1024;
    let state = Nat64State::from_snapshots(&[snap]);
    let snat = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let key = nat64_synced_key("2001:db8::1");
    // A source-NAT-shaped decision: nat64 == false, but it carries the same
    // translated (snat, port). The NAT64 reserve must ignore it.
    let source_nat = NatDecision { rewrite_src: Some(IpAddr::V4(snat)), rewrite_dst: Some(IpAddr::V4(dst_v4)), rewrite_src_port: Some(1024), rewrite_dst_port: None, source_nat_icmp: None, nat64: false, nptv6: false };
    reserve_synced_nat64_allocation(&state, &key, source_nat, false, 0);
    assert!(
        !state.prefixes[0]
            .port_allocator
            .debug_is_port_occupied(0, 1024),
        "a non-NAT64 decision must not occupy port 1024 on the NAT64 allocator"
    );
    assert_eq!(state.prefixes[0].port_allocator.live_flow_count(), 0);
    let (_, port) = nat64_probe_alloc(&state);
    assert_eq!(
        port, 1024,
        "a non-NAT64 decision must not reserve on the NAT64 allocator"
    );
}

// #4512: if the synced pool address is not a member of ANY local NAT64 pool
// (config drift between HA nodes), the reserve is skipped gracefully — no panic,
// nothing reserved, so a fresh flow gets the only port on the 1-port pool.
#[test]
fn nat64_4512_foreign_pool_addr_skips_reserve() {
    let mut snap = single_addr_prefix();
    snap.port_low = 1024;
    snap.port_high = 1024;
    let state = Nat64State::from_snapshots(&[snap]);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let key = nat64_synced_key("2001:db8::1");
    // 203.0.113.9 is NOT in the local pool [198.51.100.1] (config drift).
    let foreign = Nat64State::forward_decision(Ipv4Addr::new(203, 0, 113, 9), dst_v4, 1024);
    reserve_synced_nat64_allocation(&state, &key, foreign, false, 0);
    assert!(
        !state.prefixes[0]
            .port_allocator
            .debug_is_port_occupied(0, 1024),
        "a foreign pool address must not occupy port 1024 on the local pool"
    );
    assert_eq!(state.prefixes[0].port_allocator.live_flow_count(), 0);
    let (snat, port) = nat64_probe_alloc(&state);
    assert_eq!(snat, Ipv4Addr::new(198, 51, 100, 1));
    assert_eq!(
        port, 1024,
        "a foreign pool address must reserve nothing on the local pool"
    );
}

// #4512: the synced reserve adds a persistent source binding. A different
// source cannot steal its live or idle translated tuple after teardown.
#[test]
fn nat64_4512_reserve_release_wrapper_symmetry() {
    let state = Nat64State::from_snapshots(&[single_addr_prefix()]);
    let alloc = &state.prefixes[0].port_allocator;
    let snat = Ipv4Addr::new(198, 51, 100, 1);
    let flow1 = SourceNatFlowKey {
        protocol: crate::ip_proto::PROTO_TCP,
        src_ip: "2001:db8::1".parse().unwrap(),
        dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        src_port: 5000,
        dst_port: 443,
        routing_scope: 0,
    };
    let flow2 = SourceNatFlowKey {
        src_ip: "2001:db8::2".parse().unwrap(),
        ..flow1
    };
    assert!(
        reserve_nat64_pool_port(
            alloc,
            flow1,
            snat,
            1024,
            0,
            None,
            0,
            crate::nat::NatHolder::Untracked
        ),
        "first reserve of an unowned port must take"
    );
    assert!(
        !reserve_nat64_pool_port(
            alloc,
            flow2,
            snat,
            1024,
            0,
            None,
            0,
            crate::nat::NatHolder::Untracked
        ),
        "a second flow must NOT steal a port owned by a live reservation"
    );
    assert!(
        release_nat64_pool_port(alloc, flow1, snat, 1024, 1, false, crate::nat::NatHolder::Untracked),
        "release must free the reservation for the owning flow"
    );
    assert!(
        !reserve_nat64_pool_port(
            alloc,
            flow2,
            snat,
            1024,
            0,
            None,
            0,
            crate::nat::NatHolder::Untracked
        ),
        "release drops the active flow but leaves the BIB's idle lease"
    );
}

// ICMP echo identifiers are translated uniquely too: two clients pinging the
// same target with the same echo id, behind one pool address, get distinct
// translated identifiers so their reverse (v4->v6) tuples never collide.
#[test]
fn nat64_4381_shared_icmp_identifier_gets_distinct_translated_ids() {
    let state = Nat64State::from_snapshots(&[single_addr_prefix()]);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let c1: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let c2: Ipv6Addr = "2001:db8::2".parse().unwrap();
    // ICMP echo: `parse_flow_ports` lifts the identifier into `src_port` with
    // `dst_port == 0`.
    let id = 0x1234u16;
    let (_, t1) = state
        .allocate_source(0, crate::ip_proto::PROTO_ICMPV6, c1, dst_v4, id, 0, 1)
        .expect("alloc icmp c1");
    let (_, t2) = state
        .allocate_source(0, crate::ip_proto::PROTO_ICMPV6, c2, dst_v4, id, 0, 1)
        .expect("alloc icmp c2");
    assert_ne!(
        t1, t2,
        "#4381: shared ICMP echo id must map to distinct translated ids"
    );
}

// ===========================================================================
// #4518: NAT64 port-allocator durability across a same-node config reload.
//
// A config commit rebuilds the forwarding state. Pre-#4518 the NAT64
// PortAllocator was rebuilt FRESH at port-offset 0, so the first post-commit
// flow reclaimed the LOW translated port still owned by a live pre-reload
// session — the (1:N) reverse index bucket then held two handles and v4->v6
// replies mis-demuxed until the old session aged out.
// `from_snapshots_with_previous` REUSES the previous prefix's Arc-backed
// allocator when the pool is unchanged, so live reservations survive; a
// changed pool resets to a fresh allocator.
// ===========================================================================

// A DIFFERENT single-address pool, same prefix, used to prove that a pool
// CHANGE does NOT reuse the previous allocator (fresh start is correct).
fn single_addr_prefix_alt_pool() -> NAT64RuleSnapshot {
    NAT64RuleSnapshot {
        name: "nat64-single".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["203.0.113.9".to_string()],
        no_v6_frag_header: false,
        ..Default::default()
    }
}

// FAIL-ON-REVERT: with the allocator rebuilt fresh (revert of the reuse), the
// post-reload flow reclaims the SAME low port the live pre-reload flow still
// owns, so `assert_ne!(pb, pa)` goes RED. The same-flow idempotency assertion
// also proves the live reservation carried across the reload.
#[test]
fn nat64_4518_allocator_survives_config_reload() {
    let state1 = Nat64State::from_snapshots(&[single_addr_prefix()]);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let c1: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let c2: Ipv6Addr = "2001:db8::2".parse().unwrap();
    // Live pre-reload flow A claims the first (lowest) translated port.
    let (sa, pa) = state1
        .allocate_source(0, crate::ip_proto::PROTO_TCP, c1, dst_v4, 5000, 443, 1)
        .expect("alloc A");
    assert_eq!(sa, Ipv4Addr::new(198, 51, 100, 1));

    // Config reload with the SAME pool: the allocator (and its live tuple
    // ownership + monotonic cursor) must carry over.
    let state2 =
        Nat64State::from_snapshots_with_previous(&[single_addr_prefix()], Some(&state1), 1, 0);

    // No-collision proof FIRST (before any flow-A touch, so a reverted fresh
    // allocator cannot be masked by flow A re-consuming the low port): a NEW
    // flow B on the reloaded state must NOT reclaim flow A's still-owned
    // translated port. With the reuse it gets the NEXT port; on a reverted
    // (fresh) allocator B is the first allocation and deterministically
    // reclaims the low port `pa` — the collision this fix prevents.
    let (sb, pb) = state2
        .allocate_source(0, crate::ip_proto::PROTO_TCP, c2, dst_v4, 5000, 443, 2)
        .expect("alloc B after reload");
    assert_eq!(sb, sa, "single-address pool => same snat_v4");
    assert_ne!(
        pb, pa,
        "#4518: post-reload flow must not collide with a live pre-reload port"
    );

    // Direct durability proof: re-allocating flow A on the RELOADED state
    // returns its ORIGINAL live mapping idempotently (the reservation survived).
    // On a reverted fresh allocator flow A is no longer live and would be
    // issued a different port here.
    assert_eq!(
        state2
            .allocate_source(0, crate::ip_proto::PROTO_TCP, c1, dst_v4, 5000, 443, 2)
            .expect("re-alloc A after reload"),
        (sa, pa),
        "#4518: live pre-reload reservation must survive the config reload"
    );
}

// A pool CHANGE (addresses added/removed/reordered) must NOT reuse the old
// allocator — the occupancy bitmaps are pool-position indexed, so stale
// reservations against a different pool must not be replayed. The reloaded
// prefix therefore starts with an empty fresh allocator on the new pool.
#[test]
fn nat64_4518_pool_change_resets_allocator() {
    let state1 = Nat64State::from_snapshots(&[single_addr_prefix()]);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let c1: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let c2: Ipv6Addr = "2001:db8::2".parse().unwrap();
    let (_sa, pa) = state1
        .allocate_source(0, crate::ip_proto::PROTO_TCP, c1, dst_v4, 5000, 443, 1)
        .expect("alloc A");

    // Reload with a DIFFERENT pool address: pool differs => fresh allocator.
    let state3 = Nat64State::from_snapshots_with_previous(
        &[single_addr_prefix_alt_pool()],
        Some(&state1),
        1,
        0,
    );
    assert_eq!(
        state3.prefixes[0].port_allocator.live_flow_count(),
        0,
        "#4518: a changed pool starts a fresh allocator with zero carried-over flows"
    );
    assert!(
        !state3.prefixes[0]
            .port_allocator
            .debug_is_port_occupied(0, pa),
        "#4518: a changed pool must not carry over the old pool's occupancy bit"
    );
    let (sb, pb) = state3
        .allocate_source(0, crate::ip_proto::PROTO_TCP, c2, dst_v4, 5000, 443, 2)
        .expect("alloc B on changed pool");
    assert_eq!(
        sb,
        Ipv4Addr::new(203, 0, 113, 9),
        "#4518: changed pool must translate to the NEW pool address"
    );
    assert!(
        (NAT64_PORT_LOW..=NAT64_PORT_HIGH).contains(&pb),
        "#4518: fresh allocator allocates within the NAT64 port range, got {pb}"
    );

    // And flow A's original mapping is NOT resurrected on the changed pool.
    assert_ne!(
        state3
            .allocate_source(0, crate::ip_proto::PROTO_TCP, c1, dst_v4, 5000, 443, 2)
            .expect("re-alloc A on changed pool")
            .0,
        Ipv4Addr::new(198, 51, 100, 1),
        "#4518: the old pool address is gone after a pool change"
    );
}

// A NEW NAT64 rule with no previous counterpart (previous state present but no
// matching prefix) builds a fresh allocator, exactly as a cold start would.
#[test]
fn nat64_4518_new_rule_has_no_previous_to_reuse() {
    let empty = Nat64State::default();
    let state =
        Nat64State::from_snapshots_with_previous(&[single_addr_prefix()], Some(&empty), 1, 0);
    assert_eq!(
        state.prefixes[0].port_allocator.live_flow_count(),
        0,
        "a rule with no previous match starts with an empty allocator"
    );
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let c: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let (snat, port) = state
        .allocate_source(0, crate::ip_proto::PROTO_TCP, c, dst_v4, 5000, 443, 1)
        .expect("alloc on fresh rule");
    assert_eq!(snat, Ipv4Addr::new(198, 51, 100, 1));
    assert!(
        (NAT64_PORT_LOW..=NAT64_PORT_HIGH).contains(&port),
        "a rule with no previous match allocates within the NAT64 port range, got {port}"
    );
    assert_eq!(state.prefixes[0].port_allocator.live_flow_count(), 1);
}

// ---------------------------------------------------------------------------
// #2333: NAT64 v6->v4 UDP checksum 0x0000 -> 0xFFFF mapping (RFC 768/1624).
//
// In IPv4 UDP, a checksum field of 0x0000 is the reserved "no checksum
// present" sentinel; the receiver skips validation. A genuinely COMPUTED
// checksum of zero MUST be transmitted as 0xFFFF (all-ones). The v6->v4
// translation arm previously wrote the raw fold, so a datagram whose computed
// checksum folds to 0 was emitted as 0x0000 -> silent integrity loss. These
// tests fail if the 0->0xFFFF map is reverted.
// ---------------------------------------------------------------------------

/// Build a minimal IPv4 + UDP packet (no Ethernet) suitable for feeding to
/// `recompute_l4_checksum_after_nat64_v6_to_v4`. The 20-byte IPv4 header
/// carries only the fields the recompute path reads (src/dst at 12..20); the
/// UDP body is `payload`. The UDP checksum field (l4[6..8]) is left zeroed.
fn build_v4_udp_for_recompute(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let mut pkt = vec![0u8; 20 + udp_len];
    pkt[0] = 0x45;
    pkt[9] = PROTO_UDP;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    // UDP header: src port, dst port, length, checksum(=0).
    pkt[20..22].copy_from_slice(&1234u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&53u16.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[28..28 + payload.len()].copy_from_slice(payload);
    pkt
}

#[test]
fn v6_to_v4_udp_computed_zero_checksum_written_as_0xffff() {
    let src = Ipv4Addr::new(198, 51, 100, 1);
    let dst = Ipv4Addr::new(8, 8, 8, 8);

    // Search for a 2-byte payload whose recomputed IPv4 UDP checksum folds to
    // exactly 0x0000. The translated datagram must NOT be written as 0x0000;
    // it must become the all-ones sentinel 0xFFFF.
    let mut found = None;
    for b in 0u16..=0xffff {
        let payload = b.to_be_bytes();
        let mut pkt = build_v4_udp_for_recompute(src, dst, &payload);
        let l4 = &pkt[20..];
        let raw = checksum16_ipv4_pseudo(src, dst, PROTO_UDP, l4);
        if raw == 0 {
            // Now run the production recompute path and assert the wire value.
            recompute_l4_checksum_after_nat64_v6_to_v4(&mut pkt, PROTO_UDP)
                .expect("recompute");
            let on_wire = u16::from_be_bytes([pkt[26], pkt[27]]);
            assert_eq!(
                on_wire, 0xFFFF,
                "computed UDP checksum of 0x0000 must be transmitted as 0xFFFF \
                 (RFC 768/1624), not 0x0000"
            );
            found = Some(b);
            break;
        }
    }
    assert!(
        found.is_some(),
        "expected to find a payload yielding a zero-folding UDP checksum"
    );
}

#[test]
fn v6_to_v4_udp_nonzero_checksum_written_unchanged() {
    let src = Ipv4Addr::new(198, 51, 100, 1);
    let dst = Ipv4Addr::new(8, 8, 8, 8);
    let payload = b"\x01\x02\x03\x04";
    let mut pkt = build_v4_udp_for_recompute(src, dst, payload);

    let expected = checksum16_ipv4_pseudo(src, dst, PROTO_UDP, &pkt[20..]);
    assert_ne!(expected, 0, "test payload must not fold to zero");

    recompute_l4_checksum_after_nat64_v6_to_v4(&mut pkt, PROTO_UDP).expect("recompute");
    let on_wire = u16::from_be_bytes([pkt[26], pkt[27]]);
    assert_eq!(
        on_wire, expected,
        "a normal non-zero UDP checksum must be written verbatim (no remap)"
    );
}

#[test]
fn v6_to_v4_tcp_checksum_not_remapped() {
    // TCP checksum 0 is a normal valid value and MUST NOT be remapped to
    // 0xFFFF. Build an IPv4 + TCP packet and confirm the recompute path writes
    // the raw fold even if it is 0x0000.
    let src = Ipv4Addr::new(198, 51, 100, 1);
    let dst = Ipv4Addr::new(8, 8, 8, 8);

    // 20-byte minimal TCP header; search for a sequence number that folds the
    // computed TCP checksum to 0x0000 so we exercise the "0 stays 0" path.
    let mut found = None;
    for seq in 0u32..=0x000f_ffff {
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&1234u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[12] = 0x50; // data offset = 5 (20 bytes), no flags
        let raw = checksum16_ipv4_pseudo(src, dst, PROTO_TCP, &tcp);
        if raw == 0 {
            let mut pkt = vec![0u8; 20 + tcp.len()];
            pkt[0] = 0x45;
            pkt[9] = PROTO_TCP;
            pkt[12..16].copy_from_slice(&src.octets());
            pkt[16..20].copy_from_slice(&dst.octets());
            pkt[20..].copy_from_slice(&tcp);
            recompute_l4_checksum_after_nat64_v6_to_v4(&mut pkt, PROTO_TCP)
                .expect("recompute");
            // TCP checksum field is at l4[16..18] -> pkt[36..38].
            let on_wire = u16::from_be_bytes([pkt[36], pkt[37]]);
            assert_eq!(
                on_wire, 0x0000,
                "TCP checksum of 0x0000 is valid and must be written as 0x0000, \
                 not remapped to 0xFFFF (the UDP-only RFC 768 rule must not leak)"
            );
            found = Some(seq);
            break;
        }
    }
    assert!(
        found.is_some(),
        "expected to find a TCP header that folds the checksum to zero"
    );
}

// ---------------------------------------------------------------------------
// #3025: non-fragmented NAT64 packets adjust the L4 checksum INCREMENTALLY
// (RFC 1624) for the pseudo-header address change instead of recomputing the
// full L4 checksum over the whole payload. The incremental result is BYTE-
// IDENTICAL to a full recompute (one's-complement addition is exact), so the
// translated packet must always validate AND match the value a full recompute
// would write. The "uses incremental, not recompute" tests are the fail-on-
// revert seam: a deliberately-corrupted INPUT checksum is preserved (adjusted)
// by the incremental path but would be SILENTLY REPAIRED by a full recompute,
// so reverting to recompute flips those assertions RED.
// ---------------------------------------------------------------------------

/// Build an IPv6 + UDP packet (no Ethernet) with a correct mandatory checksum.
fn make_ipv6_udp_packet(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let mut pkt = vec![0u8; 40 + udp_len];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[6] = PROTO_UDP;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
    pkt[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[48..48 + payload.len()].copy_from_slice(payload);
    pkt[46..48].copy_from_slice(&[0, 0]);
    let sum = checksum16_ipv6_pseudo(src, dst, PROTO_UDP, &pkt[40..]);
    let final_sum = if sum == 0 { 0xFFFF } else { sum };
    pkt[46..48].copy_from_slice(&final_sum.to_be_bytes());
    pkt
}

/// Build an IPv4 + UDP packet (no Ethernet). When `with_checksum` is false the
/// UDP checksum field is left 0x0000 = "no checksum present" (legal in IPv4).
fn make_ipv4_udp_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    with_checksum: bool,
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF, non-fragmented
    pkt[8] = 64;
    pkt[9] = PROTO_UDP;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[28..28 + payload.len()].copy_from_slice(payload);
    pkt[10..12].copy_from_slice(&[0, 0]);
    let ip_sum = checksum16(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    pkt[26..28].copy_from_slice(&[0, 0]);
    if with_checksum {
        let sum = checksum16_ipv4_pseudo(src, dst, PROTO_UDP, &pkt[20..]);
        let final_sum = if sum == 0 { 0xFFFF } else { sum };
        pkt[26..28].copy_from_slice(&final_sum.to_be_bytes());
    }
    pkt
}

#[test]
fn nat64_3025_v6_to_v4_tcp_incremental_equals_recompute() {
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 50);

    let v6 = make_ipv6_tcp_packet(src_v6, dst_v6, 12345, 80, b"incremental");
    let v4 = translate_v6_to_v4(&v6, snat_v4, dst_v4, false).expect("translate");

    // Translated TCP checksum must validate.
    assert_eq!(
        checksum16_ipv4_pseudo(snat_v4, dst_v4, PROTO_TCP, &v4[20..]),
        0,
        "incrementally adjusted v6->v4 TCP checksum must validate"
    );
    // ...and be bit-identical to an independent full recompute.
    let on_wire = u16::from_be_bytes([v4[36], v4[37]]);
    let mut ref_l4 = v4[20..].to_vec();
    ref_l4[16..18].copy_from_slice(&[0, 0]);
    let full = checksum16_ipv4_pseudo(snat_v4, dst_v4, PROTO_TCP, &ref_l4);
    assert_eq!(on_wire, full, "incremental result must equal full recompute");
}

#[test]
fn nat64_3025_v6_to_v4_udp_incremental_equals_recompute() {
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);

    let v6 = make_ipv6_udp_packet(src_v6, dst_v6, 12345, 53, b"\x00\x01\x02\x03\x04");
    let v4 = translate_v6_to_v4(&v6, snat_v4, dst_v4, false).expect("translate");

    assert_eq!(
        checksum16_ipv4_pseudo(snat_v4, dst_v4, PROTO_UDP, &v4[20..]),
        0,
        "incrementally adjusted v6->v4 UDP checksum must validate"
    );
    let on_wire = u16::from_be_bytes([v4[26], v4[27]]);
    let mut ref_l4 = v4[20..].to_vec();
    ref_l4[6..8].copy_from_slice(&[0, 0]);
    let raw = checksum16_ipv4_pseudo(snat_v4, dst_v4, PROTO_UDP, &ref_l4);
    let full = if raw == 0 { 0xFFFF } else { raw };
    assert_eq!(on_wire, full, "incremental result must equal full recompute");
}

#[test]
fn nat64_3025_v4_to_v6_tcp_incremental_equals_recompute() {
    let src_v4 = Ipv4Addr::new(198, 51, 100, 50);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let src_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let dst_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();

    let v4 = make_ipv4_tcp_packet(src_v4, dst_v4, 80, 12345, b"incremental");
    let v6 = translate_v4_to_v6(&v4, src_v6, dst_v6).expect("translate");

    assert_eq!(
        checksum16_ipv6_pseudo(src_v6, dst_v6, PROTO_TCP, &v6[40..]),
        0,
        "incrementally adjusted v4->v6 TCP checksum must validate"
    );
    let on_wire = u16::from_be_bytes([v6[56], v6[57]]);
    let mut ref_l4 = v6[40..].to_vec();
    ref_l4[16..18].copy_from_slice(&[0, 0]);
    let full = checksum16_ipv6_pseudo(src_v6, dst_v6, PROTO_TCP, &ref_l4);
    assert_eq!(on_wire, full, "incremental result must equal full recompute");
}

#[test]
fn nat64_3025_v4_to_v6_udp_incremental_equals_recompute() {
    let src_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let src_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let dst_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();

    let v4 = make_ipv4_udp_packet(src_v4, dst_v4, 53, 12345, b"\x10\x20\x30\x40\x50", true);
    let v6 = translate_v4_to_v6(&v4, src_v6, dst_v6).expect("translate");

    // UDP checksum field at v6[40+6..40+8] = v6[46..48].
    assert_eq!(
        checksum16_ipv6_pseudo(src_v6, dst_v6, PROTO_UDP, &v6[40..]),
        0,
        "incrementally adjusted v4->v6 UDP checksum must validate"
    );
    let on_wire = u16::from_be_bytes([v6[46], v6[47]]);
    let mut ref_l4 = v6[40..].to_vec();
    ref_l4[6..8].copy_from_slice(&[0, 0]);
    let raw = checksum16_ipv6_pseudo(src_v6, dst_v6, PROTO_UDP, &ref_l4);
    let full = if raw == 0 { 0xFFFF } else { raw };
    assert_eq!(on_wire, full, "incremental result must equal full recompute");
}

#[test]
fn nat64_3025_v4_to_v6_udp_zero_checksum_generates_fresh() {
    // An IPv4 UDP datagram with checksum 0 = "no checksum present". IPv6 UDP
    // mandates a checksum, so the non-fragment path must take the full recompute
    // to GENERATE one (no baseline to adjust). The output must be a valid,
    // non-zero IPv6 UDP checksum.
    let src_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let src_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let dst_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();

    let v4 = make_ipv4_udp_packet(src_v4, dst_v4, 53, 12345, b"query-bytes", false);
    assert_eq!(&v4[26..28], &[0, 0], "input v4 UDP checksum must be zero");

    let v6 = translate_v4_to_v6(&v4, src_v6, dst_v6).expect("translate");
    let on_wire = u16::from_be_bytes([v6[46], v6[47]]);
    assert_ne!(on_wire, 0, "IPv6 UDP checksum is mandatory; must be generated");
    assert_eq!(
        checksum16_ipv6_pseudo(src_v6, dst_v6, PROTO_UDP, &v6[40..]),
        0,
        "generated IPv6 UDP checksum must validate"
    );
}

#[test]
fn nat64_3025_v6_to_v4_uses_incremental_not_recompute() {
    // FAIL-ON-REVERT seam. Corrupt the INPUT v6 TCP checksum. The incremental
    // path adjusts that (wrong) baseline by the address delta, so the output is
    // ALSO wrong and does NOT validate. A full recompute would IGNORE the input
    // and produce a correct, validating checksum — so reverting flips this RED.
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 50);

    let mut v6 = make_ipv6_tcp_packet(src_v6, dst_v6, 12345, 80, b"corrupt");
    // TCP checksum field is at v6[56..58]; flip a bit to corrupt the baseline.
    let bad = u16::from_be_bytes([v6[56], v6[57]]) ^ 0x0001;
    v6[56..58].copy_from_slice(&bad.to_be_bytes());

    let v4 = translate_v6_to_v4(&v6, snat_v4, dst_v4, false).expect("translate");
    assert_ne!(
        checksum16_ipv4_pseudo(snat_v4, dst_v4, PROTO_TCP, &v4[20..]),
        0,
        "incremental path must PRESERVE the corrupted baseline (would validate if \
         reverted to a full recompute)"
    );
}

#[test]
fn nat64_3025_v4_to_v6_uses_incremental_not_recompute() {
    // FAIL-ON-REVERT seam for the reverse direction.
    let src_v4 = Ipv4Addr::new(198, 51, 100, 50);
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let src_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let dst_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();

    let mut v4 = make_ipv4_tcp_packet(src_v4, dst_v4, 80, 12345, b"corrupt");
    // TCP checksum field is at v4[36..38]; flip a bit to corrupt the baseline.
    let bad = u16::from_be_bytes([v4[36], v4[37]]) ^ 0x0001;
    v4[36..38].copy_from_slice(&bad.to_be_bytes());

    let v6 = translate_v4_to_v6(&v4, src_v6, dst_v6).expect("translate");
    assert_ne!(
        checksum16_ipv6_pseudo(src_v6, dst_v6, PROTO_TCP, &v6[40..]),
        0,
        "incremental path must PRESERVE the corrupted baseline (would validate if \
         reverted to a full recompute)"
    );
}

#[test]
fn nat64_3025_incremental_helper_wrong_delta_breaks() {
    // Pin the delta math: applying the CORRECT pseudo-header address delta makes
    // the translated checksum validate; a WRONG delta does not. RED if the
    // incremental address-fold math is wrong.
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let v6 = make_ipv6_tcp_packet(src_v6, dst_v6, 1111, 2222, b"abcde");

    let snat_v4 = Ipv4Addr::new(192, 0, 2, 1);
    let dst_v4 = Ipv4Addr::new(203, 0, 113, 9);

    // Build a v4-shaped buffer: 20-byte v4 header + the verbatim v6 L4 (still
    // carrying the original IPv6-pseudo-header checksum), exactly as the
    // translator does before adjusting the L4 checksum.
    let v6_l4 = &v6[40..];
    let mut out = vec![0u8; 20 + v6_l4.len()];
    out[0] = 0x45;
    out[9] = PROTO_TCP;
    out[12..16].copy_from_slice(&snat_v4.octets());
    out[16..20].copy_from_slice(&dst_v4.octets());
    out[20..].copy_from_slice(v6_l4);
    let mut v6_addrs = [0u8; 32];
    v6_addrs.copy_from_slice(&v6[8..40]);

    let mut good = out.clone();
    adjust_l4_checksum_v6_to_v4_incremental(&mut good, PROTO_TCP, &v6_addrs, snat_v4, dst_v4)
        .expect("adjust");
    assert_eq!(
        checksum16_ipv4_pseudo(snat_v4, dst_v4, PROTO_TCP, &good[20..]),
        0,
        "correct delta must validate against the real v4 addresses"
    );

    let mut bad = out.clone();
    let wrong_dst = Ipv4Addr::new(203, 0, 113, 10);
    adjust_l4_checksum_v6_to_v4_incremental(&mut bad, PROTO_TCP, &v6_addrs, snat_v4, wrong_dst)
        .expect("adjust");
    assert_ne!(
        checksum16_ipv4_pseudo(snat_v4, dst_v4, PROTO_TCP, &bad[20..]),
        0,
        "a wrong address delta must NOT validate against the real v4 addresses"
    );
}

// ===========================================================================
// #2562: stateful cross-family fragment-association cache. A non-first NAT64
// fragment inherits the FIRST fragment's translation (via the cache) and
// translates L3-only instead of dropping fail-closed (#4617). RED-on-revert:
// reverting the non-first translators to `return None`, dropping the cache LRU
// cap, or dropping the TTL prune makes these tests fail.
// ===========================================================================

/// Minimal `SessionDecision` with a forwardable resolution for cache tests.
fn frag_test_decision(nat: NatDecision) -> SessionDecision {
    SessionDecision { resolution: crate::afxdp::ForwardingResolution {
        disposition: crate::afxdp::ForwardingDisposition::ForwardCandidate,
        local_ifindex: 0,
        egress_ifindex: 2,
        tx_ifindex: 2,
        tunnel_endpoint_id: 0,
        next_hop: None,
        neighbor_mac: Some([2, 0, 0, 0, 0, 2]),
        src_mac: Some([2, 0, 0, 0, 0, 1]),
        tx_vlan_id: 0,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    }, nat, install_table_domain: 0, install_table_check: 0 }
}

#[test]
fn nat64_frag_assoc_v6_to_v4_nonfirst_inherits_and_translates() {
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let ident: u32 = 0x0000_ABCD;

    // Payload lengths are multiples of 8 so the fragment offsets are sane.
    let first = make_ipv6_frag_udp(src_v6, dst_v6, 1000, 53, &[0xAAu8; 16], 0, true, ident);
    let nonfirst = make_ipv6_frag_udp(src_v6, dst_v6, 0, 0, &[0xBBu8; 24], 185, false, ident);

    // Port-free key co-location: first and non-first share ONE key so the
    // non-first fragment finds the first fragment's association.
    let kf = first_fragment_key(&first, libc::AF_INET6, frag_test_authority()).expect("first-fragment key");
    let kn =
        nonfirst_fragment_key(&nonfirst, libc::AF_INET6, frag_test_authority()).expect("non-first-fragment key");
    assert_eq!(
        kf, kn,
        "first and non-first fragments must share the port-free key"
    );
    // DoS property: a non-first fragment can NEVER produce a first-fragment key
    // (so it can never INSTALL into the cache).
    assert!(first_fragment_key(&nonfirst, libc::AF_INET6, frag_test_authority()).is_none());
    // An atomic fragment (MF=0, offset 0) is not a first fragment either.
    let atomic = make_ipv6_frag_udp(src_v6, dst_v6, 1, 2, &[0u8; 8], 0, false, ident);
    assert!(first_fragment_key(&atomic, libc::AF_INET6, frag_test_authority()).is_none());

    // Install the first fragment's decision; the non-first fragment inherits it.
    let cache = FragAssoc::new();
    let decision = frag_test_decision(Nat64State::forward_decision(snat_v4, dst_v4, 5000));
    cache.install(kf, decision, None, 1_000, 1, 0);
    let (hit, reverse) = cache
        .lookup(&kn, 1_500, 1, |_| true)
        .expect("non-first inherits association");
    assert!(
        reverse.is_none(),
        "forward association carries no reverse info"
    );
    assert_eq!(hit.nat.rewrite_src, Some(IpAddr::V4(snat_v4)));
    assert_eq!(hit.nat.rewrite_dst, Some(IpAddr::V4(dst_v4)));
    assert!(hit.nat.nat64);

    // Translate the non-first fragment L3-only using the inherited snat/dst.
    // RED-on-revert: forcing `write_v6_to_v4_nonfirst_into` back to `None` fails.
    let mut out = vec![0u8; nonfirst.len()];
    let n = write_v6_to_v4_nonfirst_into(&mut out, &nonfirst, snat_v4, dst_v4)
        .expect("non-first v6 fragment translates (inherited)");
    let v4 = &out[..n];
    assert_eq!(v4[0] >> 4, 4, "output is IPv4");
    assert_eq!(&v4[12..16], &snat_v4.octets(), "inherited SNAT source");
    assert_eq!(&v4[16..20], &dst_v4.octets(), "inherited v4 destination");
    // frag word: offset preserved (185, 8-byte units), MF=0, DF=0.
    let fw = u16::from_be_bytes([v4[6], v4[7]]);
    assert_eq!(fw & 0x1FFF, 185, "fragment offset preserved verbatim");
    assert_eq!(fw & 0x2000, 0, "MF copied (last fragment)");
    assert_eq!(fw & 0x4000, 0, "DF cleared for a real fragment");
    // Payload copied verbatim (everything after the v6 base(40)+Fragment(8)).
    assert_eq!(
        &v4[20..n],
        &nonfirst[48..],
        "payload copied verbatim, no L4 touch"
    );

    // Ident-equality invariant: the FIRST fragment's translated v4 ident equals
    // the non-first fragment's (both are the low 16 bits of the v6 32-bit ident).
    // Without this, the fragments never reassemble at the receiver.
    let first_v4 =
        translate_v6_to_v4(&first, snat_v4, dst_v4, false).expect("first fragment translates");
    assert_eq!(
        u16::from_be_bytes([first_v4[4], first_v4[5]]),
        u16::from_be_bytes([v4[4], v4[5]]),
        "first and non-first translated v4 idents must match"
    );
    assert_eq!(
        u16::from_be_bytes([v4[4], v4[5]]),
        (ident & 0xFFFF) as u16,
        "v4 ident = low 16 bits of the v6 32-bit ident",
    );
}

#[test]
fn nat64_frag_assoc_v4_to_v6_nonfirst_inherits_and_translates() {
    let orig_client_v6: Ipv6Addr = "2001:db8::9".parse().unwrap();
    let orig_dst_v6: Ipv6Addr = "64:ff9b::c000:0209".parse().unwrap(); // prefix::server
    let server_v4 = Ipv4Addr::new(192, 0, 2, 9);
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 9);
    let ident: u16 = 0x4242;

    // Reply datagram: src = server, dst = the pool SNAT address.
    let first = make_ipv4_frag_udp(server_v4, snat_v4, 53, 1000, &[0xCCu8; 16], 0, true, ident);
    let nonfirst = make_ipv4_frag_udp(server_v4, snat_v4, 0, 0, &[0xDDu8; 24], 120, false, ident);

    let kf = first_fragment_key(&first, libc::AF_INET, frag_test_authority()).expect("first key");
    let kn = nonfirst_fragment_key(&nonfirst, libc::AF_INET, frag_test_authority()).expect("non-first key");
    assert_eq!(kf, kn, "reverse fragments share the port-free key");
    assert_eq!(
        kf.ident,
        u32::from(ident),
        "v4 ident zero-extended into the key"
    );

    // Reverse association carries the original v6 addresses (the frame builder's
    // v4->v6 branch reads these; `decision.nat` value is not consulted here).
    let cache = FragAssoc::new();
    let reverse = Nat64ReverseInfo {
        orig_src_v6: orig_client_v6,
        orig_dst_v6,
    };
    let decision = frag_test_decision(Nat64State::forward_decision(snat_v4, server_v4, 5000));
    cache.install(kf, decision, Some(reverse), 2_000, 1, 0);
    let (_hit, rev) = cache
        .lookup(&kn, 2_400, 1, |_| true)
        .expect("reverse non-first inherits");
    assert_eq!(
        rev,
        Some(reverse),
        "non-first reply fragment inherits reverse info"
    );

    // Translate the non-first reply fragment L3-only. RED-on-revert: forcing
    // `write_v4_to_v6_nonfirst_into` back to `None` fails this.
    let mut out = vec![0u8; nonfirst.len() + 64];
    let n = write_v4_to_v6_nonfirst_into(&mut out, &nonfirst, orig_dst_v6, orig_client_v6)
        .expect("non-first v4 fragment translates (inherited)");
    let v6 = &out[..n];
    assert_eq!(v6[0] >> 4, 6, "output is IPv6");
    assert_eq!(
        &v6[8..24],
        &orig_dst_v6.octets(),
        "reply src = prefix::server"
    );
    assert_eq!(
        &v6[24..40],
        &orig_client_v6.octets(),
        "reply dst = original client"
    );
    assert_eq!(v6[6], 44, "Fragment Header inserted");
    assert_eq!(
        u32::from_be_bytes([v6[44], v6[45], v6[46], v6[47]]),
        u32::from(ident),
        "v6 ident = v4 16-bit ident zero-extended",
    );
    let fw = u16::from_be_bytes([v6[42], v6[43]]);
    assert_eq!(fw >> 3, 120, "offset preserved verbatim");
    assert_eq!(fw & 1, 0, "MF copied (last fragment)");
    // Payload copied verbatim (everything after the v4 20-byte header).
    assert_eq!(
        &v6[48..n],
        &nonfirst[20..],
        "payload copied verbatim, no L4 touch"
    );
}

#[test]
fn nat64_frag_assoc_nonfirst_without_first_misses_and_drops() {
    // A non-first fragment with NO installed first fragment MISSES -> the caller
    // drops it fail-closed (#4617). The existing first-path translator also
    // still drops a non-first fragment (no association => never L3-translated).
    let cache = FragAssoc::new();
    let src_v6: Ipv6Addr = "2001:db8::5".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c000:0205".parse().unwrap();
    let nonfirst = make_ipv6_frag_udp(src_v6, dst_v6, 0, 0, &[0u8; 16], 100, false, 0x9999);
    let kn = nonfirst_fragment_key(&nonfirst, libc::AF_INET6, frag_test_authority()).expect("key");
    assert!(
        cache.lookup(&kn, 10, 1, |_| true).is_none(),
        "orphan non-first fragment misses"
    );
    let snat = Ipv4Addr::new(198, 51, 100, 5);
    let dst = Ipv4Addr::new(192, 0, 2, 5);
    assert!(
        translate_v6_to_v4(&nonfirst, snat, dst, false).is_none(),
        "an unassociated non-first fragment is still dropped by the first-path translator",
    );
}

#[test]
fn nat64_frag_assoc_cache_is_bounded() {
    // Fill every shard to its hard ceiling using two independently capped
    // sources, then verify a third source cannot grow or evict from it.
    let cache = FragAssoc::new();
    let dst = IpAddr::V6("64:ff9b::0808:0808".parse().unwrap());
    let family = libc::AF_INET6 as u8;
    let ceiling = FRAG_SHARDS * FRAG_CAP_PER_SHARD;
    let mut sources_by_shard = vec![Vec::new(); FRAG_SHARDS];
    for tail in 1..=u16::MAX {
        let src = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, tail));
        let key = FragKey {
            addr_family: family,
            src,
            dst,
            ident: 0,
            protocol: PROTO_UDP,
            authority: frag_test_authority(),
        };
        let shard = frag_shard_index(&key);
        if sources_by_shard[shard].len() < 3 {
            sources_by_shard[shard].push(src);
        }
        if sources_by_shard.iter().all(|sources| sources.len() == 3) {
            break;
        }
    }
    assert!(
        sources_by_shard.iter().all(|sources| sources.len() == 3),
        "find three sources in every shard"
    );
    let decision = frag_test_decision(Nat64State::forward_decision(
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        5000,
    ));
    // #14321: the two filling sources sit in DIFFERENT zones so each fills
    // its own 32-entry per-zone quota and the shard still reaches 64.
    let make_key = |src, ident, authority| FragKey {
        addr_family: family,
        src,
        dst,
        ident,
        protocol: PROTO_UDP,
        authority,
    };
    for sources in &sources_by_shard {
        for (i, &src) in sources[..2].iter().enumerate() {
            let authority = if i == 0 {
                frag_test_authority()
            } else {
                frag_other_authority()
            };
            for ident in 0..FRAG_CAP_PER_SESSION_PER_SHARD as u32 {
                cache.install(make_key(src, ident, authority), decision, None, 1_000, 1, 0);
            }
        }
    }
    assert_eq!(cache.len(), ceiling, "every shard reaches its fixed cap");
    for sources in &sources_by_shard {
        assert!(
            !cache.install(make_key(sources[2], 0, frag_test_authority()), decision, None, 1_000, 1, 0),
            "a full shard refuses another source rather than evicting"
        );
    }
    assert_eq!(
        cache.len(),
        ceiling,
        "cache must remain bounded to {ceiling} entries"
    );
}
#[test]
fn frag_assoc_consult_requires_admitting_session_incarnation_11058() {
    let key = FragKey {
        addr_family: libc::AF_INET as u8,
        src: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        dst: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        ident: 0x11058,
        protocol: PROTO_UDP,
        authority: frag_test_authority(),
    };
    let session_key = crate::session::SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        src_ip: key.src,
        dst_ip: key.dst,
        src_port: 12345,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let decision = frag_test_decision(Nat64State::forward_decision(
        Ipv4Addr::new(203, 0, 113, 8),
        Ipv4Addr::new(198, 51, 100, 20),
        5000,
    ));
    let session_id = 0x11058;

    let live_cache = FragAssoc::new();
    live_cache.install_with_session(
        key,
        decision,
        None,
        session_key.clone(),
        session_id,
        1_000,
        1,
        0,
    );
    assert!(
        live_cache
            .lookup_with_session(
                &key,
                1_001,
                1,
                |admitted, current_id| admitted == &session_key && current_id == session_id,
                |_| true,
            )
            .is_some(),
        "the exact live admitting session must preserve legitimate fragmented traffic"
    );

    let closed_cache = FragAssoc::new();
    closed_cache.install_with_session(
        key,
        decision,
        None,
        session_key.clone(),
        session_id,
        1_000,
        1,
        0,
    );
    assert!(
        closed_cache
            .lookup_with_session(&key, 1_001, 1, |_, _| false, |_| true)
            .is_none(),
        "a closed admitting session must make later fragments miss"
    );
    assert_eq!(
        closed_cache.len(),
        0,
        "a closed session's association must be removed at consult"
    );

    let reused_cache = FragAssoc::new();
    reused_cache.install_with_session(
        key,
        decision,
        None,
        session_key.clone(),
        session_id,
        1_000,
        1,
        0,
    );
    assert!(
        reused_cache
            .lookup_with_session(
                &key,
                1_001,
                1,
                |admitted, current_id| admitted == &session_key && current_id == session_id + 1,
                |_| true,
            )
            .is_none(),
        "a same-tuple replacement session must not inherit the old session's association"
    );
}

#[test]
fn frag_assoc_shard_hash_seed_defeats_offline_collisions_11058() {
    let dst = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
    let make_key = |src| FragKey {
        addr_family: libc::AF_INET as u8,
        src,
        dst,
        ident: 1,
        protocol: PROTO_UDP,
        authority: frag_test_authority(),
    };
    let victim = make_key(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    let same_low_nibble = make_key(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 17)));
    let attacker_a = make_key(IpAddr::V4(Ipv4Addr::new(198, 51, 1, 9)));
    let attacker_b = make_key(IpAddr::V4(Ipv4Addr::new(198, 51, 1, 25)));
    let legacy_index = |src: IpAddr| {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        let mut mix = |byte: u8| {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        };
        match src {
            IpAddr::V4(ip) => ip.octets().into_iter().for_each(&mut mix),
            IpAddr::V6(ip) => ip.octets().into_iter().for_each(&mut mix),
        }
        (hash as usize) & (FRAG_SHARDS - 1)
    };
    // Offline search against the former fixed FNV low-bit index found this
    // victim and both attack sources in one shard. The .1/.17 pair also keeps
    // the same low nibble, which collided before keyed avalanche.
    let unseeded_shard = legacy_index(victim.src);
    assert_eq!(legacy_index(attacker_a.src), unseeded_shard);
    assert_eq!(legacy_index(attacker_b.src), unseeded_shard);
    assert_eq!(legacy_index(same_low_nibble.src), legacy_index(victim.src));

    // The same fixed inputs separate after high-bit avalanche; a fixed seed
    // keeps this deterministic while production supplies its per-process seed.
    let seeded = 0x0123_4567_89ab_cdef;
    // All eight seed bytes must affect shared-key relationships. Fix the
    // low byte and vary one other byte at a time, matching the reported
    // low-byte-only attacker model.
    for seed_byte in 1..8u32 {
        let mut same_shard = [0usize; 4];
        for high in 0..256u64 {
            let seed = 0x5cu64 | (high << (seed_byte * 8));
            let victim_shard = frag_shard_index_seeded(&victim, seed);
            for (i, key) in [&same_low_nibble, &attacker_a, &attacker_b]
                .iter()
                .enumerate()
            {
                same_shard[i] +=
                    usize::from(frag_shard_index_seeded(key, seed) == victim_shard);
            }
        }
        for (key, hits) in same_shard.iter().enumerate() {
            assert!(
                *hits < 128,
                "seed byte {seed_byte}: key {key} shares victim shard {hits}/256 times"
            );
        }
    }
    let victim_shard = frag_shard_index_seeded(&victim, seeded);
    assert_ne!(
        frag_shard_index_seeded(&same_low_nibble, seeded),
        victim_shard
    );
    assert_ne!(frag_shard_index_seeded(&attacker_a, seeded), victim_shard);
    assert_ne!(frag_shard_index_seeded(&attacker_b, seeded), victim_shard);
    let process_shard = frag_shard_index(&victim);
    assert_eq!(frag_shard_index(&victim), process_shard);
}

#[test]
fn frag_assoc_high_seed_bytes_break_legacy_collisions_12602() {
    let dst = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
    let make_key = |last| FragKey {
        addr_family: libc::AF_INET as u8,
        src: IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)),
        dst,
        ident: 1,
        protocol: PROTO_UDP,
        authority: frag_test_authority(),
    };
    let victim = make_key(1);
    let attackers = [make_key(6), make_key(87), make_key(154)];
    let legacy_index = |src: IpAddr, seed: u64| {
        let mut h = 0xcbf2_9ce4_8422_2325 ^ seed;
        let mut mix = |byte: u8| {
            h ^= u64::from(byte);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        };
        match src {
            IpAddr::V4(ip) => ip.octets().into_iter().for_each(&mut mix),
            IpAddr::V6(ip) => ip.octets().into_iter().for_each(&mut mix),
        }
        (h.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 60) as usize
    };
    let old_shard = legacy_index(victim.src, 0x5c);
    for key in &attackers {
        assert_eq!(
            legacy_index(key.src, 0x5c),
            old_shard,
            "fixed-low-byte fixture must collide under the former seeded index"
        );
    }
    for seed_byte in 1..8u32 {
        let mut same_shard = [0usize; 3];
        for high in 0..256u64 {
            let seed = 0x5cu64 | (high << (seed_byte * 8));
            let victim_shard = frag_shard_index_seeded(&victim, seed);
            for (i, key) in attackers.iter().enumerate() {
                same_shard[i] +=
                    usize::from(frag_shard_index_seeded(key, seed) == victim_shard);
            }
        }
        for (key, hits) in same_shard.iter().enumerate() {
            assert!(
                *hits < 64,
                "seed byte {seed_byte}: legacy-colliding key {key} shares shard {hits}/256 times"
            );
        }
    }
}

#[test]
fn frag_assoc_quota_is_admitting_session_scoped_11058() {
    // A sender spoofs the victim's claimed source and fills its own session
    // quota before the legitimate session's first fragment arrives. The
    // verified admitting-session identity must keep those quotas independent.
    assert!(
        FRAG_CAP_PER_SESSION_PER_SHARD < FRAG_CAP_PER_SHARD,
        "a session quota below shard capacity leaves bounded shared capacity"
    );
    let cache = FragAssoc::new();
    let claimed_src = IpAddr::V6("2001:db8::1071".parse().unwrap());
    let dst = IpAddr::V6("64:ff9b::0808:0808".parse().unwrap());
    let make_key = |ident| FragKey {
        addr_family: libc::AF_INET6 as u8,
        src: claimed_src,
        dst,
        ident,
        protocol: PROTO_UDP,
        authority: frag_test_authority(),
    };
    let session_for = |src_port| crate::session::SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_UDP,
        src_ip: claimed_src,
        dst_ip: dst,
        src_port,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let attacker_session = session_for(31_001);
    let victim_session = session_for(42_002);
    let decision = frag_test_decision(Nat64State::forward_decision(
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        5000,
    ));

    for ident in 0..FRAG_CAP_PER_SESSION_PER_SHARD as u32 {
        cache.install_with_session(
            make_key(ident),
            decision,
            None,
            attacker_session.clone(),
            101,
            1_000,
            1,
            0,
        );
    }
    assert_eq!(
        cache.len(),
        FRAG_CAP_PER_SESSION_PER_SHARD,
        "the attacker filled its own session quota first"
    );

    // #14321: the victim arrives in a different zone, so it also holds an
    // independent per-zone quota; the assertion below is about the
    // admitting-session quota, which the zone change does not weaken
    // (both quotas must independently admit the victim).
    let victim_key = FragKey {
        authority: frag_other_authority(),
        ..make_key(FRAG_CAP_PER_SESSION_PER_SHARD as u32)
    };
    cache.install_with_session(
        victim_key,
        decision,
        None,
        victim_session.clone(),
        202,
        1_000,
        1,
        0,
    );
    assert_eq!(
        cache.len(),
        FRAG_CAP_PER_SESSION_PER_SHARD + 1,
        "a spoofed claimed source must not spend the victim session's quota"
    );
    assert!(
        cache.lookup(&victim_key, 1_001, 1, |_| true).is_some(),
        "the victim's first-fragment association is admitted after the spoof flood"
    );
    assert!(
        cache.lookup(&make_key(0), 1_001, 1, |_| true).is_some(),
        "the spoofing session's earlier live association remains intact"
    );

    // #16593: at its own quota the attacker recycles its OWN oldest
    // association instead of being refused \u2014 the new key installs, the
    // session's total stays at quota, and no other session is displaced.
    let recycled_key = make_key((FRAG_CAP_PER_SESSION_PER_SHARD + 1) as u32);
    let evicted = cache.install_with_session(
        recycled_key,
        decision,
        None,
        attacker_session,
        101,
        1_000,
        1,
        0,
    );
    assert!(evicted, "#16593: own-quota recycle must report the live eviction");
    assert_eq!(
        cache.len(),
        FRAG_CAP_PER_SESSION_PER_SHARD + 1,
        "one session cannot exceed its own bounded quota (recycle keeps it at quota)"
    );
    assert!(
        cache.lookup(&recycled_key, 1_001, 1, |_| true).is_some(),
        "#16593: the over-quota association installs by recycling its own oldest"
    );
    // The pre-recycle lookups above hit-refreshed ident 0 to the back
    // (lookup is LRU), so the least-recently-touched own entry \u2014 ident 1
    // \u2014 is the recycle victim, and ident 0 survives.
    assert!(
        cache.lookup(&make_key(1), 1_001, 1, |_| true).is_none(),
        "#16593: the session's oldest (least-recently-touched) association is the recycle victim"
    );
    assert!(
        cache.lookup(&make_key(0), 1_001, 1, |_| true).is_some(),
        "#16593: a recently-hit own association survives the recycle"
    );
    assert!(
        cache.lookup(&victim_key, 1_001, 1, |_| true).is_some(),
        "#16593: recycling never touches another session's association"
    );
}


#[test]
fn frag_assoc_zone_quota_cannot_starve_other_zone_14321() {
    // #14321: many admitted sessions in zone 9 fill that zone's per-shard
    // quota (32); a session in zone 3 sharing the shard must still install.
    // install() uses one synthetic session, so use distinct admitting
    // sessions per ident via install_with_session (per-session cap is also
    // 32 — one session per ident keeps it non-binding).
    let cache = FragAssoc::new();
    let src = IpAddr::V6("2001:db8::4321".parse().unwrap());
    let dst = IpAddr::V6("64:ff9b::0808:0808".parse().unwrap());
    let family = libc::AF_INET6 as u8;
    let idents = frag_idents_in_one_shard(src, dst, family, FRAG_CAP_PER_ZONE_PER_SHARD + 2);
    let decision = frag_test_decision(Nat64State::forward_decision(
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        5000,
    ));
    let mk = |ident: u32, authority: FragAuthority| FragKey {
        addr_family: family,
        src,
        dst,
        ident,
        protocol: PROTO_UDP,
        authority,
    };
    let session_for = |port: u16| crate::session::SessionKey {
        addr_family: family,
        protocol: PROTO_UDP,
        src_ip: src,
        dst_ip: dst,
        src_port: port,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    // Fill zone 9 (frag_other_authority) to its quota, one session per ident.
    for (i, &ident) in idents[..FRAG_CAP_PER_ZONE_PER_SHARD].iter().enumerate() {
        cache.install_with_session(
            mk(ident, frag_other_authority()),
            decision,
            None,
            session_for(10_000 + i as u16),
            900 + i as u64,
            1_000,
            1,
            0,
        );
    }
    assert_eq!(cache.len(), FRAG_CAP_PER_ZONE_PER_SHARD, "zone-9 fill reaches its quota");
    // Zone 9 over-quota: a new zone-9 session is refused fail-closed.
    let refused = mk(idents[FRAG_CAP_PER_ZONE_PER_SHARD], frag_other_authority());
    cache.install_with_session(refused, decision, None, session_for(20_000), 999, 1_000, 1, 0);
    assert!(cache.lookup(&refused, 1_001, 1, |_| true).is_none(),
        "zone-9 over-quota association must be refused");
    assert_eq!(cache.len(), FRAG_CAP_PER_ZONE_PER_SHARD, "refusal must not evict");
    // Victim in zone 3 (frag_test_authority) still installs and hits.
    let victim = mk(idents[FRAG_CAP_PER_ZONE_PER_SHARD + 1], frag_test_authority());
    cache.install_with_session(victim, decision, None, session_for(30_000), 1000, 1_000, 1, 0);
    assert!(cache.lookup(&victim, 1_001, 1, |_| true).is_some(),
        "zone-3 victim must not be starved by zone-9 fill");
}

#[test]
fn frag_assoc_sustained_rate_recycles_own_oldest_16593() {
    // #16593 acceptance: one session at 200 two-fragment datagrams/s for
    // 10 s (2000 datagrams) must have 0 tail misses. Pre-fix the 32-entry
    // per-session quota refused every datagram past the first 32 until
    // their 2 s TTL expired (~1840 misses); own-oldest recycling admits
    // each new head by displacing only that session's oldest entry.
    // Two test variants are driven: one uses the explicit release hook to
    // model completed trains; the other leaves entries for own-oldest recycle.
    // Production completion coverage is exercised by the #17720 regressions.
    use std::sync::atomic::Ordering;
    let src = IpAddr::V6("2001:db8::593".parse().unwrap());
    let dst = IpAddr::V6("64:ff9b::0808:0808".parse().unwrap());
    let family = libc::AF_INET6 as u8;
    let decision = frag_test_decision(Nat64State::forward_decision(
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        5000,
    ));
    let session = crate::session::SessionKey {
        addr_family: family,
        protocol: PROTO_UDP,
        src_ip: src,
        dst_ip: dst,
        src_port: 40000,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let mk = |ident: u32| FragKey {
        addr_family: family,
        src,
        dst,
        ident,
        protocol: PROTO_UDP,
        authority: frag_test_authority(),
    };
    for release_on_tail in [true, false] {
        let cache = FragAssoc::new();
        let refusals_before = FRAG_QUOTA_REFUSALS.load(Ordering::Relaxed);
        let mut misses = 0usize;
        // 200 datagrams/s for 10 s: datagram i at t = i * 5 ms.
        for i in 0..2000u32 {
            let now = 1_000_000_000u64 + u64::from(i) * 5_000_000;
            let key = mk(i);
            cache.install_with_session(key, decision, None, session.clone(), 77, now, 1, 0);
            if cache.lookup(&key, now + 1, 1, |_| true).is_none() {
                misses += 1;
            } else if release_on_tail {
                assert!(cache.release(&key), "installed association must release");
            }
        }
        assert_eq!(misses, 0, "#16593: sustained 200/s flow must have 0 tail misses (release={release_on_tail})");
        assert!(cache.len() <= FRAG_CAP_PER_SESSION_PER_SHARD, "session stays within its quota");
        assert_eq!(
            FRAG_QUOTA_REFUSALS.load(Ordering::Relaxed) - refusals_before,
            0,
            "#16593: a single busy session must never be quota-refused"
        );
    }
    // A zone-quota refusal (new session, session_len=0) is still counted
    // and fail-closed: recycling only ever helps the session at its OWN
    // quota. Covered by frag_assoc_zone_quota_cannot_starve_other_zone_14321
    // for the admission outcome; here the counter must move.
    let cache = FragAssoc::new();
    let idents = frag_idents_in_one_shard(src, dst, family, FRAG_CAP_PER_ZONE_PER_SHARD + 1);
    let session_for = |port: u16| crate::session::SessionKey {
        addr_family: family,
        protocol: PROTO_UDP,
        src_ip: src,
        dst_ip: dst,
        src_port: port,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    for (i, &ident) in idents[..FRAG_CAP_PER_ZONE_PER_SHARD].iter().enumerate() {
        let key = FragKey { authority: frag_other_authority(), ..mk(ident) };
        cache.install_with_session(key, decision, None, session_for(10_000 + i as u16), 900 + i as u64, 1_000, 1, 0);
    }
    let refusals_before = FRAG_QUOTA_REFUSALS.load(Ordering::Relaxed);
    let refused = FragKey { authority: frag_other_authority(), ..mk(idents[FRAG_CAP_PER_ZONE_PER_SHARD]) };
    let evicted = cache.install_with_session(refused, decision, None, session_for(20_000), 999, 1_000, 1, 0);
    assert!(!evicted, "zone refusal must not report a live eviction");
    assert!(cache.lookup(&refused, 1_001, 1, |_| true).is_none(), "zone refusal stays fail-closed");
    assert_eq!(FRAG_QUOTA_REFUSALS.load(Ordering::Relaxed) - refusals_before, 1, "#16593: zone/shard refusals must be counted");
}

#[test]
fn frag_assoc_mf0_tail_waits_for_missing_middle_17720() {
    let src = Ipv4Addr::new(192, 0, 2, 17);
    let dst = Ipv4Addr::new(198, 51, 100, 23);
    let fragment = |offset_units: u16, more: bool, payload_len: usize| {
        let total_len = 20 + payload_len;
        let mut packet = vec![0; total_len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        packet[4..6].copy_from_slice(&0x1772u16.to_be_bytes());
        let frag_word = offset_units | if more { 0x2000 } else { 0 };
        packet[6..8].copy_from_slice(&frag_word.to_be_bytes());
        packet[9] = PROTO_UDP;
        packet[12..16].copy_from_slice(&src.octets());
        packet[16..20].copy_from_slice(&dst.octets());
        packet
    };
    let head = fragment(0, true, 16);
    let tail = fragment(4, false, 8);
    let middle = fragment(2, true, 16);
    let authority = frag_test_authority();
    let key = first_fragment_key(&head, libc::AF_INET, authority).expect("head key");
    let head_range = crate::fragment_assoc::fragment_range(&head, libc::AF_INET, authority)
        .expect("head range");
    let tail_range = crate::fragment_assoc::fragment_range(&tail, libc::AF_INET, authority)
        .expect("tail range");
    let middle_range = crate::fragment_assoc::fragment_range(&middle, libc::AF_INET, authority)
        .expect("middle range");
    let session = crate::session::SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        src_ip: key.src,
        dst_ip: key.dst,
        src_port: 12345,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let cache = FragAssoc::new();
    let decision = frag_test_decision(NatDecision::default());
    cache.install_with_session_and_range(
        key,
        decision,
        None,
        session,
        1,
        1_000,
        1,
        0,
        Some(head_range),
    );

    // Arrival order head, terminal tail, middle: tail alone cannot prove that
    // the [16,32) range exists, so the still-needed middle must hit the entry.
    assert!(cache.lookup(&key, 1_001, 1, |_| true).is_some(), "tail consult must hit before recording");
    assert!(!cache.record_fragment(&key, tail_range));
    assert_eq!(cache.len(), 1, "incomplete coverage must retain the association");
    assert!(
        cache.lookup(&key, 1_002, 1, |_| true).is_some(),
        "the reordered middle must still inherit the admitted decision"
    );
    assert!(cache.record_fragment(&key, middle_range));
    assert_eq!(cache.len(), 0, "the complete prefix releases the association");
}

#[test]
fn frag_assoc_mf0_tail_releases_after_middle_coverage_17720() {
    let src = Ipv4Addr::new(192, 0, 2, 18);
    let dst = Ipv4Addr::new(198, 51, 100, 24);
    let fragment = |offset_units: u16, more: bool, payload_len: usize| {
        let total_len = 20 + payload_len;
        let mut packet = vec![0; total_len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        packet[4..6].copy_from_slice(&0x1773u16.to_be_bytes());
        let frag_word = offset_units | if more { 0x2000 } else { 0 };
        packet[6..8].copy_from_slice(&frag_word.to_be_bytes());
        packet[9] = PROTO_UDP;
        packet[12..16].copy_from_slice(&src.octets());
        packet[16..20].copy_from_slice(&dst.octets());
        packet
    };
    let head = fragment(0, true, 16);
    let middle = fragment(2, true, 16);
    let tail = fragment(4, false, 8);
    let authority = frag_test_authority();
    let key = first_fragment_key(&head, libc::AF_INET, authority).expect("head key");
    let range = |packet: &[u8]| {
        crate::fragment_assoc::fragment_range(packet, libc::AF_INET, authority)
            .expect("fragment range")
    };
    let session = crate::session::SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        src_ip: key.src,
        dst_ip: key.dst,
        src_port: 12345,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let cache = FragAssoc::new();
    let decision = frag_test_decision(NatDecision::default());
    cache.install_with_session_and_range(
        key,
        decision,
        None,
        session,
        1,
        1_000,
        1,
        0,
        Some(range(&head)),
    );

    // Control order head, middle, terminal: coverage is still recorded in
    // network-byte order and the association is released by the final consult.
    assert!(cache.lookup(&key, 1_001, 1, |_| true).is_some());
    assert!(!cache.record_fragment(&key, range(&middle)));
    assert!(cache.lookup(&key, 1_002, 1, |_| true).is_some());
    assert!(cache.lookup(&key, 1_003, 1, |_| true).is_some(), "tail consult must hit before recording");
    assert!(cache.record_fragment(&key, range(&tail)));
    assert_eq!(cache.len(), 0, "terminal completion releases the association");
    assert!(cache.lookup(&key, 1_004, 1, |_| true).is_none());
}

#[test]
fn frag_range_uses_non_atomic_ipv6_header_after_atomic_prefix_17720() {
    // A leading atomic Fragment header must not shift the payload start used
    // for the following real fragmented datagram.
    let mut packet = vec![0u8; 72];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&32u16.to_be_bytes());
    packet[6] = 44;
    packet[7] = 64;

    // Atomic prefix header: its Next Header points at the actual fragment.
    packet[40] = 44;
    packet[44..48].copy_from_slice(&0x1111_1111u32.to_be_bytes());
    // Non-atomic head: 16 bytes of fragmentable payload follow this header.
    packet[48] = PROTO_UDP;
    packet[50..52].copy_from_slice(&1u16.to_be_bytes());
    packet[52..56].copy_from_slice(&0x2222_2222u32.to_be_bytes());

    let range = crate::fragment_assoc::fragment_range(
        &packet,
        libc::AF_INET6,
        frag_test_authority(),
    )
    .expect("real fragment range after atomic prefix");
    assert_eq!(
        range,
        crate::fragment_assoc::FragmentRange {
            start: 0,
            end: 16,
            more: true,
        },
        "geometry must start after the selected non-atomic Fragment header"
    );
}

#[test]
fn nat64_frag_assoc_ttl_evicts() {
    // The association expires after the short TTL and is pruned on the next
    // consult. RED-on-revert: dropping the `retain(deadline > now)` prune (or the
    // deadline field) makes the expired entry still hit.
    let cache = FragAssoc::new();
    let key = FragKey {
        addr_family: libc::AF_INET6 as u8,
        src: IpAddr::V6("2001:db8::1".parse().unwrap()),
        dst: IpAddr::V6("64:ff9b::0808:0808".parse().unwrap()),
        ident: 7,
        protocol: PROTO_UDP,
        authority: frag_test_authority(),
    };
    let decision = frag_test_decision(Nat64State::forward_decision(
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        5000,
    ));
    cache.install(key, decision, None, 1_000, 1, 0);
    assert_eq!(cache.len(), 1);
    // Still within the TTL window: hit.
    assert!(
        cache
            .lookup(&key, 1_000 + FRAG_TTL_NS - 1, 1, |_| true)
            .is_some()
    );
    // Past the (refreshed) TTL with no intervening hit: pruned + miss.
    cache.install(key, decision, None, 1_000, 1, 0);
    assert!(
        cache
            .lookup(&key, 1_000 + FRAG_TTL_NS + 1, 1, |_| true)
            .is_none(),
        "expired association must miss",
    );
    assert_eq!(cache.len(), 0, "expired entry pruned");
}
#[test]
fn frag_assoc_absolute_lifetime_bounds_continuous_stream_9901() {
    // #9901 (F-010) REPRO: `lookup` re-stamps the idle deadline on every hit,
    // so a stream of non-first fragments spaced under the 2s TTL held the
    // first fragment's permit open indefinitely. The absolute lifetime caps
    // that hold at FRAG_MAX_LIFETIME_NS measured from install, however fresh
    // the idle clock is. RED pre-fix: the t0+MAX+1 lookup still hits.
    use std::sync::atomic::Ordering;
    let cache = FragAssoc::new();
    let key = FragKey {
        addr_family: libc::AF_INET6 as u8,
        src: IpAddr::V6("2001:db8::1".parse().unwrap()),
        dst: IpAddr::V6("64:ff9b::0808:0808".parse().unwrap()),
        ident: 7,
        protocol: PROTO_UDP,
        authority: frag_test_authority(),
    };
    let decision = frag_test_decision(Nat64State::forward_decision(
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        5000,
    ));
    let t0 = 1_000u64;
    cache.install(key, decision, None, t0, 1, 0);
    // A hit every second: each is inside the refreshed 2s idle window, so
    // every one of these must hit both pre- and post-fix.
    for s in 1..FRAG_MAX_LIFETIME_NS / 1_000_000_000 {
        assert!(
            cache.lookup(&key, t0 + s * 1_000_000_000, 1, |_| true).is_some(),
            "idle-fresh consult at +{s}s must hit",
        );
    }
    let evicted_before = FRAG_MAX_LIFETIME_EVICTIONS.load(Ordering::Relaxed);
    // Past the absolute lifetime with a freshly re-stamped idle deadline:
    // the association is over and the consult misses.
    assert!(
        cache.lookup(&key, t0 + FRAG_MAX_LIFETIME_NS + 1, 1, |_| true).is_none(),
        "#9901: a continuously refreshed association must still expire at its \
         absolute lifetime; the idle re-stamp must not extend it",
    );
    assert_eq!(cache.len(), 0, "absolute-expired entry pruned");
    assert_eq!(
        FRAG_MAX_LIFETIME_EVICTIONS.load(Ordering::Relaxed) - evicted_before,
        1,
        "the absolute bound firing must be observable",
    );
}

#[test]
fn frag_assoc_reinstall_restarts_absolute_lifetime_9901() {
    // #9901 (F-010): only a FRESH first fragment re-admitted through current
    // enforcement restarts the absolute clock. A re-install at +9s carries
    // the association to +19s, not +10s — and the re-installed association
    // still expires absolutely (consults alone never extend it).
    let cache = FragAssoc::new();
    let key = FragKey {
        addr_family: libc::AF_INET6 as u8,
        src: IpAddr::V6("2001:db8::1".parse().unwrap()),
        dst: IpAddr::V6("64:ff9b::0808:0808".parse().unwrap()),
        ident: 9,
        protocol: PROTO_UDP,
        authority: frag_test_authority(),
    };
    let decision = frag_test_decision(Nat64State::forward_decision(
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        5000,
    ));
    let t0 = 1_000_000u64;
    cache.install(key, decision, None, t0, 1, 0);
    // Keep the association idle-fresh with a hit every second to +9s.
    for s in 1..=9u64 {
        assert!(
            cache.lookup(&key, t0 + s * 1_000_000_000, 1, |_| true).is_some(),
            "precondition: idle-fresh consult at +{s}s hits",
        );
    }
    cache.install(key, decision, None, t0 + 9_000_000_000, 1, 0);
    // Stay idle-fresh past the ORIGINAL absolute deadline (+10s): only the
    // restarted clock keeps these hitting.
    for s in 10..=18u64 {
        assert!(
            cache.lookup(&key, t0 + s * 1_000_000_000, 1, |_| true).is_some(),
            "a re-admitted first fragment restarts the absolute clock (+{s}s)",
        );
    }
    // At exactly +19s the re-installed association is 10s old and idle-fresh:
    // the absolute bound — not the idle TTL — denies it.
    assert!(
        cache.lookup(&key, t0 + 19_000_000_000, 1, |_| true).is_none(),
        "the re-installed association still expires absolutely",
    );
}

#[test]
fn frag_assoc_absolute_reclaim_frees_shard_slots_9901() {
    // #9901 (F-010): install-time reclaim must treat an absolute-expired but
    // idle-fresh entry as dead space, not a live victim. A session's association
    // quota is capped within each source-based shard; expired entries are
    // pruned before refusing a new association.
    let src: IpAddr = "2001:db8::1".parse().unwrap();
    let dst: IpAddr = "64:ff9b::0808:0808".parse().unwrap();
    let family = libc::AF_INET6 as u8;
    let idents = frag_idents_in_one_shard(src, dst, family, FRAG_CAP_PER_SESSION_PER_SHARD + 1);
    let mk = |ident: u32| FragKey {
        addr_family: family,
        src,
        dst,
        ident,
        protocol: PROTO_UDP,
        authority: frag_test_authority(),
    };
    let decision = frag_test_decision(Nat64State::forward_decision(
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        5000,
    ));
    let cache = FragAssoc::new();
    let t0 = 1_000u64;
    for &ident in &idents[..FRAG_CAP_PER_SESSION_PER_SHARD] {
        cache.install(mk(ident), decision, None, t0, 1, 0);
    }
    // Touch every entry every second to +9s: idle-fresh (deadline +11s) but
    // absolutely old.
    for s in 1..=9u64 {
        for &ident in &idents[..FRAG_CAP_PER_SESSION_PER_SHARD] {
            assert!(
                cache
                    .lookup(&mk(ident), t0 + s * 1_000_000_000, 1, |_| true)
                    .is_some()
            );
        }
    }
    let new_key = mk(idents[FRAG_CAP_PER_SESSION_PER_SHARD]);
    cache.install(new_key, decision, None, t0 + 10_500_000_000, 1, 0);
    assert_eq!(
        cache.len(),
        1,
        "#9901: install reclaim removes all associations past absolute lifetime"
    );
    assert!(
        cache
            .lookup(&new_key, t0 + 10_500_000_001, 1, |_| true)
            .is_some(),
        "an association can use a slot reclaimed from absolute-expired entries"
    );
}

/// Collect `count` distinct identifiers that map to one shard for a fixed
/// source. Each source's identifiers stay together, making quota fixtures
/// explicit about their shared-shard setup.
fn frag_idents_in_one_shard(src: IpAddr, dst: IpAddr, family: u8, count: usize) -> Vec<u32> {
    let mut out = Vec::with_capacity(count);
    let target = frag_shard_index(&FragKey {
        addr_family: family,
        src,
        dst,
        ident: 0,
        protocol: PROTO_UDP,
        authority: frag_test_authority(),
    });
    let mut ident: u32 = 0;
    while out.len() < count && ident < 1_000_000 {
        let key = FragKey {
            addr_family: family,
            src,
            dst,
            ident,
            protocol: PROTO_UDP,
            authority: frag_test_authority(),
        };
        if frag_shard_index(&key) == target {
            out.push(ident);
        }
        ident += 1;
    }
    assert!(
        out.len() == count,
        "wanted {count} colliding idents, found {}",
        out.len(),
    );
    out
}

/// Collect distinct source addresses that hash to the same fragment shard.
/// This lets cap tests create separate admitting-session identities sharing
/// one shard without depending on a particular hash result.
fn frag_sources_in_one_shard(seed: IpAddr, dst: IpAddr, family: u8, count: usize) -> Vec<IpAddr> {
    let make_key = |src| FragKey {
        addr_family: family,
        src,
        dst,
        ident: 0,
        protocol: PROTO_UDP,
        authority: frag_test_authority(),
    };
    let target = frag_shard_index(&make_key(seed));
    let mut sources = Vec::with_capacity(count);
    sources.push(seed);
    for tail in 1..=u16::MAX {
        let source = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, tail));
        if source != seed && frag_shard_index(&make_key(source)) == target {
            sources.push(source);
            if sources.len() == count {
                break;
            }
        }
    }
    assert_eq!(
        sources.len(),
        count,
        "wanted {count} sources in shard {target}, found {}",
        sources.len(),
    );
    sources
}

#[test]
fn frag_assoc_full_shard_refuses_foreign_eviction_10714() {
    // A session below its quota cannot evict a foreign live entry just because
    // both source addresses collide into a full shard.
    assert_eq!(FRAG_CAP_PER_SESSION_PER_SHARD * 2, FRAG_CAP_PER_SHARD);
    let family = libc::AF_INET6 as u8;
    let dst = IpAddr::V6("64:ff9b::0808:0808".parse().unwrap());
    let sources = frag_sources_in_one_shard(
        IpAddr::V6("2001:db8::1071:4".parse().unwrap()),
        dst,
        family,
        3,
    );
    // #14321: the two filling sources sit in DIFFERENT zones so each fills
    // its own per-zone quota and together they fill the shared shard.
    let authorities = [frag_test_authority(), frag_other_authority()];
    let make_key = |src, ident, authority| FragKey {
        addr_family: family,
        src,
        dst,
        ident,
        protocol: PROTO_UDP,
        authority,
    };
    let decision = frag_test_decision(Nat64State::forward_decision(
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        5000,
    ));
    let cache = FragAssoc::new();
    for ident in 0..FRAG_CAP_PER_SESSION_PER_SHARD as u32 {
        for (i, &source) in sources[..2].iter().enumerate() {
            cache.install(make_key(source, ident, authorities[i]), decision, None, 1_000, 1, 0);
        }
    }
    assert_eq!(
        cache.len(),
        FRAG_CAP_PER_SHARD,
        "two admission-session quotas fill the shared shard"
    );

    let first_source_oldest = make_key(sources[0], 0, authorities[0]);
    let second_source_oldest = make_key(sources[1], 0, authorities[1]);
    let rejected_key = make_key(sources[2], 0, authorities[0]);
    cache.install(rejected_key, decision, None, 1_000, 1, 0);
    assert_eq!(cache.len(), FRAG_CAP_PER_SHARD, "full shard stays bounded");
    assert!(
        cache
            .lookup(&first_source_oldest, 1_001, 1, |_| true)
            .is_some(),
        "the first source's live association survives"
    );
    assert!(
        cache
            .lookup(&second_source_oldest, 1_001, 1, |_| true)
            .is_some(),
        "the second source's live association survives"
    );
    assert!(
        cache.lookup(&rejected_key, 1_001, 1, |_| true).is_none(),
        "the refused source has no association"
    );
}

#[test]
fn nat64_frag_assoc_install_prunes_expired_before_quota_refusal_5447() {
    // #5447: a full session quota containing one live association and expired
    // entries must prune the expired entries before refusing a new first
    // fragment. The live association is preserved, and the new key can use a
    // reclaimed slot.
    //
    // RED-on-revert: removing the prune leaves the session at quota, so the
    // new association is refused and the lookup below misses.
    let src = IpAddr::V6("2001:db8::1".parse().unwrap());
    let dst = IpAddr::V6("64:ff9b::0808:0808".parse().unwrap());
    let family = libc::AF_INET6 as u8;
    let decision = frag_test_decision(Nat64State::forward_decision(
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        5000,
    ));

    let idents = frag_idents_in_one_shard(src, dst, family, FRAG_CAP_PER_SESSION_PER_SHARD + 1);
    let mk = |ident: u32| FragKey {
        addr_family: family,
        src,
        dst,
        ident,
        protocol: PROTO_UDP,
        authority: frag_test_authority(),
    };
    let cache = FragAssoc::new();

    // The LIVE association is installed first and remains idle-fresh until 4xTTL.
    let live_key = mk(idents[0]);
    cache.install(live_key, decision, None, 2 * FRAG_TTL_NS, 1, 0);

    // Fill the rest of this session's quota with entries that expire at TTL.
    for &ident in &idents[1..FRAG_CAP_PER_SESSION_PER_SHARD] {
        cache.install(mk(ident), decision, None, 0, 1, 0);
    }
    assert_eq!(
        cache.len(),
        FRAG_CAP_PER_SESSION_PER_SHARD,
        "session quota filled with 1 live and the rest expired"
    );

    // A new first fragment arrives just past those expired deadlines, but the
    // original live entry is still within its own deadline.
    let flood_now = FRAG_TTL_NS + 1;
    let new_key = mk(idents[FRAG_CAP_PER_SESSION_PER_SHARD]);
    cache.install(new_key, decision, None, flood_now, 1, 0);

    assert!(
        cache
            .lookup(&live_key, flood_now + 1, 1, |_| true)
            .is_some(),
        "#5447: expired entries must be reclaimed before a live session entry"
    );
    assert!(
        cache.lookup(&new_key, flood_now + 1, 1, |_| true).is_some(),
        "new association installed into reclaimed expired space"
    );
}


#[test]
fn nat64_frag_assoc_generation_change_invalidates_stale_association() {
    // #5624: a fragment association is a per-flow deny/NAT64 verdict resolved
    // under ONE config-snapshot generation. The Arc-shared cache survives a
    // config reload (so in-flight datagrams keep translating), but a commit
    // that changes deny/NAT64 rules bumps the generation, and an association
    // minted under the PRIOR generation must NOT keep being hit-refreshed and
    // used to forward fragments the new config might drop. `lookup` REJECTS
    // (treats as a miss + EVICTS) an entry whose stamped generation != the
    // current generation, while a same-generation replay still hits.
    //
    // RED-on-revert: neutralize the generation guard in `FragAssoc::lookup`
    // (e.g. change `if shard[pos].generation != generation` to `if false`) and
    // the post-commit lookup HITS -> the `is_none()` assertion below fails.
    let cache = FragAssoc::new();
    let key = FragKey {
        addr_family: libc::AF_INET6 as u8,
        src: IpAddr::V6("2001:db8::1".parse().unwrap()),
        dst: IpAddr::V6("64:ff9b::0808:0808".parse().unwrap()),
        ident: 0x5624,
        protocol: PROTO_UDP,
        authority: frag_test_authority(),
    };
    let decision = frag_test_decision(Nat64State::forward_decision(
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        5000,
    ));

    // A first fragment installs the association under generation 7.
    let gen0: u64 = 7;
    cache.install(key, decision, None, 1_000, gen0, 0);

    // A same-generation non-first fragment still inherits it (valid same-config
    // reassembly is NOT broken by the guard).
    assert!(
        cache.lookup(&key, 1_100, gen0, |_| true).is_some(),
        "same-generation replay must still hit",
    );

    // A config commit bumps the generation. The stale association (gen 7) must
    // MISS under generation 8 -- the fix.
    let gen1: u64 = 8;
    assert!(
        cache.lookup(&key, 1_200, gen1, |_| true).is_none(),
        "#5624: association from a prior config generation must miss",
    );
    // ...and it was EVICTED, not merely skipped, so it cannot linger to be
    // refreshed by a later same-old-generation consult.
    assert_eq!(
        cache.len(),
        0,
        "stale association evicted on the mismatched lookup",
    );
    assert!(
        cache.lookup(&key, 1_300, gen0, |_| true).is_none(),
        "stale association was evicted, not merely skipped",
    );

    // A NEW first fragment re-admitted under the current config re-establishes
    // the association, and it hits again under the current generation.
    cache.install(key, decision, None, 1_400, gen1, 0);
    assert!(
        cache.lookup(&key, 1_500, gen1, |_| true).is_some(),
        "re-established association under the new generation hits",
    );
}

// ===========================================================================
// #5623: NAT64 SOURCE-eligibility rejection (RFC 6146 §3.5).
//
// A NAT64 translator MUST drop an incoming IPv6 packet whose SOURCE lies within
// a configured Pref64 — a looping/synthesized "already-translated" source (the
// §5 hairpin construction). `classify_ipv6_packet` folds this check ahead of the
// destination match, returning the distinct fail-closed `IneligibleSource`
// BEFORE any allocation/translation. These are the fail-on-revert guards: each
// reject test uses a VALID Pref64 destination, so WITHOUT the source gate the
// classifier would return `MatchReady` (translate) — removing the gate flips the
// assertion RED. The eligible-source test stays green, guarding against
// over-reject of legitimate global-unicast sources.
// ===========================================================================

#[test]
fn nat64_5623_source_lower_pref64_boundary_rejected() {
    let state = Nat64State::from_snapshots(&[well_known_prefix()]);
    // Lower boundary: <prefix>:: — the embedded v4 is 0.0.0.0.
    let src: Ipv6Addr = "64:ff9b::".parse().unwrap();
    // A destination that WOULD translate (MatchReady) if the source were eligible.
    let dst: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap(); // ::198.51.100.50
    assert_eq!(
        state.classify_ipv6_packet(src, dst),
        Nat64Match::IneligibleSource,
        "a lower-boundary Pref64 source (<prefix>::) must be rejected before translation"
    );
    // Counterfactual: without the source gate this destination is MatchReady.
    assert!(
        matches!(state.classify_ipv6_dest(dst), Nat64Match::MatchReady { .. }),
        "the destination alone must be a translate candidate — proves the reject is source-driven"
    );
}

#[test]
fn nat64_5623_source_upper_pref64_boundary_rejected() {
    let state = Nat64State::from_snapshots(&[well_known_prefix()]);
    // Upper boundary: <prefix>::ffff:ffff — the embedded v4 is 255.255.255.255.
    let src: Ipv6Addr = "64:ff9b::ffff:ffff".parse().unwrap();
    let dst: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    assert_eq!(
        state.classify_ipv6_packet(src, dst),
        Nat64Match::IneligibleSource,
        "an upper-boundary Pref64 source (<prefix>::ffff:ffff) must be rejected before translation"
    );
}

#[test]
fn nat64_5623_source_looping_synthesized_rejected() {
    let state = Nat64State::from_snapshots(&[well_known_prefix()]);
    // Looping/synthesized: a source that already claims to be a translated
    // Pref64 address (embedded v4 192.0.2.1). RFC 6146 §5 hairpin-loop input.
    let src: Ipv6Addr = "64:ff9b::c000:0201".parse().unwrap(); // ::192.0.2.1
    let dst: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    assert_eq!(
        state.classify_ipv6_packet(src, dst),
        Nat64Match::IneligibleSource,
        "a looping/synthesized Pref64 source must be rejected before translation"
    );
    // The primitive the caller drops on is also directly asserted, so a gate
    // neutralization that leaves `source_within_pref64` returning false is RED.
    assert!(
        state.source_within_pref64(src),
        "a source inside the configured Pref64 must be flagged ineligible"
    );
}

#[test]
fn nat64_5623_eligible_global_unicast_source_translates() {
    // Over-reject guard: a legitimate global-unicast source OUTSIDE every Pref64
    // must still translate exactly as before — the gate rejects only Pref64
    // sources, never eligible traffic.
    let state = Nat64State::from_snapshots(&[well_known_prefix()]);
    let src: Ipv6Addr = "2001:db8::1".parse().unwrap(); // outside 64:ff9b::/96
    let dst: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap(); // ::198.51.100.50
    match state.classify_ipv6_packet(src, dst) {
        Nat64Match::MatchReady {
            prefix_idx,
            dst_v4,
            dst_v6,
        } => {
            assert_eq!(prefix_idx, 0);
            assert_eq!(dst_v4, Ipv4Addr::new(198, 51, 100, 50));
            assert_eq!(dst_v6, dst);
        }
        other => panic!("expected MatchReady for an eligible source, got {other:?}"),
    }
    assert!(
        !state.source_within_pref64(src),
        "a global-unicast source outside every Pref64 must NOT be flagged ineligible"
    );
}

#[test]
fn nat64_5623_eligible_source_non_nat64_dest_still_routes() {
    // A legitimate source with a NON-NAT64 destination continues ordinary IPv6
    // routing — the source gate does not perturb the no-match path.
    let state = Nat64State::from_snapshots(&[well_known_prefix()]);
    let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst: Ipv6Addr = "2001:db8::2".parse().unwrap(); // not the NAT64 prefix
    assert_eq!(
        state.classify_ipv6_packet(src, dst),
        Nat64Match::NoPrefixMatch
    );
}

// ===========================================================================
// #6475: NAT64 DESTINATION-eligibility rejection (RFC 6052 §3.1).
//
// A NAT64 prefix MUST NOT translate an embedded IPv4 destination that is not
// globally routable. Pre-gate, `match_ipv6_dest` extracted the low 32 bits
// unconditionally, so `64:ff9b::127.0.0.1` classified `MatchReady(127.0.0.1)`
// and — with lo0 configured, whose addresses land in `state.local_v4` —
// resolved LocalDelivery to the localhost-only control plane (gRPC 50051 /
// REST 8080), reachable bidirectionally from any NAT64 client through a minted
// session. `classify_ipv6_dest` now returns the distinct fail-closed
// `IneligibleDestination` BEFORE the pool check, route lookup, policy, or
// `allocate_source`.
//
// These are the fail-on-revert guards: every reject case below is a VALID
// Pref64 destination whose extracted v4 is in a screened class, so WITHOUT the
// gate the classifier returns `MatchReady` (translate) — reverting the gate
// flips each assertion RED. The global-control test stays green, guarding
// against over-reject of a legitimate embedded destination.
// ===========================================================================

/// #6475 helper: assert BOTH classify entry points (the production
/// `classify_ipv6_packet` with an eligible source, and the dest-only
/// `classify_ipv6_dest` used by the degenerate V4-src arm and the #5174
/// MissingNeighbor re-classify) reject the destination as
/// `IneligibleDestination`.
fn assert_dst_ineligible_6475(state: &Nat64State, dst: Ipv6Addr, what: &str) {
    let src: Ipv6Addr = "2001:db8::1".parse().unwrap(); // eligible, outside Pref64
    assert_eq!(
        state.classify_ipv6_packet(src, dst),
        Nat64Match::IneligibleDestination,
        "#6475: {what} embedded in a NAT64 destination must be rejected before translation"
    );
    assert_eq!(
        state.classify_ipv6_dest(dst),
        Nat64Match::IneligibleDestination,
        "#6475: {what} must also be rejected by the dest-only classify"
    );
    // Counterfactual pin: the prefix DOES match and the v4 WOULD have been
    // extracted — the reject is the gate, not a no-match. Without the gate the
    // extracted v4 reaches `MatchReady`, so this assertion pair flips RED.
    assert!(
        state.match_ipv6_dest(dst).is_some(),
        "#6475: {what} still prefix-matches — the gate, not the prefix scan, rejects it"
    );
}

#[test]
fn nat64_6475_dst_this_host_on_this_network_rejected() {
    let state = Nat64State::from_snapshots(&[well_known_prefix()]);
    // 0.0.0.0/8 "this host on this network" (RFC 1122 §3.2.1.3). `<prefix>::`
    // is the embedded-v4 lower boundary (0.0.0.0).
    assert_dst_ineligible_6475(&state, "64:ff9b::".parse().unwrap(), "0.0.0.0 (lower boundary)");
    assert_dst_ineligible_6475(&state, "64:ff9b::1".parse().unwrap(), "0.0.0.1");
    assert_dst_ineligible_6475(
        &state,
        "64:ff9b::ff:ffff".parse().unwrap(),
        "0.255.255.255 (top of 0.0.0.0/8)",
    );
}

#[test]
fn nat64_6475_dst_loopback_rejected() {
    let state = Nat64State::from_snapshots(&[well_known_prefix()]);
    // 127.0.0.0/8 loopback (RFC 1122 §3.2.1.3) — the issue's headline case:
    // `64:ff9b::127.0.0.1` would otherwise LocalDeliver to the localhost-only
    // control plane once lo0 lands in `state.local_v4`.
    assert_dst_ineligible_6475(&state, "64:ff9b::127.0.0.1".parse().unwrap(), "127.0.0.1 loopback");
    assert_dst_ineligible_6475(
        &state,
        "64:ff9b::7fff:ffff".parse().unwrap(),
        "127.255.255.255 (top of 127.0.0.0/8)",
    );
}

#[test]
fn nat64_6475_dst_link_local_rejected() {
    let state = Nat64State::from_snapshots(&[well_known_prefix()]);
    // 169.254.0.0/16 link-local (RFC 3927).
    assert_dst_ineligible_6475(
        &state,
        "64:ff9b::a9fe:0001".parse().unwrap(),
        "169.254.0.1 link-local",
    );
    assert_dst_ineligible_6475(
        &state,
        "64:ff9b::a9fe:fffe".parse().unwrap(),
        "169.254.255.254 link-local",
    );
}

#[test]
fn nat64_6475_dst_multicast_rejected() {
    let state = Nat64State::from_snapshots(&[well_known_prefix()]);
    // 224.0.0.0/4 multicast (RFC 5771) — a translated multicast destination has
    // no unicast FIB/BIB semantics.
    assert_dst_ineligible_6475(&state, "64:ff9b::e000:0001".parse().unwrap(), "224.0.0.1 multicast");
    assert_dst_ineligible_6475(
        &state,
        "64:ff9b::efff:ffff".parse().unwrap(),
        "239.255.255.255 (top of 224.0.0.0/4)",
    );
}

#[test]
fn nat64_6475_dst_reserved_and_limited_broadcast_rejected() {
    let state = Nat64State::from_snapshots(&[well_known_prefix()]);
    // 240.0.0.0/4 reserved (RFC 1112 §4) — subsumes 255.255.255.255/32 limited
    // broadcast; `<prefix>::ffff:ffff` is the embedded-v4 upper boundary.
    assert_dst_ineligible_6475(&state, "64:ff9b::f000:0001".parse().unwrap(), "240.0.0.1 reserved");
    assert_dst_ineligible_6475(
        &state,
        "64:ff9b::ffff:ffff".parse().unwrap(),
        "255.255.255.255 limited broadcast (upper boundary)",
    );
}

#[test]
fn nat64_6475_global_dst_still_translates() {
    // Over-reject guard: a legitimate embedded IPv4 destination must still
    // translate exactly as before. 198.51.100.50 is TEST-NET-2 — RFC 6052 §3.1
    // also names RFC 1918 / RFC 5735 special-use space, but the issue scopes
    // that screening to OPTIONAL (an NSP deployment may legitimately translate
    // to internal v4), so only the listed classes are rejected and TEST-NET /
    // RFC 1918 embedded destinations still classify MatchReady.
    let state = Nat64State::from_snapshots(&[well_known_prefix()]);
    let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap(); // ::198.51.100.50
    match state.classify_ipv6_packet(src, dst) {
        Nat64Match::MatchReady {
            prefix_idx,
            dst_v4,
            dst_v6,
        } => {
            assert_eq!(prefix_idx, 0);
            assert_eq!(dst_v4, Ipv4Addr::new(198, 51, 100, 50));
            assert_eq!(dst_v6, dst);
        }
        other => panic!("expected MatchReady for a global embedded dst, got {other:?}"),
    }
    // 8.8.8.8 — unambiguously global — translates too.
    let dst2: Ipv6Addr = "64:ff9b::808:0808".parse().unwrap();
    assert!(
        matches!(
            state.classify_ipv6_packet(src, dst2),
            Nat64Match::MatchReady { .. }
        ),
        "a global embedded destination (8.8.8.8) must still translate"
    );
    // A non-NAT64 destination is untouched by the gate (still routes as IPv6).
    let plain: Ipv6Addr = "2001:db8::2".parse().unwrap();
    assert_eq!(
        state.classify_ipv6_packet(src, plain),
        Nat64Match::NoPrefixMatch,
        "a non-Pref64 destination must still fall through to IPv6 routing"
    );
}

#[test]
fn nat64_6475_nonglobal_dst_rejected_before_pool_check() {
    // Ordering pin: input validation precedes the capacity/config report — a
    // non-global embedded destination on a prefix with an EMPTY pool reports
    // the distinct `IneligibleDestination`, not `MatchUnavailable`, so the
    // operator counter attributes the reject to the malformed destination.
    let state = Nat64State::from_snapshots(&[NAT64RuleSnapshot {
        name: "no-pool".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec![],
        no_v6_frag_header: false,
        ..Default::default()
    }]);
    let dst: Ipv6Addr = "64:ff9b::127.0.0.1".parse().unwrap();
    assert_eq!(
        state.classify_ipv6_dest(dst),
        Nat64Match::IneligibleDestination,
        "a non-global embedded dst must reject before the empty-pool check"
    );
    // The eligible-dst empty-pool behavior is unchanged (still MatchUnavailable).
    let global_dst: Ipv6Addr = "64:ff9b::808:0808".parse().unwrap();
    assert_eq!(
        state.classify_ipv6_dest(global_dst),
        Nat64Match::MatchUnavailable,
        "a global embedded dst on an empty pool still reports MatchUnavailable"
    );
}

#[test]
fn nat64_6475_embedded_v4_predicate_range_boundaries() {
    // Pin the exact screened ranges at their edges so a mask/range drift (a
    // widened or narrowed class) is RED. Each `true` case sits inside a
    // screened class; each `false` case is the nearest global address outside
    // it.
    let non_global = [
        Ipv4Addr::new(0, 0, 0, 0),          // 0.0.0.0/8 floor
        Ipv4Addr::new(0, 255, 255, 255),    // 0.0.0.0/8 ceiling
        Ipv4Addr::new(127, 0, 0, 0),        // 127.0.0.0/8 floor
        Ipv4Addr::new(127, 255, 255, 255),  // 127.0.0.0/8 ceiling
        Ipv4Addr::new(169, 254, 0, 0),      // 169.254.0.0/16 floor
        Ipv4Addr::new(169, 254, 255, 255),  // 169.254.0.0/16 ceiling
        Ipv4Addr::new(224, 0, 0, 0),        // 224.0.0.0/4 floor
        Ipv4Addr::new(239, 255, 255, 255),  // 224.0.0.0/4 ceiling
        Ipv4Addr::new(240, 0, 0, 0),        // 240.0.0.0/4 floor
        Ipv4Addr::new(255, 255, 255, 255),  // limited broadcast
    ];
    for v4 in non_global {
        assert!(
            Nat64State::embedded_v4_is_non_global(v4),
            "{v4} must be screened as non-global"
        );
    }
    let global = [
        Ipv4Addr::new(1, 0, 0, 0),          // just above 0.0.0.0/8
        Ipv4Addr::new(126, 255, 255, 255),  // just below 127.0.0.0/8
        Ipv4Addr::new(128, 0, 0, 0),        // just above 127.0.0.0/8
        Ipv4Addr::new(169, 253, 255, 255),  // just below 169.254.0.0/16
        Ipv4Addr::new(169, 255, 0, 0),      // just above 169.254.0.0/16
        Ipv4Addr::new(223, 255, 255, 255),  // just below 224.0.0.0/4
        Ipv4Addr::new(8, 8, 8, 8),          // ordinary global unicast
        Ipv4Addr::new(198, 51, 100, 50),    // TEST-NET-2 (not screened, see issue)
        Ipv4Addr::new(192, 168, 0, 1),      // RFC 1918 (not screened, see issue)
        Ipv4Addr::new(10, 0, 0, 1),         // RFC 1918 (not screened, see issue)
    ];
    for v4 in global {
        assert!(
            !Nat64State::embedded_v4_is_non_global(v4),
            "{v4} must NOT be screened as non-global"
        );
    }
}

// === #6876: the NAT64 release must free EVERY prefix holding the flow ===
//
// `release_nat64_allocation_with_mode` sweeps the prefixes but `break`s on the
// first allocator that frees the flow. That is the SAME first-hit break this
// PR REMOVED from the source-NAT release (`release_source_nat_allocation_with_mode`
// in nat/source.rs), where the accompanying comment explains at length that one
// flow can come to be held in TWO allocators and that stopping at the first
// leaves the other holding its `(pool_addr, port)` FOREVER — nothing else
// removes a `live_by_flow` entry (`release_flow` / `rollback_flow` / the
// stale-tuple replace in `reserve_flow` are the only removers, and
// `gc_expired_chunked` sweeps persistent LEASES, not live flows). The NAT64
// twin was left contradicting that reasoning.
//
// Two prefixes come to hold ONE flow with no config edit at all, because the
// reserve is OCCUPANCY-dependent: `reserve_synced_nat64_allocation` takes the
// first prefix whose allocator ACCEPTS. If prefix A's port is transiently held
// by an unrelated local flow, the synced reservation lands in B; when A frees
// and the synced session REFRESHES — every HA session-sync reconnect and every
// periodic re-upsert re-runs the reserve — A now accepts, and the same flow is
// held in A *and* B. One release then frees A and strands B.
//
// The observable is `reserve_nat64_pool_port`'s bool: it returns false when the
// port is still owned by a DIFFERENT live allocation, so a post-release probe
// with a fresh flow answers "is this port still held here" directly, rather
// than inferring it from which port a fresh `allocate_source` happens to hand
// out (a freed port goes on the recycle queue and is NOT reissued immediately —
// see `nat64_4381_release_frees_the_port`'s `assert_ne!`).
//
// FAIL-ON-REVERT: restore the `break` and prefix B's assertion goes RED.
fn shared_pool_prefix(name: &str, pref64: &str) -> NAT64RuleSnapshot {
    NAT64RuleSnapshot {
        name: name.to_string(),
        prefix: pref64.to_string(),
        // BOTH prefixes publish the SAME one-address pool, so a synced
        // `(snat_v4, port)` is a member of both and either allocator can hold
        // it — the precondition for a two-prefix reservation.
        pool_addresses: vec!["198.51.100.1".to_string()],
        no_v6_frag_header: false,
        ..Default::default()
    }
}

#[test]
fn nat64_6876_release_frees_every_prefix_holding_the_flow() {
    let state = Nat64State::from_snapshots(&[
        shared_pool_prefix("nat64-a", "64:ff9b::/96"),
        shared_pool_prefix("nat64-b", "64:ff9b:1::/96"),
    ]);
    let snat = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let key = nat64_synced_key("2001:db8::1");
    let nat = Nat64State::forward_decision(snat, dst_v4, 1024);
    let flow = nat64_synced_flow("2001:db8::1");
    let permit = crate::nat::PersistentNatPermit::AnyRemoteHost;

    // Construct the duplicate-prefix state directly: one synchronized flow
    // has an active BIB lease in both allocators.
    for prefix in &state.prefixes {
        assert!(crate::nat::reserve_nat64_pool_port(
            &prefix.port_allocator,
            flow,
            snat,
            1024,
            0,
            None,
            1,
            crate::nat::NatHolder::Untracked,
        ));
    }

    // One teardown must retire that flow from every prefix allocator.
    release_nat64_allocation(&state, &key, nat, false, 2);
    for prefix in &state.prefixes {
        assert_eq!(
            prefix
                .port_allocator
                .debug_persistent_lease_for_flow(&flow, permit)
                .unwrap()
                .active_flows,
            0,
            "release must clear each prefix's active reference"
        );
    }
}

// ---------------------------------------------------------------------------
// #5798: ingress-authority + protocol scoping of the shared fragment cache.
//
// A fragment-association HIT short-circuits the flowless enforcement arm and
// returns the FIRST fragment's whole SessionDecision (permit + egress + NAT).
// Before #5798 the key was only (family, src, dst, ident), so a non-first
// fragment from ANY security domain that reproduced that tuple inherited the
// first domain's authority — bypassing its own input filter, PBR, zone
// derivation and zone security policy. These are FAIL-ON-REVERT guards: drop a
// field from FragKey (or stop threading it through fragment_fields)
// and the corresponding "must NOT inherit" assertion fires.
// ---------------------------------------------------------------------------

/// Build the (first, non-first) IPv6 UDP fragment pair every #5798 case uses.
fn frag_pair_v6() -> (Vec<u8>, Vec<u8>) {
    let src_v6: Ipv6Addr = "2001:db8::7".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let ident: u32 = 0x5798_0001;
    let first = make_ipv6_frag_udp(src_v6, dst_v6, 1000, 53, &[0xAAu8; 16], 0, true, ident);
    let nonfirst = make_ipv6_frag_udp(src_v6, dst_v6, 0, 0, &[0xBBu8; 24], 185, false, ident);
    (first, nonfirst)
}

fn frag_v6_decision() -> SessionDecision {
    frag_test_decision(Nat64State::forward_decision(
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        5000,
    ))
}

/// A permitted first fragment from domain A must NOT authorize a non-first
/// fragment arriving from domain B. This is the #5798 root: the cross-domain
/// permit-inheritance bypass.
///
/// RED on revert: remove `authority` from `FragKey` (or stop stamping it in
/// `fragment_fields`) and the domain-B lookup HITS — the cross-domain
/// assertion below fails.
#[test]
fn frag_assoc_cross_domain_nonfirst_fragment_does_not_inherit_permit() {
    let (first, nonfirst) = frag_pair_v6();
    let cache = FragAssoc::new();
    let decision = frag_v6_decision();

    // Domain A: the permitted first fragment installs its decision.
    let ka = first_fragment_key(&first, libc::AF_INET6, frag_test_authority())
        .expect("domain-A first-fragment key");
    cache.install(ka, decision, None, 1_000, 1, 0);

    // Domain B: a non-first fragment with the SAME (family, src, dst, ident) —
    // an attacker only has to reproduce a 32-bit fragment ID, which is not an
    // authorization mechanism.
    let kb = nonfirst_fragment_key(&nonfirst, libc::AF_INET6, frag_other_authority())
        .expect("domain-B non-first-fragment key");
    assert_ne!(
        ka, kb,
        "a different ingress domain must build a DIFFERENT key (fail-closed by construction)"
    );
    assert!(
        cache.lookup(&kb, 1_100, 1, |_| true).is_none(),
        "a non-first fragment from another security domain must NOT inherit domain A's permit"
    );

    // Control: the SAME domain still inherits — the fix must not blackhole
    // legitimate fragmented traffic. The cache is Arc-shared across workers, so
    // this also covers "same domain, different worker".
    let ka_nonfirst = nonfirst_fragment_key(&nonfirst, libc::AF_INET6, frag_test_authority())
        .expect("domain-A non-first-fragment key");
    assert_eq!(ka, ka_nonfirst, "same-domain first/non-first share one key");
    assert!(
        cache.lookup(&ka_nonfirst, 1_100, 1, |_| true).is_some(),
        "a same-domain non-first fragment must still inherit (no over-blocking)"
    );
}

/// Each authority DIMENSION must bind on its own. A test that only varied the
/// whole struct could pass while three of the four fields were ignored, so this
/// perturbs one field at a time against a fixed baseline.
///
/// Every iteration carries a POSITIVE CONTROL: the same-authority non-first
/// fragment must HIT the very entry the perturbed one missed. Without it the
/// whole test is satisfied by a cache that never returns a hit — "no
/// association" is the correct answer here often enough that a totally broken
/// lookup would look identical to a correctly discriminating one.
///
/// RED on revert: delete any single field from `FragAuthority` (or from the
/// key's `PartialEq`) and that field's iteration hits.
#[test]
fn frag_assoc_every_authority_dimension_is_load_bearing() {
    let (first, nonfirst) = frag_pair_v6();
    let base = frag_test_authority();
    let decision = frag_v6_decision();

    let perturbations: [(&str, FragAuthority); 5] = [
        (
            "logical ingress interface",
            FragAuthority { ingress_ifindex: base.ingress_ifindex + 1, ..base },
        ),
        (
            "ingress VLAN (two VLAN siblings on one physical port)",
            FragAuthority { ingress_vlan_id: base.ingress_vlan_id + 100, ..base },
        ),
        (
            "ingress inner C-VLAN (two QinQ siblings under one S-VLAN, #20102)",
            FragAuthority { ingress_inner_vlan_id: base.ingress_inner_vlan_id + 200, ..base },
        ),
        (
            "ingress security zone",
            FragAuthority { ingress_zone: base.ingress_zone + 1, ..base },
        ),
        (
            "routing instance / VRF (duplicate address space across VRFs)",
            FragAuthority { routing_table: base.routing_table + 1, ..base },
        ),
    ];

    for (dimension, other) in perturbations {
        // Exactly ONE field differs from the baseline — assert that here rather
        // than trusting the struct-update literals above, so a future edit that
        // accidentally perturbs two fields cannot make a weaker test look like
        // this one.
        let differing = [
            other.ingress_ifindex != base.ingress_ifindex,
            other.ingress_vlan_id != base.ingress_vlan_id,
            other.ingress_inner_vlan_id != base.ingress_inner_vlan_id,
            other.ingress_zone != base.ingress_zone,
            other.routing_table != base.routing_table,
        ]
        .into_iter()
        .filter(|d| *d)
        .count();
        assert_eq!(
            differing, 1,
            "{dimension}: the perturbation must vary exactly one dimension"
        );

        let cache = FragAssoc::new();
        let kf = first_fragment_key(&first, libc::AF_INET6, base).expect("first key");
        cache.install(kf, decision, None, 1_000, 1, 0);

        // POSITIVE CONTROL FIRST: the baseline non-first fragment HITS. Ordered
        // before the negative assertion so a lookup that never returns anything
        // fails here rather than passing the "must not inherit" check for free.
        let kn_base =
            nonfirst_fragment_key(&nonfirst, libc::AF_INET6, base).expect("baseline key");
        assert!(
            cache.lookup(&kn_base, 1_100, 1, |_| true).is_some(),
            "{dimension} control: the SAME-authority non-first fragment must inherit — without \
             this the negative assertion below is also satisfied by a cache that never hits"
        );

        let kn =
            nonfirst_fragment_key(&nonfirst, libc::AF_INET6, other).expect("non-first key");
        assert!(
            cache.lookup(&kn, 1_100, 1, |_| true).is_none(),
            "{dimension} must be part of the association authority; a fragment differing only \
             in it inherited the permit"
        );
        // And the entry the perturbed fragment failed to match is still LIVE —
        // it MISSED, rather than the lookup above having consumed or expired it.
        assert!(
            cache.lookup(&kn_base, 1_200, 1, |_| true).is_some(),
            "{dimension}: the baseline association must survive the cross-authority miss"
        );
    }
}

/// Two datagrams that collide on (src, dst, ident) but carry DIFFERENT
/// upper-layer protocols must not alias — required-fix #2's protocol-in-key.
/// The protocol is read from L3 only (the IPv6 Fragment Header's Next Header /
/// the IPv4 Protocol byte), both of which every fragment carries, so a non-first
/// fragment never has to have its payload interpreted as L4.
///
/// RED on revert: drop `protocol` from `FragKey` and the TCP-labelled
/// non-first fragment inherits the UDP datagram's decision.
#[test]
fn frag_assoc_protocol_collision_does_not_alias() {
    let (first, nonfirst) = frag_pair_v6();
    let cache = FragAssoc::new();
    let decision = frag_v6_decision();

    let kf =
        first_fragment_key(&first, libc::AF_INET6, frag_test_authority()).expect("first key");
    // The builder emits UDP, so the key's protocol must come from the packet —
    // not be defaulted or zeroed.
    assert_eq!(
        kf.protocol, PROTO_UDP,
        "the key's protocol must be parsed from the IPv6 Fragment Header's Next Header"
    );
    cache.install(kf, decision, None, 1_000, 1, 0);

    let kn = nonfirst_fragment_key(&nonfirst, libc::AF_INET6, frag_test_authority())
        .expect("non-first key");
    let collided = FragKey { protocol: PROTO_TCP, ..kn };
    assert!(
        cache.lookup(&collided, 1_100, 1, |_| true).is_none(),
        "a TCP fragment must not inherit a UDP datagram's decision on an ident collision"
    );
    assert!(
        cache.lookup(&kn, 1_100, 1, |_| true).is_some(),
        "the matching-protocol fragment must still inherit"
    );
}

/// The IPv4 side reads its protocol from the header's Protocol byte, which is
/// present in EVERY fragment (unlike the L4 header, which only the first
/// carries). Guards the v4 arm of the same SSOT builder.
///
/// The key comparisons alone would all hold against a cache that never serves a
/// hit, so the second half drives the SAME keys through a real `FragAssoc`
/// — same-domain HIT (the positive control) then cross-domain MISS.
#[test]
fn frag_assoc_v4_key_carries_protocol_and_authority() {
    let server_v4 = Ipv4Addr::new(192, 0, 2, 9);
    let snat_v4 = Ipv4Addr::new(198, 51, 100, 9);
    let ident: u16 = 0x5798;
    let first = make_ipv4_frag_udp(server_v4, snat_v4, 53, 1000, &[0xCCu8; 16], 0, true, ident);
    let nonfirst = make_ipv4_frag_udp(server_v4, snat_v4, 0, 0, &[0xDDu8; 24], 120, false, ident);

    let kf =
        first_fragment_key(&first, libc::AF_INET, frag_test_authority()).expect("v4 first key");
    let kn = nonfirst_fragment_key(&nonfirst, libc::AF_INET, frag_test_authority())
        .expect("v4 non-first key");
    assert_eq!(
        kf.protocol, PROTO_UDP,
        "the v4 key's protocol must come from IPv4 header byte 9"
    );
    assert_eq!(
        kn.protocol, PROTO_UDP,
        "a v4 NON-first fragment carries the same Protocol byte"
    );
    assert_eq!(kf.authority, frag_test_authority(), "authority is stamped");
    assert_eq!(kf, kn, "same domain + protocol still co-locates the datagram");

    // Cross-domain on the v4 arm too.
    let kn_other = nonfirst_fragment_key(&nonfirst, libc::AF_INET, frag_other_authority())
        .expect("v4 non-first key, other domain");
    assert_ne!(
        kf, kn_other,
        "a v4 fragment from another domain must build a different key"
    );

    // Drive the same keys through a real cache. Everything above compares keys
    // and would hold verbatim against a `FragAssoc` that never returns a
    // hit, so the discrimination below needs a positive control to mean
    // anything: same-domain HITS, other-domain MISSES, and the entry the
    // other-domain fragment failed to match is still live afterwards.
    let cache = FragAssoc::new();
    cache.install(kf, frag_v6_decision(), None, 1_000, 1, 0);
    assert!(
        cache.lookup(&kn, 1_100, 1, |_| true).is_some(),
        "control: the same-domain v4 non-first fragment must inherit"
    );
    assert!(
        cache.lookup(&kn_other, 1_100, 1, |_| true).is_none(),
        "a v4 non-first fragment from another domain must NOT inherit"
    );
    assert!(
        cache.lookup(&kn, 1_200, 1, |_| true).is_some(),
        "the v4 association must survive the cross-domain miss (it missed, it did not vanish)"
    );
}

// ---------------------------------------------------------------------------
// #6857: the RUNTIME-ownership fence on the fragment association.
//
// The config-generation fence (#5624) invalidates an association when a commit
// changes deny/NAT64 rules. An RG transition is runtime HA state: it changes no
// config and bumps no snapshot generation, so that fence cannot see it. Without
// a runtime fence a non-first fragment keeps HITTING an association minted while
// this node was forwarding-active, inheriting the earlier permit + egress + NAT
// on a node no longer entitled to grant it — exactly what the #6458 owner-RG
// gate prevents on the enforcement path.
// ---------------------------------------------------------------------------

fn frag_rg_fixture() -> (FragAssoc, FragKey, FragKey, SessionDecision) {
    let src_v6: Ipv6Addr = "2001:db8::1".parse().expect("src");
    let dst_v6: Ipv6Addr = "64:ff9b::808:808".parse().expect("dst");
    let snat_v4 = Ipv4Addr::new(172, 16, 80, 8);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let ident: u32 = 0x0000_BEEF;
    let first = make_ipv6_frag_udp(src_v6, dst_v6, 1000, 53, &[0xAAu8; 16], 0, true, ident);
    let nonfirst = make_ipv6_frag_udp(src_v6, dst_v6, 0, 0, &[0xBBu8; 24], 185, false, ident);
    let kf = first_fragment_key(&first, libc::AF_INET6, frag_test_authority())
        .expect("first-fragment key");
    let kn = nonfirst_fragment_key(&nonfirst, libc::AF_INET6, frag_test_authority())
        .expect("non-first-fragment key");
    assert_eq!(
        kf, kn,
        "#6857 premise: the two fragments must share one key"
    );
    let decision = frag_test_decision(Nat64State::forward_decision(snat_v4, dst_v4, 5000));
    (FragAssoc::new(), kf, kn, decision)
}

/// The property: an association minted under owner RG 3 must MISS once RG 3 is
/// no longer forwarding-active locally.
#[test]
fn frag_assoc_refuses_a_hit_once_the_owner_rg_stops_forwarding_6857() {
    let (cache, kf, kn, decision) = frag_rg_fixture();
    cache.install(kf, decision, None, 1_000, 1, 3);

    assert!(
        cache.lookup(&kn, 1_500, 1, |_| false).is_none(),
        "#6857: a non-first fragment must NOT inherit a permit this node is no \
         longer entitled to grant. The association was minted while owner RG 3 \
         was forwarding-active; it is not any more, and the config-generation \
         fence cannot see that because an RG transition bumps no generation"
    );
}

/// The POSITIVE control, without which the cell above is satisfied by a lookup
/// that refuses everything.
#[test]
fn frag_assoc_still_inherits_while_the_owner_rg_is_forwarding_6857() {
    let (cache, kf, kn, decision) = frag_rg_fixture();
    cache.install(kf, decision, None, 1_000, 1, 3);

    assert!(
        cache.lookup(&kn, 1_500, 1, |rg| rg == 3).is_some(),
        "#6857 CONTROL: an unchanged RG must still inherit — over-blocking here \
         is a fragment blackhole, not a safety improvement"
    );
}

/// owner_rg == 0 means NOT RG-dependent and must NEVER be fenced.
///
/// This is the cell that stops the fix becoming a regression: on a STANDALONE
/// box (no chassis cluster) every resolution has owner RG 0, so a fence that
/// treated 0 as "not entitled" would evict every association on every consult
/// and disable fragment association for the entire non-HA deployment. The
/// predicate below refuses everything, exactly as it would on a box with no HA
/// state at all.
#[test]
fn frag_assoc_with_no_owner_rg_is_not_fenced_6857() {
    let (cache, kf, kn, decision) = frag_rg_fixture();
    cache.install(kf, decision, None, 1_000, 1, 0);

    assert!(
        cache.lookup(&kn, 1_500, 1, |_| false).is_some(),
        "#6857: owner RG 0 is NOT RG-dependent and must not be fenced. A \
         standalone box has no redundancy groups, so fencing on 0 would disable \
         fragment association entirely for every non-HA deployment"
    );
}

/// A refused hit must also EVICT, so the fence is not re-evaluated on every
/// later fragment of a datagram that can never be inherited again.
#[test]
fn frag_assoc_evicts_the_entry_it_refuses_6857() {
    let (cache, kf, kn, decision) = frag_rg_fixture();
    cache.install(kf, decision, None, 1_000, 1, 3);
    assert_eq!(cache.len(), 1, "#6857 premise: the install must be present");

    assert!(cache.lookup(&kn, 1_500, 1, |_| false).is_none());
    assert_eq!(
        cache.len(),
        0,
        "#6857: a refused association must be evicted, not left to be re-judged \
         by every subsequent fragment"
    );
}

/// The two fences are INDEPENDENT: a stale generation must still refuse even
/// while the owner RG is perfectly healthy.
///
/// Without this, a fix that replaced the config fence with the runtime one —
/// rather than adding beside it — would pass every cell above.
#[test]
fn frag_assoc_config_fence_survives_the_rg_fence_6857() {
    let (cache, kf, kn, decision) = frag_rg_fixture();
    cache.install(kf, decision, None, 1_000, 1, 3);

    assert!(
        cache.lookup(&kn, 1_500, 2, |rg| rg == 3).is_none(),
        "#6857: the #5624 config-generation fence must still refuse a \
         stale-generation entry even when the owner RG is forwarding-active. \
         The runtime fence is added BESIDE the config one, not instead of it"
    );
}

// ---------------------------------------------------------------------------
// #6892: the synced NAT64 reserve must pick the prefix by the SAME
// discriminator the ACTIVE node used.
// ---------------------------------------------------------------------------

// TWO prefixes that SHARE one pool address and differ only in prefix_bytes.
//
// This shape is the whole test, and a single-prefix fixture cannot exercise it
// at all: with one prefix, "first prefix whose pool_v4 contains snat_v4" and
// "the prefix whose prefix_bytes match the v6 destination" are the same answer,
// so the defect is invisible. Sharing the pool address is what makes the pool
// scan ambiguous; differing prefix_bytes is what makes the v6 destination
// decisive.
fn shared_pool_prefixes_6892() -> Vec<NAT64RuleSnapshot> {
    vec![
        NAT64RuleSnapshot {
            name: "nat64-a".to_string(),
            prefix: "64:ff9b::/96".to_string(),
            pool_addresses: vec!["198.51.100.1".to_string()],
            no_v6_frag_header: false,
            ..Default::default()
        },
        NAT64RuleSnapshot {
            name: "nat64-b".to_string(),
            // A DIFFERENT Pref64 with the SAME pool address.
            prefix: "2001:db8:64::/96".to_string(),
            pool_addresses: vec!["198.51.100.1".to_string()],
            no_v6_frag_header: false,
            ..Default::default()
        },
    ]
}

fn synced_key_for_dst_6892(client: &str, dst_v6: &str) -> crate::session::SessionKey {
    crate::session::SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: crate::ip_proto::PROTO_TCP,
        src_ip: IpAddr::V6(client.parse().unwrap()),
        dst_ip: IpAddr::V6(dst_v6.parse().unwrap()),
        src_port: 5000,
        dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
    }
}

// FAIL-ON-REVERT: drop the #6892 match_ipv6_dest narrowing and the reserve falls
// back to "first prefix whose pool_v4 contains snat_v4", which is prefix 0 for
// BOTH destinations. The prefix-1 assertion below then goes RED.
//
// This asserts WHICH ALLOCATOR holds the reservation, not merely that a
// reservation happened — the defect is a reservation in the wrong allocator, so
// "it reserved" is satisfied by the buggy path too.
#[test]
fn nat64_6892_synced_reserve_picks_the_prefix_the_active_used() {
    let state = Nat64State::from_snapshots(&shared_pool_prefixes_6892());
    assert_eq!(state.prefixes.len(), 2, "fixture must have two prefixes");
    let snat = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);

    // The active translated a flow whose v6 destination lies in prefix B, so it
    // selected prefix 1 via match_ipv6_dest and reserved in prefix 1's
    // allocator. The standby must land in the SAME one.
    let key = synced_key_for_dst_6892("2001:db8::1", "2001:db8:64::0808:0808");
    let synced = Nat64State::forward_decision(snat, dst_v4, 1024);
    assert!(
        reserve_synced_nat64_allocation(&state, &key, synced, false, 0),
        "the synced reserve must succeed"
    );

    // Prefix 1 (the one the ACTIVE used) must now refuse a DIFFERENT flow on the
    // same (snat, port) — that is what "the reservation lives here" means.
    let other_flow = SourceNatFlowKey {
        protocol: crate::ip_proto::PROTO_TCP,
        src_ip: "2001:db8::99".parse().unwrap(),
        dst_ip: IpAddr::V4(dst_v4),
        src_port: 6000,
        dst_port: 443,
        routing_scope: 0,
    };
    assert!(
        !reserve_nat64_pool_port(
            &state.prefixes[1].port_allocator,
            other_flow,
            snat,
            1024,
            0,
            None,
            0,
            crate::nat::NatHolder::Untracked,
        ),
        "prefix 1's allocator does NOT hold the synced reservation — the standby \
         reserved in a different allocator than the active used, so the translated \
         (pool v4, port) is still free where it matters and a post-failover local \
         flow can be handed it (#6892)"
    );

    // And prefix 0 must be UNTOUCHED: a reservation there is the bug's signature.
    assert!(
        reserve_nat64_pool_port(
            &state.prefixes[0].port_allocator,
            other_flow,
            snat,
            1024,
            0,
            None,
            0,
            crate::nat::NatHolder::Untracked,
        ),
        "prefix 0's allocator holds a reservation it should never have taken — the \
         synced path selected by pool_v4 membership instead of the v6 destination (#6892)"
    );
}

// The MIRROR case, and it is what stops the fix being "always pick prefix 1".
// Same fixture, same pool address, destination in prefix A: the reservation must
// land in prefix 0. Without this cell, hard-coding either index passes.
#[test]
fn nat64_6892_synced_reserve_follows_the_destination_prefix_both_ways() {
    let state = Nat64State::from_snapshots(&shared_pool_prefixes_6892());
    let snat = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);

    let key = synced_key_for_dst_6892("2001:db8::1", "64:ff9b::0808:0808");
    let synced = Nat64State::forward_decision(snat, dst_v4, 2048);
    assert!(reserve_synced_nat64_allocation(&state, &key, synced, false, 0));

    let other_flow = SourceNatFlowKey {
        protocol: crate::ip_proto::PROTO_TCP,
        src_ip: "2001:db8::99".parse().unwrap(),
        dst_ip: IpAddr::V4(dst_v4),
        src_port: 6000,
        dst_port: 443,
        routing_scope: 0,
    };
    assert!(
        !reserve_nat64_pool_port(
            &state.prefixes[0].port_allocator,
            other_flow,
            snat,
            2048,
            0,
            None,
            0,
            crate::nat::NatHolder::Untracked,
        ),
        "a destination in prefix A did not reserve in prefix 0's allocator (#6892)"
    );
    assert!(
        reserve_nat64_pool_port(
            &state.prefixes[1].port_allocator,
            other_flow,
            snat,
            2048,
            0,
            None,
            0,
            crate::nat::NatHolder::Untracked,
        ),
        "prefix 1 took a reservation for a destination in prefix A (#6892)"
    );
}

// The FALLBACK must survive. A key whose destination matches NO configured
// prefix (config drift between nodes, or an old peer that synced a v4-keyed
// tuple) must still reach the pool scan rather than silently reserving nothing —
// narrowing is an added discriminator, not a replacement gate.
#[test]
fn nat64_6892_unmatched_destination_still_falls_back_to_the_pool_scan() {
    let state = Nat64State::from_snapshots(&shared_pool_prefixes_6892());
    let snat = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);

    // A destination in NEITHER Pref64.
    let key = synced_key_for_dst_6892("2001:db8::1", "2001:dead:beef::0808:0808");
    assert!(
        state
            .match_ipv6_dest("2001:dead:beef::0808:0808".parse().unwrap())
            .is_none(),
        "fixture precondition: this destination must match no prefix, or the cell \
         is not exercising the fallback"
    );

    let synced = Nat64State::forward_decision(snat, dst_v4, 4096);
    assert!(
        reserve_synced_nat64_allocation(&state, &key, synced, false, 0),
        "an unmatched destination must still reserve via the pool scan — dropping \
         the fallback would leave the translated port free on the standby (#6892)"
    );

    // The scan takes the first pool owner, which is prefix 0.
    let other_flow = SourceNatFlowKey {
        protocol: crate::ip_proto::PROTO_TCP,
        src_ip: "2001:db8::99".parse().unwrap(),
        dst_ip: IpAddr::V4(dst_v4),
        src_port: 6000,
        dst_port: 443,
        routing_scope: 0,
    };
    assert!(
        !reserve_nat64_pool_port(
            &state.prefixes[0].port_allocator,
            other_flow,
            snat,
            4096,
            0,
            None,
            0,
            crate::nat::NatHolder::Untracked,
        ),
        "the fallback scan did not reserve anywhere (#6892)"
    );
}

// ---------------------------------------------------------------------------
// #6982: the NAT64 allocator aggregate budget.
//
// There are exactly TWO production `PortAllocator::new` call sites in the tree.
// #6812 gated the SNAT one at its apply boundary; this one was gated by
// nothing. A NAT64 prefix costs `pool_v4.len() * 64512` occupancy bits, and
// because the port range is a FIXED CONSTANT every pool address costs the
// MAXIMUM — there is no narrow-range case, unlike SNAT. So the ~1.48 GiB
// allocation #6812 exists to prevent was reachable here with #6812 fully in
// place.
//
// TWO THINGS THESE TESTS DO DELIBERATELY, both learned from #6815's own review:
//
//  1. THEY DRIVE THE REAL ENTRY POINT UNDER THE REAL BUDGET. #6815's cap
//     arithmetic was fully tested while its production wiring was not —
//     substituting an infinite budget into the production call left that suite
//     at 273 passed / 0 failed. A test that injects a scaled-down budget binds
//     the injection, not the shipped constant. Every test below calls
//     `Nat64State::from_snapshots{,_with_previous}` and crosses
//     `NAT64_AGGREGATE_BUDGET` itself.
//
//  2. THEY CROSS BY PREFIX COUNT, NOT PORT CAPACITY. Materialising 2^33 port
//     slots is a test that gets deleted for being slow, and a deleted guard is
//     no guard. `max_prefixes` is 1024, so 1025 prefixes of ONE address each
//     cross the real budget while allocating ~66M bits total — and the refused
//     one allocates nothing at all, which is the property under test.
// ---------------------------------------------------------------------------

/// Build `n` distinct single-address NAT64 prefixes.
fn budget_snaps(n: usize) -> Vec<NAT64RuleSnapshot> {
    (0..n)
        .map(|i| NAT64RuleSnapshot {
            name: format!("r{i}"),
            // Distinct /96 prefixes: 2001:db8:<i>::/96.
            prefix: format!("2001:db8:{:x}::/96", i),
            pool_addresses: vec![format!("198.51.100.{}", (i % 250) + 1)],
            no_v6_frag_header: false,
            ..Default::default()
        })
        .collect()
}

/// THE BINDING (#6982). The real entry point, the real constant: a snapshot one
/// prefix past `max_prefixes` gets that prefix REFUSED, and the refusal builds
/// no bitmap.
///
/// Fail-on-revert: delete the `admitted_with` gate in
/// `from_snapshots_with_previous` and the 1025th prefix installs its pool and
/// its allocator, so both assertions below fail.
#[test]
fn nat64_6982_aggregate_budget_refuses_past_the_prefix_cap() {
    let n = NAT64_AGGREGATE_BUDGET.max_prefixes as usize;
    let state = Nat64State::from_snapshots(&budget_snaps(n + 1));

    // Every prefix is INSTALLED — a refused one is not dropped, or its traffic
    // would fall through to NoPrefixMatch and route as ordinary IPv6.
    assert_eq!(
        state.prefixes.len(),
        n + 1,
        "a refused prefix must still be installed, or its traffic routes UNTRANSLATED \
         instead of dropping fail-closed (#6982)"
    );

    let refused: Vec<usize> = state
        .prefixes
        .iter()
        .enumerate()
        .filter(|(_, p)| p.over_budget)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        refused,
        vec![n],
        "exactly the one prefix past the cap must be refused, and it must be the LAST \
         (first-fit: earlier prefixes fit and are admitted)"
    );
    assert!(
        state.prefixes[n].pool_v4.is_empty(),
        "a refused prefix must carry an EMPTY pool — the whole point is that no occupancy \
         bitmap is materialised for it"
    );
    // ...and the admitted ones are untouched.
    assert_eq!(state.prefixes[0].pool_v4.len(), 1);
    assert!(!state.prefixes[0].over_budget);
}

/// THREE STATES, NOT TWO (#6982), asserted at the CONSUMPTION boundary.
///
/// A refused prefix carries an empty pool, which makes it classify exactly like
/// the legitimate no-source-pool rule the Go side emits — both are
/// `MatchUnavailable`. That collapse is the trap: the two have OPPOSITE
/// remedies (raise the budget / split the config, versus add a source pool), so
/// an operator who cannot tell them apart is sent to the wrong one.
///
/// This asserts all three states where they are CONSUMED — through
/// `classify_ipv6_dest`, not at the point the budget is computed — because a
/// distinction that exists only inside the resolver is not a distinction the
/// dataplane can act on.
#[test]
fn nat64_6982_over_budget_is_distinguishable_from_empty_pool() {
    // (a) healthy, (b) empty-by-config — both under budget.
    let healthy = NAT64RuleSnapshot {
        name: "healthy".to_string(),
        prefix: "2001:db8:aaaa::/96".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string()],
        ..Default::default()
    };
    let empty = NAT64RuleSnapshot {
        name: "empty-by-config".to_string(),
        prefix: "2001:db8:bbbb::/96".to_string(),
        pool_addresses: vec![],
        ..Default::default()
    };
    let state = Nat64State::from_snapshots(&[healthy.clone(), empty.clone()]);
    assert!(!state.prefixes[0].over_budget, "healthy is not over budget");
    assert!(
        !state.prefixes[1].over_budget,
        "an empty-by-config pool is NOT a budget refusal — collapsing the two is the defect"
    );
    assert!(state.prefixes[1].pool_v4.is_empty());

    // Consumption boundary: healthy translates, empty-by-config is unavailable.
    let dst_healthy: Ipv6Addr = "2001:db8:aaaa::c633:6401".parse().unwrap();
    let dst_empty: Ipv6Addr = "2001:db8:bbbb::c633:6401".parse().unwrap();
    assert!(
        matches!(state.classify_ipv6_dest(dst_healthy), Nat64Match::MatchReady { .. }),
        "a healthy prefix must translate"
    );
    assert_eq!(
        state.classify_ipv6_dest(dst_empty),
        Nat64Match::MatchUnavailable,
        "an empty-by-config pool drops fail-closed"
    );

    // (c) refused-by-budget. Same classification, DIFFERENT state.
    let mut snaps = budget_snaps(NAT64_AGGREGATE_BUDGET.max_prefixes as usize);
    snaps.push(NAT64RuleSnapshot {
        name: "refused".to_string(),
        prefix: "2001:db8:cccc::/96".to_string(),
        pool_addresses: vec!["198.51.100.9".to_string()],
        ..Default::default()
    });
    let over = Nat64State::from_snapshots(&snaps);
    let last = over.prefixes.last().expect("the refused prefix is installed");
    assert!(last.over_budget, "the past-cap prefix must be marked over-budget");

    let dst_refused: Ipv6Addr = "2001:db8:cccc::c633:6401".parse().unwrap();
    assert_eq!(
        over.classify_ipv6_dest(dst_refused),
        Nat64Match::MatchUnavailable,
        "a refused prefix must DROP fail-closed, never route as untranslated IPv6"
    );

    // The three states are pairwise distinguishable. Classification alone is
    // NOT enough — (b) and (c) share it — which is exactly why `over_budget`
    // has to be carried rather than inferred from `pool_v4.is_empty()`.
    let healthy_p = &state.prefixes[0];
    let empty_p = &state.prefixes[1];
    assert_ne!(
        (empty_p.pool_v4.is_empty(), empty_p.over_budget),
        (last.pool_v4.is_empty(), last.over_budget),
        "empty-by-config and refused-by-budget must not be the same observable state; \
         both classify MatchUnavailable, so the flag is the only thing separating them"
    );
    assert_ne!(
        (healthy_p.pool_v4.is_empty(), healthy_p.over_budget),
        (empty_p.pool_v4.is_empty(), empty_p.over_budget),
    );
}

/// #6982: a REUSED allocator is charged in phase 1, BEFORE any new prefix is
/// admitted — so admission does not depend on snapshot ORDER.
///
/// This is the #6812 F2-round-4 invariant. Charging reuse where it is met lets
/// a NEW prefix be admitted against a total that does not yet include reused
/// prefixes appearing LATER in the slice; those are then accepted
/// unconditionally and the live set ends up over the cap, one extra prefix per
/// apply.
///
/// Fail-on-revert: move the phase-1 loop inline (charge reuse at the point it
/// is met) and the reversed order admits the new prefix.
#[test]
fn nat64_6982_reuse_is_charged_before_new_prefixes_regardless_of_order() {
    let n = NAT64_AGGREGATE_BUDGET.max_prefixes as usize;
    // A full generation at exactly the cap.
    let first = Nat64State::from_snapshots(&budget_snaps(n));
    assert!(first.prefixes.iter().all(|p| !p.over_budget), "generation 1 fits exactly");

    let newcomer = NAT64RuleSnapshot {
        name: "newcomer".to_string(),
        prefix: "2001:db8:ffff::/96".to_string(),
        pool_addresses: vec!["198.51.100.200".to_string()],
        ..Default::default()
    };

    for (label, snaps) in [
        ("reused-first", {
            let mut v = budget_snaps(n);
            v.push(newcomer.clone());
            v
        }),
        ("newcomer-first", {
            let mut v = vec![newcomer.clone()];
            v.extend(budget_snaps(n));
            v
        }),
    ] {
        let next = Nat64State::from_snapshots_with_previous(&snaps, Some(&first), 0, 1);
        let refused = next.prefixes.iter().filter(|p| p.over_budget).count();
        assert_eq!(
            refused, 1,
            "{label}: exactly one prefix must be refused. If this is 0 the newcomer was \
             admitted against a total that did not yet include the reused prefixes later in \
             the slice — the live set is then over the cap, and it repeats one prefix per \
             apply (#6982 / #6812 F2 r4)"
        );
        let newcomer_prefix = next
            .prefixes
            .iter()
            .find(|p| p.prefix_bytes[..6] == [0x20, 0x01, 0x0d, 0xb8, 0xff, 0xff])
            .expect("the newcomer is installed either way");
        assert!(
            newcomer_prefix.over_budget,
            "{label}: the REFUSED one must be the newcomer, not a reused prefix — a reused \
             allocator carries live translations and must be accepted unconditionally"
        );
    }
}

/// #6982: a no-op re-apply must not refuse anything.
///
/// Every prefix reuses, so phase 1 charges the whole live set and phase 2
/// admits nothing new. If reuse were charged through `admitted_with` instead of
/// unconditionally, a generation sitting exactly AT the cap would refuse its own
/// prefixes on re-apply and kill live translations.
#[test]
fn nat64_6982_noop_reapply_refuses_nothing_at_the_cap() {
    let n = NAT64_AGGREGATE_BUDGET.max_prefixes as usize;
    let snaps = budget_snaps(n);
    let first = Nat64State::from_snapshots(&snaps);
    let again = Nat64State::from_snapshots_with_previous(&snaps, Some(&first), 0, 1);
    assert_eq!(
        again.prefixes.iter().filter(|p| p.over_budget).count(),
        0,
        "a no-op re-apply at exactly the cap must refuse nothing — a reused allocator holds \
         live translated-port ownership and refusing it would strand those flows"
    );
    assert!(again.prefixes.iter().all(|p| p.pool_v4.len() == 1));
}

/// #17059: the `pool_unusable` divergence, pinned as a budget invariant.
///
/// Pre-fix there were TWO parses. Phase 1 (`nat64_rule_identity`)
/// returned `None` for `pool_unusable`, so the installed empty prefix
/// was invisible to the budget; the build loop installed it anyway and
/// on the next apply `reuse_allocator` matched its empty allocator,
/// which phase 2 accepts "unconditionally (it was charged in phase 1)"
/// — false. The same snapshots therefore flipped a refusal into an
/// admission on re-apply and the live set grew past `max_prefixes`.
///
/// This cell is the issue's P1B probe inverted into a pass condition:
/// [1 unusable (FIRST, the issue-probe order) + `budget_snaps(1024)`]
/// applied three times through `from_snapshots_with_previous` must
/// produce the IDENTICAL admitted set, the IDENTICAL `over_budget`
/// name set, and an ADMITTED-with-pool count that never exceeds the
/// cap. ORDER: the unusable rule comes FIRST, exactly as in the
/// issue probe. On apply 1 there is no previous state, so every rule
/// pays its phase-2 charge in slice order: the unusable rule pays its
/// wire charge (1/1/64512; `wire_pool_v4` holds exactly one address —
/// see the parser pin below) and occupies one of the 1024 prefix
/// slots, 1023 healthy rules fit, and healthy rule `r1023` — LAST in
/// the slice — is REFUSED (installed empty, `over_budget = true`).
/// On applies 2-3 phase 1 charges every reuse by its INSTALLED
/// identity before any new prefix is considered: the unusable reuse
/// costs 1/0/0 (installed pool empty), each of the 1023 healthy reuses
/// costs 1/1/64512, so `used.prefixes = 1024` before phase 2 starts;
/// `r1023` is a reuse MISS (apply 1 installed it with an EMPTY pool,
/// the snapshot demands one address — the pools differ), so it is
/// re-charged by its wire identity, does not fit, and is REFUSED
/// AGAIN. The previously-refused healthy prefix stays refused: that
/// stability — not the identity of whichever rule happens to be last
/// — is what the assertions below pin, per apply.
///
/// `prefixes.len()` itself is cap+1 BY DESIGN on every apply —
/// refused and unusable prefixes INSTALL empty (#6982/#14962) rather
/// than being dropped, so the raw installed count is checked for
/// stability, not against the cap. The unusable snapshot also carries
/// a garbage pool member (`"not-an-ip"`): unified parsing must NOT
/// skip the rule for it (the parser parses an unusable pool's members
/// LENIENTLY into `wire_pool_v4`, dropping bad members — the installed
/// pool is empty by the `pool_unusable` stamp alone), whereas a usable
/// rule with the same member is skipped all-or-nothing.
///
/// Fail-on-revert (PROVEN during the B1 fold, not just claimed):
/// the partial revert the reviewer named — phase 1 skips a
/// stamped-unusable rule, so its reuse is never charged (the pre-fix
/// `nat64_rule_identity -> None` shape) — turns this cell RED at
/// apply 2: phase 1 then holds only 1023 prefix charges, `r1023`
/// fits (1023 + 1 <= 1024) and is admitted, and the `over_budget`
/// set collapses {`r1023`} -> {} (`assertion left == right failed:
/// left: [], right: ["r1023"]`). Restore the phase-1 charge and it
/// passes again. The OTHER charge arm is NOT a discriminator and is
/// not claimed as one: charging a NEW prefix by its installed pool
/// instead of its wire pool leaves every prefix charge at
/// `prefixes: 1` (a charge's prefix component is pool-independent),
/// and this fixture crosses the cap on PREFIX count, so that variant
/// still passes — the wire-vs-installed distinction binds on the
/// address/port-capacity axes, not here. (Before the reorder, with
/// the unusable rule appended LAST, apply 1 refused the unusable
/// rule itself, no healthy prefix was ever refused, and even the
/// phase-1-skip revert passed silently — the fixture order is
/// load-bearing.)
///
/// M1 — `over_budget` for the UNUSABLE prefix: pinned, with the
/// CORRECT expected value and the reason it is not a flap that this
/// cell should hide. On apply 1 the unusable rule is a NEW prefix
/// charged by its wire identity: 1/1/64512 fits (the unusable slot is
/// first; the 1024th healthy rule is the one refused), so
/// `over_budget = false`. On applies 2-3 the same prefix is a REUSE:
/// phase 1 charges its installed identity (1/0/0) and the loop
/// accepts it without re-running the phase-2 gate, so
/// `over_budget = false` again. There is therefore NO flap for THIS
/// fixture, and the cell asserts `!over_budget` for the unusable
/// prefix on every apply. The reviewer-flagged flap is real only for
/// a DIFFERENT fixture (unusable rule refused on apply 1, e.g.
/// appended last at the cap): there apply 1 sets `over_budget = true`
/// and the next reuse clears it, because a reused prefix of ANY kind
/// is accepted without re-running the gate — the #6982
/// accepted-unconditionally semantics for live allocators. For THAT
/// prefix the #6982 three-state distinction (healthy /
/// empty-by-config / refused-by-budget) is carried on every apply by
/// `pool_unusable_reason` (here `"invalid_pool"`) plus the empty
/// pool, not by `over_budget` alone; the operator remedy (fix the
/// pool definition) never changes. What MUST be apply-count-invariant
/// — and what this cell pins — is the HEALTHY refusal set: a healthy
/// budget refusal is a budget refusal on every apply, never laundered
/// into an admission by a re-apply. So below: (a) the healthy
/// `over_budget` set is IDENTICAL across applies (== {`r1023`}),
/// (b) the unusable prefix is never in that set and never holds a
/// pool, and (c) its distinguishing observable —
/// `pool_unusable_reason` — is stable across applies.
#[test]
fn nat64_17059_unusable_reapply_does_not_grow_past_the_prefix_cap() {
    let cap = NAT64_AGGREGATE_BUDGET.max_prefixes as usize;
    let unusable = NAT64RuleSnapshot {
        name: "unusable-17059".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string(), "not-an-ip".to_string()],
        pool_unusable: true,
        pool_unusable_reason: "invalid_pool".to_string(),
        ..Default::default()
    };
    // Parser-level pin of the divergent input: the SAME parse the loop
    // consumes says this rule installs (empty), it does not skip.
    let identity = parse_nat64_rule(&unusable)
        .expect("#17059: a pool_unusable rule must parse — the loop installs it empty");
    assert!(
        identity.unusable,
        "#17059: parser must report the unusable stamp"
    );
    assert!(
        identity.pool_v4.is_empty(),
        "#17059: an unusable rule's installed pool must be empty (never mint)"
    );
    assert_eq!(
        identity.wire_pool_v4,
        vec![Ipv4Addr::new(198, 51, 100, 1)],
        "#17059: the wire pool (leniently parsed, bad member dropped) sizes the first-install charge"
    );
    assert!(
        identity.deterministic_v6.is_none(),
        "#17059: an unusable rule carries no deterministic identity"
    );
    // Control: the identical member list WITHOUT the stamp is a skip —
    // proving the empty pool above comes from the stamp, not from
    // lenient member parsing.
    let usable_twin = NAT64RuleSnapshot {
        pool_unusable: false,
        pool_unusable_reason: String::new(),
        ..unusable.clone()
    };
    assert!(
        parse_nat64_rule(&usable_twin).is_err(),
        "#17059 control: a usable rule with an unparseable member must skip"
    );

    // B1: the unusable rule is FIRST — the issue P1B probe order.
    // With it appended last (the previous fixture), apply 1 refused
    // the unusable rule itself, no healthy prefix was ever refused,
    // and a partial revert (phase-1 unusable-skip) passed silently.
    // First, apply 1 refuses the LAST healthy rule (`r1023`): that
    // refused healthy prefix is the one a partial revert wrongly
    // admits on apply 2.
    let mut snaps = vec![unusable];
    snaps.extend(budget_snaps(cap));
    let refused_healthy = format!("r{}", cap - 1);
    // Every snapshot installs (refusals install empty too), so the
    // installed count is cap+1 on every apply; the budget invariant is
    // on ADMITTED (non-refused, with-pool) prefixes, not installed.
    let mut prev: Option<Nat64State> = None;
    let mut first_admitted: Option<Vec<(String, bool)>> = None;
    let mut first_over: Option<Vec<String>> = None;
    for apply in 1..=3 {
        let state = Nat64State::from_snapshots_with_previous(&snaps, prev.as_ref(), 0, apply);
        assert_eq!(
            state.prefixes.len(),
            cap + 1,
            "apply {apply}: every rule must install (refused/unusable install empty, #6982/#14962)"
        );
        let mut over: Vec<String> = state
            .prefixes
            .iter()
            .filter(|p| p.over_budget)
            .map(|p| p.name.clone())
            .collect();
        over.sort();
        let admitted: Vec<(String, bool)> = state
            .prefixes
            .iter()
            .map(|p| (p.name.clone(), !p.pool_v4.is_empty()))
            .collect();
        let with_pool = state
            .prefixes
            .iter()
            .filter(|p| !p.pool_v4.is_empty())
            .count();
        assert!(
            with_pool <= cap,
            "apply {apply}: {with_pool} prefixes hold pools against a {cap} cap — \
             a re-apply admitted a prefix the first apply refused (#17059)"
        );
        // The cap bounds ADMITTED-with-pool prefixes (`with_pool`
        // above): an installed-but-refused prefix holds no pool and
        // is not admitted, and the raw installed count is cap+1 by
        // design because refusals install empty (#6982).
        // B1: the refusal set is IDENTICAL on every apply, and the
        // single refused prefix is the LAST healthy rule. Apply 1
        // refuses it (the unusable wire charge took the first slot);
        // applies 2-3 must refuse it AGAIN (its apply-1 empty install
        // is a reuse miss, re-charged by wire) — never admit it.
        assert_eq!(
            over,
            vec![refused_healthy.clone()],
            "apply {apply}: exactly the last healthy rule must be refused on EVERY apply — \
             a re-apply that admits it flipped a refusal into an admission (#17059)"
        );
        // The previously-refused healthy prefix STAYS refused: empty
        // pool, over_budget, on every apply including apply 2+.
        let refused_prefix = state
            .prefixes
            .iter()
            .find(|p| p.name == refused_healthy)
            .expect("the last healthy rule must install (empty) on every apply");
        assert!(
            refused_prefix.pool_v4.is_empty(),
            "apply {apply}: the previously-refused healthy prefix must stay refused \
             (empty pool) on re-apply (#17059)"
        );
        assert!(
            refused_prefix.over_budget,
            "apply {apply}: the previously-refused healthy prefix must keep \
             over_budget=true on re-apply (#17059)"
        );
        // The unusable prefix itself: installed, empty, reason carried,
        // and NEVER in the over_budget set (see the M1 note in the
        // docstring: its three-state distinction rides on the reason,
        // and a reuse is accepted without re-running the gate).
        let unusable_prefix = state
            .prefixes
            .iter()
            .find(|p| p.name == "unusable-17059")
            .expect("the unusable rule must install on every apply");
        assert!(
            unusable_prefix.pool_v4.is_empty(),
            "apply {apply}: the unusable prefix must never hold a mintable pool"
        );
        assert_eq!(
            unusable_prefix.pool_unusable_reason, "invalid_pool",
            "apply {apply}: the unusable reason must survive every apply"
        );
        assert!(
            !unusable_prefix.over_budget,
            "apply {apply}: the unusable prefix is charged (wire on apply 1, \
             installed 1/0/0 as a phase-1 reuse afterwards) and fits both times; \
             it must not flap into the healthy over_budget set (M1, #17059)"
        );
        assert!(
            !over.iter().any(|n| n == "unusable-17059"),
            "apply {apply}: the unusable prefix must not be counted as a healthy \
             budget refusal ({over:?}) (#17059)"
        );
        match &first_admitted {
            None => first_admitted = Some(admitted),
            Some(first) => assert_eq!(
                &admitted, first,
                "apply {apply}: admitted set changed across re-applies of the SAME \
                 snapshots; the budget verdict must be apply-count-invariant (#17059)"
            ),
        }
        match &first_over {
            None => first_over = Some(over),
            Some(first) => assert_eq!(
                &over, first,
                "apply {apply}: over_budget name set changed across re-applies of the \
                 SAME snapshots ({first:?} -> {over:?}); the budget verdict must be \
                 apply-count-invariant (#17059)"
            ),
        }
        prev = Some(state);
    }
}

/// #6982: the charge arithmetic saturates rather than wrapping.
///
/// A hand-crafted or HA-peer-synced snapshot can claim an absurd pool
/// cardinality. Wrapping would make a colossal charge look SMALL and be
/// admitted — the over-budget verdict has to be fail-closed.
#[test]
fn nat64_6982_charge_saturates_and_fails_closed() {
    let huge = Nat64AggregateUse {
        prefixes: u64::MAX,
        addresses: u64::MAX,
        port_capacity: u64::MAX,
    };
    let sum = huge.saturating_with(huge);
    assert_eq!(sum.port_capacity, u64::MAX, "must saturate, never wrap");
    assert!(
        Nat64AggregateUse::default()
            .admitted_with(huge, &NAT64_AGGREGATE_BUDGET)
            .is_none(),
        "an absurd charge must be REFUSED, not wrapped into a small one"
    );
    // A single pool address costs the FIXED full port range — there is no
    // narrow-range case on this path, which is what makes NAT64 costlier per
    // address than SNAT.
    assert_eq!(
        nat64_prefix_charge(1).port_capacity,
        (NAT64_PORT_HIGH as u64 - NAT64_PORT_LOW as u64) + 1
    );
    assert_eq!(nat64_prefix_charge(0).port_capacity, 0);
}

/// #6982: the budget's charge and the allocator's own sizing must be ONE
/// formula.
///
/// The SNAT sibling charges through `nat::allocator_capacity`, the same helper
/// `PortAllocator::new` sizes itself with. An open-coded `len * 64512` here
/// would be a second copy of the allocation arithmetic, and a charge that
/// drifts from what is actually allocated is a budget that does not bind — it
/// would admit a prefix whose real bitmap is larger than the slots it was
/// charged for. Asserting the AGREEMENT rather than pinning either side to a
/// literal: a literal here would just be a third copy.
#[test]
fn nat64_6982_charge_uses_the_allocators_own_capacity_formula() {
    for len in [0usize, 1, 2, 7, 250, 65536] {
        assert_eq!(
            nat64_prefix_charge(len).port_capacity,
            crate::nat::allocator_capacity(len, NAT64_PORT_LOW, NAT64_PORT_HIGH) as u64,
            "charge and allocation disagree at pool_len={len}; the budget would not bind"
        );
    }
    // The values are non-trivial, so the agreement above is not two zeros.
    assert!(nat64_prefix_charge(1).port_capacity > 60_000);
}

// --- #7094: the NAT64 rollback path's holder semantics --------------------
//
// `rollback_nat64_allocation_for_worker` had FOUR production call sites
// (install-failure, admission-refusal and two ICMP-error-bounce paths) and not
// one test caller. Its `#[cfg(test)]` `Untracked` twin had no caller either,
// which is what surfaced as a dead-code warning — and the twin's existence made
// the family look covered when the path production actually takes was not
// exercised at all. Deleting the twin without adding this would have closed the
// warning and left that hole exactly where it was.
//
// The property is the one the #6211 F2 guard exists to protect: a rollback
// releases only THIS worker's hold. Every worker that forwarded the flow holds
// the same reservation, so a single-holder release would free a `(pool_v4,
// port)` the siblings are still using — the tuple would then be handed to a
// fresh flow while the original is live, and the 1:N reverse index mis-demuxes
// the replies.

#[test]
fn nat64_7094_rollback_for_worker_frees_only_that_holder() {
    // MULTI-HOLDER STATE COMES FROM THE SYNCED RESERVE, not from two local
    // allocations, and that distinction is why the first version of this cell
    // failed. Two `allocate_source_for_worker` calls for one flow do NOT create
    // two holders: the live-hit path returns the existing translation and gives
    // back the port it just claimed WITHOUT OR-ing in the second worker's bit
    // (allocator.rs, "Idempotent re-entry for an already-allocated flow"). So
    // that fixture had a single holder, the first rollback freeing it was
    // CORRECT, and the assertion was wrong rather than the code.
    //
    // `reserve_flow` is where workers 2..N land — `slot.holders |= holder.bit()`,
    // commented as exactly that — so the HA-synced reservation is the state in
    // which "release only THIS worker's hold" is observable at all.
    let state = Nat64State::from_snapshots(&[single_addr_prefix()]);
    let snat = Ipv4Addr::new(198, 51, 100, 1);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let synced_key = nat64_synced_key("2001:db8::1");
    let synced = Nat64State::forward_decision(snat, dst_v4, 1024);

    assert!(
        reserve_synced_nat64_allocation_for_worker(&state, &synced_key, synced, false, 0, 0),
        "precondition: worker 0 must reserve the synced flow"
    );
    assert!(
        reserve_synced_nat64_allocation_for_worker(&state, &synced_key, synced, false, 0, 1),
        "precondition: worker 1 must join the SAME reservation — this is the \
         early-return path that ORs its holder bit in, and without it there is \
         only one holder and nothing below discriminates"
    );

    // Worker 0 rolls back. Worker 1 still holds it, so the port stays claimed:
    // a fresh, unrelated local flow must NOT be handed 1024.
    rollback_nat64_allocation_for_worker(&state, &synced_key, synced, false, 2, 0);
    let after_first = state
        .allocate_source_for_worker(
            0,
            &crate::session::SessionKey {
                addr_family: libc::AF_INET6 as u8,
                protocol: crate::ip_proto::PROTO_TCP,
                src_ip: IpAddr::V6("2001:db8::77".parse().unwrap()),
                dst_ip: IpAddr::V6("64:ff9b::0808:0808".parse().unwrap()),
                src_port: 6000,
                dst_port: 443,
                discriminator: Default::default(),
                routing_domain: 0,
            },
            dst_v4,
            3,
            0,
            &[],
            None,
        )
        .expect("a fresh flow still allocates");
    assert_ne!(
        after_first,
        (snat, 1024),
        "worker 0's rollback freed a reservation worker 1 still holds: {:?} was \
         handed to a fresh flow while the synced one is live. The 1:N reverse \
         index then mis-demuxes the server's replies — the collision #6211 F2 \
         exists to prevent (#7094)",
        after_first
    );

    // The LAST holder lets go. Now the port must come back to the pool.
    rollback_nat64_allocation_for_worker(&state, &synced_key, synced, false, 4, 1);
    assert!(
        reserve_synced_nat64_allocation_for_worker(&state, &synced_key, synced, false, 5, 0),
        "after the last holder rolled back, the same tuple must be reservable \
         again; if this fails the rollback path never frees and the pool leaks a \
         port per rolled-back synced flow"
    );
}

#[test]
fn nat64_7094_rollback_is_a_noop_on_the_reverse_entry() {
    // Mirrors nat64_4381_reverse_entry_release_is_noop for the rollback path:
    // only the FORWARD entry owns the allocation, so a reverse-entry rollback
    // must not release it. Without this, the is_reverse guard could be deleted
    // and the test above would still pass — it only ever passes is_reverse=false.
    let state = Nat64State::from_snapshots(&[single_addr_prefix()]);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let c: Ipv6Addr = "2001:db8::2".parse().unwrap();
    let (snat, pa) = state
        .allocate_source_for_worker(
            0,
            &crate::session::SessionKey {
                addr_family: libc::AF_INET6 as u8,
                protocol: crate::ip_proto::PROTO_TCP,
                src_ip: IpAddr::V6(c),
                dst_ip: IpAddr::V6("64:ff9b::0808:0808".parse().unwrap()),
                src_port: 6000,
                dst_port: 443,
                discriminator: Default::default(),
                routing_domain: 0,
            },
            dst_v4,
            1,
            0,
            &[],
            None,
        )
        .unwrap();
    let key = crate::session::SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: crate::ip_proto::PROTO_TCP,
        src_ip: IpAddr::V6(c),
        dst_ip: IpAddr::V6("64:ff9b::0808:0808".parse().unwrap()),
        src_port: 6000,
        dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
    };
    rollback_nat64_allocation_for_worker(
        &state,
        &key,
        Nat64State::forward_decision(snat, dst_v4, pa),
        true, // is_reverse
        2,
        0,
    );
    let again = state
        .allocate_source_for_worker(
            0,
            &crate::session::SessionKey {
                addr_family: libc::AF_INET6 as u8,
                protocol: crate::ip_proto::PROTO_TCP,
                src_ip: IpAddr::V6(c),
                dst_ip: IpAddr::V6("64:ff9b::0808:0808".parse().unwrap()),
                src_port: 6000,
                dst_port: 443,
                discriminator: Default::default(),
                routing_domain: 0,
            },
            dst_v4,
            3,
            0,
            &[],
            None,
        )
        .unwrap();
    assert_eq!(
        again,
        (snat, pa),
        "a REVERSE-entry rollback released the forward entry's allocation; only \
         the forward entry owns it"
    );
}

// ---- #7056 (#5798 required-fix #5): the distinct refused-alias counters ----

fn frag_alias_counts_7056() -> (u64, u64) {
    (
        NAT64_FRAG_CROSS_DOMAIN_MISSES.load(std::sync::atomic::Ordering::Relaxed),
        NAT64_FRAG_PROTOCOL_ALIAS_MISSES.load(std::sync::atomic::Ordering::Relaxed),
    )
}

fn frag_key_7056(protocol: u8, authority: FragAuthority) -> FragKey {
    FragKey {
        addr_family: libc::AF_INET6 as u8,
        src: IpAddr::V6("2001:db8::1".parse().unwrap()),
        dst: IpAddr::V6("64:ff9b::0808:0808".parse().unwrap()),
        ident: 0xfeed,
        protocol,
        authority,
    }
}

/// #7056: a fragment-association miss has several causes with very different
/// meanings, and before this they all landed on the same drop counter. This is
/// the table that separates them, and the MIDDLE ROW is what makes it a test
/// rather than a demonstration: an ordinary miss — no entry at all — must count
/// as NEITHER. A classifier that simply counted every miss would satisfy the two
/// interesting rows and fail this one.
#[test]
fn refused_alias_misses_are_counted_distinctly_7056() {
    let decision = frag_test_decision(Nat64State::forward_decision(
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        5000,
    ));

    // (1) CROSS-DOMAIN: installed under one authority, consulted under another.
    let cache = FragAssoc::new();
    cache.install(
        frag_key_7056(PROTO_UDP, frag_test_authority()),
        decision,
        None,
        1_000,
        1,
        0,
    );
    let (x0, p0) = frag_alias_counts_7056();
    let hit = cache.lookup(
        &frag_key_7056(PROTO_UDP, frag_other_authority()),
        2_000,
        1,
        |_| true,
    );
    let (x1, p1) = frag_alias_counts_7056();
    assert!(
        hit.is_none(),
        "precondition: a cross-domain consult must MISS (the #5798 fail-closed \
         behaviour); if it hits, this test is measuring the wrong thing"
    );
    assert_eq!(
        (x1 - x0, p1 - p0),
        (1, 0),
        "a cross-domain refusal must advance the CROSS-DOMAIN counter and only \
         that one — it is the one miss cause that describes the traffic rather \
         than cache pressure (#7056)"
    );

    // (2) PROTOCOL ALIAS: same authority, TCP vs UDP on one (src, dst, ident).
    let cache = FragAssoc::new();
    cache.install(
        frag_key_7056(PROTO_UDP, frag_test_authority()),
        decision,
        None,
        1_000,
        1,
        0,
    );
    let (x0, p0) = frag_alias_counts_7056();
    let hit = cache.lookup(
        &frag_key_7056(PROTO_TCP, frag_test_authority()),
        2_000,
        1,
        |_| true,
    );
    let (x1, p1) = frag_alias_counts_7056();
    assert!(hit.is_none(), "precondition: a protocol-aliased consult must MISS");
    assert_eq!(
        (x1 - x0, p1 - p0),
        (0, 1),
        "a protocol-alias refusal must advance the PROTOCOL counter and only that \
         one. Folding the two into a single \"alias refused\" total would answer \
         neither operator question: cross-domain means another security domain's \
         association was probed, protocol-alias means TCP and UDP collided on \
         (src, dst, ident) (#7056)"
    );

    // (3) THE MIDDLE ROW — an ordinary miss, no entry at all. Neither counter.
    let cache = FragAssoc::new();
    let (x0, p0) = frag_alias_counts_7056();
    let hit = cache.lookup(
        &frag_key_7056(PROTO_UDP, frag_test_authority()),
        2_000,
        1,
        |_| true,
    );
    let (x1, p1) = frag_alias_counts_7056();
    assert!(hit.is_none(), "precondition: an empty cache must miss");
    assert_eq!(
        (x1 - x0, p1 - p0),
        (0, 0),
        "an ORDINARY miss — reorder, TTL straddle, eviction, cold cache — must \
         advance NEITHER counter. This is the row that distinguishes a real \
         classifier from one that counts every miss, and counting every miss is \
         exactly the lumping #7056 exists to undo"
    );

    // (4) A HIT must not count either, or the counters measure consult volume.
    let cache = FragAssoc::new();
    let key = frag_key_7056(PROTO_UDP, frag_test_authority());
    cache.install(key, decision, None, 1_000, 1, 0);
    let (x0, p0) = frag_alias_counts_7056();
    let hit = cache.lookup(&key, 2_000, 1, |_| true);
    let (x1, p1) = frag_alias_counts_7056();
    assert!(hit.is_some(), "precondition: the matching consult must HIT");
    assert_eq!(
        (x1 - x0, p1 - p0),
        (0, 0),
        "a HIT must advance neither counter"
    );
}

/// #7056: the classification must survive the entry it is classifying against
/// being evicted for an unrelated reason. A config-generation bump evicts the
/// entry and returns a miss BEFORE the alias scan would run, so that miss is a
/// generation miss — not a refused alias — even though the stale entry differed
/// in authority too.
///
/// Without this, the classifier could attribute every generation-fenced miss to
/// cross-domain aliasing on a box that had simply committed a config change,
/// which is the false-positive direction: it would make the one counter that is
/// supposed to mean "something is probing another domain" fire on an ordinary
/// commit.
#[test]
fn a_generation_fenced_miss_is_not_reported_as_an_alias_7056() {
    let decision = frag_test_decision(Nat64State::forward_decision(
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        5000,
    ));
    let cache = FragAssoc::new();
    cache.install(
        frag_key_7056(PROTO_UDP, frag_test_authority()),
        decision,
        None,
        1_000,
        1, // generation 1
        0,
    );
    let (x0, p0) = frag_alias_counts_7056();
    // SAME key, but the config generation moved on.
    let hit = cache.lookup(
        &frag_key_7056(PROTO_UDP, frag_test_authority()),
        2_000,
        2, // generation 2
        |_| true,
    );
    let (x1, p1) = frag_alias_counts_7056();
    assert!(hit.is_none(), "precondition: a stale-generation entry must miss");
    assert_eq!(
        (x1 - x0, p1 - p0),
        (0, 0),
        "a CONFIG-GENERATION miss must not be reported as a refused alias — it is \
         an ordinary commit invalidating the cache, and attributing it to \
         cross-domain probing would make that counter fire on every config \
         change (#7056)"
    );
}

// ---------------------------------------------------------------------------
// #9128 / #9129: an ICMP error's QUOTED packet must keep its fragmentation
// fields across the embedded translation.
//
// Both directions had the same defect from opposite ends. v6->v4 wrote
// `ID=0, DF=1` over whatever the quote said; v4->v6 never emitted an IPv6
// Fragment Header at all, so the translated quote described an unfragmented
// datagram that was never sent.
//
// Scope, stated because it is what makes these Low rather than High: a
// non-first fragment is refused upstream in BOTH directions -- by
// `ipv6_is_non_first_fragment` (#2290) going v6->v4, and by `parse_embedded_v4`
// (#1852) going v4->v6. Those guards filter on OFFSET, so an `MF=1, offset=0`
// FIRST fragment passes and is the reachable case. The fix copies the offset
// anyway so neither arm is correct only by virtue of a guard somewhere else.
// ---------------------------------------------------------------------------

/// A quoted IPv6 packet with an optional Fragment Header, carrying a UDP header.
fn quoted_v6_9128(frag: Option<(u32, u16, bool)>) -> Vec<u8> {
    let mut q = vec![0u8; 40];
    q[0] = 0x60;
    q[7] = 64; // hop limit
    q[8..24].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
    q[24..40].copy_from_slice(&Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0x0a00, 0x0001).octets());
    let udp = [0x30u8, 0x39, 0x00, 0x50, 0x00, 0x08, 0x00, 0x00];
    match frag {
        Some((ident, offset_units, more)) => {
            q[6] = 44; // next header = Fragment
            let mut fh = vec![0u8; 8];
            fh[0] = PROTO_UDP;
            let w = (offset_units << 3) | u16::from(more);
            fh[2..4].copy_from_slice(&w.to_be_bytes());
            fh[4..8].copy_from_slice(&ident.to_be_bytes());
            q.extend_from_slice(&fh);
            q.extend_from_slice(&udp);
            let plen = (8 + udp.len()) as u16;
            q[4..6].copy_from_slice(&plen.to_be_bytes());
        }
        None => {
            q[6] = PROTO_UDP;
            q.extend_from_slice(&udp);
            q[4..6].copy_from_slice(&(udp.len() as u16).to_be_bytes());
        }
    }
    q
}

fn embed_map_v6_to_v4_9128() -> EmbeddedV6ToV4 {
    EmbeddedV6ToV4 {
        mapped_embedded_src: Ipv4Addr::new(192, 0, 2, 1),
        mapped_embedded_dst: Ipv4Addr::new(10, 0, 0, 1),
        mapped_embedded_dst_port: None,
    }
}

#[test]
fn embedded_v6_to_v4_carries_the_quoted_fragmentation_9128() {
    let mut out = [0u8; MAX_EMBEDDED_LEN];

    // REFERENCE ARM. An UNFRAGMENTED quote must stay byte-identical to the
    // pre-fix behaviour: ID 0, DF set. Without this the fragmented assertion
    // below could pass against a translator that simply copies garbage.
    let plain = quoted_v6_9128(None);
    let n = translate_embedded_v6_to_v4(&mut out, &plain, &embed_map_v6_to_v4_9128())
        .expect("unfragmented quote must translate");
    assert_eq!(&out[4..6], &[0, 0], "unfragmented quote must keep ID 0");
    assert_eq!(
        u16::from_be_bytes([out[6], out[7]]),
        0x4000,
        "unfragmented quote must keep DF=1, MF=0, offset=0"
    );
    assert!(n >= 20);

    // THE DEFECT: a FIRST fragment (offset 0, M=1). ID and MF were discarded.
    let frag = quoted_v6_9128(Some((0xDEAD_BEEF, 0, true)));
    translate_embedded_v6_to_v4(&mut out, &frag, &embed_map_v6_to_v4_9128())
        .expect("first-fragment quote must translate");
    assert_eq!(
        u16::from_be_bytes([out[4], out[5]]),
        0xBEEF,
        "RFC 7915 5.1: Identification comes from the low 16 bits of the Fragment Header"
    );
    let w = u16::from_be_bytes([out[6], out[7]]);
    assert_eq!(w & 0x4000, 0, "DF must be CLEARED for a fragmented quote");
    assert_eq!(w & 0x2000, 0x2000, "M flag must be copied to MF");
    assert_eq!(w & 0x1FFF, 0, "a first fragment's offset is 0");

    // NARROWNESS: the offset is copied, not synthesized. A guard upstream keeps
    // offset != 0 from reaching here; this arm must not DEPEND on that.
    let deep = quoted_v6_9128(Some((1, 5, false)));
    if translate_embedded_v6_to_v4(&mut out, &deep, &embed_map_v6_to_v4_9128()).is_some() {
        assert_eq!(
            u16::from_be_bytes([out[6], out[7]]) & 0x1FFF,
            5,
            "if a non-first quote ever reaches this arm its offset must be copied"
        );
    }
}

/// #13697: the embedded (quoted) IPv6 packet of an ICMPv6 error must obey the
/// same RFC 7915 5.1 translation-eligibility gate as the outer v6->v4
/// translator. Before the fix `embedded_v6_to_v4_layout` resolved L4 through
/// the extension chain without calling `nat64_v6_translation_ineligible`, so
/// a quote carrying AH, an active Routing header, or Mobility/HIP/Shim6 was
/// stripped and translated instead of dropped.
#[test]
fn embedded_v6_to_v4_rejects_translation_ineligible_quotes_13697() {
    let (src_v6, dst_v6, ..) = nat64_test_addrs();
    let map = embed_map_v6_to_v4_9128();
    let mut out = [0u8; MAX_EMBEDDED_LEN];

    // (a) Authentication Header (51) in the quoted packet.
    let ah: [u8; 12] = [PROTO_TCP, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    let quote_ah = make_ipv6_ext_then_tcp(src_v6, dst_v6, 51, &ah);
    // (b) Routing header (43) with Segments Left > 0.
    let rh: [u8; 8] = [PROTO_TCP, 0, 0, 1, 0, 0, 0, 0];
    let quote_rh = make_ipv6_ext_then_tcp(src_v6, dst_v6, 43, &rh);
    // (c) Mobility (135) / HIP (139) / Shim6 (140).
    let generic: [u8; 8] = [PROTO_TCP, 0, 0, 0, 0, 0, 0, 0];

    let mut ineligible: Vec<(&str, Vec<u8>)> = vec![
        ("AH", quote_ah),
        ("active Routing", quote_rh),
    ];
    for proto in [135u8, 139u8, 140u8] {
        ineligible.push((
            match proto {
                135 => "Mobility",
                139 => "HIP",
                _ => "Shim6",
            },
            make_ipv6_ext_then_tcp(src_v6, dst_v6, proto, &generic),
        ));
    }
    for (name, quote) in &ineligible {
        assert!(
            nat64_v6_translation_ineligible(quote),
            "{name} quote must be classified translation-ineligible"
        );
        assert!(
            translate_embedded_v6_to_v4(&mut out, quote, &map).is_none(),
            "{name}-bearing embedded quote must be dropped, not translated (#13697)"
        );
        // End-to-end: the whole ICMPv6 error carrying the quote is dropped.
        let icmp = build_icmpv6_error(1, 0, [0; 4], quote);
        let mut msg_out = [0u8; MAX_EMBEDDED_LEN];
        assert!(
            translate_icmpv6_message_to_icmpv4(&mut msg_out, &icmp, &map).is_none(),
            "ICMPv6 error quoting a {name}-bearing packet must be dropped (#13697)"
        );
    }

    // Over-reject guards: inert extension headers in a quote still translate.
    // Routing with Segments Left == 0 (RFC 7915 5.1: ignore and translate).
    let rh0: [u8; 8] = [PROTO_TCP, 0, 0, 0, 0, 0, 0, 0];
    let quote_rh0 = make_ipv6_ext_then_tcp(src_v6, dst_v6, 43, &rh0);
    assert!(
        translate_embedded_v6_to_v4(&mut out, &quote_rh0, &map).is_some(),
        "Routing SL==0 embedded quote must still translate"
    );
    // Hop-by-Hop (0) / Destination Options (60).
    for proto in [0u8, 60u8] {
        let quote = make_ipv6_ext_then_tcp(src_v6, dst_v6, proto, &generic);
        assert!(
            translate_embedded_v6_to_v4(&mut out, &quote, &map).is_some(),
            "ext header {proto} embedded quote must still translate"
        );
    }
    // Plain quote (no extension headers).
    let plain = quoted_v6_9128(None);
    assert!(
        translate_embedded_v6_to_v4(&mut out, &plain, &map).is_some(),
        "plain embedded quote must still translate"
    );
}

/// A quoted IPv4 packet with the given fragmentation word, carrying a UDP header.
fn quoted_v4_9129(ident: u16, offset_units: u16, more: bool) -> Vec<u8> {
    let udp = [0x30u8, 0x39, 0x00, 0x50, 0x00, 0x08, 0x00, 0x00];
    let mut q = vec![0u8; 20];
    q[0] = 0x45;
    q[2..4].copy_from_slice(&((20 + udp.len()) as u16).to_be_bytes());
    q[4..6].copy_from_slice(&ident.to_be_bytes());
    let w = (offset_units & 0x1FFF) | if more { 0x2000 } else { 0 };
    q[6..8].copy_from_slice(&w.to_be_bytes());
    q[8] = 64;
    q[9] = PROTO_UDP;
    q[12..16].copy_from_slice(&Ipv4Addr::new(192, 0, 2, 1).octets());
    q[16..20].copy_from_slice(&Ipv4Addr::new(10, 0, 0, 1).octets());
    q.extend_from_slice(&udp);
    q
}

fn embed_map_v4_to_v6_9129() -> EmbeddedV4ToV6 {
    let mut prefix_bytes = [0u8; 12];
    prefix_bytes[..4].copy_from_slice(&[0x00, 0x64, 0xff, 0x9b]);
    EmbeddedV4ToV6 {
        mapped_embedded_src: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
        prefix_bytes,
        mapped_embedded_src_port: None,
    }
}

#[test]
fn embedded_v4_to_v6_emits_a_fragment_header_9129() {
    let mut out = [0u8; MAX_EMBEDDED_LEN];

    // REFERENCE ARM. An UNFRAGMENTED quote must be byte-identical to before:
    // no Fragment Header, next-header is the real protocol, L4 at offset 40.
    let plain = quoted_v4_9129(0x1234, 0, false);
    let n = translate_embedded_v4_to_v6(&mut out, &plain, &embed_map_v4_to_v6_9129())
        .expect("unfragmented quote must translate");
    assert_eq!(out[6], PROTO_UDP, "no Fragment Header for an unfragmented quote");
    assert_eq!(n, 48, "40-byte IPv6 header + 8-byte UDP header");
    assert_eq!(&out[40..42], &[0x30, 0x39], "L4 must still start at offset 40");

    // THE DEFECT: a FIRST fragment (MF=1, offset=0) passed the upstream offset
    // filter and lost its ID and M flag entirely, because no Fragment Header
    // was emitted.
    let frag = quoted_v4_9129(0x1234, 0, true);
    let n = translate_embedded_v4_to_v6(&mut out, &frag, &embed_map_v4_to_v6_9129())
        .expect("first-fragment quote must translate");
    assert_eq!(out[6], 44, "base next-header must chain the Fragment Header");
    assert_eq!(out[40], PROTO_UDP, "Fragment Header carries the real protocol");
    let w = u16::from_be_bytes([out[42], out[43]]);
    assert_eq!(w & 0x0001, 1, "M flag must mirror IPv4 MF");
    assert_eq!(w >> 3, 0, "a first fragment's offset is 0");
    assert_eq!(
        u32::from_be_bytes([out[44], out[45], out[46], out[47]]),
        0x1234,
        "RFC 7915 4: the IPv4 16-bit ID is zero-extended to 32 bits"
    );
    assert_eq!(n, 56, "the Fragment Header adds 8 bytes");
    assert_eq!(
        u16::from_be_bytes([out[4], out[5]]) as usize,
        8 + 8,
        "payload length must count the Fragment Header"
    );
    assert_eq!(&out[48..50], &[0x30, 0x39], "L4 must shift past the Fragment Header");
}

#[test]
fn embedded_v4_to_v6_fragment_header_shortens_rather_than_drops_9129() {
    // The Fragment Header costs 8 bytes the scratch was not sized for: a
    // maximal quote already lands exactly on MAX_EMBEDDED_LEN. Growing past it
    // would make the bounds check fail and DROP the ICMP error, turning an
    // unfaithful translation into a missing one -- a worse outcome than the
    // defect being fixed. The quote must be shortened instead.
    let mut q = quoted_v4_9129(0x4321, 0, true);
    let pad = MAX_EMBEDDED_LEN; // far past any budget
    q.extend(std::iter::repeat(0xAA).take(pad));
    let total = q.len() as u16;
    q[2..4].copy_from_slice(&total.to_be_bytes());

    let mut out = [0u8; MAX_EMBEDDED_LEN];
    let n = translate_embedded_v4_to_v6(&mut out, &q, &embed_map_v4_to_v6_9129())
        .expect("an oversized fragmented quote must still translate, shortened");
    assert!(n <= MAX_EMBEDDED_LEN, "must fit the scratch, got {n}");
    assert_eq!(out[6], 44, "and must still carry the Fragment Header");
    assert_eq!(
        u32::from_be_bytes([out[44], out[45], out[46], out[47]]),
        0x4321,
        "the identification survives the shortening"
    );
}

/// #9555 PREMISE for the Go #5144 NAT64 owner model (`nat64ShadowedRuleSets`).
///
/// Go now treats a later NAT64 rule-set under the same /96 as unreachable and not
/// an allocator owner. That is sound ONLY while the dataplane (1) selects the FIRST
/// built rule-set in SNAPSHOT order and (2) skips a rule-set whole when a pool
/// member fails `parse_pool_v4`, so a skipped rule-set shadows nothing. If either
/// changes, the Go gate's reasoning is stale, and this is where that shows up.
#[test]
fn nat64_selects_the_first_built_rule_set_for_a_shared_prefix_9555() {
    let first = NAT64RuleSnapshot {
        name: "Z".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["100.64.0.7".to_string()],
        no_v6_frag_header: false,
        ..Default::default()
    };
    let second = NAT64RuleSnapshot {
        name: "A".to_string(),
        pool_addresses: vec!["100.64.0.8".to_string()],
        ..first.clone()
    };
    let dst: std::net::Ipv6Addr = "64:ff9b::808:808".parse().unwrap();

    let state = Nat64State::from_snapshots(&[first.clone(), second.clone()]);
    assert_eq!(state.prefixes.len(), 2, "both same-prefix rule-sets are built");
    let (idx, _) = state.match_ipv6_dest(dst).expect("the shared prefix matches");
    assert_eq!(
        state.prefixes[idx].pool_v4,
        vec![std::net::Ipv4Addr::new(100, 64, 0, 7)],
        "#9555 premise (1): the FIRST rule-set in snapshot order is selected -- not the one \
         that sorts first by name (\"A\")"
    );

    let skipped = NAT64RuleSnapshot {
        pool_addresses: vec!["100.65.0.0/24".to_string()],
        ..first
    };
    let state2 = Nat64State::from_snapshots(&[skipped, second]);
    assert_eq!(
        state2.prefixes.len(),
        1,
        "#9555 premise (2): a rule-set with a non-host pool member is skipped WHOLE (#3888)"
    );
    let (idx2, _) = state2.match_ipv6_dest(dst).expect("the later rule-set now matches");
    assert_eq!(
        state2.prefixes[idx2].pool_v4,
        vec![std::net::Ipv4Addr::new(100, 64, 0, 8)],
        "#9555 premise (2): a skipped earlier rule-set shadows nothing"
    );
}

// #9680: the NAT64 BIB is keyed by routing domain. Before the fix the
// allocation, release and synced-reserve sites all pinned routing scope 0, so
// identical IPv6 5-tuples arriving in two routing instances shared one
// translated `(pool v4, port)` binding.
const TENANT_A_9680: u32 = 0x5a5a_0001;
const TENANT_B_9680: u32 = 0x5a5a_0002;

fn nat64_domain_key_9680(domain: u32) -> crate::session::SessionKey {
    let mut key = nat64_synced_key("2001:db8::1");
    key.src_port = 6000;
    key.routing_domain = domain;
    key
}

fn nat64_alloc_in_domain_9680(state: &Nat64State, now_ns: u64, domain: u32) -> (Ipv4Addr, u16) {
    nat64_alloc_in_domain_for_worker_9680(state, now_ns, domain, 0)
}

fn nat64_alloc_in_domain_for_worker_9680(
    state: &Nat64State,
    now_ns: u64,
    domain: u32,
    worker_id: u32,
) -> (Ipv4Addr, u16) {
    state
        .allocate_source_for_worker(
            0,
            &nat64_domain_key_9680(domain),
            Ipv4Addr::new(8, 8, 8, 8),
            now_ns,
            worker_id,
            &[],
            None,
        )
        .expect("NAT64 allocation")
}

#[test]
fn nat64_identical_tuples_in_two_routing_domains_get_distinct_bindings_9680() {
    let state = Nat64State::from_snapshots(&[single_addr_prefix()]);
    let a = nat64_alloc_in_domain_9680(&state, 1, TENANT_A_9680);
    let b = nat64_alloc_in_domain_9680(&state, 2, TENANT_B_9680);
    assert_ne!(
        a, b,
        "identical IPv6 5-tuples in two routing domains share one translated binding {a:?}"
    );
    assert_eq!(
        nat64_alloc_in_domain_9680(&state, 3, TENANT_A_9680),
        a,
        "control: the same flow in the same routing domain must reuse its live binding"
    );
}

#[test]
fn nat64_release_is_keyed_by_routing_domain_9680() {
    let state = Nat64State::from_snapshots(&[single_addr_prefix()]);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let a = nat64_alloc_in_domain_9680(&state, 1, TENANT_A_9680);
    let b = nat64_alloc_in_domain_9680(&state, 2, TENANT_B_9680);

    // A release keyed by the DIFFERENT domain must not free tenant B's binding.
    release_nat64_allocation_for_worker(
        &state,
        &nat64_domain_key_9680(TENANT_A_9680),
        Nat64State::forward_decision(b.0, dst_v4, b.1),
        false,
        3,
        0,
    );
    assert_eq!(
        nat64_alloc_in_domain_9680(&state, 4, TENANT_B_9680),
        b,
        "a release keyed by tenant A freed tenant B's live binding"
    );

    // Tenant A's own release frees A (a fresh port on re-allocation, the
    // #4381 idiom) and leaves B live.
    release_nat64_allocation_for_worker(
        &state,
        &nat64_domain_key_9680(TENANT_A_9680),
        Nat64State::forward_decision(a.0, dst_v4, a.1),
        false,
        5,
        0,
    );
    assert_eq!(
        nat64_alloc_in_domain_9680(&state, 6, TENANT_A_9680),
        a,
        "tenant A's released flow must retain its idle BIB binding"
    );
    assert_eq!(
        nat64_alloc_in_domain_9680(&state, 7, TENANT_B_9680),
        b,
        "releasing tenant A's binding freed tenant B's"
    );
}

#[test]
fn nat64_synced_reserve_is_keyed_by_routing_domain_9680() {
    let state = Nat64State::from_snapshots(&[single_addr_prefix()]);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let snat = Ipv4Addr::new(198, 51, 100, 1);
    let synced = Nat64State::forward_decision(snat, dst_v4, 1024);
    assert!(
        reserve_synced_nat64_allocation_for_worker(
            &state,
            &nat64_domain_key_9680(TENANT_A_9680),
            synced,
            false,
            1,
            0
        ),
        "precondition: tenant A's synced flow reserves (snat, 1024)"
    );
    // A local tenant-B flow with the identical tuple is a different BIB entry:
    // it must not be handed tenant A's reserved binding.
    let b = nat64_alloc_in_domain_9680(&state, 2, TENANT_B_9680);
    assert_ne!(
        b,
        (snat, 1024),
        "tenant B's identical 5-tuple was handed tenant A's synced binding"
    );
    // The HA reserve for tenant B's session must key tenant B's allocation,
    // not tenant A's reservation.
    let b_synced = Nat64State::forward_decision(b.0, dst_v4, b.1);
    assert!(
        reserve_synced_nat64_allocation_for_worker(
            &state,
            &nat64_domain_key_9680(TENANT_B_9680),
            b_synced,
            false,
            3,
            1
        ),
        "tenant B's synced reserve must join tenant B's own live allocation"
    );
    assert_eq!(
        nat64_alloc_in_domain_9680(&state, 4, TENANT_B_9680),
        b,
        "tenant B's binding moved after its synced reserve"
    );
}

// #17072: the BIB key has ONE builder. Pin its bytes directly: the
// translated destination wins over the key's synthetic v6 destination,
// and the scope is the key's routing domain verbatim.
#[test]
fn nat64_bib_flow_key_bytes_17072() {
    let key = nat64_domain_key_9680(TENANT_B_9680);
    let flow = nat64_bib_flow_key(&key, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
    assert_eq!(
        flow,
        SourceNatFlowKey {
            protocol: crate::ip_proto::PROTO_TCP,
            src_ip: IpAddr::V6("2001:db8::1".parse().unwrap()),
            dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            src_port: 6000,
            dst_port: 443,
            routing_scope: TENANT_B_9680,
        },
        "#17072: nat64_bib_flow_key must copy the SessionKey tuple and routing_domain verbatim"
    );
    let v6_dst = nat64_bib_flow_key(&key, key.dst_ip);
    assert_eq!(v6_dst.dst_ip, key.dst_ip);
    assert_eq!(v6_dst.routing_scope, TENANT_B_9680);
}

// #17072 (replaces the #9680 text scan): behaviourally, two routing
// domains whose numeric values differ from the allocating worker_id
// must still get distinct BIB bindings. Before the fix the poll path
// passed worker_id and routing_scope as adjacent bare `u32`s; swapping
// them keyed every binding by worker_id instead of routing domain, so
// tenant A on worker 7 and tenant B on worker 7 would share one
// binding — and tenant A on two workers would split. This cell drives
// allocate_source_for_worker with worker_id != routing_domain for both
// tenants and asserts the domain, not the worker, separates them.
#[test]
fn nat64_alloc_keys_bib_by_routing_domain_not_worker_17072() {
    let state = Nat64State::from_snapshots(&[single_addr_prefix()]);
    let a = nat64_alloc_in_domain_for_worker_9680(&state, 1, TENANT_A_9680, 7);
    let b = nat64_alloc_in_domain_for_worker_9680(&state, 2, TENANT_B_9680, 7);
    assert_ne!(
        a, b,
        "#17072: identical tuples on one worker in two routing domains share one binding {a:?}"
    );
    assert_eq!(
        nat64_alloc_in_domain_for_worker_9680(&state, 3, TENANT_A_9680, 9),
        a,
        "#17072: tenant A's binding changed when a different worker allocated it"
    );
    assert_eq!(
        nat64_alloc_in_domain_for_worker_9680(&state, 4, TENANT_B_9680, 9),
        b,
        "#17072: tenant B's binding changed when a different worker allocated it"
    );
}

// #10191: IPv6 payloads 65516..=65535 are valid ordinary 16-bit payloads — not
// IPv6 jumbograms — and a large-MTU or GRO-delivered ingress buffer can carry
// one whole. `20 + L4` must fit the IPv4 16-bit Total Length: without a guard
// the wire header wrapped below 20 while the translator returned the unwrapped
// `usize` (an incoherent datagram). Both v6→v4 translators fail closed (`None`;
// the caller selects the RFC 7915 §5.1 packet-too-big/drop policy). Saturating
// the field would emit a different invalid datagram and is not a fix.
#[test]
fn nat64_v6_to_v4_rejects_l4_above_65515_10191() {
    let (src_v6, dst_v6, snat_v4, dst_v4) = nat64_test_addrs();
    // Every oversized value in the valid IPv6 16-bit payload range must be
    // rejected (20 + 65516 wraps to 0; 20 + 65535 wraps to 19).
    for l4_len in 65516usize..=65535 {
        let payload = vec![0xABu8; l4_len - 20];
        let pkt = make_ipv6_tcp_packet(src_v6, dst_v6, 12345, 80, &payload);
        assert_eq!(pkt.len(), 40 + l4_len);
        let mut out = vec![0xAAu8; pkt.len()];
        match write_v6_to_v4_into(&mut out, &pkt, snat_v4, dst_v4, false) {
            None => {}
            Some(n) => {
                let wire = u16::from_be_bytes([out[2], out[3]]);
                panic!("L4 len {l4_len} must fail closed; got Some({n}) with wire total {wire}");
            }
        }
    }
}

#[test]
fn nat64_v6_to_v4_accepts_l4_at_65515_boundary_10191() {
    let (src_v6, dst_v6, snat_v4, dst_v4) = nat64_test_addrs();
    // 20 + 65515 = 65535 exactly fills the IPv4 Total Length: must translate.
    let payload = vec![0xABu8; 65515 - 20];
    let pkt = make_ipv6_tcp_packet(src_v6, dst_v6, 12345, 80, &payload);
    let mut out = vec![0u8; pkt.len()];
    let n = write_v6_to_v4_into(&mut out, &pkt, snat_v4, dst_v4, false)
        .expect("L4 len 65515 must translate (20 + 65515 = 65535)");
    assert_eq!(n, 65535);
    assert_eq!(u16::from_be_bytes([out[2], out[3]]), 65535);
    // Normal sizes unaffected.
    let small = make_ipv6_tcp_packet(src_v6, dst_v6, 12345, 80, b"ok");
    let mut small_out = vec![0u8; small.len()];
    let ns = write_v6_to_v4_into(&mut small_out, &small, snat_v4, dst_v4, false)
        .expect("normal-size packet must translate");
    assert_eq!(ns, 20 + 20 + b"ok".len());
}

#[test]
fn nat64_v6_to_v4_nonfirst_rejects_payload_above_65515_10191() {
    let (src_v6, dst_v6, snat_v4, dst_v4) = nat64_test_addrs();
    // Opaque frag payload (bytes after the Fragment Header) of 65516: UDP
    // header (8) + data. 20 + 65516 wraps to 0 on the wire. Must fail closed.
    let data = vec![0xABu8; 65516 - 8];
    let pkt = make_ipv6_frag_udp(src_v6, dst_v6, 12345, 80, &data, 1, false, 0x12345678);
    let mut out = vec![0xAAu8; pkt.len()];
    match write_v6_to_v4_nonfirst_into(&mut out, &pkt, snat_v4, dst_v4) {
        None => {}
        Some(n) => {
            let wire = u16::from_be_bytes([out[2], out[3]]);
            panic!(
                "non-first payload 65516 must fail closed; got Some({n}) with wire total {wire}"
            );
        }
    }
}

#[test]
fn nat64_v6_to_v4_nonfirst_accepts_payload_at_65515_boundary_10191() {
    let (src_v6, dst_v6, snat_v4, dst_v4) = nat64_test_addrs();
    // 20 + 65515 = 65535 exactly fills the IPv4 Total Length: must translate.
    let data = vec![0xABu8; 65515 - 8];
    let pkt = make_ipv6_frag_udp(src_v6, dst_v6, 12345, 80, &data, 1, true, 0x12345678);
    let mut out = vec![0u8; pkt.len()];
    let n = write_v6_to_v4_nonfirst_into(&mut out, &pkt, snat_v4, dst_v4)
        .expect("non-first payload 65515 must translate");
    assert_eq!(n, 65535);
    assert_eq!(u16::from_be_bytes([out[2], out[3]]), 65535);
}

#[test]
fn nat64_v4_to_v6_payload_len_narrowing_is_checked_10720() {
    assert_eq!(checked_ipv6_payload_len(0, 65_535), Some(u16::MAX));
    assert_eq!(checked_ipv6_payload_len(0, 65_536), None);
    assert_eq!(checked_ipv6_payload_len(8, 65_527), Some(u16::MAX));
    assert_eq!(checked_ipv6_payload_len(8, 65_528), None);
    assert_eq!(checked_ipv6_payload_len(usize::MAX, 1), None);
}
// ---------------------------------------------------------------------------
// #10432: embedded ICMP rewrite must advertise the ORIGINAL inner datagram
// length (RFC 7915 §§4.2/5.2), not the captured quote length, while emitting
// only the quoted bytes (outer truncation stays safe).
// ---------------------------------------------------------------------------

/// A 48-byte quote (40B IPv6 header + 8B TCP) of a 1500-byte original IPv6
/// datagram (Payload Length 1460, no extension headers).
fn quoted_v6_truncated_10432() -> Vec<u8> {
    let mut q = vec![0u8; 40];
    q[0] = 0x60;
    q[4..6].copy_from_slice(&1460u16.to_be_bytes());
    q[6] = PROTO_TCP;
    q[7] = 64;
    q[8..24].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
    q[24..40].copy_from_slice(&Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0x0a00, 0x0001).octets());
    q.extend_from_slice(&[0x30u8, 0x39, 0x00, 0x50, 0xaa, 0xbb, 0xcc, 0xdd]);
    q
}

/// A 28-byte quote (20B IPv4 header + 8B TCP) of a 1500-byte original IPv4
/// datagram (Total Length 1500, IHL 20).
fn quoted_v4_truncated_10432() -> Vec<u8> {
    let mut q = vec![0u8; 20];
    q[0] = 0x45;
    q[2..4].copy_from_slice(&1500u16.to_be_bytes());
    q[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    q[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    q[8] = 64;
    q[9] = PROTO_TCP;
    q[12..16].copy_from_slice(&Ipv4Addr::new(198, 51, 100, 1).octets());
    q[16..20].copy_from_slice(&Ipv4Addr::new(192, 0, 2, 5).octets());
    q.extend_from_slice(&[0x30u8, 0x39, 0x00, 0x50, 0xaa, 0xbb, 0xcc, 0xdd]);
    q
}

fn embed_map_v6_to_v4_10432() -> EmbeddedV6ToV4 {
    EmbeddedV6ToV4 {
        mapped_embedded_src: Ipv4Addr::new(192, 0, 2, 1),
        mapped_embedded_dst: Ipv4Addr::new(10, 0, 0, 1),
        mapped_embedded_dst_port: None,
    }
}

fn embed_map_v4_to_v6_10432() -> EmbeddedV4ToV6 {
    let mut prefix_bytes = [0u8; 12];
    prefix_bytes[..4].copy_from_slice(&[0x00, 0x64, 0xff, 0x9b]);
    EmbeddedV4ToV6 {
        mapped_embedded_src: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
        prefix_bytes,
        mapped_embedded_src_port: None,
    }
}

#[test]
fn embedded_v6_to_v4_advertises_original_len_10432() {
    // 48-byte input quote of a 1500-byte (PL=1460) original, no ext headers.
    // Must advertise IPv4 Total Length 20+1460=1480 while emitting only
    // 20+8=28 translated bytes.
    let q = quoted_v6_truncated_10432();
    assert_eq!(q.len(), 48, "input must be a 48-byte truncated quote");
    let mut out = [0u8; MAX_EMBEDDED_LEN];
    let n = translate_embedded_v6_to_v4(&mut out, &q, &embed_map_v6_to_v4_10432())
        .expect("truncated quote must translate, not drop");
    assert_eq!(n, 28, "emitted length must be 20 + 8 quoted L4 bytes");
    assert_eq!(
        u16::from_be_bytes([out[2], out[3]]),
        1480,
        "RFC 7915 §5.2: advertised IPv4 Total must be 20 + original PL 1460"
    );
    assert_eq!(
        &out[20..28],
        &q[40..48],
        "emitted L4 must be the quoted bytes"
    );
    assert_eq!(
        checksum16(&out[..20]),
        0,
        "embedded IPv4 header checksum must verify over advertised length"
    );
}

#[test]
fn embedded_v4_to_v6_advertises_original_len_10432() {
    // 28-byte input quote of a 1500-byte (Total=1500, IHL=20) original.
    // Must advertise IPv6 Payload Length 1500-20=1480 while emitting only
    // 40+8=48 translated bytes.
    let q = quoted_v4_truncated_10432();
    assert_eq!(q.len(), 28, "input must be a 28-byte truncated quote");
    let mut out = [0u8; MAX_EMBEDDED_LEN];
    let n = translate_embedded_v4_to_v6(&mut out, &q, &embed_map_v4_to_v6_10432())
        .expect("truncated quote must translate, not drop");
    assert_eq!(n, 48, "emitted length must be 40 + 8 quoted L4 bytes");
    assert_eq!(
        u16::from_be_bytes([out[4], out[5]]),
        1480,
        "RFC 7915 §4.2: advertised IPv6 Payload must be original Total 1500 - IHL 20"
    );
    assert_eq!(
        &out[40..48],
        &q[20..28],
        "emitted L4 must be the quoted bytes"
    );
}

#[test]
fn embedded_v6_to_v4_pmtud_preserves_original_len_10432() {
    // PMTUD shape: ICMPv6 Packet-Too-Big (MTU 1500) quoting the truncated v6
    // packet -> ICMPv4 Frag-Needed (MTU 1480). Outer message stays truncated
    // (8 + 28 = 36 bytes) while the embedded header advertises 1480.
    let quote = quoted_v6_truncated_10432();
    let icmp6 = build_icmpv6_error(2, 0, 1500u32.to_be_bytes(), &quote);
    let mut out = [0u8; MAX_EMBEDDED_LEN];
    let n = translate_icmpv6_message_to_icmpv4(&mut out, &icmp6, &embed_map_v6_to_v4_10432())
        .expect("PTB with truncated quote must translate");
    assert_eq!(
        n, 36,
        "outer must stay truncated: 8-byte header + 28 emitted"
    );
    assert_eq!(out[0], 3, "ICMPv4 Dest-Unreachable type");
    assert_eq!(out[1], 4, "Frag-Needed code");
    assert_eq!(&out[4..6], &[0, 0], "Frag-Needed unused word must be zero");
    assert_eq!(
        u16::from_be_bytes([out[6], out[7]]),
        1480,
        "next-hop MTU must be 1500 - 20"
    );
    let emb = &out[8..n];
    assert_eq!(emb.len(), 28, "embedded emitted length stays truncated");
    assert_eq!(
        u16::from_be_bytes([emb[2], emb[3]]),
        1480,
        "embedded advertised IPv4 Total must be the original 1480"
    );
    assert_eq!(
        &emb[20..28],
        &quote[40..48],
        "embedded L4 stays the quoted bytes"
    );
    assert_eq!(
        checksum16(&out[..n]),
        0,
        "outer ICMPv4 checksum must verify"
    );
}

#[test]
fn embedded_v4_to_v6_pmtud_preserves_original_len_10432() {
    // PMTUD shape: ICMPv4 Frag-Needed (MTU 1400) quoting the truncated v4
    // packet -> ICMPv6 Packet-Too-Big (MTU 1420). Outer stays truncated
    // (8 + 48 = 56) while the embedded header advertises 1480.
    let quote = quoted_v4_truncated_10432();
    let rest = [0u8, 0, (1400u16 >> 8) as u8, 1400u16 as u8];
    let icmp4 = build_icmpv4_error(3, 4, rest, &quote);
    let mut out = [0u8; MAX_EMBEDDED_LEN];
    let n = translate_icmpv4_message_to_icmpv6(&mut out, &icmp4, &embed_map_v4_to_v6_10432())
        .expect("Frag-Needed with truncated quote must translate");
    assert_eq!(
        n, 56,
        "outer must stay truncated: 8-byte header + 48 emitted"
    );
    assert_eq!(out[0], 2, "ICMPv6 Packet-Too-Big type");
    assert_eq!(out[1], 0, "PTB code 0");
    assert_eq!(
        u32::from_be_bytes([out[4], out[5], out[6], out[7]]),
        1420,
        "PTB MTU must be v4 next-hop MTU + 20"
    );
    assert_eq!(
        &out[2..4],
        &[0, 0],
        "ICMPv6 checksum left zeroed for caller"
    );
    let emb = &out[8..n];
    assert_eq!(emb.len(), 48, "embedded emitted length stays truncated");
    assert_eq!(
        u16::from_be_bytes([emb[4], emb[5]]),
        1480,
        "embedded advertised IPv6 Payload must be the original 1480"
    );
    assert_eq!(
        &emb[40..48],
        &quote[20..28],
        "embedded L4 stays the quoted bytes"
    );
}

// #14962 (D27-01): a NAT64 snapshot whose source pool is unusable
// (PoolUnusable, stamped Go-side from SourceNATPoolUnusableReason or by the
// interface-SNAT overlap quarantine) must still INSTALL its prefix — so a
// destination inside the prefix classifies MatchUnavailable (drop) — and
// must never mint. Installing-with-empty-pool is the #6982 over-budget
// posture; SKIPPING the rule instead would leave no prefix to match, so the
// synthetic destination falls through to NoPrefixMatch and is ROUTED as
// ordinary IPv6 (the fail-open this issue names).
#[test]
fn nat64_pool_unusable_installs_prefix_and_drops_14962() {
    let unusable = NAT64RuleSnapshot {
        name: "n64-bad-pool".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string()],
        pool_unusable: true,
        pool_unusable_reason: "invalid_pool".to_string(),
        ..Default::default()
    };
    let state = Nat64State::from_snapshots(&[unusable]);
    assert_eq!(
        state.prefixes.len(),
        1,
        "#14962: an unusable-pool NAT64 rule must INSTALL (empty pool), not be skipped"
    );
    assert!(
        state.prefixes[0].pool_v4.is_empty(),
        "#14962: an unusable pool must install with NO mintable addresses"
    );
    assert_eq!(
        state.prefixes[0].pool_unusable_reason, "invalid_pool",
        "#14962: the Go-stamped reason must survive onto the prefix for operator diagnosis"
    );
    // 64:ff9b::198.51.100.50 — inside the prefix, global embedded v4.
    let dst: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    assert_eq!(
        state.classify_ipv6_dest(dst),
        Nat64Match::MatchUnavailable,
        "#14962: prefix-matched traffic on an unusable pool must drop fail-closed, \
         never NoPrefixMatch (which routes the synthetic destination as IPv6)"
    );
    // Control: the same rule with a usable pool classifies MatchReady.
    let healthy = NAT64RuleSnapshot {
        name: "n64-good-pool".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string()],
        ..Default::default()
    };
    let ok = Nat64State::from_snapshots(&[healthy]);
    assert!(
        matches!(ok.classify_ipv6_dest(dst), Nat64Match::MatchReady { .. }),
        "#14962 control: a usable NAT64 pool must still translate"
    );
    // Control: the interface-overlap quarantine reason installs the same way.
    let overlap = NAT64RuleSnapshot {
        name: "n64-overlap".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string()],
        pool_unusable: true,
        pool_unusable_reason: "iface_snat_egress_overlap".to_string(),
        ..Default::default()
    };
    let quarantined = Nat64State::from_snapshots(&[overlap]);
    assert_eq!(
        quarantined.classify_ipv6_dest(dst),
        Nat64Match::MatchUnavailable,
        "#14962: an interface-SNAT-overlap-quarantined NAT64 pool must drop, not mint the colliding tuple"
    );
}

// ===========================================================================
// #15178 (C06-01): NAT64 deterministic reuse + revalidation.
//
// Pre-fix, `reuse_allocator` keyed only on (prefix_bytes, pool_v4) and
// `source_nat_translation_still_valid` exempted nat64 entirely. After a
// block-size / host-base / /32<->/64 / mode edit on the same pool, the old
// allocator (with its stale BIB lease) was reused and established sessions
// were never revalidated, so a same-socket new-remote flow joined the stale
// lease and was refused AllocatorExhausted instead of minting in the new
// block, and the stateless reverse map named a different subscriber.
// ===========================================================================

fn det_nat64_snap_15178(block_size: u16, host_base: &str, prefix_len: u8) -> NAT64RuleSnapshot {
    NAT64RuleSnapshot {
        name: "napt64-15178".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string()],
        no_v6_frag_header: false,
        deterministic_block_size: block_size,
        deterministic_blocks_per_ip: 2016,
        deterministic_host_prefix_len: prefix_len,
        deterministic_host_base_v6: host_base.to_string(),
        port_low: 0,
        port_high: 0,
        pool_unusable: false,
        pool_unusable_reason: String::new(),
        ..Default::default()
    }
}

#[test]
fn nat64_15178_block_size_change_does_not_reuse_allocator() {
    // Old geometry: block 32. Subscriber word 5 -> block [1184,1215].
    let old_snap = det_nat64_snap_15178(32, "2001:db8::", 32);
    let state1 = Nat64State::from_snapshots(&[old_snap]);
    assert!(state1.prefixes[0].deterministic_v6.is_some());
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let sub: Ipv6Addr = "2001:db8:0:5::".parse().unwrap();
    let (ip1, port1) = state1
        .allocate_source(0, PROTO_TCP, sub, dst_v4, 40001, 443, 1_000_000_000)
        .expect("old allocation");
    assert_eq!(ip1, Ipv4Addr::new(198, 51, 100, 1));
    assert!((1184..=1215).contains(&port1), "old block port {port1}");

    // Same prefix + pool, block-size 32 -> 1024. New block for word 5:
    // [6144,7167]. The allocator must NOT be reused.
    let new_snap = det_nat64_snap_15178(1024, "2001:db8::", 32);
    let state2 =
        Nat64State::from_snapshots_with_previous(&[new_snap], Some(&state1), 2, 2_000_000_000);
    assert_eq!(
        state2.prefixes[0].port_allocator.live_flow_count(),
        0,
        "#15178: a block-size change must not reuse the old allocator/BIB"
    );
    // A same-socket new-remote flow (different dst) must mint in the NEW
    // block instead of joining the stale lease / AllocatorExhausted.
    let dst2 = Ipv4Addr::new(9, 9, 9, 9);
    let (ip2, port2) = state2
        .allocate_source(0, PROTO_TCP, sub, dst2, 40001, 443, 2_000_000_000)
        .expect("#15178: new-remote flow must allocate in the new block");
    assert_eq!(ip2, ip1);
    assert!(
        (6144..=7167).contains(&port2),
        "#15178: new-remote port {port2} must be in the new block [6144,7167]"
    );
}

#[test]
fn nat64_15178_noop_reapply_reuses_allocator_and_eim() {
    let snap = det_nat64_snap_15178(32, "2001:db8::", 32);
    let state1 = Nat64State::from_snapshots(&[snap.clone()]);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let sub: Ipv6Addr = "2001:db8:0:5::".parse().unwrap();
    let tuple1 = state1
        .allocate_source(0, PROTO_TCP, sub, dst_v4, 40001, 443, 1_000_000_000)
        .expect("alloc");
    let state2 = Nat64State::from_snapshots_with_previous(&[snap], Some(&state1), 2, 2_000_000_000);
    assert_eq!(
        state2.prefixes[0].port_allocator.live_flow_count(),
        1,
        "#15178 control: no-op re-apply must reuse the allocator"
    );
    // EIM: same socket to a new remote reuses the same BIB tuple.
    let tuple2 = state2
        .allocate_source(
            0,
            PROTO_TCP,
            sub,
            Ipv4Addr::new(9, 9, 9, 9),
            40001,
            443,
            2_000_000_000,
        )
        .expect("EIM reuse");
    assert_eq!(tuple2, tuple1, "#15178 control: no-op re-apply keeps EIM");
}

#[test]
fn nat64_15178_mode_and_hostbase_changes_do_not_reuse() {
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let sub: Ipv6Addr = "2001:db8:0:5::".parse().unwrap();
    // deterministic -> round-robin (host base cleared)
    let det = det_nat64_snap_15178(32, "2001:db8::", 32);
    let s1 = Nat64State::from_snapshots(&[det]);
    let _ = s1
        .allocate_source(0, PROTO_TCP, sub, dst_v4, 40001, 443, 1_000_000_000)
        .expect("alloc");
    let mut rr = det_nat64_snap_15178(32, "2001:db8::", 32);
    rr.deterministic_host_base_v6 = String::new();
    rr.deterministic_block_size = 0;
    let s2 = Nat64State::from_snapshots_with_previous(&[rr], Some(&s1), 2, 2_000_000_000);
    assert!(s2.prefixes[0].deterministic_v6.is_none());
    assert_eq!(
        s2.prefixes[0].port_allocator.live_flow_count(),
        0,
        "#15178: det->RR must not reuse"
    );
    // host-base change
    let s3 = Nat64State::from_snapshots(&[det_nat64_snap_15178(32, "2001:db8::", 32)]);
    let _ = s3
        .allocate_source(0, PROTO_TCP, sub, dst_v4, 40001, 443, 1_000_000_000)
        .expect("alloc");
    let s4 = Nat64State::from_snapshots_with_previous(
        &[det_nat64_snap_15178(32, "2001:db9::", 32)],
        Some(&s3),
        2,
        2_000_000_000,
    );
    assert_eq!(
        s4.prefixes[0].port_allocator.live_flow_count(),
        0,
        "#15178: host-base change must not reuse"
    );
}

#[test]
fn nat64_15178_tuple_matches_new_geometry_only() {
    // Unit-level acceptance helper used by revalidation: a tuple minted
    // under block 32 must not match block 1024 geometry for the same sub.
    let old = det_nat64_snap_15178(32, "2001:db8::", 32);
    let state_old = Nat64State::from_snapshots(&[old]);
    let sub: Ipv6Addr = "2001:db8:0:5::".parse().unwrap();
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let (ip, port) = state_old
        .allocate_source(0, PROTO_TCP, sub, dst_v4, 40001, 443, 1_000_000_000)
        .expect("alloc");
    let new_state = Nat64State::from_snapshots(&[det_nat64_snap_15178(1024, "2001:db8::", 32)]);
    // The old port (1184..1215) is inside subscriber 0's new block, not
    // subscriber 5's, so it must NOT validate under the new geometry.
    // Pre-fix the nat64 exemption returned valid for every tuple.
    let dst_v6: Ipv6Addr = "64:ff9b::808:808".parse().unwrap();
    assert!(
        !new_state.nat64_source_translation_still_valid(sub, dst_v6, ip, Some(port)),
        "#15178: old-block tuple must not validate under new geometry"
    );
    // Control: the same tuple DOES validate under its own (old) geometry,
    // and a tuple minted under the new geometry validates there.
    assert!(
        state_old.nat64_source_translation_still_valid(sub, dst_v6, ip, Some(port)),
        "#15178 control: tuple must validate under its minting geometry"
    );
    let (ip2, port2) = new_state
        .allocate_source(0, PROTO_TCP, sub, dst_v4, 40002, 443, 1_000_000_000)
        .expect("new alloc");
    assert!(
        new_state.nat64_source_translation_still_valid(sub, dst_v6, ip2, Some(port2)),
        "#15178 control: new-geometry tuple must validate"
    );
    // Fail-closed edges: missing port / unknown pool address / no prefix.
    assert!(!new_state.nat64_source_translation_still_valid(sub, dst_v6, ip2, None));
    assert!(!new_state.nat64_source_translation_still_valid(
        sub,
        dst_v6,
        Ipv4Addr::new(203, 0, 113, 99),
        Some(port2)
    ));
    assert!(
        !new_state.nat64_source_translation_still_valid(
            sub,
            "2001:db8::1".parse().unwrap(),
            ip2,
            Some(port2)
        ),
        "#15178: a destination matching no live prefix must fail closed"
    );
}

// ===========================================================================
// #16481: a deterministic pool LENGTH change (append/shrink) builds a fresh
// allocator (host_count changed) but must carry the retained subscribers'
// live tuples whose (pool index, block) did not move. Pre-fix the #6765
// reseed was skipped for deterministic prefixes, so the fresh allocator
// re-minted F1's port for F2 to the same remote.
// ===========================================================================

fn det_nat64_snap_pool_16481(pool: &[&str]) -> NAT64RuleSnapshot {
    NAT64RuleSnapshot {
        name: "napt64-16481".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: pool.iter().map(|s| s.to_string()).collect(),
        deterministic_block_size: 32,
        deterministic_blocks_per_ip: 2016,
        deterministic_host_prefix_len: 32,
        deterministic_host_base_v6: "2001:db8::".to_string(),
        ..Default::default()
    }
}

#[test]
fn r3n05_det_pool_append_reissues_live_tuple() {
    // Pool [A] -> [A, B]: subscriber word 5 stays on A index 0, block 5.
    let state1 = Nat64State::from_snapshots(&[det_nat64_snap_pool_16481(&["198.51.100.1"])]);
    let sub: Ipv6Addr = "2001:db8:0:5::".parse().unwrap();
    let dst = Ipv4Addr::new(8, 8, 8, 8);
    let f1 = state1
        .allocate_source(0, PROTO_TCP, sub, dst, 40001, 443, 1_000_000_000)
        .expect("F1");
    assert_eq!(
        f1,
        (Ipv4Addr::new(198, 51, 100, 1), 1184),
        "F1 is block-5 low"
    );
    let state2 = Nat64State::from_snapshots_with_previous(
        &[det_nat64_snap_pool_16481(&["198.51.100.1", "198.51.100.2"])],
        Some(&state1),
        2,
        2_000_000_000,
    );
    assert_eq!(
        state2.prefixes[0].port_allocator.live_flow_count(),
        1,
        "#16481: retained deterministic flow must be carried into the fresh allocator"
    );
    let dst_v6: Ipv6Addr = "64:ff9b::808:808".parse().unwrap();
    assert!(
        state2.nat64_source_translation_still_valid(sub, dst_v6, f1.0, Some(f1.1)),
        "#16481: retained tuple must still validate after append"
    );
    let f2 = state2
        .allocate_source(0, PROTO_TCP, sub, dst, 40002, 443, 2_000_000_000)
        .expect("F2");
    assert_ne!(
        f2, f1,
        "#16481: F2 must not collide with live F1 after pool append"
    );
    assert_eq!(f2.0, f1.0);
    assert!(
        (1184..=1215).contains(&f2.1),
        "#16481: F2 port {} must stay in subscriber block",
        f2.1
    );
    // EIM: same socket to a NEW remote joins the carried BIB (same tuple).
    let f3 = state2
        .allocate_source(
            0,
            PROTO_TCP,
            sub,
            Ipv4Addr::new(9, 9, 9, 9),
            40001,
            443,
            2_000_000_000,
        )
        .expect("F3 EIM join");
    assert_eq!(f3, f1, "#16481: same-socket new-remote must join carried BIB");
}

#[test]
fn vn05_det_pool_shrink_reissues_live_tuple_and_tears_down_removed() {
    // Pool [A, B] -> [A]: sub0 (word 5, on A) retained; the subscriber on
    // B (index 1) is removed.
    let state1 = Nat64State::from_snapshots(&[det_nat64_snap_pool_16481(&[
        "198.51.100.1",
        "198.51.100.2",
    ])]);
    let dst = Ipv4Addr::new(8, 8, 8, 8);
    let sub0: Ipv6Addr = "2001:db8:0:5::".parse().unwrap();
    let f1 = state1
        .allocate_source(0, PROTO_TCP, sub0, dst, 40001, 443, 1_000_000_000)
        .expect("sub0 F1");
    // blocks_per_ip 2016: word 2016 + 5 = 2021 (0x7e5) -> ip_idx 1, block 5.
    let sub_b: Ipv6Addr = "2001:db8:0:7e5::".parse().unwrap();
    let g1 = state1
        .allocate_source(0, PROTO_TCP, sub_b, dst, 40001, 443, 1_000_000_000)
        .expect("subB F1");
    assert_eq!(
        g1.0,
        Ipv4Addr::new(198, 51, 100, 2),
        "subB must be on pool B"
    );
    let state2 = Nat64State::from_snapshots_with_previous(
        &[det_nat64_snap_pool_16481(&["198.51.100.1"])],
        Some(&state1),
        2,
        2_000_000_000,
    );
    assert_eq!(
        state2.prefixes[0].port_allocator.live_flow_count(),
        1,
        "#16481: only the retained subscriber's flow is carried on shrink"
    );
    let dst_v6: Ipv6Addr = "64:ff9b::808:808".parse().unwrap();
    assert!(
        state2.nat64_source_translation_still_valid(sub0, dst_v6, f1.0, Some(f1.1)),
        "#16481: retained subscriber still validates after shrink"
    );
    assert!(
        !state2.nat64_source_translation_still_valid(sub_b, dst_v6, g1.0, Some(g1.1)),
        "#16481: removed-address subscriber must fail validation (torn down)"
    );
    let f2 = state2
        .allocate_source(0, PROTO_TCP, sub0, dst, 40002, 443, 2_000_000_000)
        .expect("sub0 F2");
    assert_ne!(
        f2, f1,
        "#16481: F2 must not collide with live F1 after pool shrink"
    );
}
// #15283 (V52-S1): a NAT64 rule whose source pool carries `port range
// 2000 to 3000` must translate ONLY within 2000..=3000. Before the fix the
// snapshot carried no range and the allocator used the fixed
// 1024..=65535 window, so the first flow deterministically got port 1024.
// RED-on-revert: restoring the fixed-range allocator makes the first
// assertion (port == 2000, the cursor start of the honoured window) fail.
#[test]
fn nat64_15283_pool_port_range_is_honoured() {
    let snap = NAT64RuleSnapshot {
        name: "nat64-ranged".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string()],
        port_low: 2000,
        port_high: 3000,
        ..Default::default()
    };
    let state = Nat64State::from_snapshots(&[snap]);
    assert_eq!(
        (
            state.prefixes[0].port_allocator.port_low,
            state.prefixes[0].port_allocator.port_high
        ),
        (2000, 3000),
        "#15283: the allocator must be built over the pool's port range"
    );
    let dst_v4 = Ipv4Addr::new(203, 0, 113, 9);
    let mut seen_ports = std::collections::HashSet::new();
    for i in 0..8u16 {
        let src: Ipv6Addr = format!("2001:db8::{:x}", i + 1).parse().unwrap();
        let (_ip, port) = state
            .allocate_source(
                0,
                crate::ip_proto::PROTO_TCP,
                src,
                dst_v4,
                40000 + i,
                443,
                0,
            )
            .expect("ranged NAT64 allocation");
        assert!(
            (2000..=3000).contains(&port),
            "#15283: translated port {port} outside the pool range 2000..=3000"
        );
        assert!(
            seen_ports.insert(port),
            "#15283: distinct flows must receive distinct ports inside 2000..=3000 (duplicate {port})"
        );
    }
    assert_eq!(seen_ports.len(), 8);
}

// #15283 deterministic leg: with range 2000..=3000 (1001 ports) and
// block-size 100 the Go builder stamps blocks_per_ip = 10; subscriber
// word 5 maps to block 5 = [2500, 2599] off the POOL low, not [3584, ...]
// off the fixed 1024 low.
#[test]
fn nat64_15283_deterministic_blocks_use_pool_range() {
    let snap = NAT64RuleSnapshot {
        name: "napt64-ranged".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string()],
        port_low: 2000,
        port_high: 3000,
        deterministic_block_size: 100,
        deterministic_blocks_per_ip: 10,
        deterministic_host_prefix_len: 32,
        deterministic_host_base_v6: "2001:db8::".to_string(),
        ..Default::default()
    };
    let state = Nat64State::from_snapshots(&[snap]);
    assert!(state.prefixes[0].deterministic_v6.is_some());
    let (_ip, port) = state
        .allocate_source(
            0,
            crate::ip_proto::PROTO_TCP,
            "2001:db8:0:5::".parse().unwrap(),
            Ipv4Addr::new(203, 0, 113, 9),
            40001,
            443,
            0,
        )
        .expect("deterministic ranged allocation");
    assert!(
        (2500..=2599).contains(&port),
        "#15283: deterministic port {port} must fall in block [2500,2599] (pool low 2000 + 5*100)"
    );
}

// #15283 control: no range on the snapshot keeps the fixed default window.
#[test]
fn nat64_15283_default_range_unchanged() {
    let state = Nat64State::from_snapshots(&[well_known_prefix()]);
    assert_eq!(
        (state.prefixes[0].port_allocator.port_low, state.prefixes[0].port_allocator.port_high),
        (NAT64_PORT_LOW, NAT64_PORT_HIGH),
    );
    assert_eq!(
        nat64_prefix_charge_for_range(1, 2000, 3000).port_capacity,
        1001,
        "#15283: the aggregate charge must follow the honoured range"
    );
}

// #15283: a reload that CHANGES the port range must not reuse the old
// allocator (its bitmap is indexed by the old window); the first flow on
// the new state starts at the new low. Same-range reload still reuses.
#[test]
fn nat64_15283_range_change_resets_allocator() {
    let ranged = |lo: u16, hi: u16| NAT64RuleSnapshot {
        name: "nat64-ranged".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string()],
        port_low: lo,
        port_high: hi,
        ..Default::default()
    };
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let c1: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let c2: Ipv6Addr = "2001:db8::2".parse().unwrap();
    let state1 = Nat64State::from_snapshots(&[ranged(2000, 3000)]);
    let (_sa, pa) = state1
        .allocate_source(0, crate::ip_proto::PROTO_TCP, c1, dst_v4, 5000, 443, 1)
        .expect("alloc A");
    assert!(
        (2000..=3000).contains(&pa),
        "#15283: initial allocation {pa} must fall inside 2000..=3000"
    );
    // Same range: reuse — the live allocator and its occupied port survive.
    let state2 =
        Nat64State::from_snapshots_with_previous(&[ranged(2000, 3000)], Some(&state1), 1, 0);
    assert_eq!(
        state2.prefixes[0].port_allocator.live_flow_count(),
        1,
        "#15283: same-range reload must reuse the live allocator"
    );
    assert!(
        state2.prefixes[0]
            .port_allocator
            .debug_is_port_occupied(0, pa),
        "#15283: same-range reload must retain flow A's occupied port {pa}"
    );
    let (_sb, pb) = state2
        .allocate_source(0, crate::ip_proto::PROTO_TCP, c2, dst_v4, 5000, 443, 2)
        .expect("alloc B same range");
    assert!(
        (2000..=3000).contains(&pb),
        "#15283: reused allocator must stay inside 2000..=3000, got {pb}"
    );
    assert_ne!(pb, pa, "#15283: same-range reload must not reclaim pa");
    // Changed range: fresh allocator over the new window with zero carried-over flows.
    let state3 =
        Nat64State::from_snapshots_with_previous(&[ranged(4000, 5000)], Some(&state1), 1, 0);
    assert_eq!(
        (
            state3.prefixes[0].port_allocator.port_low,
            state3.prefixes[0].port_allocator.port_high
        ),
        (4000, 5000),
        "#15283: changed range must build a fresh allocator over 4000..=5000"
    );
    assert_eq!(
        state3.prefixes[0].port_allocator.live_flow_count(),
        0,
        "#15283: changed range must start a fresh allocator with zero carried-over flows"
    );
    let (_sc, pc) = state3
        .allocate_source(0, crate::ip_proto::PROTO_TCP, c2, dst_v4, 5000, 443, 2)
        .expect("alloc C changed range");
    assert!(
        (4000..=5000).contains(&pc),
        "#15283: changed range must allocate inside the new 4000..=5000 window, got {pc}"
    );
}

// #15678: scoped NAT64 classification. A zone-scoped prefix must not match
// traffic from another zone; a source-scoped prefix must not match sources
// outside its list; an unscoped prefix still matches everything.
// Fail-on-revert: dropping `prefix_scope_matches` from the scoped match makes
// the cross-zone / cross-source assertions return MatchReady.
fn scoped_snap(from_zone: &str, ri: &str, sources: Vec<String>) -> NAT64RuleSnapshot {
    NAT64RuleSnapshot {
        name: "scoped".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string()],
        from_zone: from_zone.to_string(),
        from_routing_instance: ri.to_string(),
        source_addresses: sources,
        ..Default::default()
    }
}

#[test]
fn nat64_scoped_zone_match_15678() {
    let state = Nat64State::from_snapshots(&[scoped_snap("trust", "", vec![])]);
    let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst: Ipv6Addr = "64:ff9b::808:808".parse().unwrap();
    assert!(matches!(
        state.classify_ipv6_packet_scoped(src, dst, "trust", ""),
        Nat64Match::MatchReady { .. }
    ));
    assert_eq!(
        state.classify_ipv6_packet_scoped(src, dst, "untrust", ""),
        Nat64Match::NoPrefixMatch,
        "cross-zone traffic must not match a trust-scoped prefix"
    );
    // The unscoped dest-only path is unchanged.
    assert!(state.match_ipv6_dest(dst).is_some());
}

#[test]
fn nat64_scoped_source_match_15678() {
    let state = Nat64State::from_snapshots(&[scoped_snap(
        "",
        "blue",
        vec!["2001:db8:1::/48".to_string()],
    )]);
    let dst: Ipv6Addr = "64:ff9b::808:808".parse().unwrap();
    let inside: Ipv6Addr = "2001:db8:1::5".parse().unwrap();
    let outside: Ipv6Addr = "2001:db8:2::5".parse().unwrap();
    assert!(matches!(
        state.classify_ipv6_packet_scoped(inside, dst, "", "blue"),
        Nat64Match::MatchReady { .. }
    ));
    assert_eq!(
        state.classify_ipv6_packet_scoped(outside, dst, "", "blue"),
        Nat64Match::NoPrefixMatch,
        "source outside the authored list must not match"
    );
    assert_eq!(
        state.classify_ipv6_packet_scoped(inside, dst, "", "red"),
        Nat64Match::NoPrefixMatch,
        "wrong routing-instance must not match"
    );
}

#[test]
fn nat64_scoped_unparseable_source_fails_closed_15678() {
    let state = Nat64State::from_snapshots(&[scoped_snap("", "", vec!["garbage".to_string()])]);
    let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst: Ipv6Addr = "64:ff9b::808:808".parse().unwrap();
    assert_eq!(
        state.classify_ipv6_packet_scoped(src, dst, "", ""),
        Nat64Match::NoPrefixMatch,
        "an all-unparseable source list must match nothing, never widen to any"
    );
}

// #15930: the Go builder's poisoned-name wire shape — the never-match
// sentinel, constrained — must classify NoPrefixMatch for every source,
// and the explicit flag alone (empty list) must do the same. Reverting
// the flag OR-ing makes the second case widen to MatchReady.
#[test]
fn nat64_15930_sentinel_and_flag_fail_closed() {
    let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst: Ipv6Addr = "64:ff9b::808:808".parse().unwrap();
    let mut snap = scoped_snap("", "", vec!["unresolved-address-name:clients".to_string()]);
    snap.source_constrained = true;
    let state = Nat64State::from_snapshots(&[snap]);
    assert_eq!(
        state.classify_ipv6_packet_scoped(src, dst, "", ""),
        Nat64Match::NoPrefixMatch,
        "poisoned-name sentinel must match nothing, never widen to any"
    );
    let mut flagged = scoped_snap("", "", vec![]);
    flagged.source_constrained = true;
    let state = Nat64State::from_snapshots(&[flagged]);
    assert_eq!(
        state.classify_ipv6_packet_scoped(src, dst, "", ""),
        Nat64Match::NoPrefixMatch,
        "source_constrained with an empty list must match nothing"
    );
}

// #15930: `any` (and its family spellings, plus the Go-lowered `::/0`)
// must match any source — the same verdict as an omitted selector.
// Reverting the wildcard normalisation makes `any` match nothing.
#[test]
fn nat64_15930_any_matches_any_source() {
    let dst: Ipv6Addr = "64:ff9b::808:808".parse().unwrap();
    for token in ["any", "any6", "any-ipv6", "::/0"] {
        let state = Nat64State::from_snapshots(&[scoped_snap("", "", vec![token.to_string()])]);
        for src in ["2001:db8::1", "2001:db8:ffff::99"] {
            let src: Ipv6Addr = src.parse().unwrap();
            assert!(
                matches!(
                    state.classify_ipv6_packet_scoped(src, dst, "", ""),
                    Nat64Match::MatchReady { .. }
                ),
                "source-address {token} must match source {src}"
            );
        }
    }
    // Constrained control still refuses outside sources.
    let state = Nat64State::from_snapshots(&[scoped_snap(
        "",
        "",
        vec!["2001:db8:1::/48".to_string()],
    )]);
    let outside: Ipv6Addr = "2001:db8:2::5".parse().unwrap();
    assert_eq!(
        state.classify_ipv6_packet_scoped(outside, dst, "", ""),
        Nat64Match::NoPrefixMatch,
        "constrained control must still refuse outside sources"
    );
}

// #15930 (review fold): a wildcard token beside a narrower literal in
// the SAME list still wins — the side matches any source. Reverting
// the Rust wildcard normalisation to first-token-only makes the
// any-last case match nothing outside the narrow prefix.
#[test]
fn nat64_15930_mixed_any_wins() {
    let dst: Ipv6Addr = "64:ff9b::808:808".parse().unwrap();
    let outside: Ipv6Addr = "2001:db8:2::5".parse().unwrap();
    for sources in [
        vec!["any".to_string(), "2001:db8:1::/48".to_string()],
        vec!["2001:db8:1::/48".to_string(), "any".to_string()],
    ] {
        let state = Nat64State::from_snapshots(&[scoped_snap("", "", sources.clone())]);
        assert!(
            matches!(
                state.classify_ipv6_packet_scoped(outside, dst, "", ""),
                Nat64Match::MatchReady { .. }
            ),
            "mixed selector {sources:?} must match any source"
        );
    }
}

#[test]
fn nat64_zone_list_unions_15932() {
    let mut snap = scoped_snap("trust", "", vec![]);
    snap.from_zones = vec!["trust".to_string(), "untrust".to_string()];
    let state = Nat64State::from_snapshots(&[snap]);
    let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst: Ipv6Addr = "64:ff9b::808:808".parse().unwrap();
    for zone in ["trust", "untrust"] {
        assert!(
            matches!(
                state.classify_ipv6_packet_scoped(src, dst, zone, ""),
                Nat64Match::MatchReady { .. }
            ),
            "listed zone {zone} must match"
        );
    }
    assert_eq!(
        state.classify_ipv6_packet_scoped(src, dst, "dmz", ""),
        Nat64Match::NoPrefixMatch,
        "unlisted zone must not match"
    );
}

#[test]
fn nat64_routing_instance_list_unions_16049() {
    let mut snap = scoped_snap("", "blue", vec![]);
    snap.from_routing_instances = vec!["blue".to_string(), "red".to_string()];
    let state = Nat64State::from_snapshots(&[snap]);
    let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst: Ipv6Addr = "64:ff9b::808:808".parse().unwrap();
    for ri in ["blue", "red"] {
        assert!(
            matches!(
                state.classify_ipv6_packet_scoped(src, dst, "", ri),
                Nat64Match::MatchReady { .. }
            ),
            "listed routing-instance {ri} must match"
        );
    }
    assert_eq!(
        state.classify_ipv6_packet_scoped(src, dst, "", "green"),
        Nat64Match::NoPrefixMatch,
        "unlisted routing-instance must not match"
    );
}

// #15932: ONE authored rule-set carrying a two-zone union over ONE pool
// owns exactly ONE allocator: two subscribers admitted from different
// zones mint distinct external tuples (no cross-zone double-mint, no
// PoolPeerAddressOverlap), and a reload reuses that same allocator so a
// live tuple is never re-minted invisibly.
#[test]
fn nat64_two_zone_union_shares_one_allocator_15932() {
    let mut snap = scoped_snap("trust", "", vec![]);
    snap.name = "union".to_string();
    snap.from_zones = vec!["trust".to_string(), "untrust".to_string()];
    let dst: Ipv6Addr = "64:ff9b::808:808".parse().unwrap();
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let sub_a: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let sub_b: Ipv6Addr = "2001:db8::2".parse().unwrap();

    let state = Nat64State::from_snapshots(&[snap.clone()]);
    assert_eq!(state.prefixes.len(), 1, "one snapshot must build one prefix");
    let (idx_a, _) = state
        .match_ipv6_dest_scoped(sub_a, dst, "trust", "")
        .expect("trust admits");
    let (idx_b, _) = state
        .match_ipv6_dest_scoped(sub_b, dst, "untrust", "")
        .expect("untrust admits");
    assert_eq!(idx_a, idx_b, "both zones select the single union prefix");
    let alloc_a = state
        .allocate_source(idx_a, crate::ip_proto::PROTO_TCP, sub_a, dst_v4, 5000, 443, 1)
        .expect("mint A");
    let alloc_b = state
        .allocate_source(idx_b, crate::ip_proto::PROTO_TCP, sub_b, dst_v4, 5000, 443, 1)
        .expect("mint B must not hit PoolPeerAddressOverlap");
    assert_ne!(
        alloc_a, alloc_b,
        "two subscribers behind one union pool must never double-mint a tuple"
    );
    // Reload: the single allocator is reused, so the live tuple stays owned.
    let reloaded = Nat64State::from_snapshots_with_previous(&[snap], Some(&state), 1, 0);
    assert!(
        reloaded.prefixes[0]
            .port_allocator
            .same_allocator(&state.prefixes[0].port_allocator),
        "reload must reuse the union allocator"
    );
    let alloc_c = reloaded
        .allocate_source(
            0,
            crate::ip_proto::PROTO_TCP,
            "2001:db8::3".parse().unwrap(),
            dst_v4,
            5000,
            443,
            2,
        )
        .expect("mint C after reload");
    assert_ne!(alloc_c, alloc_a, "live tuple A must stay owned after reload");
    assert_ne!(alloc_c, alloc_b, "live tuple B must stay owned after reload");
}

// #15932 (Codex): scoped round-robin revalidation honours the pool's
// live port range (#15283) — an in-range tuple survives, an out-of-range
// tuple does not, for both scoped and destination-only predicates.
#[test]
fn nat64_scoped_revalidation_honours_pool_port_range_15932() {
    let mut snap = scoped_snap("trust", "", vec![]);
    snap.port_low = 500;
    snap.port_high = 600;
    let state = Nat64State::from_snapshots(&[snap]);
    let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst: Ipv6Addr = "64:ff9b::808:808".parse().unwrap();
    let pool_ip = Ipv4Addr::new(198, 51, 100, 1);
    assert!(
        state.nat64_revalidation_still_valid(src, dst, pool_ip, Some(550), "trust", "", true),
        "in-range tuple must survive scoped revalidation"
    );
    assert!(
        !state.nat64_revalidation_still_valid(src, dst, pool_ip, Some(4000), "trust", "", true),
        "out-of-range tuple must not survive scoped revalidation"
    );
    assert!(
        !state.nat64_source_translation_still_valid(src, dst, pool_ip, Some(4000)),
        "out-of-range tuple must not survive destination-only revalidation"
    );
}

// ===========================================================================
// #16484: scoped same-/96 rule-sets must reseed/reuse from THEIR OWN
// previous allocator. Pre-fix, the fresh-allocator reseed and
// `prev_prefix_is_deterministic` took the FIRST previous prefix with
// equal /96 bytes, so a pool edit on any rule-set after the first
// carried nothing (or was suppressed by a deterministic first rule)
// and the fresh allocator reissued a live tuple to another client.
// FAIL-ON-REVERT: restoring the bytes-only first match makes the
// second-rule cells below reissue F1 and the deterministic-first
// cell carry nothing.
// ===========================================================================

fn tenant_snap_16484(name: &str, zone: &str, pool: &[&str]) -> NAT64RuleSnapshot {
    NAT64RuleSnapshot {
        name: name.to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: pool.iter().map(|s| s.to_string()).collect(),
        from_zone: zone.to_string(),
        ..Default::default()
    }
}

#[test]
fn nat64_16484_scoped_second_rule_pool_edit_reseeds_own_tenant() {
    let a = tenant_snap_16484("tenant-a", "trust-a", &["198.51.100.1"]);
    let b = tenant_snap_16484("tenant-b", "trust-b", &["203.0.113.1"]);
    let state1 = Nat64State::from_snapshots(&[a.clone(), b.clone()]);
    assert_eq!(state1.prefixes.len(), 2);
    // Client c1 in trust-b (prefix index 1) mints F1.
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let c1: Ipv6Addr = "2001:db8:b::1".parse().unwrap();
    let c2: Ipv6Addr = "2001:db8:b::2".parse().unwrap();
    let f1 = state1
        .allocate_source(1, crate::ip_proto::PROTO_TCP, c1, dst_v4, 5000, 443, 1)
        .expect("mint F1 on tenant-b");
    assert_eq!(f1.0, Ipv4Addr::new(203, 0, 113, 1));
    // Pool edit on tenant-b only: append 203.0.113.2. Reuse misses, so
    // the fresh allocator must reseed from tenant-b's OWN allocator.
    let b2 = tenant_snap_16484("tenant-b", "trust-b", &["203.0.113.1", "203.0.113.2"]);
    let state2 = Nat64State::from_snapshots_with_previous(&[a, b2], Some(&state1), 2, 2);
    // F1's tuple is still held on the rebuilt tenant-b allocator:
    // its occupancy bit is set, so no new client can be handed it.
    // (The rebuilt allocator has no flow-key record for c1 — sessions
    // live outside it — so the held check is the occupancy bit, the
    // same token `reseed_retained_from` sets.)
    assert!(
        state2.prefixes[1]
            .port_allocator
            .debug_is_port_occupied(0, f1.1),
        "#16484: tenant-b's live tuple {:?} must be reseeded-held after its pool edit",
        f1
    );
    assert_eq!(
        state2.prefixes[1].port_allocator.live_flow_count(),
        1,
        "#16484: exactly tenant-b's one live flow must be carried"
    );
    let f2 = state2
        .allocate_source(1, crate::ip_proto::PROTO_TCP, c2, dst_v4, 5000, 443, 3)
        .expect("mint F2 after tenant-b pool edit");
    assert_ne!(
        f2, f1,
        "#16484: a different tenant-b client must not be reissued live tuple F1"
    );
}

#[test]
fn nat64_16484_scoped_first_rule_pool_edit_still_reseeds() {
    // Control: editing the FIRST rule-set reseeded even pre-fix; it
    // must stay green (guards against an identity key that breaks
    // the previously-working arm).
    let a = tenant_snap_16484("tenant-a", "trust-a", &["198.51.100.1"]);
    let b = tenant_snap_16484("tenant-b", "trust-b", &["203.0.113.1"]);
    let state1 = Nat64State::from_snapshots(&[a.clone(), b]);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let c1: Ipv6Addr = "2001:db8:a::1".parse().unwrap();
    let c2: Ipv6Addr = "2001:db8:a::2".parse().unwrap();
    let f1 = state1
        .allocate_source(0, crate::ip_proto::PROTO_TCP, c1, dst_v4, 5000, 443, 1)
        .expect("mint F1 on tenant-a");
    let a2 = tenant_snap_16484("tenant-a", "trust-a", &["198.51.100.1", "198.51.100.2"]);
    let state2 = Nat64State::from_snapshots_with_previous(
        &[
            a2,
            tenant_snap_16484("tenant-b", "trust-b", &["203.0.113.1"]),
        ],
        Some(&state1),
        2,
        2,
    );
    assert!(
        state2.prefixes[0]
            .port_allocator
            .debug_is_port_occupied(0, f1.1),
        "#16484 control: first rule's live tuple {:?} must be reseeded-held",
        f1
    );
    let f2 = state2
        .allocate_source(0, crate::ip_proto::PROTO_TCP, c2, dst_v4, 5000, 443, 3)
        .expect("mint F2 after tenant-a pool edit");
    assert_ne!(f2, f1, "#16484 control: first rule must not reissue F1");
}

#[test]
fn nat64_16484_det_first_does_not_suppress_rr_second_reseed() {
    // tenant-a deterministic (first), tenant-b round-robin (second).
    // Pre-fix the deterministic probe found tenant-a and suppressed
    // tenant-b's reseed outright.
    let mut a = tenant_snap_16484("tenant-a", "trust-a", &["198.51.100.1"]);
    a.deterministic_block_size = 32;
    a.deterministic_blocks_per_ip = 2016;
    a.deterministic_host_prefix_len = 32;
    a.deterministic_host_base_v6 = "2001:db8::".to_string();
    let b = tenant_snap_16484("tenant-b", "trust-b", &["203.0.113.1"]);
    let state1 = Nat64State::from_snapshots(&[a.clone(), b.clone()]);
    assert!(
        state1.prefixes[0].deterministic_v6.is_some(),
        "tenant-a must be deterministic"
    );
    assert!(
        state1.prefixes[1].deterministic_v6.is_none(),
        "tenant-b must be round-robin"
    );
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let c1: Ipv6Addr = "2001:db8:b::1".parse().unwrap();
    let c2: Ipv6Addr = "2001:db8:b::2".parse().unwrap();
    let f1 = state1
        .allocate_source(1, crate::ip_proto::PROTO_TCP, c1, dst_v4, 5000, 443, 1)
        .expect("mint F1 on tenant-b");
    let b2 = tenant_snap_16484("tenant-b", "trust-b", &["203.0.113.1", "203.0.113.2"]);
    let state2 = Nat64State::from_snapshots_with_previous(&[a, b2], Some(&state1), 2, 2);
    assert!(
        state2.prefixes[1]
            .port_allocator
            .debug_is_port_occupied(0, f1.1),
        "#16484: deterministic tenant-a must not suppress tenant-b's reseed; \
         live tuple {:?} must be held",
        f1
    );
    assert_eq!(
        state2.prefixes[1].port_allocator.live_flow_count(),
        1,
        "#16484: tenant-b's one live flow must be carried"
    );
    let f2 = state2
        .allocate_source(1, crate::ip_proto::PROTO_TCP, c2, dst_v4, 5000, 443, 3)
        .expect("mint F2 after tenant-b pool edit");
    assert_ne!(f2, f1, "#16484: tenant-b must not reissue F1");
}

#[test]
fn nat64_16484_rr_first_does_not_reseed_det_second() {
    // Mirror arm: round-robin first, deterministic second whose pool
    // grows. #16484's intent: the probe must not read tenant-a's
    // round-robin-ness — tenant-b is selected by its OWN identity.
    // #16481 supersedes the original "deterministic starts fresh"
    // expectation for this det->det pool-LENGTH change: a retained
    // subscriber's (pool index, block) does not move, so its live
    // tuple still validates under the new params and MUST be carried
    // (r3n05_det_pool_append_reissues_live_tuple); starting fresh
    // re-mints its port. What remains pinned here is the scoped
    // selection: exactly tenant-b's one flow is carried, from
    // tenant-b's own allocator — never tenant-a's.
    let a = tenant_snap_16484("tenant-a", "trust-a", &["198.51.100.1"]);
    let mut b = tenant_snap_16484("tenant-b", "trust-b", &["203.0.113.1"]);
    b.deterministic_block_size = 32;
    b.deterministic_blocks_per_ip = 2016;
    b.deterministic_host_prefix_len = 32;
    b.deterministic_host_base_v6 = "2001:db8::".to_string();
    let state1 = Nat64State::from_snapshots(&[a.clone(), b.clone()]);
    assert!(state1.prefixes[1].deterministic_v6.is_some());
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let sub: Ipv6Addr = "2001:db8:0:5::".parse().unwrap();
    let f1 = state1
        .allocate_source(1, crate::ip_proto::PROTO_TCP, sub, dst_v4, 40001, 443, 1)
        .expect("mint on deterministic tenant-b");
    let mut b2 = tenant_snap_16484("tenant-b", "trust-b", &["203.0.113.1", "203.0.113.2"]);
    b2.deterministic_block_size = 32;
    b2.deterministic_blocks_per_ip = 2016;
    b2.deterministic_host_prefix_len = 32;
    b2.deterministic_host_base_v6 = "2001:db8::".to_string();
    let state2 = Nat64State::from_snapshots_with_previous(&[a, b2], Some(&state1), 2, 2);
    assert_eq!(
        state2.prefixes[1].port_allocator.live_flow_count(),
        1,
        "#16481: deterministic tenant-b's retained flow must be carried on pool \
         append (selected by tenant-b's own identity, #16484)"
    );
    // The carried flow is tenant-b's F1, and a new flow must not reissue it.
    let f2 = state2
        .allocate_source(1, crate::ip_proto::PROTO_TCP, sub, dst_v4, 40002, 443, 3)
        .expect("mint F2 after tenant-b pool append");
    assert_ne!(
        f2, f1,
        "#16481: tenant-b must not reissue its carried live tuple"
    );
}

#[test]
fn nat64_16484_same_name_noop_reload_reuses_each_tenant() {
    // No-op reload of both tenants: each must reuse its OWN
    // allocator (identity, not first-bytes match).
    let a = tenant_snap_16484("tenant-a", "trust-a", &["198.51.100.1"]);
    let b = tenant_snap_16484("tenant-b", "trust-b", &["203.0.113.1"]);
    let state1 = Nat64State::from_snapshots(&[a.clone(), b.clone()]);
    let state2 = Nat64State::from_snapshots_with_previous(&[a, b], Some(&state1), 2, 2);
    for i in 0..2 {
        assert!(
            state2.prefixes[i]
                .port_allocator
                .same_allocator(&state1.prefixes[i].port_allocator),
            "#16484: prefix {i} must reuse its own allocator on a no-op reload"
        );
    }
    assert!(
        !state2.prefixes[0]
            .port_allocator
            .same_allocator(&state1.prefixes[1].port_allocator),
        "#16484: tenants must not share an allocator"
    );
}

#[test]
fn nat64_16484_legacy_nameless_scoped_rules_reseed_by_scope() {
    // Legacy shape: empty names on both sides (hand-built / older
    // snapshots). Bytes+normalized-scope must still select tenant-b.
    let mut a = tenant_snap_16484("", "trust-a", &["198.51.100.1"]);
    let mut b = tenant_snap_16484("", "trust-b", &["203.0.113.1"]);
    let state1 = Nat64State::from_snapshots(&[a.clone(), b.clone()]);
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let c1: Ipv6Addr = "2001:db8:b::1".parse().unwrap();
    let c2: Ipv6Addr = "2001:db8:b::2".parse().unwrap();
    let f1 = state1
        .allocate_source(1, crate::ip_proto::PROTO_TCP, c1, dst_v4, 5000, 443, 1)
        .expect("mint F1 on nameless tenant-b");
    b.pool_addresses = vec!["203.0.113.1".to_string(), "203.0.113.2".to_string()];
    a.name = String::new();
    let state2 = Nat64State::from_snapshots_with_previous(&[a, b], Some(&state1), 2, 2);
    assert!(
        state2.prefixes[1]
            .port_allocator
            .debug_is_port_occupied(0, f1.1),
        "#16484 legacy: scope must select tenant-b's allocator when names are empty; \
         live tuple {:?} must be held",
        f1
    );
    let f2 = state2
        .allocate_source(1, crate::ip_proto::PROTO_TCP, c2, dst_v4, 5000, 443, 3)
        .expect("mint F2 after nameless tenant-b pool edit");
    assert_ne!(
        f2, f1,
        "#16484 legacy: nameless tenant-b must not reissue F1"
    );
}

// #15956: direct `_into` poison corpus. Every frame builder (forward,
// reverse, both non-first directions, both ICMP-error directions) is fed
// a 0xEE-poisoned destination and must produce byte-identical output to
// the zero-filled reference. Any translator that read an unwritten `dst`
// byte (the gap a `resize(.., 0)` used to paper over) leaks 0xEE into the
// published prefix and fails here. Catches the defect even if the pooled
// call sites in frame/mod.rs are later changed independently.
#[test]
fn nat64_15956_into_builders_byte_identical_with_poisoned_dst() {
    let snat = Ipv4Addr::new(198, 51, 100, 1);
    let dst4 = Ipv4Addr::new(198, 51, 100, 50);
    let src6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();

    let check = |name: &str, want: &[u8], got: &[u8]| {
        assert_eq!(got, want, "#15956 {name}: poisoned-dst build diverged");
        assert!(!got.contains(&0xEE), "#15956 {name}: poison in output");
    };
    // Outer IPv4 Identification (frame bytes 18..20) + header checksum
    // (24..26) for header-less v6->v4 outputs come from the shared datagram
    // Identification sequence; two builds legitimately differ there.
    let mask_outer_id = |v: &[u8]| -> Vec<u8> {
        let mut v = v.to_vec();
        if v.len() >= 26 && v[14] >> 4 == 4 {
            v[18..20].fill(0);
            v[24..26].fill(0);
        }
        v
    };

    // Forward first-fragment (TCP) + v6->v4 ICMP error.
    {
        let pkt = make_ipv6_tcp_packet(src6, dst6, 12345, 80, b"poison-check");
        let mut frame = vec![0xaau8; 12];
        frame.extend_from_slice(&0x86ddu16.to_be_bytes());
        frame.extend_from_slice(&pkt);
        let want = build_nat64_v6_to_v4_frame(&frame, snat, dst4, [0x11; 6], [0x22; 6], 0, false).expect("ref v6to4");
        let mut dst = vec![0xEEu8; frame.len() + 4];
        let n = build_nat64_v6_to_v4_frame_into(&mut dst, &frame, snat, dst4, [0x11; 6], [0x22; 6], 0, false).expect("into v6to4");
        // Identification (L3 bytes 4..6) + header checksum (10..12) come from
        // the shared datagram Identification sequence here; mask like the
        // existing differential test.
        check("v6to4", &mask_outer_id(&want), &mask_outer_id(&dst[..n]));

        // ICMPv6 error (Dest Unreachable quoting the TCP packet).
        let mut err = vec![0u8; 40 + 8 + pkt.len()];
        err[0] = 0x60;
        err[4..6].copy_from_slice(&((8 + pkt.len()) as u16).to_be_bytes());
        err[6] = PROTO_ICMPV6;
        err[7] = 64;
        err[8..24].copy_from_slice(&dst6.octets());
        err[24..40].copy_from_slice(&src6.octets());
        err[40] = 1; // Dest Unreachable
        err[41] = 3;
        err[48..].copy_from_slice(&pkt);
        let sum = checksum16_ipv6_pseudo(dst6, src6, PROTO_ICMPV6, &err[40..]);
        err[42..44].copy_from_slice(&sum.to_be_bytes());
        let mut eframe = vec![0xaau8; 12];
        eframe.extend_from_slice(&0x86ddu16.to_be_bytes());
        eframe.extend_from_slice(&err);
        let want = build_nat64_v6_to_v4_icmp_error_frame(&eframe, snat, dst4, Some(40001), [0x11; 6], [0x22; 6], 0, false)
            .expect("ref v6to4 icmp err");
        let mut dst = vec![0xEEu8; eframe.len() + 4];
        let n = build_nat64_v6_to_v4_icmp_error_frame_into(&mut dst, &eframe, snat, dst4, Some(40001), [0x11; 6], [0x22; 6], 0, false)
            .expect("into v6to4 icmp err");
        check("v6to4-icmp-error", &mask_outer_id(&want), &mask_outer_id(&dst[..n]));
    }

    // Reverse first-fragment (TCP) + v4->v6 ICMP error.
    {
        let pkt = make_ipv4_tcp_packet(dst4, snat, 80, 12345, b"poison-check");
        let mut frame = vec![0xaau8; 12];
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.extend_from_slice(&pkt);
        let want = build_nat64_v4_to_v6_frame(&frame, dst6, src6, [0x11; 6], [0x22; 6], 0).expect("ref v4to6");
        let mut dst = vec![0xEEu8; frame.len() + NAT64_V4_TO_V6_MAX_FRAME_DELTA];
        let n = build_nat64_v4_to_v6_frame_into(&mut dst, &frame, dst6, src6, [0x11; 6], [0x22; 6], 0).expect("into v4to6");
        check("v4to6", &want, &dst[..n]);

        // ICMPv4 error (Dest Unreachable quoting the TCP packet).
        let mut err = vec![0u8; 20 + 8 + pkt.len()];
        err[0] = 0x45;
        err[2..4].copy_from_slice(&((20 + 8 + pkt.len()) as u16).to_be_bytes());
        err[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        err[8] = 64;
        err[9] = PROTO_ICMP;
        err[12..16].copy_from_slice(&dst4.octets());
        err[16..20].copy_from_slice(&snat.octets());
        let s = checksum16(&err[..20]);
        err[10..12].copy_from_slice(&s.to_be_bytes());
        err[20] = 3; // Dest Unreachable
        err[21] = 3;
        err[28..].copy_from_slice(&pkt);
        let s = checksum16(&err[20..]);
        err[22..24].copy_from_slice(&s.to_be_bytes());
        let mut eframe = vec![0xaau8; 12];
        eframe.extend_from_slice(&0x0800u16.to_be_bytes());
        eframe.extend_from_slice(&err);
        let want = build_nat64_v4_to_v6_icmp_error_frame(&eframe, dst6, src6, Some(5000), [0x11; 6], [0x22; 6], 0)
            .expect("ref v4to6 icmp err");
        let mut dst = vec![0xEEu8; eframe.len() + NAT64_V4_TO_V6_MAX_FRAME_DELTA];
        let n = build_nat64_v4_to_v6_icmp_error_frame_into(&mut dst, &eframe, dst6, src6, Some(5000), [0x11; 6], [0x22; 6], 0)
            .expect("into v4to6 icmp err");
        check("v4to6-icmp-error", &want, &dst[..n]);
    }

    // Non-first fragments both directions (L3-only translators).
    {
        // v6 non-first: eth + v6(40) + FragHdr(8) + payload.
        let payload = [0x5au8; 24];
        let mut pkt = vec![0u8; 40 + 8 + payload.len()];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        pkt[6] = 44;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src6.octets());
        pkt[24..40].copy_from_slice(&dst6.octets());
        pkt[40] = PROTO_UDP;
        pkt[42..44].copy_from_slice(&((100u16 << 3) as u16).to_be_bytes());
        pkt[44..48].copy_from_slice(&0x0001_2345u32.to_be_bytes());
        pkt[48..].copy_from_slice(&payload);
        let mut frame = vec![0xaau8; 12];
        frame.extend_from_slice(&0x86ddu16.to_be_bytes());
        frame.extend_from_slice(&pkt);
        let want = build_nat64_v6_to_v4_nonfirst_frame(&frame, snat, dst4, [0x11; 6], [0x22; 6], 0).expect("ref nonfirst v6to4");
        let mut dst = vec![0xEEu8; frame.len() + 4];
        let n = build_nat64_v6_to_v4_nonfirst_frame_into(&mut dst, &frame, snat, dst4, [0x11; 6], [0x22; 6], 0).expect("into nonfirst v6to4");
        check("nonfirst-v6to4", &want, &dst[..n]);

        // v4 non-first: eth + v4(20, offset>0) + payload.
        let mut pkt4 = vec![0u8; 20 + payload.len()];
        pkt4[0] = 0x45;
        pkt4[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        pkt4[4..6].copy_from_slice(&0x2345u16.to_be_bytes());
        pkt4[6..8].copy_from_slice(&((100u16 & 0x1fff) as u16).to_be_bytes());
        pkt4[8] = 64;
        pkt4[9] = PROTO_UDP;
        pkt4[12..16].copy_from_slice(&dst4.octets());
        pkt4[16..20].copy_from_slice(&snat.octets());
        let s = checksum16(&pkt4[..20]);
        pkt4[10..12].copy_from_slice(&s.to_be_bytes());
        pkt4[20..].copy_from_slice(&payload);
        let mut frame4 = vec![0xaau8; 12];
        frame4.extend_from_slice(&0x0800u16.to_be_bytes());
        frame4.extend_from_slice(&pkt4);
        let want = build_nat64_v4_to_v6_nonfirst_frame(&frame4, dst6, src6, [0x11; 6], [0x22; 6], 0).expect("ref nonfirst v4to6");
        let mut dst = vec![0xEEu8; frame4.len() + 44];
        let n = build_nat64_v4_to_v6_nonfirst_frame_into(&mut dst, &frame4, dst6, src6, [0x11; 6], [0x22; 6], 0).expect("into nonfirst v4to6");
        check("nonfirst-v4to6", &want, &dst[..n]);
    }
}

// #16604/#17677: NAT64 routes the master alias through the wire token, while
// the literal `default` names a declared routing-instance.
#[test]
fn nat64_default_routing_instance_distinguishes_named_and_master_17677() {
    let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst: Ipv6Addr = "64:ff9b::808:808".parse().unwrap();
    for (routing_instance, main_matches, named_matches) in [
        (crate::nat::NAT_DEFAULT_ROUTING_INSTANCE_WIRE, true, false),
        ("default", false, true),
    ] {
        let mut snap = scoped_snap("", routing_instance, vec![]);
        snap.from_routing_instances = vec![routing_instance.to_string()];
        let state = Nat64State::from_snapshots(&[snap]);
        assert_eq!(
            matches!(state.classify_ipv6_packet_scoped(src, dst, "", ""), Nat64Match::MatchReady { .. }),
            main_matches,
            "NAT64 routing-instance={routing_instance:?} main scope"
        );
        assert_eq!(
            matches!(state.classify_ipv6_packet_scoped(src, dst, "", "default"), Nat64Match::MatchReady { .. }),
            named_matches,
            "NAT64 routing-instance={routing_instance:?} named-default scope"
        );
    }
}

// #17076: the built prefix stores ONLY the resolved plural unions — a
// singular-only (pre-#15932/#16049) snapshot is folded into a
// one-element list at build, and a plural list is stored as authored.
// Pins the collapse so restoring the singular fields (and their
// matcher arms) cannot silently return.
#[test]
fn nat64_17076_built_prefix_stores_only_plural_scope() {
    // Singular-only: folded to one-element lists.
    let state = Nat64State::from_snapshots(&[scoped_snap("trust", "blue", vec![])]);
    assert_eq!(state.prefixes.len(), 1);
    assert_eq!(state.prefixes[0].from_zones, vec!["trust".to_string()]);
    assert_eq!(
        state.prefixes[0].from_routing_instances,
        vec!["blue".to_string()]
    );
    assert!(
        state.prefixes[0].ingress_scope_constrained(),
        "a singular-scoped prefix must read as ingress-constrained"
    );
    // Plural: stored as authored, not merged with the singular.
    let mut snap = scoped_snap("trust", "blue", vec![]);
    snap.from_zones = vec!["trust".to_string(), "untrust".to_string()];
    snap.from_routing_instances = vec!["blue".to_string(), "red".to_string()];
    let state = Nat64State::from_snapshots(&[snap]);
    assert_eq!(
        state.prefixes[0].from_zones,
        vec!["trust".to_string(), "untrust".to_string()]
    );
    assert_eq!(
        state.prefixes[0].from_routing_instances,
        vec!["blue".to_string(), "red".to_string()]
    );
    // Unscoped: both lists empty, not constrained.
    let state = Nat64State::from_snapshots(&[scoped_snap("", "", vec![])]);
    assert!(state.prefixes[0].from_zones.is_empty());
    assert!(state.prefixes[0].from_routing_instances.is_empty());
    assert!(!state.prefixes[0].ingress_scope_constrained());
    // `union_scope` resolves each axis once: plural wins, else the
    // singular folds in, else empty.
    assert_eq!(
        crate::nat64::state::union_scope(&["a".to_string()], "b"),
        vec!["a".to_string()]
    );
    assert_eq!(
        crate::nat64::state::union_scope(&[], "b"),
        vec!["b".to_string()]
    );
    assert!(crate::nat64::state::union_scope(&[], "").is_empty());
}

// #19465: NAT64 prefixes own dedicated PortAllocators; source_nat_pool_statuses_with_nat64
// must export their live snapshots (occupancy, port range, address count, exhaustion,
// allocator_id) keyed by pool_name so AppliedNATView and pkg/natpoolalarm evaluate
// NAT64-only source pools.
#[test]
fn nat64_19465_source_nat_pool_statuses_exports_allocator_snapshot() {
    let snap = NAT64RuleSnapshot {
        name: "rs-nat64".to_string(),
        pool_name: "p64".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string(), "198.51.100.2".to_string()],
        port_low: 2000,
        port_high: 2009,
        ..Default::default()
    };
    let state = Nat64State::from_snapshots(&[snap]);

    let initial = crate::nat::source_nat_pool_statuses_with_nat64(&[], &state);
    assert_eq!(initial.len(), 1);
    assert_eq!(initial[0].pool_name, "p64");
    assert_eq!(initial[0].rule_name, "rs-nat64");
    assert_eq!(initial[0].address_count, 2);
    assert_eq!(initial[0].port_low, 2000);
    assert_eq!(initial[0].port_high, 2009);
    assert_eq!(initial[0].used_ports, 0);
    assert_eq!(initial[0].live_flows, 0);
    assert_eq!(initial[0].max_tracked_flows, 20);
    assert_ne!(initial[0].allocator_id, 0);

    // Allocate 3 distinct flows and verify used_ports / live_flows / allocations_total advance.
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    for i in 0..3u16 {
        let src_v6: Ipv6Addr = format!("2001:db8::{}", i + 1).parse().unwrap();
        state
            .allocate_source(0, crate::ip_proto::PROTO_TCP, src_v6, dst_v4, 40000 + i, 443, 1)
            .expect("allocate NAT64 flow");
    }

    let after = crate::nat::source_nat_pool_statuses_with_nat64(&[], &state);
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].pool_name, "p64");
    assert_eq!(after[0].used_ports, 3);
    assert_eq!(after[0].live_flows, 3);
    assert_eq!(after[0].allocations_total, 3);
    assert_eq!(after[0].exhaustion_total, 0);
    assert_eq!(after[0].allocator_id, initial[0].allocator_id);
}

// #19465: filling a NAT64 pool's port window reports full utilization and
// increments exhaustion_total in the exported pool status snapshot.
#[test]
fn nat64_19465_source_nat_pool_statuses_reports_exhaustion() {
    let snap = NAT64RuleSnapshot {
        name: "rs-tiny".to_string(),
        pool_name: "p64-tiny".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.10".to_string()],
        port_low: 5000,
        port_high: 5001, // 2 ports total
        ..Default::default()
    };
    let state = Nat64State::from_snapshots(&[snap]);
    let dst_v4 = Ipv4Addr::new(1, 1, 1, 1);

    for i in 0..2u16 {
        let src_v6: Ipv6Addr = format!("2001:db8:1::{}", i + 1).parse().unwrap();
        state
            .allocate_source(0, crate::ip_proto::PROTO_TCP, src_v6, dst_v4, 10000 + i, 80, 1)
            .expect("fill tiny NAT64 pool");
    }
    let third_src: Ipv6Addr = "2001:db8:1::99".parse().unwrap();
    let err = state
        .allocate_source(0, crate::ip_proto::PROTO_TCP, third_src, dst_v4, 10099, 80, 2)
        .expect_err("third flow must exhaust 2-port NAT64 pool");
    assert_eq!(err, SourceNatFailureReason::AllocatorExhausted);

    let statuses = crate::nat::source_nat_pool_statuses_with_nat64(&[], &state);
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].pool_name, "p64-tiny");
    assert_eq!(statuses[0].address_count, 1);
    assert_eq!(statuses[0].port_low, 5000);
    assert_eq!(statuses[0].port_high, 5001);
    assert_eq!(statuses[0].used_ports, 2);
    assert_eq!(statuses[0].live_flows, 2);
    assert_eq!(statuses[0].max_tracked_flows, 2);
    assert_eq!(statuses[0].exhaustion_total, 1);
}

// #19465: multiple NAT64 prefixes sharing a source-pool name aggregate into ONE
// status entry (no duplicate pool rows, no double-counted address_count, full
// used_ports/exhaustion visibility across both prefixes, deterministic ordering,
// and allocator_id changes when either prefix rebuilds).
#[test]
fn nat64_19465_source_nat_pool_statuses_aggregates_shared_pool_deterministically() {
    let p_z = NAT64RuleSnapshot {
        name: "rs-z".to_string(),
        pool_name: "p-zeta".to_string(),
        prefix: "2001:db8:99::/96".to_string(),
        pool_addresses: vec!["203.0.113.1".to_string()],
        port_low: 6000,
        port_high: 6009,
        ..Default::default()
    };
    let p_a1 = NAT64RuleSnapshot {
        name: "rs-a1".to_string(),
        pool_name: "p-alpha".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string()],
        port_low: 7000,
        port_high: 7001, // 2 ports
        ..Default::default()
    };
    let p_a2 = NAT64RuleSnapshot {
        name: "rs-a2".to_string(),
        pool_name: "p-alpha".to_string(),
        prefix: "64:ff9b:1::/96".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string()],
        port_low: 7000,
        port_high: 7001, // 2 ports
        ..Default::default()
    };
    let state = Nat64State::from_snapshots(&[p_z.clone(), p_a1.clone(), p_a2.clone()]);
    let dst_v4 = Ipv4Addr::new(9, 9, 9, 9);

    // Allocate 1 flow on rs-a1, fill + exhaust rs-a2.
    state
        .allocate_source(1, crate::ip_proto::PROTO_UDP, "2001:db8:a::1".parse().unwrap(), dst_v4, 1001, 53, 1)
        .expect("rs-a1 flow 1");
    state
        .allocate_source(2, crate::ip_proto::PROTO_UDP, "2001:db8:b::1".parse().unwrap(), dst_v4, 2001, 53, 1)
        .expect("rs-a2 flow 1");
    state
        .allocate_source(2, crate::ip_proto::PROTO_UDP, "2001:db8:b::2".parse().unwrap(), dst_v4, 2002, 53, 1)
        .expect("rs-a2 flow 2");
    assert_eq!(
        state.allocate_source(2, crate::ip_proto::PROTO_UDP, "2001:db8:b::3".parse().unwrap(), dst_v4, 2003, 53, 2),
        Err(SourceNatFailureReason::AllocatorExhausted)
    );

    let statuses = crate::nat::source_nat_pool_statuses_with_nat64(&[], &state);
    // Deterministic lexicographic ordering by pool_name, no duplicate p-alpha row.
    assert_eq!(statuses.len(), 2);
    assert_eq!(statuses[0].pool_name, "p-alpha");
    assert_eq!(statuses[1].pool_name, "p-zeta");

    let alpha = &statuses[0];
    assert_eq!(alpha.rule_name, "rs-a1");
    assert_eq!(alpha.address_count, 1, "shared pool address_count must not double-count");
    assert_eq!(alpha.port_low, 7000);
    assert_eq!(alpha.port_high, 7001);
    assert_eq!(
        alpha.used_ports, 2,
        "used_ports must report peak prefix occupancy (bounded <= capacity)"
    );
    assert_eq!(
        alpha.live_flows, 2,
        "live_flows must come from the highest-pressure prefix"
    );
    assert_eq!(alpha.max_tracked_flows, 2);
    assert_eq!(alpha.allocations_total, 3, "lifetime allocations_total sums across prefixes");
    assert_eq!(alpha.exhaustion_total, 1, "exhaustion on second prefix must surface");
    assert_ne!(alpha.allocator_id, 0);

    // Reordering the participating prefixes in config (reusing the same
    // allocators) must yield the exact same rule_name, occupancy, and
    // combined allocator_id (no spurious exhaustion rebase on config reorder).
    let reordered = Nat64State::from_snapshots_with_previous(
        &[p_a2.clone(), p_z.clone(), p_a1.clone()],
        Some(&state),
        2,
        2,
    );
    let statuses_reordered = crate::nat::source_nat_pool_statuses_with_nat64(&[], &reordered);
    assert_eq!(statuses_reordered.len(), 2);
    assert_eq!(
        statuses_reordered[0], *alpha,
        "shared-pool NAT64 status must be invariant to prefix ordering"
    );

    // Rebuild only rs-a2 (range change) -> combined allocator_id must change so
    // exhaustion tracking silently rebases.
    let mut p_a2_rebuilt = p_a2;
    p_a2_rebuilt.port_high = 7003;
    let state2 = Nat64State::from_snapshots_with_previous(
        &[p_z, p_a1, p_a2_rebuilt],
        Some(&state),
        3,
        3,
    );
    let statuses2 = crate::nat::source_nat_pool_statuses_with_nat64(&[], &state2);
    assert_eq!(statuses2.len(), 2);
    assert_ne!(
        statuses2[0].allocator_id, alpha.allocator_id,
        "rebuilding one participating prefix must change combined allocator_id"
    );
}

// #19465: prefixes with empty pool_name are omitted, an all-unusable NAT64 pool
// emits no status row, a constructed prefix wins over an unusable sibling, a
// constructed SNAT rule suppresses duplicate NAT64 emission, and a poisoned
// (unconstructed) SNAT rule does not suppress a constructed NAT64 sibling.
#[test]
fn nat64_19465_source_nat_pool_statuses_filters_and_deduplicates() {
    let empty_name = NAT64RuleSnapshot {
        name: "rs-empty".to_string(),
        pool_name: String::new(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string()],
        ..Default::default()
    };
    let all_unusable = NAT64RuleSnapshot {
        name: "rs-all-bad".to_string(),
        pool_name: "p-quarantined".to_string(),
        prefix: "64:ff9b:4::/96".to_string(),
        pool_addresses: vec!["198.51.100.4".to_string()],
        pool_unusable: true,
        pool_unusable_reason: "iface_snat_egress_overlap".to_string(),
        ..Default::default()
    };
    let unusable = NAT64RuleSnapshot {
        name: "rs-bad".to_string(),
        pool_name: "p-mixed".to_string(),
        prefix: "64:ff9b:1::/96".to_string(),
        pool_addresses: vec!["198.51.100.2".to_string()],
        pool_unusable: true,
        pool_unusable_reason: "invalid_pool".to_string(),
        ..Default::default()
    };
    let usable = NAT64RuleSnapshot {
        name: "rs-good".to_string(),
        pool_name: "p-mixed".to_string(),
        prefix: "64:ff9b:2::/96".to_string(),
        pool_addresses: vec!["198.51.100.3".to_string()],
        port_low: 8000,
        port_high: 8009,
        ..Default::default()
    };
    let overlap_nat64 = NAT64RuleSnapshot {
        name: "rs-overlap".to_string(),
        pool_name: "p-snat".to_string(),
        prefix: "64:ff9b:3::/96".to_string(),
        pool_addresses: vec!["203.0.113.9".to_string()],
        port_low: 9000,
        port_high: 9009,
        ..Default::default()
    };
    let poisoned_snat_nat64 = NAT64RuleSnapshot {
        name: "rs-over-poisoned-snat".to_string(),
        pool_name: "p-poisoned-snat".to_string(),
        prefix: "64:ff9b:5::/96".to_string(),
        pool_addresses: vec!["203.0.113.10".to_string()],
        port_low: 9100,
        port_high: 9109,
        ..Default::default()
    };
    let state = Nat64State::from_snapshots(&[
        empty_name,
        all_unusable,
        unusable,
        usable,
        overlap_nat64,
        poisoned_snat_nat64,
    ]);

    let snat_rules = crate::nat::parse_source_nat_rules(&[
        crate::SourceNATRuleSnapshot {
            name: "snat-r1".to_string(),
            from_zone: "trust".to_string(),
            to_zone: "untrust".to_string(),
            pool_name: "p-snat".to_string(),
            pool_addresses: vec!["203.0.113.9/32".to_string()],
            port_low: 9000,
            port_high: 9009,
            ..Default::default()
        },
        crate::SourceNATRuleSnapshot {
            name: "snat-poisoned".to_string(),
            from_zone: "trust".to_string(),
            to_zone: "untrust".to_string(),
            pool_name: "p-poisoned-snat".to_string(),
            pool_addresses: vec!["203.0.113.10/32".to_string()],
            port_low: 9100,
            port_high: 9109,
            pool_unusable: true,
            pool_unusable_reason: "invalid_pool".to_string(),
            ..Default::default()
        },
    ]);

    let statuses = crate::nat::source_nat_pool_statuses_with_nat64(&snat_rules, &state);
    assert!(
        statuses.iter().all(|s| s.pool_name != "p-quarantined"),
        "all-unusable NAT64 pool must emit no status row, got {statuses:?}"
    );
    let p_snat_rows: Vec<_> = statuses.iter().filter(|s| s.pool_name == "p-snat").collect();
    assert_eq!(p_snat_rows.len(), 1);
    assert_eq!(p_snat_rows[0].rule_name, "snat-r1");

    let p_mixed = statuses
        .iter()
        .find(|s| s.pool_name == "p-mixed")
        .expect("constructed NAT64 sibling must be emitted");
    assert_eq!(p_mixed.rule_name, "rs-good");
    assert_eq!(p_mixed.address_count, 1);
    assert_eq!(p_mixed.max_tracked_flows, 10);

    let constructed_over_poisoned = statuses
        .iter()
        .find(|s| s.pool_name == "p-poisoned-snat" && s.max_tracked_flows > 0)
        .expect("poisoned SNAT rule must not suppress constructed NAT64 row");
    assert_eq!(constructed_over_poisoned.rule_name, "rs-over-poisoned-snat");
    assert_eq!(constructed_over_poisoned.max_tracked_flows, 10);
}
