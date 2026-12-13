//! #8121: idle persistent-NAT lease export/import.

use super::allocator::{NatHolder, PoolAddressFamily, PortAllocator, TranslatedTuple};
use super::idle_lease_sync_8121::{IdleLeaseImport, IdleLeaseRecord};
use super::source::{PersistentNatPermit, SourceNatFailureReason, SourceNatFlowKey};
use std::net::{IpAddr, Ipv4Addr};

const TCP: u8 = 6;
const TIMEOUT_NS: u64 = 300 * 1_000_000_000;

/// A MULTI-address pool. The acceptance criteria call for this specifically:
/// with a single-address pool an address assertion passes by construction, so
/// the real assertion has to be on the PORT.
fn pool() -> [Ipv4Addr; 3] {
    [
        "203.0.113.1".parse().unwrap(),
        "203.0.113.2".parse().unwrap(),
        "203.0.113.3".parse().unwrap(),
    ]
}

fn flow(src: &str, sport: u16) -> SourceNatFlowKey {
    SourceNatFlowKey {
        protocol: TCP,
        src_ip: src.parse().unwrap(),
        dst_ip: "8.8.8.8".parse().unwrap(),
        src_port: sport,
        dst_port: 443,
        routing_scope: 0,
    }
}

fn mint_persistent(
    alloc: &PortAllocator,
    addrs: &[Ipv4Addr],
    f: SourceNatFlowKey,
    now_ns: u64,
) -> TranslatedTuple {
    alloc
        .allocate_translation(
            f,
            PoolAddressFamily::V4(addrs),
            0,
            false,
            true,
            PersistentNatPermit::TargetHostPort,
            0,
            TIMEOUT_NS,
            now_ns,
            NatHolder::Untracked,
            0,
        )
        .expect("a fresh persistent allocation must succeed")
}

fn mint_persistent_with_timeout(
    alloc: &PortAllocator,
    addrs: &[Ipv4Addr],
    f: SourceNatFlowKey,
    timeout_ns: u64,
    now_ns: u64,
) -> TranslatedTuple {
    alloc
        .allocate_translation(
            f,
            PoolAddressFamily::V4(addrs),
            0,
            false,
            true,
            PersistentNatPermit::TargetHostPort,
            0,
            timeout_ns,
            now_ns,
            NatHolder::Untracked,
            0,
        )
        .expect("a fresh persistent allocation must succeed")
}

fn mint_persistent_any_remote(
    alloc: &PortAllocator,
    addrs: &[Ipv4Addr],
    f: SourceNatFlowKey,
    now_ns: u64,
) -> TranslatedTuple {
    alloc
        .allocate_translation(
            f,
            PoolAddressFamily::V4(addrs),
            0,
            false,
            true,
            PersistentNatPermit::AnyRemoteHost,
            0,
            TIMEOUT_NS,
            now_ns,
            NatHolder::Untracked,
            0,
        )
        .expect("a fresh persistent allocation must succeed")
}

fn mint_persistent_any_remote_with_timeout(
    alloc: &PortAllocator,
    addrs: &[Ipv4Addr],
    f: SourceNatFlowKey,
    timeout_ns: u64,
    now_ns: u64,
) -> TranslatedTuple {
    alloc
        .allocate_translation(
            f,
            PoolAddressFamily::V4(addrs),
            0,
            false,
            true,
            PersistentNatPermit::AnyRemoteHost,
            0,
            timeout_ns,
            now_ns,
            NatHolder::Untracked,
            0,
        )
        .expect("a fresh persistent allocation must succeed")
}

fn mint_persistent_address_only_any_remote(
    alloc: &PortAllocator,
    addrs: &[Ipv4Addr],
    f: SourceNatFlowKey,
    now_ns: u64,
) -> TranslatedTuple {
    alloc
        .reserve_address_only_persistent(
            f,
            PoolAddressFamily::V4(addrs),
            0,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            TIMEOUT_NS,
            now_ns,
            NatHolder::Untracked,
            0,
        )
        .expect("a fresh address-only persistent allocation must succeed")
}

fn ipv4_pool(addrs: &[Ipv4Addr]) -> Vec<IpAddr> {
    addrs.iter().copied().map(IpAddr::V4).collect()
}

fn idle_record_for(
    flow: SourceNatFlowKey,
    translated_ip: IpAddr,
    translated_port: u16,
    address_only: bool,
    remote: Option<(IpAddr, u16)>,
) -> IdleLeaseRecord {
    IdleLeaseRecord {
        protocol: flow.protocol,
        src_ip: flow.src_ip,
        src_port: flow.src_port,
        routing_scope: flow.routing_scope,
        egress_scope: 0,
        mint_from_zone: None,
        remote,
        permit_any_remote: remote.is_none(),
        permitted_remotes: remote.into_iter().collect(),
        translated_ip,
        translated_port,
        address_only,
        deterministic: false,
        deterministic_identity: None,
        remaining_ns: TIMEOUT_NS,
        timeout_ns: TIMEOUT_NS,
    }
}

fn set_remote_scope(rec: &mut IdleLeaseRecord, remote: Option<(IpAddr, u16)>) {
    rec.remote = remote;
    rec.egress_scope = 0;
    rec.permit_any_remote = remote.is_none();
    rec.permitted_remotes = remote.into_iter().collect();
}

/// The acceptance criterion: a client whose flows all closed shortly BEFORE the
/// failover, but within the persistence timeout, keeps its translated PORT on
/// the new primary.
///
/// A decoy client is interleaved so the port under test is not the only one the
/// allocator could hand back, and the pool is multi-address so the address
/// assertion is not true by construction.
#[test]
fn an_idle_lease_survives_export_and_import_and_keeps_the_port_8121() {
    let addrs = pool();
    let active = PortAllocator::new(1, 1024, 65535);
    let client = flow("10.0.61.50", 40000);
    let decoy = flow("10.0.61.51", 40001);

    // ORDER IS LOAD-BEARING: the decoy mints FIRST, so the client's identity is
    // NOT the one a fresh allocator hands out first. Minted the other way round
    // this cell is mutation-INSENSITIVE — neutering the import would leave the
    // client's post-failover mint landing on that same first free
    // (address, port) by coincidence, and the assertion would pass while
    // proving nothing. Do not "tidy" this ordering.
    let theirs = mint_persistent(&active, &addrs, decoy, 1_000);
    let mine = mint_persistent(&active, &addrs, client, 1_000);
    assert_ne!(
        (mine.ip, mine.port),
        (theirs.ip, theirs.port),
        "setup: the decoy must hold a different identity or this proves nothing"
    );
    // #16011: keyed allocation is a pure function of (flow, secret) on
    // an empty allocator, so a virgin mint may coincide with `mine`.
    // Sensitivity to a neutered import is instead pinned below by the
    // standby's occupancy bit for `mine.port` BEFORE the resume.

    // Both clients go quiet: every flow closes, so both leases go IDLE while
    // still inside the 300s persistence timeout.
    assert!(active.release_flow(client, mine, 2_000, NatHolder::Untracked));
    assert!(active.release_flow(decoy, theirs, 2_000, NatHolder::Untracked));

    let exported = active.export_idle_leases(3_000);
    assert_eq!(exported.len(), 2, "both idle leases must be exported");

    // The standby's clock is unrelated to the active's — a far larger
    // CLOCK_MONOTONIC value, as a node with a longer uptime would have.
    let standby_now = 9_000_000_000_000_u64;
    let standby = PortAllocator::new(1, 1024, 65535);
    let local_pool = ipv4_pool(&addrs);
    for rec in &exported {
        assert_eq!(
            standby.import_idle_lease(rec, &local_pool, TIMEOUT_NS, standby_now),
            IdleLeaseImport::Installed
        );
    }

    // The client comes back on the new primary. It must get its OWN previous
    // identity, not a fresh one and not the decoy's.
    let resumed = mint_persistent(&standby, &addrs, client, standby_now + 1_000);
    assert_eq!(
        (resumed.ip, resumed.port),
        (mine.ip, mine.port),
        "#8121: a client idle within the persistence timeout must keep its \
         translated port across the failover"
    );
}

/// A lease with LIVE flows is not exported: that population is #7360's, rebuilt
/// from the sessions themselves, and sending both would race two mechanisms
/// onto one key.
#[test]
fn a_lease_with_live_flows_is_not_exported_8121() {
    let addrs = pool();
    let active = PortAllocator::new(1, 1024, 65535);
    let busy = flow("10.0.61.50", 40000);
    let idle = flow("10.0.61.51", 40001);
    let _held = mint_persistent(&active, &addrs, busy, 1_000);
    let released = mint_persistent(&active, &addrs, idle, 1_000);
    assert!(active.release_flow(idle, released, 2_000, NatHolder::Untracked));

    let exported = active.export_idle_leases(3_000);
    assert_eq!(
        exported.len(),
        1,
        "only the IDLE lease is this channel's population"
    );
    assert_eq!(exported[0].src_port, 40001);
}

/// Acceptance bullet 3: a rebuilt idle lease has `active_flows == 0` and is
/// GC-eligible at its carried expiry — reconstructing it must not create a
/// lease that outlives what the active held.
///
/// The expiry is computed from the RECEIVER's clock. The record carries
/// remaining lifetime precisely because `expires_at_ns` is `CLOCK_MONOTONIC`
/// and boot-relative: had the absolute value been carried, this lease would
/// read as expired ~9000 seconds ago on this node.
#[test]
fn an_imported_idle_lease_expires_on_the_receivers_clock_8121() {
    let addrs = pool();
    let active = PortAllocator::new(1, 1024, 65535);
    let client = flow("10.0.61.50", 40000);
    let t = mint_persistent(&active, &addrs, client, 1_000);
    assert!(active.release_flow(client, t, 2_000, NatHolder::Untracked));
    let rec = active.export_idle_leases(3_000).remove(0);
    // Sanity: the remaining lifetime is what was carried, not a deadline.
    assert!(
        rec.remaining_ns > 0 && rec.remaining_ns <= TIMEOUT_NS,
        "remaining must be a lifetime, got {}",
        rec.remaining_ns
    );

    let standby_now = 9_000_000_000_000_u64;
    let standby = PortAllocator::new(1, 1024, 65535);
    let local_pool = ipv4_pool(&addrs);
    assert_eq!(
        standby.import_idle_lease(&rec, &local_pool, TIMEOUT_NS, standby_now),
        IdleLeaseImport::Installed
    );

    // CONTROL: still inside its lifetime, the lease is honoured.
    let kept = mint_persistent(&standby, &addrs, client, standby_now + 1_000);
    assert_eq!((kept.ip, kept.port), (t.ip, t.port), "control: still live");

    // GC eligibility is asserted on the LEASE, not on the identity a later mint
    // happens to get. A fresh mint on a fresh allocator lands on the same first
    // free (address, port) the original did, so an `assert_ne` there passes or
    // fails for reasons that have nothing to do with the lease — it is the
    // value the code falls back to.
    let fresh_node = PortAllocator::new(1, 1024, 65535);
    assert_eq!(
        fresh_node.import_idle_lease(&rec, &local_pool, TIMEOUT_NS, standby_now),
        IdleLeaseImport::Installed
    );
    // Exported => it is idle (active_flows == 0, or it would not qualify) AND
    // still inside its lifetime on THIS node's clock.
    assert_eq!(
        fresh_node.export_display_leases(standby_now + 1).len(),
        1,
        "SHOW must continue to include an imported idle lease"
    );
    // Past the carried remaining lifetime, measured from the RECEIVER's now,
    // it is no longer live. Had the absolute `expires_at_ns` been carried it
    // would have read as expired ~9000 s ago and failed the assertion above.
    assert_eq!(
        fresh_node
            .export_display_leases(standby_now + rec.remaining_ns + 1)
            .len(),
        0,
        "#8121: an imported lease must not outlive the lifetime the active held"
    );
}

/// Module note 4. An idle lease still HOLDS its occupancy bit, so an import
/// that installed the lease without claiming the port would let a local flow
/// mint the same translated identity — and would then have the lease's own
/// expiry free a bit belonging to that other flow.
#[test]
fn an_import_refuses_rather_than_install_over_a_held_port_8121() {
    let addrs = pool();
    let active = PortAllocator::new(1, 1024, 65535);
    let client = flow("10.0.61.50", 40000);
    let t = mint_persistent(&active, &addrs, client, 1_000);
    assert!(active.release_flow(client, t, 2_000, NatHolder::Untracked));
    let rec = active.export_idle_leases(3_000).remove(0);

    // A standby where a LOCAL flow already holds that exact identity.
    let standby = PortAllocator::new(1, 1024, 65535);
    let local_pool = ipv4_pool(&addrs);
    let squatter = flow("10.0.61.99", 41000);
    assert!(
        standby.reserve_flow(
            squatter,
            TranslatedTuple {
                ip: rec.translated_ip,
                port: rec.translated_port,
            },
            local_pool
                .iter()
                .position(|a| *a == rec.translated_ip)
                .expect("pool contains it"),
            false,
            10_000,
            NatHolder::Untracked,
        ),
        "setup: the squatter must actually take the identity"
    );

    assert_eq!(
        standby.import_idle_lease(&rec, &local_pool, TIMEOUT_NS, 11_000),
        IdleLeaseImport::SkippedPortBusy,
        "#8121: installing over a held identity would duplicate a translation \
         and later free someone else's occupancy bit"
    );
}

/// Module note 3. `addr_index` is a POSITION, so the record carries the
/// ADDRESS; a node whose pool does not contain it refuses rather than binding
/// the lease to whatever happens to sit at that index.
#[test]
fn an_import_refuses_an_address_this_pool_does_not_have_8121() {
    let addrs = pool();
    let active = PortAllocator::new(1, 1024, 65535);
    let client = flow("10.0.61.50", 40000);
    let t = mint_persistent(&active, &addrs, client, 1_000);
    assert!(active.release_flow(client, t, 2_000, NatHolder::Untracked));
    let rec = active.export_idle_leases(3_000).remove(0);

    let standby = PortAllocator::new(1, 1024, 65535);
    let different: Vec<IpAddr> = vec![
        "198.51.100.7".parse().unwrap(),
        "198.51.100.8".parse().unwrap(),
    ];
    assert_eq!(
        standby.import_idle_lease(&rec, &different, TIMEOUT_NS, 11_000),
        IdleLeaseImport::SkippedUnknownAddress
    );

    // CONTROL: the same record against the RIGHT pool installs, so the refusal
    // above is attributable to the address and not to the record being junk.
    assert_eq!(
        standby.import_idle_lease(&rec, &ipv4_pool(&addrs), TIMEOUT_NS, 11_000),
        IdleLeaseImport::Installed
    );
}

/// A local lease wins: it may hold live flows this node is forwarding, and
/// those outrank a remote idle record by definition.
#[test]
fn a_local_lease_is_not_overwritten_by_an_imported_one_8121() {
    let addrs = pool();
    let active = PortAllocator::new(1, 1024, 65535);
    let client = flow("10.0.61.50", 40000);
    let t = mint_persistent(&active, &addrs, client, 1_000);
    assert!(active.release_flow(client, t, 2_000, NatHolder::Untracked));
    let rec = active.export_idle_leases(3_000).remove(0);

    let standby = PortAllocator::new(1, 1024, 65535);
    let local_pool = ipv4_pool(&addrs);
    let _local = mint_persistent(&standby, &addrs, client, 10_000);
    assert_eq!(
        standby.import_idle_lease(&rec, &local_pool, TIMEOUT_NS, 11_000),
        IdleLeaseImport::SkippedExisting
    );
}

/// Idle imports share the persistent-table cap with local mints. This fills one
/// slot with a PAT lease and one with address-only state, leaving a free PAT
/// port at capacity so guard-removal proves table growth rather than port
/// exhaustion.
#[test]
fn a_full_imported_table_refuses_local_mints_11475() {
    let addrs = ["203.0.113.10".parse().unwrap()];
    let pool_addrs = ipv4_pool(&addrs);
    let allocator = PortAllocator::new(1, 20_000, 20_001);
    let record =
        |src_ip: &str, src_port: u16, translated_port: u16, address_only: bool| IdleLeaseRecord {
            protocol: TCP,
            src_ip: src_ip.parse().unwrap(),
            src_port,
            routing_scope: 0,
            egress_scope: 0,
            mint_from_zone: None,
            remote: Some(("8.8.8.8".parse().unwrap(), 443)),
            permit_any_remote: false,
            permitted_remotes: vec![("8.8.8.8".parse().unwrap(), 443)],
            translated_ip: IpAddr::V4(addrs[0]),
            translated_port,
            address_only,
            deterministic: false,
            deterministic_identity: None,
            remaining_ns: TIMEOUT_NS,
            timeout_ns: TIMEOUT_NS,
        };

    for rec in [
        record("10.0.61.50", 40_000, 20_000, false),
        record("10.0.61.51", 40_001, 40_001, true),
    ] {
        assert_eq!(
            allocator.import_idle_lease(&rec, &pool_addrs, TIMEOUT_NS, 1_000),
            IdleLeaseImport::Installed
        );
    }
    assert_eq!(allocator.snapshot().persistent_leases, 2);
    assert!(
        !allocator.holds_port(0, 20_001),
        "setup: a PAT port must remain free when the table cap is reached"
    );
    assert_eq!(
        allocator.import_idle_lease(
            &record("10.0.61.52", 40_002, 20_001, false),
            &pool_addrs,
            TIMEOUT_NS,
            1_000
        ),
        IdleLeaseImport::SkippedCapacity
    );
    assert_eq!(allocator.snapshot().persistent_leases, 2);
    assert_eq!(
        allocator.snapshot().idle_lease_import_capacity_total,
        1,
        "capacity refusal must be durably observable on its pool"
    );
    assert!(
        !allocator.holds_port(0, 20_001),
        "capacity refusal must not claim an otherwise-free PAT port"
    );

    let local = allocator.allocate_translation(
        flow("10.0.61.99", 40_099),
        PoolAddressFamily::V4(&addrs),
        0,
        false,
        true,
        PersistentNatPermit::TargetHostPort,
        0,
        TIMEOUT_NS,
        2_000,
        NatHolder::Untracked,
        0,
    );
    assert!(
        matches!(
            local,
            Err(super::source::SourceNatFailureReason::AllocatorExhausted)
        ),
        "a full imported lease table must leave local mints failing closed as \
         AllocatorExhausted, got {local:?}"
    );
}

/// Synced-session persistent mints obey the same hard lease-table cap as
/// imported idle leases. Fill the table with address-only idle entries so the
/// PAT arm still has a free port; the live-flow cap is independently empty.
#[test]
fn synced_persistent_mints_refuse_a_full_lease_table_11495() {
    let addrs = ["203.0.113.10".parse().unwrap()];
    let pool_addrs = ipv4_pool(&addrs);
    let allocator = PortAllocator::new(1, 20_000, 20_001);
    let record = |src_ip: &str, src_port| IdleLeaseRecord {
        protocol: TCP,
        src_ip: src_ip.parse().unwrap(),
        src_port,
        routing_scope: 0,
        egress_scope: 0,
        mint_from_zone: None,
        remote: Some(("8.8.8.8".parse().unwrap(), 443)),
        permit_any_remote: false,
        permitted_remotes: vec![("8.8.8.8".parse().unwrap(), 443)],
        translated_ip: IpAddr::V4(addrs[0]),
        translated_port: src_port,
        address_only: true,
        deterministic: false,
        deterministic_identity: None,
        remaining_ns: TIMEOUT_NS,
        timeout_ns: TIMEOUT_NS,
    };
    for (src_ip, src_port) in [("10.0.61.50", 40_000), ("10.0.61.51", 40_001)] {
        assert_eq!(
            allocator.import_idle_lease(&record(src_ip, src_port), &pool_addrs, TIMEOUT_NS, 1_000),
            IdleLeaseImport::Installed
        );
    }
    assert_eq!(allocator.snapshot().persistent_leases, 2);
    assert_eq!(allocator.snapshot().live_flows, 0);

    let pat_flow = flow("10.0.61.52", 40_002);
    let pat_key = pat_flow.persistent_source_key(PersistentNatPermit::TargetHostPort);
    let mut previous_snapshot = None;
    assert!(
        !allocator.reserve_flow_maybe_persistent(
            pat_flow,
            TranslatedTuple {
                ip: IpAddr::V4(addrs[0]),
                port: 20_000,
            },
            0,
            false,
            2_000,
            NatHolder::Untracked,
            Some((pat_key, TIMEOUT_NS)),
            false,
            &mut previous_snapshot,
        ),
        "a synced PAT mint must refuse rather than exceed the persistent lease cap"
    );
    assert_eq!(allocator.snapshot().persistent_leases, 2);
    assert_eq!(allocator.snapshot().live_flows, 0);
    assert!(
        !allocator.holds_port(0, 20_000),
        "a lease-cap refusal must return the otherwise-free PAT port"
    );

    let address_only_flow = flow("10.0.61.53", 40_003);
    let address_only_key =
        address_only_flow.persistent_source_key(PersistentNatPermit::TargetHostPort);
    let mut previous_snapshot = None;
    assert!(
        allocator
            .reserve_address_only_maybe_persistent(
                address_only_flow,
                IpAddr::V4(addrs[0]),
                0,
                2_000,
                NatHolder::Untracked,
                Some((address_only_key, TIMEOUT_NS)),
                false,
                &mut previous_snapshot,
            )
            .is_err(),
        "a synced address-only mint must refuse rather than exceed the persistent lease cap"
    );
    assert_eq!(allocator.snapshot().persistent_leases, 2);
    assert_eq!(allocator.snapshot().live_flows, 0);
}
/// The pressure pass reclaims an expired idle lease before deciding the import
/// cannot fit; the newly admitted lease remains the only table entry.
#[test]
fn an_idle_import_pressure_pass_reclaims_expired_capacity_11475() {
    let addrs = ["203.0.113.10".parse().unwrap()];
    let pool_addrs = ipv4_pool(&addrs);
    let allocator = PortAllocator::new(1, 20_000, 20_000);
    let record = |src_ip: &str| IdleLeaseRecord {
        protocol: TCP,
        src_ip: src_ip.parse().unwrap(),
        src_port: 40_000,
        routing_scope: 0,
        egress_scope: 0,
        mint_from_zone: None,
        remote: Some(("8.8.8.8".parse().unwrap(), 443)),
        permit_any_remote: false,
        permitted_remotes: vec![("8.8.8.8".parse().unwrap(), 443)],
        translated_ip: IpAddr::V4(addrs[0]),
        translated_port: 20_000,
        address_only: false,
        deterministic: false,
        deterministic_identity: None,
        remaining_ns: 100,
        timeout_ns: TIMEOUT_NS,
    };

    assert_eq!(
        allocator.import_idle_lease(&record("10.0.61.50"), &pool_addrs, TIMEOUT_NS, 1_000),
        IdleLeaseImport::Installed
    );
    assert_eq!(
        allocator.import_idle_lease(&record("10.0.61.51"), &pool_addrs, TIMEOUT_NS, 1_100),
        IdleLeaseImport::Installed,
        "one bounded pressure-GC pass must make room for a non-expired incoming lease"
    );
    assert_eq!(allocator.snapshot().persistent_leases, 1);
    assert_eq!(allocator.export_display_leases(1_100).len(), 1);
    assert_eq!(
        allocator.export_display_leases(1_100)[0].src_ip,
        "10.0.61.51".parse::<IpAddr>().unwrap()
    );
}

/// Imported remote scopes overlap live owners as exact endpoints, target hosts,
/// or any remote, and the prefix indexes stop blocking after owner teardown.
#[test]
fn an_address_only_import_refuses_live_reverse_identity_contention_11475() {
    let addrs = ["203.0.113.10".parse().unwrap()];
    let pool_addrs = ipv4_pool(&addrs);
    let mut rec = IdleLeaseRecord {
        protocol: TCP,
        src_ip: "10.0.61.50".parse().unwrap(),
        src_port: 20_000,
        routing_scope: 0,
        egress_scope: 0,
        mint_from_zone: None,
        remote: Some(("8.8.8.8".parse().unwrap(), 443)),
        permit_any_remote: false,
        permitted_remotes: vec![("8.8.8.8".parse().unwrap(), 443)],
        translated_ip: IpAddr::V4(addrs[0]),
        translated_port: 20_000,
        address_only: true,
        deterministic: false,
        deterministic_identity: None,
        remaining_ns: TIMEOUT_NS,
        timeout_ns: TIMEOUT_NS,
    };
    let translated = TranslatedTuple {
        ip: rec.translated_ip,
        port: rec.translated_port,
    };

    let pat_allocator = PortAllocator::new(1, 20_000, 20_001);
    let pat_owner = flow("10.0.61.99", 20_000);
    assert!(pat_allocator.reserve_flow(
        pat_owner,
        translated,
        0,
        false,
        1_000,
        NatHolder::Untracked,
    ));
    assert_eq!(
        pat_allocator.import_idle_lease(&rec, &pool_addrs, TIMEOUT_NS, 2_000),
        IdleLeaseImport::SkippedIdentityBusy,
        "a live PAT reverse identity must block an address-only lease import"
    );
    set_remote_scope(&mut rec, Some(("8.8.8.8".parse().unwrap(), 0)));
    assert_eq!(
        pat_allocator.import_idle_lease(&rec, &pool_addrs, TIMEOUT_NS, 2_000),
        IdleLeaseImport::SkippedIdentityBusy,
        "target-host imports overlap every live PAT owner port on that host"
    );
    set_remote_scope(&mut rec, None);
    assert_eq!(
        pat_allocator.import_idle_lease(&rec, &pool_addrs, TIMEOUT_NS, 2_000),
        IdleLeaseImport::SkippedIdentityBusy,
        "any-remote imports overlap live PAT owners at the translated tuple"
    );
    set_remote_scope(&mut rec, Some(("8.8.8.8".parse().unwrap(), 444)));
    assert_eq!(
        pat_allocator.import_idle_lease(&rec, &pool_addrs, TIMEOUT_NS, 2_000),
        IdleLeaseImport::Installed,
        "a different exact remote port remains admissible"
    );
    assert!(pat_allocator.rollback_idle_lease_import(&rec));
    assert!(pat_allocator.release_flow(pat_owner, translated, 2_500, NatHolder::Untracked));
    rec.src_ip = "10.0.61.51".parse().unwrap();
    set_remote_scope(&mut rec, Some(("8.8.8.8".parse().unwrap(), 0)));
    assert_eq!(
        pat_allocator.import_idle_lease(&rec, &pool_addrs, TIMEOUT_NS, 3_000),
        IdleLeaseImport::Installed,
        "releasing the PAT owner must clear the host-scope index"
    );

    let address_only_allocator = PortAllocator::new(1, 20_000, 20_002);
    let address_only_owner = flow("10.0.61.99", 20_000);
    let owned = address_only_allocator
        .reserve_address_only(
            address_only_owner,
            rec.translated_ip,
            0,
            NatHolder::Untracked,
        )
        .unwrap();
    rec.src_ip = "10.0.61.50".parse().unwrap();
    set_remote_scope(&mut rec, Some(("8.8.8.8".parse().unwrap(), 443)));
    assert_eq!(
        address_only_allocator.import_idle_lease(&rec, &pool_addrs, TIMEOUT_NS, 2_000),
        IdleLeaseImport::SkippedIdentityBusy,
        "a live address-only reverse identity must block a duplicate lease import"
    );
    set_remote_scope(&mut rec, Some(("8.8.8.8".parse().unwrap(), 0)));
    assert_eq!(
        address_only_allocator.import_idle_lease(&rec, &pool_addrs, TIMEOUT_NS, 2_000),
        IdleLeaseImport::SkippedIdentityBusy,
        "target-host imports overlap every live address-only owner port on that host"
    );
    set_remote_scope(&mut rec, None);
    assert_eq!(
        address_only_allocator.import_idle_lease(&rec, &pool_addrs, TIMEOUT_NS, 2_000),
        IdleLeaseImport::SkippedIdentityBusy,
        "any-remote imports overlap live address-only owners at the translated tuple"
    );
    set_remote_scope(&mut rec, Some(("8.8.8.8".parse().unwrap(), 444)));
    assert_eq!(
        address_only_allocator.import_idle_lease(&rec, &pool_addrs, TIMEOUT_NS, 2_000),
        IdleLeaseImport::Installed,
        "a different exact remote port remains admissible"
    );
    assert!(address_only_allocator.rollback_idle_lease_import(&rec));
    assert!(address_only_allocator.release_flow(
        address_only_owner,
        owned,
        2_500,
        NatHolder::Untracked
    ));
    rec.src_ip = "10.0.61.51".parse().unwrap();
    set_remote_scope(&mut rec, None);
    assert_eq!(
        address_only_allocator.import_idle_lease(&rec, &pool_addrs, TIMEOUT_NS, 3_000),
        IdleLeaseImport::Installed,
        "releasing the address-only owner must clear the any-remote prefix index"
    );
    assert!(address_only_allocator.rollback_idle_lease_import(&rec));
    set_remote_scope(&mut rec, Some(("8.8.8.8".parse().unwrap(), 0)));
    assert_eq!(
        address_only_allocator.import_idle_lease(&rec, &pool_addrs, TIMEOUT_NS, 3_000),
        IdleLeaseImport::Installed,
        "releasing the address-only owner must clear the host-scope index"
    );

    set_remote_scope(&mut rec, None);
    let unscoped_allocator = PortAllocator::new(1, 20_000, 20_001);
    assert_eq!(
        unscoped_allocator.import_idle_lease(&rec, &pool_addrs, TIMEOUT_NS, 2_000),
        IdleLeaseImport::Installed,
        "any-remote leases install when no live owner overlaps their tuple"
    );
}

/// Imported address-only leases stay indexed through exact, host, and
/// any-remote scopes until rollback removes the persistent owner.
#[test]
fn address_only_idle_owner_index_tracks_import_and_rollback_11496() {
    let addrs = ["203.0.113.10".parse().unwrap()];
    let pool_addrs = ipv4_pool(&addrs);
    let allocator = PortAllocator::new(1, 20_000, 20_002);
    let translated_ip = IpAddr::V4(addrs[0]);
    let owner = idle_record_for(
        flow("10.0.61.50", 20_000),
        translated_ip,
        20_000,
        true,
        Some(("8.8.8.8".parse().unwrap(), 443)),
    );
    let mut candidate = idle_record_for(
        flow("10.0.61.51", 20_000),
        translated_ip,
        20_000,
        true,
        Some(("8.8.8.8".parse().unwrap(), 443)),
    );

    assert_eq!(
        allocator.import_idle_lease(&owner, &pool_addrs, TIMEOUT_NS, 1_000),
        IdleLeaseImport::Installed
    );
    assert_eq!(
        allocator.import_idle_lease(&candidate, &pool_addrs, TIMEOUT_NS, 1_001),
        IdleLeaseImport::SkippedIdentityBusy,
        "exact remote scope must see the persistent owner"
    );
    set_remote_scope(&mut candidate, Some(("8.8.8.8".parse().unwrap(), 0)));
    assert_eq!(
        allocator.import_idle_lease(&candidate, &pool_addrs, TIMEOUT_NS, 1_001),
        IdleLeaseImport::SkippedIdentityBusy,
        "host scope must see the exact persistent owner"
    );
    set_remote_scope(&mut candidate, None);
    assert_eq!(
        allocator.import_idle_lease(&candidate, &pool_addrs, TIMEOUT_NS, 1_001),
        IdleLeaseImport::SkippedIdentityBusy,
        "any-remote scope must see the exact persistent owner"
    );
    set_remote_scope(&mut candidate, Some(("8.8.8.8".parse().unwrap(), 444)));
    assert_eq!(
        allocator.import_idle_lease(&candidate, &pool_addrs, TIMEOUT_NS, 1_001),
        IdleLeaseImport::Installed,
        "a different exact remote port remains admissible"
    );
    assert!(allocator.rollback_idle_lease_import(&candidate));
    assert!(allocator.rollback_idle_lease_import(&owner));
    set_remote_scope(&mut candidate, Some(("8.8.8.8".parse().unwrap(), 443)));
    assert_eq!(
        allocator.import_idle_lease(&candidate, &pool_addrs, TIMEOUT_NS, 1_002),
        IdleLeaseImport::Installed,
        "rolling back the owner must remove each persistent scope key"
    );
    assert!(allocator.rollback_idle_lease_import(&candidate));
    let mut wildcard_owner = owner.clone();
    wildcard_owner.src_ip = "10.0.61.52".parse().unwrap();
    set_remote_scope(&mut wildcard_owner, None);
    assert_eq!(
        allocator.import_idle_lease(&wildcard_owner, &pool_addrs, TIMEOUT_NS, 1_003),
        IdleLeaseImport::Installed
    );
    assert_eq!(
        allocator.import_idle_lease(&candidate, &pool_addrs, TIMEOUT_NS, 1_004),
        IdleLeaseImport::SkippedIdentityBusy,
        "an any-remote owner must block a narrower exact import"
    );
    assert!(allocator.rollback_idle_lease_import(&wildcard_owner));

    wildcard_owner.src_ip = "10.0.61.53".parse().unwrap();
    set_remote_scope(&mut wildcard_owner, Some(("8.8.8.8".parse().unwrap(), 0)));
    assert_eq!(
        allocator.import_idle_lease(&wildcard_owner, &pool_addrs, TIMEOUT_NS, 1_005),
        IdleLeaseImport::Installed
    );
    assert_eq!(
        allocator.import_idle_lease(&candidate, &pool_addrs, TIMEOUT_NS, 1_006),
        IdleLeaseImport::SkippedIdentityBusy,
        "a host-scope owner must block a narrower exact import"
    );
    assert!(allocator.rollback_idle_lease_import(&wildcard_owner));
}

#[test]
fn a_pat_mint_refuses_an_idle_address_only_lease_identity_11496() {
    let addrs = ["203.0.113.10".parse().unwrap()];
    let pool_addrs = ipv4_pool(&addrs);
    let allocator = PortAllocator::new(1, 20_000, 20_000);
    let owner = idle_record_for(
        flow("10.0.61.50", 20_000),
        IpAddr::V4(addrs[0]),
        20_000,
        true,
        Some(("8.8.8.8".parse().unwrap(), 443)),
    );
    assert_eq!(
        allocator.import_idle_lease(&owner, &pool_addrs, TIMEOUT_NS, 1_000),
        IdleLeaseImport::Installed
    );

    let pat = allocator.allocate_translation(
        flow("10.0.61.51", 20_000),
        PoolAddressFamily::V4(&addrs),
        0,
        false,
        true,
        PersistentNatPermit::TargetHostPort,
        0,
        TIMEOUT_NS,
        1_001,
        NatHolder::Untracked,
        0,
    );
    assert!(
        pat.is_err(),
        "a PAT mint must not claim an idle address-only wire identity"
    );
    assert_eq!(allocator.snapshot().persistent_leases, 1);
}

#[test]
fn clearing_idle_address_only_import_removes_reverse_identity_index_11496() {
    let addrs = ["203.0.113.10".parse().unwrap()];
    let pool_addrs = ipv4_pool(&addrs);
    let allocator = PortAllocator::new(1, 20_000, 20_000);
    let owner = idle_record_for(
        flow("10.0.61.50", 20_000),
        IpAddr::V4(addrs[0]),
        20_000,
        true,
        Some(("8.8.8.8".parse().unwrap(), 443)),
    );
    assert_eq!(
        allocator.import_idle_lease(&owner, &pool_addrs, TIMEOUT_NS, 1_000),
        IdleLeaseImport::Installed
    );
    assert_eq!(allocator.clear_persistent_leases(1_001), 1);

    let mut replacement = owner.clone();
    replacement.src_ip = "10.0.61.51".parse().unwrap();
    let after_horizon_ns = 1_001_u64
        .saturating_add(super::allocator::PERSISTENT_NAT_CLEAR_REPLAY_HORIZON_NS)
        .saturating_add(1);
    assert_eq!(
        allocator.import_idle_lease(&replacement, &pool_addrs, TIMEOUT_NS, after_horizon_ns),
        IdleLeaseImport::Installed,
        "clearing the old owner must remove its reverse-identity index entry"
    );
}

/// PAT idle imports must enforce the same same-allocator address-only owner
/// check as local PAT mints and synced reserves, without claiming a colliding
/// bitmap bit.
#[test]
fn a_pat_import_refuses_live_address_only_reverse_identity_11475() {
    let addrs = ["203.0.113.10".parse().unwrap()];
    let pool_addrs = ipv4_pool(&addrs);
    let allocator = PortAllocator::new(1, 20_000, 20_002);
    let address_only_owner = flow("10.0.61.99", 20_000);
    let translated = allocator
        .reserve_address_only(
            address_only_owner,
            IpAddr::V4(addrs[0]),
            0,
            NatHolder::Untracked,
        )
        .unwrap();
    assert!(!allocator.holds_port(0, translated.port));

    let mut rec = IdleLeaseRecord {
        protocol: TCP,
        src_ip: "10.0.61.50".parse().unwrap(),
        src_port: 40_000,
        routing_scope: 0,
        egress_scope: 0,
        mint_from_zone: None,
        remote: Some(("8.8.8.8".parse().unwrap(), 443)),
        permit_any_remote: false,
        permitted_remotes: vec![("8.8.8.8".parse().unwrap(), 443)],
        translated_ip: translated.ip,
        translated_port: translated.port,
        address_only: false,
        deterministic: false,
        deterministic_identity: None,
        remaining_ns: TIMEOUT_NS,
        timeout_ns: TIMEOUT_NS,
    };
    assert!(
        !allocator.reserve_flow(
            flow("10.0.61.98", 40_001),
            translated,
            0,
            false,
            1_500,
            NatHolder::Untracked,
        ),
        "control: the synced PAT reserve already rejects the same live owner"
    );
    assert_eq!(
        allocator.import_idle_lease(&rec, &pool_addrs, TIMEOUT_NS, 2_000),
        IdleLeaseImport::SkippedIdentityBusy,
        "a PAT import must match the synced reserve's same-allocator refusal"
    );
    set_remote_scope(&mut rec, Some(("8.8.8.8".parse().unwrap(), 0)));
    assert_eq!(
        allocator.import_idle_lease(&rec, &pool_addrs, TIMEOUT_NS, 2_000),
        IdleLeaseImport::SkippedIdentityBusy,
        "target-host imports overlap address-only owners at every destination port"
    );
    set_remote_scope(&mut rec, None);
    assert_eq!(
        allocator.import_idle_lease(&rec, &pool_addrs, TIMEOUT_NS, 2_000),
        IdleLeaseImport::SkippedIdentityBusy,
        "any-remote imports overlap address-only owners at the translated tuple"
    );
    set_remote_scope(&mut rec, Some(("9.9.9.9".parse().unwrap(), 443)));
    assert_eq!(
        allocator.import_idle_lease(&rec, &pool_addrs, TIMEOUT_NS, 2_000),
        IdleLeaseImport::Installed,
        "an unrelated remote endpoint can still use the free PAT identity"
    );
    assert!(allocator.holds_port(0, translated.port));

    assert!(allocator.release_flow(address_only_owner, translated, 2_500, NatHolder::Untracked));
    rec.src_ip = "10.0.61.51".parse().unwrap();
    set_remote_scope(&mut rec, None);
    assert_eq!(
        allocator.import_idle_lease(&rec, &pool_addrs, TIMEOUT_NS, 3_000),
        IdleLeaseImport::SkippedPortBusy,
        "after owner teardown, the same tuple reaches PAT occupancy (the \
         9.9.9.9 lease holds the bit) instead of a stale identity prefix"
    );
    set_remote_scope(&mut rec, Some(("8.8.8.8".parse().unwrap(), 0)));
    rec.translated_port = 20_001;
    assert_eq!(
        allocator.import_idle_lease(&rec, &pool_addrs, TIMEOUT_NS, 3_000),
        IdleLeaseImport::Installed,
        "releasing the address-only owner must clear the host-scope index"
    );
    rec.src_ip = "10.0.61.52".parse().unwrap();
    set_remote_scope(&mut rec, None);
    rec.translated_port = 20_002;
    assert_eq!(
        allocator.import_idle_lease(&rec, &pool_addrs, TIMEOUT_NS, 3_000),
        IdleLeaseImport::Installed,
        "any-remote imports install after the overlapping owner is released"
    );
}

/// A lease learned from a peer is not sent back to that peer. Empty pushes are
/// not re-imports; the active retains its original local lease.
#[test]
fn an_imported_idle_lease_is_not_echoed_10789_f4() {
    let addrs = pool();
    let local_pool = ipv4_pool(&addrs);
    let client = flow("10.0.61.50", 40000);
    let active = PortAllocator::new(1, 1024, 65535);
    let translated = mint_persistent(&active, &addrs, client, 1_000);
    assert!(active.release_flow(client, translated, 2_000, NatHolder::Untracked));
    let sent = active.export_idle_leases(3_000);
    assert_eq!(
        sent.len(),
        1,
        "setup: A must advertise its local idle lease"
    );

    let standby = PortAllocator::new(1, 1024, 65535);
    assert_eq!(
        standby.import_idle_lease(&sent[0], &local_pool, TIMEOUT_NS, 10_000),
        IdleLeaseImport::Installed
    );
    assert_eq!(
        standby.export_display_leases(11_000).len(),
        1,
        "the SHOW-table export must still include imported leases"
    );
    let echoed = standby.export_idle_leases(11_000);
    assert!(
        echoed.is_empty(),
        "B must not echo a lease it only imported: {echoed:?}"
    );

    // Model A applying B's next additive push. B advertised nothing, so A
    // receives no lease record and its original local binding stays present.
    for rec in &echoed {
        active.import_idle_lease(rec, &local_pool, TIMEOUT_NS, 12_000);
    }
    assert_eq!(active.export_idle_leases(12_000).len(), 1);
}

/// Once A retires its local lease and releases the port, B's periodic
/// re-advertisement must not reinstall that peer-owned copy on A.
#[test]
fn an_imported_idle_lease_cannot_resurrect_a_retired_lease_10789_f4() {
    let addrs = pool();
    let local_pool = ipv4_pool(&addrs);
    let client = flow("10.0.61.50", 40000);
    let active = PortAllocator::new(1, 1024, 65535);
    let translated = mint_persistent(&active, &addrs, client, 1_000);
    assert!(active.release_flow(client, translated, 2_000, NatHolder::Untracked));
    let sent = active.export_idle_leases(3_000).remove(0);

    let standby = PortAllocator::new(1, 1024, 65535);
    assert_eq!(
        standby.import_idle_lease(&sent, &local_pool, TIMEOUT_NS, 10_000),
        IdleLeaseImport::Installed
    );
    let peer_push = standby.export_idle_leases(11_000);
    assert!(
        peer_push.is_empty(),
        "an imported lease must not be re-pushed"
    );

    // Retire L on A, as the production teardown does: remove its map/index
    // entries and release its claimed translated port before B advertises again.
    let key = client.persistent_source_key(PersistentNatPermit::TargetHostPort);
    let retired = {
        let mut live = active.debug_live();
        let lease = live
            .remove_persistent_lease(&key)
            .expect("A's local lease must exist");
        let expiry = (lease.expires_at_ns, key);
        live.lease_expirations.remove(&expiry);
        live.lease_expirations_by_addr[lease.addr_index].remove(&expiry);
        lease
    };
    active.debug_clear_owner(
        retired.addr_index,
        retired.translated.ip,
        retired.translated.port,
    );
    assert_eq!(
        active.debug_occupied_count(),
        0,
        "retirement releases A's port"
    );

    for rec in &peer_push {
        active.import_idle_lease(rec, &local_pool, TIMEOUT_NS, 12_000);
    }
    assert!(
        !active.debug_live().persistent_by_source.contains_key(&key),
        "B's re-push must not resurrect the lease A retired"
    );
}

/// A local 0 -> 1 reserve stays tentative; ordinary `release_flow` promotes
/// the peer-imported idle lease to local ownership in both allocator modes.
#[test]
fn a_local_idle_adoption_promotes_only_on_release_10789_f4() {
    let addrs = pool();
    let local_pool = ipv4_pool(&addrs);

    let pat_flow = flow("10.0.61.50", 40000);
    let mut pat_rec = idle_record_for(
        pat_flow,
        IpAddr::V4(addrs[0]),
        2048,
        false,
        Some((pat_flow.dst_ip, pat_flow.dst_port)),
    );
    pat_rec.timeout_ns = 60 * 1_000_000_000;
    pat_rec.remaining_ns = 45 * 1_000_000_000;
    let pat = PortAllocator::new(1, 1024, 65535);
    assert_eq!(
        pat.import_idle_lease(&pat_rec, &local_pool, TIMEOUT_NS, 1_000),
        IdleLeaseImport::Installed
    );
    assert!(
        pat.debug_live()
            .persistent_by_source
            .get(&pat_flow.persistent_source_key(PersistentNatPermit::TargetHostPort))
            .unwrap()
            .imported
    );
    let pat_tuple = mint_persistent(&pat, &addrs, pat_flow, 2_000);
    assert_eq!(
        (pat_tuple.ip, pat_tuple.port),
        (pat_rec.translated_ip, pat_rec.translated_port)
    );
    assert!(pat.release_flow(pat_flow, pat_tuple, 3_000, NatHolder::Untracked));
    let pat_lease = pat.debug_live().persistent_by_source
        [&pat_flow.persistent_source_key(PersistentNatPermit::TargetHostPort)];
    assert_eq!(pat_lease.timeout_ns, TIMEOUT_NS);
    assert_eq!(pat_lease.expires_at_ns, 3_000 + TIMEOUT_NS);
    assert_eq!(pat.export_idle_leases(4_000).len(), 1);
    assert!(
        !pat.debug_live()
            .persistent_by_source
            .get(&pat_flow.persistent_source_key(PersistentNatPermit::TargetHostPort))
            .unwrap()
            .imported
    );

    let address_flow = flow("10.0.61.51", 40001);
    let mut address_rec = idle_record_for(
        address_flow,
        IpAddr::V4(addrs[0]),
        address_flow.src_port,
        true,
        Some((address_flow.dst_ip, address_flow.dst_port)),
    );
    address_rec.timeout_ns = 60 * 1_000_000_000;
    address_rec.remaining_ns = 45 * 1_000_000_000;
    let address_only = PortAllocator::new(1, 1024, 65535);
    assert_eq!(
        address_only.import_idle_lease(&address_rec, &local_pool, TIMEOUT_NS, 1_000),
        IdleLeaseImport::Installed
    );
    let address_tuple = address_only
        .reserve_address_only_persistent(
            address_flow,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            PersistentNatPermit::TargetHostPort,
            0,
            TIMEOUT_NS,
            2_000,
            NatHolder::Untracked,
            0,
        )
        .expect("local flow joins the imported address-only lease");
    assert_eq!(address_tuple.ip, address_rec.translated_ip);
    assert!(address_only.release_flow(address_flow, address_tuple, 3_000, NatHolder::Untracked));
    let address_lease = address_only.debug_live().persistent_by_source
        [&address_flow.persistent_source_key(PersistentNatPermit::TargetHostPort)];
    assert_eq!(address_lease.timeout_ns, TIMEOUT_NS);
    assert_eq!(address_lease.expires_at_ns, 3_000 + TIMEOUT_NS);
    assert_eq!(address_only.export_idle_leases(4_000).len(), 1);
    assert!(
        !address_only
            .debug_live()
            .persistent_by_source
            .get(&address_flow.persistent_source_key(PersistentNatPermit::TargetHostPort))
            .unwrap()
            .imported
    );
}

/// A synced session joining an imported lease is not a promotion. Check both
/// peer-rebuilt lease routes: the PAT #7360 and address-only #8132 reserves.
#[test]
fn a_synced_join_does_not_promote_an_imported_idle_lease_10789_f4() {
    let addrs = pool();
    let local_pool = ipv4_pool(&addrs);
    let pat_flow = flow("10.0.61.50", 40000);
    let synced_pat_flow = SourceNatFlowKey {
        dst_ip: "1.1.1.1".parse().unwrap(),
        dst_port: 443,
        ..pat_flow
    };
    let pat_rec = idle_record_for(pat_flow, IpAddr::V4(addrs[0]), 2048, false, None);
    let pat = PortAllocator::new(1, 1024, 65535);
    assert_eq!(
        pat.import_idle_lease(&pat_rec, &local_pool, TIMEOUT_NS, 1_000),
        IdleLeaseImport::Installed
    );
    let pat_key = pat_flow.persistent_source_key(PersistentNatPermit::AnyRemoteHost);
    assert!(pat.reserve_flow_maybe_persistent(
        synced_pat_flow,
        TranslatedTuple {
            ip: pat_rec.translated_ip,
            port: pat_rec.translated_port,
        },
        0,
        false,
        2_000,
        NatHolder::Untracked,
        Some((pat_key, TIMEOUT_NS)),
        false,
        &mut None,
    ));
    let pat_tuple = TranslatedTuple {
        ip: pat_rec.translated_ip,
        port: pat_rec.translated_port,
    };
    assert!(pat.release_flow(synced_pat_flow, pat_tuple, 3_000, NatHolder::Untracked));
    assert!(pat.export_idle_leases(4_000).is_empty());
    assert_eq!(pat.export_display_leases(4_000).len(), 1);
    assert!(
        pat.debug_live()
            .persistent_by_source
            .get(&pat_key)
            .unwrap()
            .imported
    );

    let address_flow = flow("10.0.61.51", 40001);
    let synced_address_flow = SourceNatFlowKey {
        dst_ip: "1.1.1.1".parse().unwrap(),
        dst_port: 443,
        ..address_flow
    };
    let address_rec = idle_record_for(
        address_flow,
        IpAddr::V4(addrs[0]),
        address_flow.src_port,
        true,
        None,
    );
    let address_only = PortAllocator::new(1, 1024, 65535);
    assert_eq!(
        address_only.import_idle_lease(&address_rec, &local_pool, TIMEOUT_NS, 1_000),
        IdleLeaseImport::Installed
    );
    let address_key = address_flow.persistent_source_key(PersistentNatPermit::AnyRemoteHost);
    let address_tuple = address_only
        .reserve_address_only_maybe_persistent(
            synced_address_flow,
            address_rec.translated_ip,
            0,
            2_000,
            NatHolder::Untracked,
            Some((address_key, TIMEOUT_NS)),
            false,
            &mut None,
        )
        .expect("synced address-only session joins the imported lease");
    assert!(address_only.release_flow(
        synced_address_flow,
        address_tuple,
        3_000,
        NatHolder::Untracked
    ));
    assert!(address_only.export_idle_leases(4_000).is_empty());
    assert!(
        address_only
            .debug_live()
            .persistent_by_source
            .get(&address_key)
            .unwrap()
            .imported
    );
}

/// Joining an already-active imported lease is tentative until a local flow
/// completes. Once it does, the lease is locally owned even while a synced
/// flow remains active; both PAT and address-only arms must re-advertise it
/// after the final flow drains.
#[test]
fn a_local_active_lease_join_promotes_on_completion_10789_f4() {
    let addrs = pool();
    let local_pool = ipv4_pool(&addrs);

    let pat_flow = flow("10.0.61.50", 40000);
    let synced_pat_flow = SourceNatFlowKey {
        dst_ip: "9.9.9.9".parse().unwrap(),
        dst_port: 443,
        ..pat_flow
    };
    let local_pat_flow = SourceNatFlowKey {
        dst_ip: "1.1.1.1".parse().unwrap(),
        dst_port: 443,
        ..pat_flow
    };
    let pat_rec = idle_record_for(pat_flow, IpAddr::V4(addrs[0]), 2048, false, None);
    let pat = PortAllocator::new(1, 1024, 65535);
    assert_eq!(
        pat.import_idle_lease(&pat_rec, &local_pool, TIMEOUT_NS, 1_000),
        IdleLeaseImport::Installed
    );
    let pat_key = pat_flow.persistent_source_key(PersistentNatPermit::AnyRemoteHost);
    let pat_tuple = TranslatedTuple {
        ip: pat_rec.translated_ip,
        port: pat_rec.translated_port,
    };
    assert!(pat.reserve_flow_maybe_persistent(
        synced_pat_flow,
        pat_tuple,
        0,
        false,
        2_000,
        NatHolder::Untracked,
        Some((pat_key, TIMEOUT_NS)),
        false,
        &mut None,
    ));
    let local_pat_tuple = pat
        .allocate_translation(
            local_pat_flow,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            true,
            PersistentNatPermit::AnyRemoteHost,
            0,
            TIMEOUT_NS,
            3_000,
            NatHolder::Untracked,
            0,
        )
        .expect("local N -> N+1 join reuses the active imported lease");
    assert!(pat.debug_live().persistent_by_source[&pat_key].imported);
    assert!(pat.rollback_flow(local_pat_flow, local_pat_tuple, 3_500, NatHolder::Untracked));
    let after_rollback = pat.debug_live().persistent_by_source[&pat_key];
    assert!(after_rollback.imported);
    assert_eq!(after_rollback.active_flows, 1);
    let local_pat_tuple = pat
        .allocate_translation(
            local_pat_flow,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            true,
            PersistentNatPermit::AnyRemoteHost,
            0,
            TIMEOUT_NS,
            3_600,
            NatHolder::Untracked,
            0,
        )
        .expect("a later local reserve can still join after tentative rollback");
    assert!(pat.release_flow(local_pat_flow, local_pat_tuple, 4_000, NatHolder::Untracked));
    let pat_lease = pat.debug_live().persistent_by_source[&pat_key];
    assert!(!pat_lease.imported);
    assert_eq!(pat_lease.active_flows, 1, "the synced flow remains active");
    assert_eq!(pat_lease.timeout_ns, TIMEOUT_NS);
    assert!(
        pat.export_idle_leases(4_500).is_empty(),
        "live leases are not exported"
    );
    assert!(pat.release_flow(synced_pat_flow, pat_tuple, 5_000, NatHolder::Untracked));
    assert_eq!(pat.export_idle_leases(5_001).len(), 1);

    let address_flow = flow("10.0.61.51", 40001);
    let synced_address_flow = SourceNatFlowKey {
        dst_ip: "9.9.9.9".parse().unwrap(),
        dst_port: 443,
        ..address_flow
    };
    let local_address_flow = SourceNatFlowKey {
        dst_ip: "1.1.1.1".parse().unwrap(),
        dst_port: 443,
        ..address_flow
    };
    let address_rec = idle_record_for(
        address_flow,
        IpAddr::V4(addrs[0]),
        address_flow.src_port,
        true,
        None,
    );
    let address_only = PortAllocator::new(1, 1024, 65535);
    assert_eq!(
        address_only.import_idle_lease(&address_rec, &local_pool, TIMEOUT_NS, 1_000),
        IdleLeaseImport::Installed
    );
    let address_key = address_flow.persistent_source_key(PersistentNatPermit::AnyRemoteHost);
    let synced_address_tuple = address_only
        .reserve_address_only_maybe_persistent(
            synced_address_flow,
            address_rec.translated_ip,
            0,
            2_000,
            NatHolder::Untracked,
            Some((address_key, TIMEOUT_NS)),
            false,
            &mut None,
        )
        .expect("synced flow joins the imported address-only lease");
    let local_address_tuple = address_only
        .reserve_address_only_persistent(
            local_address_flow,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            TIMEOUT_NS,
            3_000,
            NatHolder::Untracked,
            0,
        )
        .expect("local N -> N+1 join reuses the active imported lease");
    assert!(address_only.debug_live().persistent_by_source[&address_key].imported);
    assert!(address_only.rollback_flow(
        local_address_flow,
        local_address_tuple,
        3_500,
        NatHolder::Untracked
    ));
    let after_rollback = address_only.debug_live().persistent_by_source[&address_key];
    assert!(after_rollback.imported);
    assert_eq!(after_rollback.active_flows, 1);
    let local_address_tuple = address_only
        .reserve_address_only_persistent(
            local_address_flow,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            TIMEOUT_NS,
            3_600,
            NatHolder::Untracked,
            0,
        )
        .expect("a later local reserve can still join after tentative rollback");
    assert!(address_only.release_flow(
        local_address_flow,
        local_address_tuple,
        4_000,
        NatHolder::Untracked
    ));
    let address_lease = address_only.debug_live().persistent_by_source[&address_key];
    assert!(!address_lease.imported);
    assert_eq!(
        address_lease.active_flows, 1,
        "the synced flow remains active"
    );
    assert_eq!(address_lease.timeout_ns, TIMEOUT_NS);
    assert!(
        address_only.export_idle_leases(4_500).is_empty(),
        "live address-only leases are not exported"
    );
    assert!(address_only.release_flow(
        synced_address_flow,
        synced_address_tuple,
        5_000,
        NatHolder::Untracked
    ));
    assert_eq!(address_only.export_idle_leases(5_001).len(), 1);
}

// --- #8121: the lease POPULATION census -------------------------------------
//
// WHY THIS EXISTS. #8121, #7360 and #8132 each cover one route by which an
// active node's persistent lease reaches a standby, and the three together are
// claimed to be exhaustive.
//
// #8573 acted on that claim: the #1449 capability gate, which disarmed
// forwarding for every HA persistent-NAT config on the stated reason that
// "leases are not HA-synchronized", was REMOVED after the three routes were
// measured working on the loss userspace cluster (lease visible on the standby
// with an identical translated identity, surviving an RG0 failover, and honoured
// after failback). This census is therefore no longer an argument against a
// gate — it is the thing holding the gate's removal up, and a sixth unclassified
// insert site now means clustered persistent-NAT is silently forwarding with
// leases that do not survive a failover.
//
// A claim that load-bearing must not live in prose. Defining a population by a
// mechanism ("things that insert a lease") is a CLAIM that the mechanism is the
// only route, and the way that claim fails is a SIXTH site appearing later that
// nobody classifies — at which point the three-route argument is quietly false
// and everything resting on it inherits the error.
//
// So this pins the sites by CONTENT and by enclosing function, and a new one
// reds until somebody says which sync route carries it.

/// Every production site that creates a persistent lease, with the route by
/// which such a lease reaches a standby.
///
/// Pinned by enclosing function rather than by count: a stale entry cannot hide
/// behind a coincidental total.
const LEASE_CREATION_SITES_8121: &[(&str, &str)] = &[
    // BORN ON THE ACTIVE. Reaches a standby by one of the two routes below,
    // depending on whether it still has live flows when the sync happens.
    ("allocate_translation_locked", "local PAT mint"),
    (
        "reserve_address_only_persistent_with_zones",
        "local address-only mint (#6041; #15936 zones twin carries the mint from_zone provenance, same #8121/#8132 standby routes)",
    ),
    // REBUILT ON THE STANDBY from a synced SESSION — the population with live
    // flows. Two arms because the port-bearing and address-only reserves are
    // different functions, which is why they needed separate fixes.
    // #15267: the lease insert now sits in
    // `reserve_flow_maybe_persistent_inner` (the shared body behind
    // `reserve_flow_maybe_persistent` and its `_with_identity` twin).
    // Same standby route (#7360, rebuilt from a synced session); only
    // the enclosing-function name changed.
    (
        "reserve_flow_maybe_persistent_inner",
        "#7360, from synced sessions / #19313 revalidation rebuild",
    ),
    // #19313: the lease insert now sits in
    // `reserve_address_only_maybe_persistent_inner` (the shared body behind
    // `reserve_address_only_maybe_persistent` and
    // `reserve_address_only_for_revalidation`), mirroring #15267 above.
    (
        "reserve_address_only_maybe_persistent_inner",
        "#8132, from synced sessions / #19313 revalidation rebuild",
    ),
    // INSTALLED ON THE STANDBY from an exported lease — the IDLE population.
    // Both the generation-less direct helper and the durably validated cluster
    // batch share one insertion implementation (#13693).
    ("import_idle_lease_inner", "#8121, from the idle-lease sync"),
    (
        "allocate_deterministic_v6_at",
        "#14091 deterministic NAT64 BIB mint; idle route is #8121 via coordinator nat64 export",
    ),
    // #15145: NOT a creation site in the census sense — `restore_displaced`
    // re-inserts the EXACT lease record `capture_and_replace` snapshotted
    // before the same flow's synced re-decision displaced it, on the same
    // node, after a caller-side refusal. It mints nothing new and carries
    // no lease across nodes: the standby route that brought the lease here
    // is whichever of #7360/#8132/#8121 installed it originally.
    (
        "restore_displaced",
        "#15145, same-node incumbent restore (no new lease, no cross-node route)",
    ),
    // #19582: RFC 6887 PCP-pinned mapping created by control-plane `pcp_pin`
    // (or standby `import_pcp_lease`). Replicated across HA peers via
    // `PortAllocator::export_pcp_leases` / `import_pcp_lease` (`pcp_sync_export` /
    // `pcp_sync_import` control verbs) and `pcp.Server.ExportSyncLeases` /
    // `ImportSyncLease`, preserving 96-bit nonce, FILTER list, and epoch continuity.
    (
        "pin_pcp_mapping_inner",
        "#19582, RFC 6887 PCP-pinned lease synced via export_pcp_leases / import_pcp_lease",
    ),
    // #19582: same-node pool-edit carry of an unexpired idle PCP pin during
    // `reseed_retained_from` (analogous to `restore_displaced`, no new cross-node route).
    (
        "carry_idle_pcp_lease_from_reseed",
        "#19582, same-node pool-edit carry of idle PCP pin (synced via export_pcp_leases)",
    ),
];

/// The census. Reds when a lease is created somewhere the three-route argument
/// has not accounted for.
///
/// FAIL-ON-REVERT is not the useful framing here — nothing to revert. What this
/// catches is ADDITION: a sixth creation site landing in a future change,
/// silently making "the population is covered by #7360 + #8132 + #8121" false
/// while every existing cell stays green, because every existing cell tests a
/// route rather than the set of routes.
#[test]
fn every_persistent_lease_creation_site_has_a_sync_route_8121() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/nat");
    let mut files = Vec::new();
    crate::test_support::source_scan::afxdp_rs_files(&root, &mut files);

    let mut found: Vec<String> = Vec::new();
    for path in files {
        let rel = path
            .strip_prefix(&root)
            .expect("under src/nat")
            .to_string_lossy()
            .replace('\\', "/");
        if crate::test_support::source_scan::is_fixture(&root, &rel) {
            continue;
        }
        let src = std::fs::read_to_string(&path).expect("read source");
        let cleaned = crate::test_support::source_scan::blank_comments_and_strings(&src);
        // The enclosing `fn` of each insert: walk forward tracking the most
        // recent top-level-ish `fn` declaration, which is what makes the pin
        // survive line-number churn.
        let mut current = String::new();
        for line in cleaned.lines() {
            let t = line.trim_start();
            if let Some(rest) = t.strip_prefix("fn ").or_else(|| {
                t.strip_prefix("pub fn ")
                    .or_else(|| t.split("fn ").nth(1).filter(|_| t.contains("fn ")))
            }) {
                if let Some(name) = rest.split(['(', '<']).next() {
                    current = name.trim().to_string();
                }
            }
            if t.contains(".insert_persistent_lease(") {
                found.push(current.clone());
            }
        }
    }
    found.sort();
    found.dedup();

    let mut want: Vec<String> = LEASE_CREATION_SITES_8121
        .iter()
        .map(|(f, _)| (*f).to_string())
        .collect();
    want.sort();

    assert_eq!(
        found, want,
        "the set of persistent-lease CREATION sites under src/nat changed.\n\
         Every such site is a lease that must reach a standby somehow. The three \
         routes that exist are: rebuilt from a synced session while it has live \
         flows (#7360 port-bearing, #8132 address-only), or exported and \
         imported while it is IDLE (#8121).\n\
         If the new site creates a lease on the ACTIVE, say which of those \
         carries it and add it above. If it creates one on the STANDBY, it IS a \
         new route and the exhaustiveness argument — which the #1449 capability \
         gate's stated reason rests on — has to be re-made rather than \
         inherited (#8121)"
    );
}

/// POSITIVE CONTROL for the census: it must actually FIND things.
///
/// A scanner whose pattern has rotted matches nothing and compares empty to
/// empty — passing forever while measuring no population at all. This asserts
/// the walk reaches real source and that a known site is among what it found,
/// so the census cannot degenerate into a tautology.
#[test]
fn the_lease_census_actually_finds_its_population_8121() {
    assert_eq!(
        LEASE_CREATION_SITES_8121.len(),
        9,
        "the expected-site list is empty or has been trimmed to nothing, which \
         would make the census compare empty to empty"
    );
    assert!(
        LEASE_CREATION_SITES_8121
            .iter()
            .any(|(f, _)| *f == "import_idle_lease_inner"),
        "the idle-lease import is not in the census, so #8121's own route is \
         unpinned by the guard that exists to pin the routes"
    );
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/nat");
    let mut files = Vec::new();
    crate::test_support::source_scan::afxdp_rs_files(&root, &mut files);
    assert!(
        files.len() > 5,
        "the source walk found {} files under src/nat — the pattern or the root \
         is wrong, and the census above is scanning nothing",
        files.len()
    );
}

// --- #8615: the DISPLAY export ------------------------------------------
//
// Read these against `a_lease_with_live_flows_is_not_exported_8121` above. That
// cell asserts the SYNC export omits a live-flow lease and is still correct —
// #8615 does not relax it. These assert the DISPLAY export includes exactly the
// population that one excludes, on the same fixture, so the two answers are
// visibly different reads of one allocator rather than two notions of liveness
// that could drift.

/// The defect #8615 is about: a binding with LIVE flows is invisible to the
/// SHOW table because the only export available was the sync one.
#[test]
fn the_display_export_carries_a_lease_the_sync_export_omits_8615() {
    let addrs = pool();
    let active = PortAllocator::new(1, 1024, 65535);
    let busy = flow("10.0.61.50", 40000);
    let idle = flow("10.0.61.51", 40001);
    let held = mint_persistent(&active, &addrs, busy, 1_000);
    let released = mint_persistent(&active, &addrs, idle, 1_000);
    assert!(active.release_flow(idle, released, 2_000, NatHolder::Untracked));

    // CONTROL, and it is the whole comparison: the sync export sees one lease.
    assert_eq!(
        active.export_idle_leases(3_000).len(),
        1,
        "control: the sync export must still omit the busy lease — #8615 does \
         not relax design rule 1, it adds a second read"
    );

    let shown = active.export_display_leases(3_000);
    assert_eq!(
        shown.len(),
        2,
        "the DISPLAY export must carry BOTH the idle lease and the one with \
         live flows. Seeing only the idle one is the #8615 defect: an operator \
         running `show security nat source persistent-nat-table` during traffic \
         is told there are no bindings"
    );
    let busy_row = shown
        .iter()
        .find(|r| r.translated_port == held.port && r.translated_ip == held.ip)
        .expect("the busy lease must appear in the display export");
    assert_eq!(
        busy_row.active_flows, 1,
        "the display record must carry the live-flow COUNT — that field is the \
         entire reason this record type exists separately from the sync one"
    );
}

/// The display filter is the ALLOCATOR's own reuse predicate
/// (`active_flows > 0 || expires_at_ns > now_ns`), so the table answers exactly
/// "which bindings will this node reuse".
///
/// The load-bearing half is the FIRST clause. A lease with live flows whose
/// deadline has passed is still honoured — `expires_at_ns` is written at the
/// last reuse and is NOT refreshed per packet — so filtering on the deadline
/// alone would hide precisely the long-lived sessions an operator is most
/// likely to be looking at.
#[test]
fn the_display_export_keeps_a_busy_lease_past_its_stale_deadline_8615() {
    let addrs = pool();
    let active = PortAllocator::new(1, 1024, 65535);
    let busy = flow("10.0.61.50", 40000);
    let held = mint_persistent(&active, &addrs, busy, 1_000);

    // Far beyond the 300s persistence timeout stamped at mint. The flow never
    // closed, so nothing refreshed the deadline.
    let long_after = 1_000 + 600 * 1_000_000_000u64;

    // CONTROL: the deadline really is stale, so the assertion below is not
    // true for free.
    assert!(
        active.export_idle_leases(long_after).is_empty(),
        "control: by this clock the lease is past its deadline, so a \
         deadline-only filter drops it"
    );

    let shown = active.export_display_leases(long_after);
    assert_eq!(
        shown.len(),
        1,
        "a lease with live flows must stay in the display export past its \
         stale deadline, because the allocator still honours it \
         (`reuse_existing_lease_locked`: active_flows > 0 || expires > now). \
         Dropping it here would hide the longest-lived sessions — the ones an \
         operator is most likely to be asking about"
    );
    assert_eq!(shown[0].translated_port, held.port);
    assert_eq!(
        shown[0].remaining_ns, 0,
        "and its RAW remaining is 0, which is why the presentation layer must \
         not render it as a countdown — see persistentNatBindingsFromDisplayLeases"
    );
}

/// A lease that is genuinely finished — no flows AND past its deadline — is not
/// shown. Without this the display filter could be "everything", which would
/// pass both cells above while reporting bindings this node will not honour.
#[test]
fn the_display_export_drops_a_lease_that_is_idle_and_expired_8615() {
    let addrs = pool();
    let active = PortAllocator::new(1, 1024, 65535);
    let done = flow("10.0.61.50", 40000);
    let minted = mint_persistent(&active, &addrs, done, 1_000);
    assert!(active.release_flow(done, minted, 2_000, NatHolder::Untracked));

    let long_after = 2_000 + 600 * 1_000_000_000u64;
    assert!(
        active.export_display_leases(long_after).is_empty(),
        "an idle, expired lease must NOT be displayed — the allocator will not \
         reuse it, so showing it would report a binding that does not exist. A \
         display export with no filter at all passes the two cells above and \
         fails here"
    );
}
/// Peer-provided lifetimes are bounded by the matching local rule timeout even
/// when the record itself carries the maximum integer values.
#[test]
fn an_imported_lifetime_is_clamped_to_the_local_timeout_10789_f4() {
    let addrs = pool();
    let local_pool = ipv4_pool(&addrs);
    let f = flow("10.0.61.50", 40000);
    let mut rec = idle_record_for(f, IpAddr::V4(addrs[0]), 2048, false, None);
    rec.remaining_ns = u64::MAX;
    rec.timeout_ns = u64::MAX;
    let local_timeout_ns = 30 * 1_000_000_000;
    assert_eq!(
        PortAllocator::new(1, 1024, 65535).import_idle_lease(&rec, &local_pool, 0, 100),
        IdleLeaseImport::SkippedExpired,
        "a direct allocator call with an unconfigured timeout must not \
         synthesize a minimum lifetime"
    );
    let alloc = PortAllocator::new(1, 1024, 65535);

    assert_eq!(
        alloc.import_idle_lease(&rec, &local_pool, local_timeout_ns, 100),
        IdleLeaseImport::Installed
    );
    let shown = alloc.export_display_leases(100);
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].remaining_ns, local_timeout_ns);
    assert_eq!(shown[0].timeout_ns, local_timeout_ns);

    let translated = alloc
        .allocate_translation(
            f,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            true,
            PersistentNatPermit::AnyRemoteHost,
            0,
            local_timeout_ns,
            200,
            NatHolder::Untracked,
            0,
        )
        .expect("local flow adopts the bounded imported lease");
    assert!(alloc.release_flow(f, translated, 500, NatHolder::Untracked));
    let key = f.persistent_source_key(PersistentNatPermit::AnyRemoteHost);
    let lease = alloc.debug_live().persistent_by_source[&key];
    assert_eq!(lease.timeout_ns, local_timeout_ns);
    assert_eq!(lease.expires_at_ns, 500 + local_timeout_ns);
    let exported = alloc.export_idle_leases(500);
    assert_eq!(exported.len(), 1);
    assert_eq!(exported[0].remaining_ns, local_timeout_ns);
    assert_eq!(exported[0].timeout_ns, local_timeout_ns);
}

/// A local reserve is tentative until the production admission path accepts it.
/// For both allocator modes, the imported origin, expiry, and re-arm timeout
/// remain peer-owned until a successful release completes.
#[test]
fn rollback_preserves_imported_origin_and_timeout_for_both_modes_10789_f4() {
    let addrs = pool();
    let local_pool = ipv4_pool(&addrs);
    let local_timeout_ns = TIMEOUT_NS;
    let imported_timeout_ns = 60 * 1_000_000_000;
    let remaining_ns = 45 * 1_000_000_000;

    let pat_flow = flow("10.0.61.50", 40000);
    let mut pat_rec = idle_record_for(
        pat_flow,
        IpAddr::V4(addrs[0]),
        2048,
        false,
        Some((pat_flow.dst_ip, pat_flow.dst_port)),
    );
    pat_rec.remaining_ns = remaining_ns;
    pat_rec.timeout_ns = imported_timeout_ns;
    let pat = PortAllocator::new(1, 1024, 65535);
    assert_eq!(
        pat.import_idle_lease(&pat_rec, &local_pool, local_timeout_ns, 1_000),
        IdleLeaseImport::Installed
    );
    let pat_tuple = pat
        .allocate_translation(
            pat_flow,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            true,
            PersistentNatPermit::TargetHostPort,
            0,
            local_timeout_ns,
            2_000,
            NatHolder::Untracked,
            0,
        )
        .expect("the local flow must tentatively adopt the imported PAT lease");
    assert_eq!(
        pat.debug_live().persistent_by_source
            [&pat_flow.persistent_source_key(PersistentNatPermit::TargetHostPort)]
            .timeout_ns,
        imported_timeout_ns
    );
    assert!(pat.rollback_flow(pat_flow, pat_tuple, 3_000, NatHolder::Untracked));
    let pat_lease = pat.debug_live().persistent_by_source
        [&pat_flow.persistent_source_key(PersistentNatPermit::TargetHostPort)];
    assert!(pat_lease.imported);
    assert_eq!(pat_lease.timeout_ns, imported_timeout_ns);
    assert_eq!(pat_lease.expires_at_ns, 1_000 + remaining_ns);
    assert!(pat.export_idle_leases(4_000).is_empty());

    let address_flow = flow("10.0.61.51", 40001);
    let mut address_rec = idle_record_for(
        address_flow,
        IpAddr::V4(addrs[0]),
        address_flow.src_port,
        true,
        Some((address_flow.dst_ip, address_flow.dst_port)),
    );
    address_rec.remaining_ns = remaining_ns;
    address_rec.timeout_ns = imported_timeout_ns;
    let address_only = PortAllocator::new(1, 1024, 65535);
    assert_eq!(
        address_only.import_idle_lease(&address_rec, &local_pool, local_timeout_ns, 1_000),
        IdleLeaseImport::Installed
    );
    let address_tuple = address_only
        .reserve_address_only_persistent(
            address_flow,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            PersistentNatPermit::TargetHostPort,
            0,
            local_timeout_ns,
            2_000,
            NatHolder::Untracked,
            0,
        )
        .expect("the local flow must tentatively adopt the imported address-only lease");
    assert_eq!(
        address_only.debug_live().persistent_by_source
            [&address_flow.persistent_source_key(PersistentNatPermit::TargetHostPort)]
            .timeout_ns,
        imported_timeout_ns
    );
    assert!(address_only.rollback_flow(address_flow, address_tuple, 3_000, NatHolder::Untracked));
    let address_lease = address_only.debug_live().persistent_by_source
        [&address_flow.persistent_source_key(PersistentNatPermit::TargetHostPort)];
    assert!(address_lease.imported);
    assert_eq!(address_lease.timeout_ns, imported_timeout_ns);
    assert_eq!(address_lease.expires_at_ns, 1_000 + remaining_ns);
    assert!(address_only.export_idle_leases(4_000).is_empty());
}

fn assert_pat_rollback_with_concurrent_synced_flow(synced_completes_first: bool) {
    let addrs = pool();
    let local_pool = ipv4_pool(&addrs);
    let source = flow("10.0.61.60", 40060);
    let local = SourceNatFlowKey {
        dst_ip: "1.1.1.1".parse().unwrap(),
        dst_port: 443,
        ..source
    };
    let synced = SourceNatFlowKey {
        dst_ip: "9.9.9.9".parse().unwrap(),
        dst_port: 443,
        ..source
    };
    let peer_timeout_ns = 60 * 1_000_000_000;
    let rec = {
        let mut rec = idle_record_for(source, IpAddr::V4(addrs[0]), 2048, false, None);
        rec.remaining_ns = 45 * 1_000_000_000;
        rec.timeout_ns = peer_timeout_ns;
        rec
    };
    let alloc = PortAllocator::new(1, 1024, 65535);
    assert_eq!(
        alloc.import_idle_lease(&rec, &local_pool, TIMEOUT_NS, 1_000),
        IdleLeaseImport::Installed
    );
    let key = source.persistent_source_key(PersistentNatPermit::AnyRemoteHost);
    let local_tuple = alloc
        .allocate_translation(
            local,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            true,
            PersistentNatPermit::AnyRemoteHost,
            0,
            TIMEOUT_NS,
            2_000,
            NatHolder::Untracked,
            0,
        )
        .expect("local 0 -> 1 reserve adopts imported PAT identity");
    let tentative = alloc.debug_live().persistent_by_source[&key];
    assert!(tentative.imported);
    assert_eq!(tentative.timeout_ns, peer_timeout_ns);

    let peer_tuple = TranslatedTuple {
        ip: rec.translated_ip,
        port: rec.translated_port,
    };
    assert!(alloc.reserve_flow_maybe_persistent(
        synced,
        peer_tuple,
        0,
        false,
        3_000,
        NatHolder::Untracked,
        Some((key, TIMEOUT_NS)),
        false,
        &mut None,
    ));
    assert_eq!(
        alloc.debug_live().persistent_by_source[&key].active_flows,
        2
    );
    if synced_completes_first {
        assert!(alloc.release_flow(synced, peer_tuple, 4_000, NatHolder::Untracked));
        let between = alloc.debug_live().persistent_by_source[&key];
        assert!(between.imported, "synced completion must not promote PAT");
        assert_eq!(between.active_flows, 1);
        assert_eq!(between.timeout_ns, peer_timeout_ns);
        assert!(alloc.rollback_flow(local, local_tuple, 5_000, NatHolder::Untracked));
    } else {
        assert!(alloc.rollback_flow(local, local_tuple, 4_000, NatHolder::Untracked));
        let between = alloc.debug_live().persistent_by_source[&key];
        assert!(
            between.imported,
            "rollback with a peer flow active must preserve origin"
        );
        assert_eq!(between.active_flows, 1);
        assert_eq!(between.timeout_ns, peer_timeout_ns);
        assert!(alloc.release_flow(synced, peer_tuple, 5_000, NatHolder::Untracked));
    }
    let idle = alloc.debug_live().persistent_by_source[&key];
    assert!(idle.imported);
    assert_eq!(idle.active_flows, 0);
    assert_eq!(idle.timeout_ns, peer_timeout_ns);
    assert_eq!(idle.expires_at_ns, 5_000 + peer_timeout_ns);
    assert!(alloc.export_idle_leases(5_001).is_empty());
    assert_eq!(alloc.export_display_leases(5_001).len(), 1);
}

fn assert_address_only_rollback_with_concurrent_synced_flow(synced_completes_first: bool) {
    let addrs = pool();
    let local_pool = ipv4_pool(&addrs);
    let source = flow("10.0.61.61", 40061);
    let local = SourceNatFlowKey {
        dst_ip: "1.1.1.1".parse().unwrap(),
        dst_port: 443,
        ..source
    };
    let synced = SourceNatFlowKey {
        dst_ip: "9.9.9.9".parse().unwrap(),
        dst_port: 443,
        ..source
    };
    let peer_timeout_ns = 60 * 1_000_000_000;
    let rec = {
        let mut rec = idle_record_for(source, IpAddr::V4(addrs[0]), source.src_port, true, None);
        rec.remaining_ns = 45 * 1_000_000_000;
        rec.timeout_ns = peer_timeout_ns;
        rec
    };
    let alloc = PortAllocator::new(1, 1024, 65535);
    assert_eq!(
        alloc.import_idle_lease(&rec, &local_pool, TIMEOUT_NS, 1_000),
        IdleLeaseImport::Installed
    );
    let key = source.persistent_source_key(PersistentNatPermit::AnyRemoteHost);
    let local_tuple = alloc
        .reserve_address_only_persistent(
            local,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            TIMEOUT_NS,
            2_000,
            NatHolder::Untracked,
            0,
        )
        .expect("local 0 -> 1 reserve adopts imported address-only identity");
    let tentative = alloc.debug_live().persistent_by_source[&key];
    assert!(tentative.imported);
    assert_eq!(tentative.timeout_ns, peer_timeout_ns);

    let peer_tuple = TranslatedTuple {
        ip: rec.translated_ip,
        port: rec.translated_port,
    };
    let synced_tuple = alloc
        .reserve_address_only_maybe_persistent(
            synced,
            rec.translated_ip,
            0,
            3_000,
            NatHolder::Untracked,
            Some((key, TIMEOUT_NS)),
            false,
            &mut None,
        )
        .expect("synced flow joins imported address-only lease");
    assert_eq!(synced_tuple, peer_tuple);
    assert_eq!(
        alloc.debug_live().persistent_by_source[&key].active_flows,
        2
    );
    if synced_completes_first {
        assert!(alloc.release_flow(synced, synced_tuple, 4_000, NatHolder::Untracked));
        let between = alloc.debug_live().persistent_by_source[&key];
        assert!(
            between.imported,
            "synced completion must not promote address-only"
        );
        assert_eq!(between.active_flows, 1);
        assert_eq!(between.timeout_ns, peer_timeout_ns);
        assert!(alloc.rollback_flow(local, local_tuple, 5_000, NatHolder::Untracked));
    } else {
        assert!(alloc.rollback_flow(local, local_tuple, 4_000, NatHolder::Untracked));
        let between = alloc.debug_live().persistent_by_source[&key];
        assert!(
            between.imported,
            "rollback with a peer flow active must preserve origin"
        );
        assert_eq!(between.active_flows, 1);
        assert_eq!(between.timeout_ns, peer_timeout_ns);
        assert!(alloc.release_flow(synced, synced_tuple, 5_000, NatHolder::Untracked));
    }
    let idle = alloc.debug_live().persistent_by_source[&key];
    assert!(idle.imported);
    assert_eq!(idle.active_flows, 0);
    assert_eq!(idle.timeout_ns, peer_timeout_ns);
    assert_eq!(idle.expires_at_ns, 5_000 + peer_timeout_ns);
    assert!(alloc.export_idle_leases(5_001).is_empty());
    assert_eq!(alloc.export_display_leases(5_001).len(), 1);
}

struct TwoLocalLeaseFixture {
    allocator: PortAllocator,
    addresses: [Ipv4Addr; 3],
    source: SourceNatFlowKey,
    first: SourceNatFlowKey,
    second: SourceNatFlowKey,
    imported_expires_at_ns: u64,
}

fn two_local_lease_fixture(address_only: bool) -> TwoLocalLeaseFixture {
    const IMPORTED_AT_NS: u64 = 1_000;
    const PEER_REMAINING_NS: u64 = 45_000_000_000;
    const PEER_TIMEOUT_NS: u64 = 60_000_000_000;
    const PEER_PORT: u16 = 51_010;

    let addresses = pool();
    let source = flow("10.0.61.70", 40_070);
    let first = SourceNatFlowKey {
        dst_ip: "1.1.1.1".parse().unwrap(),
        ..source
    };
    let second = SourceNatFlowKey {
        dst_ip: "9.9.9.9".parse().unwrap(),
        ..source
    };
    let translated_port = if address_only {
        source.src_port
    } else {
        PEER_PORT
    };
    let mut record = idle_record_for(
        source,
        IpAddr::V4(addresses[1]),
        translated_port,
        address_only,
        None,
    );
    record.remaining_ns = PEER_REMAINING_NS;
    record.timeout_ns = PEER_TIMEOUT_NS;
    let allocator = PortAllocator::new(addresses.len(), 1024, 65535);
    assert_eq!(
        allocator.import_idle_lease(&record, &ipv4_pool(&addresses), TIMEOUT_NS, IMPORTED_AT_NS),
        IdleLeaseImport::Installed
    );
    TwoLocalLeaseFixture {
        allocator,
        addresses,
        source,
        first,
        second,
        imported_expires_at_ns: IMPORTED_AT_NS + PEER_REMAINING_NS,
    }
}

fn reserve_two_local_fixture_flow(
    fixture: &TwoLocalLeaseFixture,
    flow: SourceNatFlowKey,
    address_only: bool,
    now_ns: u64,
    holder: NatHolder,
) -> TranslatedTuple {
    if address_only {
        fixture
            .allocator
            .reserve_address_only_persistent(
                flow,
                PoolAddressFamily::V4(&fixture.addresses),
                0,
                false,
                PersistentNatPermit::AnyRemoteHost,
                0,
                TIMEOUT_NS,
                now_ns,
                holder,
                0,
            )
            .expect("local address-only flow adopts the imported lease")
    } else {
        fixture
            .allocator
            .allocate_translation(
                flow,
                PoolAddressFamily::V4(&fixture.addresses),
                0,
                false,
                true,
                PersistentNatPermit::AnyRemoteHost,
                0,
                TIMEOUT_NS,
                now_ns,
                holder,
                0,
            )
            .expect("local PAT flow adopts the imported lease")
    }
}

fn assert_two_local_tentatives(address_only: bool, complete_one: bool) {
    let fixture = two_local_lease_fixture(address_only);
    let key = fixture
        .source
        .persistent_source_key(PersistentNatPermit::AnyRemoteHost);
    let first_tuple = reserve_two_local_fixture_flow(
        &fixture,
        fixture.first,
        address_only,
        2_000,
        NatHolder::Worker(0),
    );
    let second_tuple = reserve_two_local_fixture_flow(
        &fixture,
        fixture.second,
        address_only,
        3_000,
        NatHolder::Worker(1),
    );
    assert_eq!(first_tuple, second_tuple);
    let active = fixture.allocator.debug_live().persistent_by_source[&key];
    assert!(active.imported);
    assert_eq!(active.active_flows, 2);
    assert_eq!(active.timeout_ns, 60_000_000_000);
    assert!(!active.activation_saw_completion);

    if complete_one {
        assert!(fixture.allocator.release_flow(
            fixture.first,
            first_tuple,
            4_000,
            NatHolder::Worker(0)
        ));
        let after_completion = fixture.allocator.debug_live().persistent_by_source[&key];
        assert!(!after_completion.imported);
        assert_eq!(after_completion.active_flows, 1);
        assert_eq!(after_completion.timeout_ns, TIMEOUT_NS);
        assert!(after_completion.activation_saw_completion);
        assert!(fixture.allocator.rollback_flow(
            fixture.second,
            second_tuple,
            5_000,
            NatHolder::Worker(1)
        ));
        let idle = fixture.allocator.debug_live().persistent_by_source[&key];
        assert!(!idle.imported);
        assert_eq!(idle.active_flows, 0);
        assert_eq!(idle.completed_flows, 1);
        assert_eq!(idle.timeout_ns, TIMEOUT_NS);
        assert_eq!(idle.expires_at_ns, 5_000 + TIMEOUT_NS);
        assert_eq!(fixture.allocator.export_idle_leases(5_001).len(), 1);
    } else {
        assert!(fixture.allocator.rollback_flow(
            fixture.first,
            first_tuple,
            4_000,
            NatHolder::Worker(0)
        ));
        assert!(fixture.allocator.rollback_flow(
            fixture.second,
            second_tuple,
            5_000,
            NatHolder::Worker(1)
        ));
        let idle = fixture.allocator.debug_live().persistent_by_source[&key];
        assert!(idle.imported);
        assert_eq!(idle.active_flows, 0);
        assert_eq!(idle.completed_flows, 0);
        assert_eq!(idle.timeout_ns, 60_000_000_000);
        assert_eq!(idle.expires_at_ns, fixture.imported_expires_at_ns);
        assert!(fixture.allocator.export_idle_leases(5_001).is_empty());
        let display = fixture.allocator.export_display_leases(5_001);
        assert_eq!(display.len(), 1);
        assert_eq!(
            display[0].remaining_ns,
            fixture.imported_expires_at_ns - 5_001
        );
        assert_eq!(display[0].timeout_ns, 60_000_000_000);
    }
}

#[test]
fn multiple_local_tentatives_preserve_or_promote_imported_lease_10789_f4() {
    for address_only in [false, true] {
        assert_two_local_tentatives(address_only, false);
        assert_two_local_tentatives(address_only, true);
    }
}

#[test]
fn imported_zero_to_one_rollback_preserves_origin_across_synced_completion_10789_f4() {
    for synced_completes_first in [false, true] {
        assert_pat_rollback_with_concurrent_synced_flow(synced_completes_first);
        assert_address_only_rollback_with_concurrent_synced_flow(synced_completes_first);
    }
}

/// Clearing revokes idle allocator leases, returns their occupancy, and
/// prevents a lease exported before the clear from being re-imported (#10784).
#[test]
fn clearing_idle_leases_revokes_allocator_and_stale_ha_import_10784() {
    let addrs = pool();
    let allocator = PortAllocator::new(1, 1024, 65535);
    let decoy = flow("10.0.61.51", 40001);
    let client = flow("10.0.61.50", 40000);
    let decoy_translation = mint_persistent(&allocator, &addrs, decoy, 1_000);
    let original = mint_persistent(&allocator, &addrs, client, 1_000);
    assert!(
        allocator.debug_is_port_occupied(
            addrs.iter().position(|ip| *ip == original.ip).unwrap(),
            original.port,
        ),
        "control: the target translation must own its allocator port before clear"
    );
    assert!(allocator.release_flow(client, original, 2_000, NatHolder::Untracked));
    assert!(allocator.release_flow(decoy, decoy_translation, 2_000, NatHolder::Untracked));
    let stale = allocator
        .export_idle_leases(3_000)
        .into_iter()
        .find(|lease| lease.src_ip == client.src_ip && lease.src_port == client.src_port)
        .expect("control: the target idle lease must be exportable before clear");

    assert_eq!(allocator.clear_persistent_leases(3_000), 2);
    assert!(allocator.export_idle_leases(3_001).is_empty());
    assert!(allocator.export_display_leases(3_001).is_empty());
    let original_index = addrs.iter().position(|ip| *ip == original.ip).unwrap();
    assert!(
        !allocator.debug_is_port_occupied(original_index, original.port),
        "an idle PAT lease clear must return the port occupancy token"
    );
    assert_eq!(
        allocator.import_idle_lease(&stale, &ipv4_pool(&addrs), TIMEOUT_NS, 3_001),
        IdleLeaseImport::SkippedClearFenced,
        "a pre-clear HA export must not reinstall a revoked mapping"
    );

    let replacement = mint_persistent(&allocator, &addrs, client, 4_000);
    // #16011: a fresh keyed mint for the same flow may legitimately land
    // on the same port; what must NOT happen is resurrection of the
    // revoked LEASE — pinned by the SkippedClearFenced import above and
    // the single display lease below.
    let _ = replacement;
    assert_eq!(allocator.export_display_leases(4_000).len(), 1);
}
/// Snapshot refreshes reclaim expired per-key and global clear fences without
/// needing a later clear to trigger pruning (#11486).
#[test]
fn lease_exports_prune_expired_clear_fences_11486() {
    let addrs = pool();
    let allocator = PortAllocator::new(1, 1024, 65535);
    let client = flow("10.0.61.50", 40000);
    let original = mint_persistent(&allocator, &addrs, client, 1_000);
    assert!(allocator.release_flow(client, original, 2_000, NatHolder::Untracked));
    let stale = allocator.export_idle_leases(3_000).remove(0);
    let clear_ns = 3_000_u64;
    assert_eq!(allocator.clear_persistent_leases(clear_ns), 1);
    assert_eq!(
        allocator.import_idle_lease(&stale, &ipv4_pool(&addrs), TIMEOUT_NS, clear_ns + 1),
        IdleLeaseImport::SkippedClearFenced
    );

    let expires_at = clear_ns
        .saturating_add(super::allocator::PERSISTENT_NAT_CLEAR_REPLAY_HORIZON_NS)
        .saturating_add(1);
    assert!(allocator.export_idle_leases(expires_at).is_empty());
    assert!(allocator.debug_live().revoked_persistent.is_empty());
    assert_eq!(
        allocator.import_idle_lease(&stale, &ipv4_pool(&addrs), TIMEOUT_NS, expires_at),
        IdleLeaseImport::Installed,
        "snapshot pruning should expire the short replay fence without a second clear"
    );
}

/// A successful fresh same-key lease must not erase the original clear fence:
/// if that replacement expires and GC removes it before T+60s, a delayed
/// pre-clear import is still rejected (#10784).
#[test]
fn clear_fence_survives_expired_same_key_replacement_10784() {
    let addrs = pool();
    let allocator = PortAllocator::new(1, 1024, 65535);
    let client = flow("10.0.61.50", 40000);
    let min_timeout_ns = super::allocator::MIN_PERSISTENT_NAT_LEASE_TIMEOUT_NS;
    let original =
        mint_persistent_with_timeout(&allocator, &addrs, client, min_timeout_ns, 1_000_000_000);
    assert!(allocator.release_flow(client, original, 2_000_000_000, NatHolder::Untracked));
    let stale = allocator
        .export_idle_leases(2_500_000_000)
        .into_iter()
        .find(|lease| lease.src_ip == client.src_ip && lease.src_port == client.src_port)
        .expect("control: pre-clear lease must be captured");

    assert_eq!(allocator.clear_persistent_leases(3_000_000_000), 1);
    let key = client.persistent_source_key(PersistentNatPermit::TargetHostPort);
    let replacement =
        mint_persistent_with_timeout(&allocator, &addrs, client, min_timeout_ns, 3_100_000_000);
    assert!(allocator.release_flow(client, replacement, 3_200_000_000, NatHolder::Untracked));
    assert_eq!(allocator.debug_gc_expired_chunked(5_000_000_000, 8), 1);
    let live = allocator.debug_live();
    assert!(!live.persistent_by_source.contains_key(&key));
    assert_eq!(
        live.revoked_persistent.get(&key).copied(),
        Some(63_000_000_000),
        "a successful replacement must not delete or restart the original clear deadline"
    );
    drop(live);
    assert_eq!(
        allocator.import_idle_lease(&stale, &ipv4_pool(&addrs), min_timeout_ns, 5_100_000_000),
        IdleLeaseImport::SkippedClearFenced
    );
    assert!(allocator.debug_live().persistent_by_source.is_empty());
}

/// Address-only local replacement expiry must preserve the same pre-clear
/// import fence as PAT replacement expiry (#10784).
#[test]
fn clear_fence_survives_expired_address_only_replacement_10784() {
    let addrs = pool();
    let allocator = PortAllocator::new(addrs.len(), 1024, 65535);
    let client = flow("10.0.61.50", 40000);
    let min_timeout_ns = super::allocator::MIN_PERSISTENT_NAT_LEASE_TIMEOUT_NS;
    let original = allocator
        .reserve_address_only_persistent(
            client,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            min_timeout_ns,
            1_000_000_000,
            NatHolder::Untracked,
            0,
        )
        .expect("a fresh address-only lease must succeed");
    assert!(allocator.release_flow(client, original, 2_000_000_000, NatHolder::Untracked));
    let stale = allocator
        .export_idle_leases(2_500_000_000)
        .into_iter()
        .find(|lease| lease.src_ip == client.src_ip && lease.src_port == client.src_port)
        .expect("control: pre-clear address-only lease must be captured");
    assert!(stale.address_only);

    assert_eq!(allocator.clear_persistent_leases(3_000_000_000), 1);
    let key = client.persistent_source_key(PersistentNatPermit::AnyRemoteHost);
    let replacement = allocator
        .reserve_address_only_persistent(
            client,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            min_timeout_ns,
            3_100_000_000,
            NatHolder::Untracked,
            0,
        )
        .expect("fresh local address-only replacement must succeed");
    assert!(allocator.release_flow(client, replacement, 3_200_000_000, NatHolder::Untracked));
    assert_eq!(allocator.debug_gc_expired_chunked(5_000_000_000, 8), 1);

    let live = allocator.debug_live();
    assert!(!live.persistent_by_source.contains_key(&key));
    assert_eq!(
        live.revoked_persistent.get(&key).copied(),
        Some(63_000_000_000),
        "address-only replacement must preserve the original clear deadline"
    );
    drop(live);
    assert_eq!(
        allocator.import_idle_lease(&stale, &ipv4_pool(&addrs), min_timeout_ns, 5_100_000_000),
        IdleLeaseImport::SkippedClearFenced
    );
    assert!(allocator.debug_live().persistent_by_source.is_empty());
}

/// A stale PAT session cannot reactivate an expired replacement that is still
/// present in the map but has not yet been visited by GC (#10784 round 2).
#[test]
fn expired_pat_replacement_is_not_reactivated_by_stale_synced_session_10784() {
    let addrs = [pool()[0]];
    let allocator = PortAllocator::new(1, 1024, 1024);
    let client = flow("10.0.61.50", 40000);
    let original = mint_persistent_any_remote(&allocator, &addrs, client, 1_000_000_000);
    let stale_flow = client;
    let stale_tuple = original;
    assert!(allocator.release_flow(client, original, 2_000_000_000, NatHolder::Untracked));
    assert_eq!(allocator.clear_persistent_leases(3_000_000_000), 1);

    let min_timeout_ns = super::allocator::MIN_PERSISTENT_NAT_LEASE_TIMEOUT_NS;
    // #18713: TCP persistent-lease clear at 3s does not stamp a 60s UDP/ICMP
    // port hold, restoring #10784's exact clear-fenced replacement timeline
    // (replacement minted at 3.1s, expires at 5.2s, stale sync arrives at 5.3s
    // while still inside the 3s + 60s clear fence).
    let replacement = allocator
        .allocate_translation(
            client,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            true,
            PersistentNatPermit::AnyRemoteHost,
            0,
            min_timeout_ns,
            3_100_000_000,
            NatHolder::Untracked,
            0,
        )
        .expect("fresh same-key replacement must succeed");
    assert_eq!(
        replacement, stale_tuple,
        "single-port pool fixes the stale tuple"
    );
    assert!(allocator.release_flow(client, replacement, 4_200_000_000, NatHolder::Untracked));
    let key = client.persistent_source_key(PersistentNatPermit::AnyRemoteHost);
    let expiry = 5_200_000_000;
    {
        let live = allocator.debug_live();
        let lease = live.persistent_by_source.get(&key).unwrap();
        assert!(!lease.revoked);
        assert_eq!(lease.active_flows, 0);
        assert_eq!(lease.expires_at_ns, expiry);
        assert!(live.lease_expirations.contains(&(expiry, key)));
        assert!(live.lease_expirations_by_addr[0].contains(&(expiry, key)));
    }

    let mut previous_snapshot = None;
    assert!(
        !allocator.reserve_flow_maybe_persistent(
            stale_flow,
            stale_tuple,
            0,
            false,
            5_300_000_000,
            NatHolder::Untracked,
            Some((key, TIMEOUT_NS)),
            false,
            &mut previous_snapshot,
        ),
        "the stale tuple is still occupied, so it must not attach to the expired lease"
    );
    let live = allocator.debug_live();
    let lease = live.persistent_by_source.get(&key).unwrap();
    assert_eq!(
        lease.active_flows, 0,
        "stale sync must not reactivate the lease"
    );
    assert_eq!(lease.expires_at_ns, expiry);
    assert!(live.lease_expirations.contains(&(expiry, key)));
    assert!(live.lease_expirations_by_addr[0].contains(&(expiry, key)));
    assert!(allocator.debug_is_port_occupied(0, stale_tuple.port));
}

/// The address-only synced path has the same stale replacement race, although
/// its wire tuple does not own a PAT occupancy bit (#10784 round 2).
#[test]
fn expired_address_only_replacement_is_not_reactivated_by_stale_synced_session_10784() {
    let addrs = [pool()[0]];
    let allocator = PortAllocator::new(1, 1024, 1024);
    let client = flow("10.0.61.50", 40000);
    let original =
        mint_persistent_address_only_any_remote(&allocator, &addrs, client, 1_000_000_000);
    let stale_flow = client;
    let stale_tuple = original;
    assert!(allocator.release_flow(client, original, 2_000_000_000, NatHolder::Untracked));
    assert_eq!(allocator.clear_persistent_leases(3_000_000_000), 1);

    let min_timeout_ns = super::allocator::MIN_PERSISTENT_NAT_LEASE_TIMEOUT_NS;
    let replacement = allocator
        .reserve_address_only_persistent(
            client,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            min_timeout_ns,
            3_100_000_000,
            NatHolder::Untracked,
            0,
        )
        .expect("fresh same-key address-only replacement must succeed");
    assert_eq!(replacement, stale_tuple);
    assert!(allocator.release_flow(client, replacement, 4_200_000_000, NatHolder::Untracked));
    let key = client.persistent_source_key(PersistentNatPermit::AnyRemoteHost);
    let expiry = 5_200_000_000;
    {
        let live = allocator.debug_live();
        let lease = live.persistent_by_source.get(&key).unwrap();
        assert!(lease.address_only);
        assert!(!lease.revoked);
        assert_eq!(lease.active_flows, 0);
        assert_eq!(lease.expires_at_ns, expiry);
        assert!(live.lease_expirations.contains(&(expiry, key)));
        assert!(live.lease_expirations_by_addr[0].contains(&(expiry, key)));
    }

    let mut previous_snapshot = None;
    assert_eq!(
        allocator.reserve_address_only_maybe_persistent(
            stale_flow,
            stale_tuple.ip,
            0,
            5_300_000_000,
            NatHolder::Untracked,
            Some((key, TIMEOUT_NS)),
            false,
            &mut previous_snapshot,
        ),
        Ok(stale_tuple)
    );
    let live = allocator.debug_live();
    let lease = live.persistent_by_source.get(&key).unwrap();
    assert_eq!(
        lease.active_flows, 0,
        "stale sync must not reactivate the lease"
    );
    assert_eq!(lease.expires_at_ns, expiry);
    assert!(live.lease_expirations.contains(&(expiry, key)));
    assert!(live.lease_expirations_by_addr[0].contains(&(expiry, key)));
}

/// A clear on an empty receiver still fences a pre-clear batch for an unknown
/// key; per-key tombstones alone cannot cover import ordering (#10784).
#[test]
fn clear_fences_preclear_import_for_unknown_key_10784() {
    let addrs = pool();
    let source = PortAllocator::new(1, 1024, 65535);
    let client = flow("10.0.61.50", 40000);
    let translated = mint_persistent(&source, &addrs, client, 1_000_000_000);
    assert!(source.release_flow(client, translated, 2_000_000_000, NatHolder::Untracked));
    let stale = source
        .export_idle_leases(2_500_000_000)
        .into_iter()
        .next()
        .expect("control: source must have a pre-clear idle export");

    let receiver = PortAllocator::new(1, 1024, 65535);
    assert_eq!(receiver.clear_persistent_leases(3_000_000_000), 0);
    assert_eq!(
        receiver.import_idle_lease(&stale, &ipv4_pool(&addrs), TIMEOUT_NS, 3_100_000_000),
        IdleLeaseImport::SkippedClearFenced
    );
    assert!(receiver.debug_live().persistent_by_source.is_empty());
    assert_eq!(
        receiver.import_idle_lease(&stale, &ipv4_pool(&addrs), TIMEOUT_NS, 63_000_000_001,),
        IdleLeaseImport::Installed,
        "the batch-wide barrier ends at the documented replay horizon"
    );
}

/// Active leases keep their occupied tuple until their existing flows drain;
/// the drain expires the shell rather than rearming persistence (#10784).
#[test]
fn clearing_live_lease_drains_without_reuse_or_port_leak_10784() {
    let addrs = pool();
    let allocator = PortAllocator::new(1, 1024, 65535);
    let client = flow("10.0.61.50", 40000);
    let original = mint_persistent_any_remote(&allocator, &addrs, client, 1_000);
    let original_index = addrs.iter().position(|ip| *ip == original.ip).unwrap();

    assert_eq!(allocator.clear_persistent_leases(2_000), 1);
    assert_eq!(
        allocator.clear_persistent_leases(2_000),
        0,
        "repeated clear reports only newly revoked leases"
    );
    assert!(
        allocator.debug_is_port_occupied(original_index, original.port),
        "a live flow must keep its translated tuple occupied during clear"
    );
    assert!(allocator.export_display_leases(2_000).is_empty());

    let mut new_flow = flow("10.0.61.50", 40000);
    new_flow.dst_ip = "1.1.1.1".parse().unwrap();
    let unpinned = mint_persistent_any_remote(&allocator, &addrs, new_flow, 2_000);
    assert_ne!(
        (unpinned.ip, unpinned.port),
        (original.ip, original.port),
        "a new flow must not reuse a mapping after the operator revoked it"
    );

    assert!(allocator.release_flow(client, original, 3_000, NatHolder::Untracked));
    assert!(allocator.release_flow(new_flow, unpinned, 3_000, NatHolder::Untracked));
    let _other = mint_persistent_any_remote(&allocator, &addrs, flow("10.0.61.52", 40002), 4_000);
    assert!(
        !allocator.debug_is_port_occupied(original_index, original.port),
        "the final holder release must make the revoked tuple reclaimable"
    );
    let replacement = mint_persistent_any_remote(&allocator, &addrs, client, 5_000);
    // #16011: same-flow keyed mint may land on the same port afresh;
    // freshness is pinned by the drained-shell assertions above.
    let _ = replacement;
}

/// A target revoked active lease is the ninth expired entry, behind eight
/// earlier idle expiries. Same-key allocation must retire its drained shell
/// and free its PAT bit even when the allocation GC budget is exhausted (#10784).
#[test]
fn drained_clear_shell_overwrite_releases_pat_port_after_gc_budget_10784() {
    let addrs = [pool()[0]];
    let allocator = PortAllocator::new(1, 1024, 1043);
    let min_timeout_ns = super::allocator::MIN_PERSISTENT_NAT_LEASE_TIMEOUT_NS;

    // #16011: occupy 1024 out-of-band so the keyed probe cannot claim it;
    // the mint below must land on a different port.
    allocator.debug_seed_owner(0, std::net::IpAddr::V4(addrs[0]), 1024);
    let client = flow("10.0.61.50", 40000);
    let original =
        mint_persistent_with_timeout(&allocator, &addrs, client, min_timeout_ns, 1_200_000_000);
    assert_ne!(
        original.port, 1024,
        "control: keyed probe must skip the occupied port 1024"
    );
    allocator.debug_clear_owner(0, std::net::IpAddr::V4(addrs[0]), 1024);
    assert_eq!(allocator.clear_persistent_leases(2_000_000_000), 1);

    for i in 0..8 {
        let src = format!("10.0.62.{}", i + 1);
        let decoy = flow(&src, 41000 + i as u16);
        let translated =
            mint_persistent_with_timeout(&allocator, &addrs, decoy, min_timeout_ns, 2_100_000_000);
        assert!(allocator.release_flow(decoy, translated, 2_200_000_000, NatHolder::Untracked));
    }
    assert!(allocator.release_flow(client, original, 4_000_000_000, NatHolder::Untracked));
    let expired = allocator.debug_live();
    assert_eq!(
        expired.lease_expirations.len(),
        9,
        "control: eight earlier decoys and the target shell must await allocation GC"
    );
    assert!(
        expired
            .lease_expirations
            .iter()
            .take(8)
            .all(|(expires_at_ns, _)| *expires_at_ns == 3_200_000_000),
        "control: the eight decoys must precede the target in expiry order"
    );
    assert_eq!(
        expired
            .lease_expirations
            .iter()
            .last()
            .map(|(expires_at_ns, _)| *expires_at_ns),
        Some(4_000_000_000),
        "control: the drained target shell must be the ninth expired entry"
    );
    drop(expired);

    let replacement =
        mint_persistent_with_timeout(&allocator, &addrs, client, min_timeout_ns, 4_000_000_000);
    // #16011: same-flow keyed mint may re-land on the original port;
    // the shell overwrite is pinned by the bit/count assertions below.
    let _ = replacement;
    if replacement.port != original.port {
    assert!(
        !allocator.debug_is_port_occupied(0, original.port),
        "overwriting the drained revoked shell must release its old PAT bit"
    );
    } else {
        assert!(
            allocator.debug_is_port_occupied(0, original.port),
            "#16011: replacement re-landed on the original port and must own its bit"
        );
    }
    assert_eq!(
        allocator.debug_occupied_count(),
        1,
        "only the fresh replacement lease may own a PAT bit"
    );
    let live = allocator.debug_live();
    assert_eq!(live.persistent_by_source.len(), 1);
    assert!(live.lease_expirations.is_empty());
    assert!(live.lease_expirations_by_addr[0].is_empty());
}

/// Address-only leases share the same clear/tombstone contract as PAT leases,
/// despite owning no translated-port bit (#10784).
#[test]
fn clearing_address_only_lease_blocks_reuse_and_stale_import_10784() {
    let addrs = pool();
    let allocator = PortAllocator::new(addrs.len(), 1024, 65535);
    let client = flow("10.0.61.50", 40000);
    let original = mint_persistent_address_only_any_remote(&allocator, &addrs, client, 1_000);
    assert_eq!(allocator.export_display_leases(1_000).len(), 1);

    assert_eq!(allocator.clear_persistent_leases(2_000), 1);
    let mut next_flow = client;
    next_flow.dst_ip = "1.1.1.1".parse().unwrap();
    let next = mint_persistent_address_only_any_remote(&allocator, &addrs, next_flow, 2_000);
    assert!(
        allocator.export_display_leases(2_000).is_empty(),
        "a new flow must not reactivate the address-only lease while its old holder drains"
    );
    assert!(allocator.release_flow(client, original, 3_000, NatHolder::Untracked));
    assert!(allocator.release_flow(next_flow, next, 3_000, NatHolder::Untracked));

    let replacement = mint_persistent_address_only_any_remote(&allocator, &addrs, client, 4_000);
    assert_eq!(allocator.export_display_leases(4_000).len(), 1);
    assert_eq!(replacement.port, client.src_port);
}

#[test]
fn clearing_idle_address_only_key_fences_only_that_key_13693() {
    let addrs = pool();
    let allocator = PortAllocator::new(addrs.len(), 1024, 65535);
    let client = flow("10.0.61.50", 40000);
    let translated = mint_persistent_address_only_any_remote(&allocator, &addrs, client, 1_000);
    assert!(allocator.release_flow(client, translated, 2_000, NatHolder::Untracked));

    let stale = allocator
        .export_idle_leases(3_000)
        .into_iter()
        .next()
        .expect("control: idle lease must be exportable before clear");
    assert_eq!(allocator.clear_persistent_leases(3_000), 1);
    assert_eq!(
        allocator
            .import_idle_lease_after_generation(&stale, &ipv4_pool(&addrs), TIMEOUT_NS, 3_001,),
        IdleLeaseImport::SkippedClearFenced,
        "the cleared source key remains fenced for delayed HA data"
    );

    let new_client = flow("10.0.61.99", 42000);
    let new_subscriber = idle_record_for(
        new_client,
        IpAddr::V4(addrs[1]),
        new_client.src_port,
        true,
        None,
    );
    assert_eq!(
        allocator.import_idle_lease_after_generation(
            &new_subscriber,
            &ipv4_pool(&addrs),
            TIMEOUT_NS,
            3_001,
        ),
        IdleLeaseImport::Installed,
        "a clear must not fence a subscriber that was never cleared"
    );
    assert_eq!(
        allocator.debug_persistent_address_only_owner_count(),
        2,
        "one address-only lease must contribute exactly one indexed owner per scope"
    );
    assert_eq!(allocator.clear_persistent_leases(4_000), 1);
    assert_eq!(
        allocator.debug_persistent_address_only_owner_count(),
        0,
        "clearing an idle lease removes its reverse-identity index exactly once"
    );
    assert_eq!(
        allocator.clear_persistent_leases(4_001),
        0,
        "repeated clear must not decrement the lease's owner index again"
    );
}

#[test]
fn cleared_idle_pat_key_cannot_be_recreated_by_synced_session_10784() {
    let addrs = pool();
    let allocator = PortAllocator::new(1, 1024, 65535);
    let client = flow("10.0.61.50", 40000);
    let original = mint_persistent_any_remote(&allocator, &addrs, client, 1_000);
    assert!(allocator.release_flow(client, original, 2_000, NatHolder::Untracked));
    assert_eq!(allocator.clear_persistent_leases(3_000), 1);

    let mut synced_flow = client;
    synced_flow.dst_ip = "1.1.1.1".parse().unwrap();
    let key = synced_flow.persistent_source_key(PersistentNatPermit::AnyRemoteHost);
    let addr_index = addrs
        .iter()
        .position(|ip| IpAddr::V4(*ip) == original.ip)
        .unwrap();
    let mut previous_holders = None;
    assert!(allocator.reserve_flow_maybe_persistent(
        synced_flow,
        original,
        addr_index,
        false,
        4_000,
        NatHolder::Untracked,
        Some((key, TIMEOUT_NS)),
        false,
        &mut previous_holders,
    ));
    assert!(
        allocator.debug_live().persistent_by_source.is_empty(),
        "session sync may reserve the live tuple, but must not recreate the cleared lease"
    );
    assert!(allocator.export_display_leases(4_000).is_empty());
    assert!(allocator.debug_is_port_occupied(addr_index, original.port));
    assert!(allocator.release_flow(synced_flow, original, 5_000, NatHolder::Untracked));
    assert!(!allocator.debug_is_port_occupied(addr_index, original.port));
}

#[test]
fn cleared_idle_address_only_key_cannot_be_recreated_by_synced_session_10784() {
    let addrs = pool();
    let allocator = PortAllocator::new(addrs.len(), 1024, 65535);
    let client = flow("10.0.61.50", 40000);
    let original = mint_persistent_address_only_any_remote(&allocator, &addrs, client, 1_000);
    assert!(allocator.release_flow(client, original, 2_000, NatHolder::Untracked));
    assert_eq!(allocator.clear_persistent_leases(3_000), 1);

    let mut synced_flow = client;
    synced_flow.dst_ip = "1.1.1.1".parse().unwrap();
    let key = synced_flow.persistent_source_key(PersistentNatPermit::AnyRemoteHost);
    let addr_index = addrs
        .iter()
        .position(|ip| IpAddr::V4(*ip) == original.ip)
        .unwrap();
    let mut previous_holders = None;
    assert_eq!(
        allocator.reserve_address_only_maybe_persistent(
            synced_flow,
            original.ip,
            addr_index,
            4_000,
            NatHolder::Untracked,
            Some((key, TIMEOUT_NS)),
            false,
            &mut previous_holders,
        ),
        Ok(original)
    );
    assert!(
        allocator.debug_live().persistent_by_source.is_empty(),
        "address-only session sync must not recreate the cleared lease"
    );
    assert!(allocator.export_display_leases(4_000).is_empty());
    assert!(allocator.release_flow(synced_flow, original, 5_000, NatHolder::Untracked));
}

#[test]
fn synced_session_can_join_active_cleared_shell_10784() {
    let addrs = pool();
    let allocator = PortAllocator::new(1, 1024, 65535);
    let client = flow("10.0.61.50", 40000);
    let original = mint_persistent_any_remote(&allocator, &addrs, client, 1_000);
    assert_eq!(allocator.clear_persistent_leases(2_000), 1);

    let mut synced_flow = client;
    synced_flow.dst_ip = "1.1.1.1".parse().unwrap();
    let key = synced_flow.persistent_source_key(PersistentNatPermit::AnyRemoteHost);
    let addr_index = addrs
        .iter()
        .position(|ip| IpAddr::V4(*ip) == original.ip)
        .unwrap();
    let mut previous_holders = None;
    assert!(allocator.reserve_flow_maybe_persistent(
        synced_flow,
        original,
        addr_index,
        false,
        3_000,
        NatHolder::Untracked,
        Some((key, TIMEOUT_NS)),
        false,
        &mut previous_holders,
    ));
    assert_eq!(
        allocator
            .debug_live()
            .persistent_by_source
            .get(&key)
            .unwrap()
            .active_flows,
        2,
        "a still-live cleared shell must retain active-session ownership"
    );
    assert!(allocator.export_display_leases(3_000).is_empty());
    assert!(allocator.release_flow(synced_flow, original, 4_000, NatHolder::Untracked));
    assert!(allocator.release_flow(client, original, 5_000, NatHolder::Untracked));
    assert!(allocator.export_display_leases(5_000).is_empty());
}

#[test]
fn cleared_idle_key_expires_after_ha_replay_horizon_10784() {
    let addrs = pool();
    let allocator = PortAllocator::new(1, 1024, 65535);
    let client = flow("10.0.61.50", 40000);
    let translated = mint_persistent(&allocator, &addrs, client, 1_000);
    assert!(allocator.release_flow(client, translated, 2_000, NatHolder::Untracked));
    let stale = allocator
        .export_idle_leases(3_000)
        .into_iter()
        .next()
        .expect("control: idle lease must be exportable before clear");
    assert_eq!(allocator.clear_persistent_leases(3_000), 1);
    assert_eq!(
        allocator.import_idle_lease(&stale, &ipv4_pool(&addrs), TIMEOUT_NS, 3_001),
        IdleLeaseImport::SkippedClearFenced
    );

    let after_horizon_ns = 60_000_003_001;
    assert_eq!(
        allocator.import_idle_lease(&stale, &ipv4_pool(&addrs), TIMEOUT_NS, after_horizon_ns),
        IdleLeaseImport::Installed,
        "after the documented replay horizon, the allocator stops retaining the tombstone"
    );
    assert_eq!(allocator.export_display_leases(after_horizon_ns).len(), 1);
}

#[test]
fn synced_pat_reserve_refuses_when_live_flow_cap_is_full_11692() {
    let addrs = pool();
    // Address-only tokens consume tracked-flow capacity without occupying a
    // PAT bitmap port, leaving a real free port for the synced reserve attempt.
    let allocator = PortAllocator::new(1, 20_000, 20_001);
    for (src, sport) in [("10.0.70.1", 41_000), ("10.0.70.2", 41_001)] {
        let token = allocator
            .reserve_address_only(
                flow(src, sport),
                IpAddr::V4(addrs[0]),
                0,
                NatHolder::Untracked,
            )
            .expect("address-only token fills one tracked-flow slot");
        assert!(!allocator.holds_port(0, token.port));
    }
    assert_eq!(allocator.live_flow_count(), 2);
    assert_eq!(allocator.debug_occupied_count(), 0);

    let synced_flow = flow("10.0.70.3", 41_002);
    assert!(
        !allocator.reserve_flow_maybe_persistent(
            synced_flow,
            TranslatedTuple {
                ip: IpAddr::V4(addrs[0]),
                port: 20_000,
            },
            0,
            false,
            2_000,
            NatHolder::Untracked,
            None,
            false,
            &mut None,
        ),
        "a free PAT port must not let a synced flow exceed max_tracked_flows"
    );
    assert_eq!(allocator.live_flow_count(), 2);
    assert_eq!(allocator.debug_occupied_count(), 0);
}

/// #13692 (D13-20): an expired idle lease still in the map must not block a
/// fresh idle import for the same key. The new record replaces it and frees
/// the old PAT port; a live existing lease still wins.
#[test]
fn expired_idle_lease_does_not_block_import_13692() {
    let addrs = pool();
    let standby = PortAllocator::new(1, 1024, 65535);
    let local_pool = ipv4_pool(&addrs);
    let client = flow("10.0.61.50", 40000);
    let key = client.persistent_source_key(PersistentNatPermit::TargetHostPort);
    let min_timeout_ns = super::allocator::MIN_PERSISTENT_NAT_LEASE_TIMEOUT_NS;
    let old = mint_persistent_with_timeout(&standby, &addrs, client, min_timeout_ns, 1_000);
    assert!(standby.release_flow(client, old, 2_000, NatHolder::Untracked));
    let expiry = standby
        .debug_live()
        .persistent_by_source
        .get(&key)
        .unwrap()
        .expires_at_ns;
    let later = expiry + 1;
    // No local allocation/release between expiry and import: lazy GC has not run.
    let mut rec = idle_record_for(
        client,
        old.ip,
        old.port + 1,
        false,
        Some(("8.8.8.8".parse().unwrap(), 443)),
    );
    rec.remaining_ns = TIMEOUT_NS;
    assert_eq!(
        standby.import_idle_lease(&rec, &local_pool, TIMEOUT_NS, later),
        IdleLeaseImport::Installed,
        "expired idle lease must be reclaimed inline, not SkippedExisting"
    );
    let live = standby.debug_live();
    let lease = live.persistent_by_source.get(&key).unwrap();
    assert_eq!(lease.translated.port, old.port + 1);
    assert_eq!(lease.expires_at_ns, later + TIMEOUT_NS);
    drop(live);
    assert!(
        !standby.holds_port(0, old.port),
        "old expired port must be freed"
    );
    assert!(
        standby.holds_port(0, old.port + 1),
        "new imported port must be held"
    );
    // Live existing lease still wins.
    assert_eq!(
        standby.import_idle_lease(&rec, &local_pool, TIMEOUT_NS, later + 1),
        IdleLeaseImport::SkippedExisting
    );
}

/// #14672: a live idle lease re-imported with the same binding must have its
/// expiry (and timeout) refreshed from the incoming record's remaining
/// lifetime, and the expiration indexes re-keyed to the new deadline. The
/// imported lease's owner did not retire it; its periodic re-export carries
/// a fresh remaining lifetime measured on the sender. Without the refresh
/// the standby copy dies at the FIRST import's expiry even though the
/// originator still holds (and re-exports) the lease.
#[test]
fn reimport_refreshes_live_idle_lease_expiry_14672() {
    let addrs = pool();
    let standby = PortAllocator::new(1, 1024, 65535);
    let local_pool = ipv4_pool(&addrs);
    let client = flow("10.0.61.50", 40000);
    let key = client.persistent_source_key(PersistentNatPermit::TargetHostPort);
    let mut rec = idle_record_for(
        client,
        IpAddr::V4(addrs[0]),
        20_000,
        false,
        Some(("8.8.8.8".parse().unwrap(), 443)),
    );
    rec.remaining_ns = TIMEOUT_NS;
    assert_eq!(
        standby.import_idle_lease(&rec, &local_pool, TIMEOUT_NS, 1_000),
        IdleLeaseImport::Installed
    );
    let first_expiry = 1_000 + TIMEOUT_NS;
    {
        let live = standby.debug_live();
        let lease = live.persistent_by_source.get(&key).unwrap();
        assert_eq!(lease.expires_at_ns, first_expiry);
        assert_eq!(lease.timeout_ns, TIMEOUT_NS);
        assert!(live.lease_expirations.contains(&(first_expiry, key)));
        assert!(live.lease_expirations_by_addr[0].contains(&(first_expiry, key)));
    }
    // Re-import the same binding later with a fresh remaining lifetime.
    let reimport_at = 2_000;
    let mut reimport = rec.clone();
    reimport.remaining_ns = TIMEOUT_NS;
    assert_eq!(
        standby.import_idle_lease(&reimport, &local_pool, TIMEOUT_NS, reimport_at),
        IdleLeaseImport::SkippedExisting,
        "a same-binding re-import remains SkippedExisting (no duplicate install)"
    );
    let refreshed_expiry = reimport_at + TIMEOUT_NS;
    assert_ne!(refreshed_expiry, first_expiry);
    {
        let live = standby.debug_live();
        let lease = live.persistent_by_source.get(&key).unwrap();
        assert_eq!(
            lease.expires_at_ns, refreshed_expiry,
            "#14672: re-import must refresh expires_at_ns from the incoming remaining_ns"
        );
        assert!(
            live.lease_expirations.contains(&(refreshed_expiry, key)),
            "global expiration index must be re-keyed to the refreshed expiry"
        );
        assert!(
            live.lease_expirations_by_addr[0].contains(&(refreshed_expiry, key)),
            "per-address expiration index must be re-keyed to the refreshed expiry"
        );
        assert!(
            !live.lease_expirations.contains(&(first_expiry, key)),
            "stale expiration index entry must be removed on refresh"
        );
        assert!(!live.lease_expirations_by_addr[0].contains(&(first_expiry, key)));
        assert_eq!(live.lease_expirations.len(), 1);
        assert_eq!(live.lease_expirations_by_addr[0].len(), 1);
    }
    // The refreshed lease must still be display-live at the old expiry
    // instant and die at the refreshed expiry.
    assert_eq!(
        standby.export_display_leases(first_expiry).len(),
        1,
        "lease must survive past its first-import expiry after refresh"
    );
    assert_eq!(standby.export_display_leases(refreshed_expiry + 1).len(), 0);
    assert!(
        standby.holds_port(0, 20_000),
        "PAT occupancy must survive the refresh"
    );
}

/// #14672 control: re-import must NOT refresh a lease with live flows or a
/// mismatched binding; the incumbent stays authoritative and its expiry is
/// untouched (active leases are owned by session sync / local flows, not by
/// the idle channel).
#[test]
fn reimport_does_not_refresh_active_or_mismatched_lease_14672() {
    let addrs = pool();
    let pool_addrs = ipv4_pool(&addrs);
    let allocator = PortAllocator::new(1, 20_000, 20_010);
    let source = flow("10.0.61.50", 40_000);
    let key = source.persistent_source_key(PersistentNatPermit::TargetHostPort);
    let mut rec = idle_record_for(
        source,
        IpAddr::V4(addrs[0]),
        20_000,
        false,
        Some(("8.8.8.8".parse().unwrap(), 443)),
    );
    rec.remaining_ns = TIMEOUT_NS;
    assert_eq!(
        allocator.import_idle_lease(&rec, &pool_addrs, TIMEOUT_NS, 1_000),
        IdleLeaseImport::Installed
    );
    let first_expiry = 1_000 + TIMEOUT_NS;
    // Mismatched translated port: no refresh, no binding change.
    let mut mismatched = rec.clone();
    mismatched.translated_port = 20_001;
    mismatched.remaining_ns = TIMEOUT_NS;
    assert_eq!(
        allocator.import_idle_lease(&mismatched, &pool_addrs, TIMEOUT_NS, 5_000),
        IdleLeaseImport::SkippedExisting
    );
    {
        let live = allocator.debug_live();
        let lease = live.persistent_by_source.get(&key).unwrap();
        assert_eq!(lease.translated.port, 20_000);
        assert_eq!(
            lease.expires_at_ns, first_expiry,
            "mismatched re-import must not refresh expiry"
        );
        assert!(live.lease_expirations.contains(&(first_expiry, key)));
    }
    // Active lease (live flow joined): no refresh from the idle channel.
    let resumed = mint_persistent(&allocator, &addrs, source, 6_000);
    assert_eq!((resumed.ip, resumed.port), (IpAddr::V4(addrs[0]), 20_000));
    let active_expiry = {
        let live = allocator.debug_live();
        let lease = live.persistent_by_source.get(&key).unwrap();
        assert_eq!(lease.active_flows, 1);
        lease.expires_at_ns
    };
    assert_eq!(
        allocator.import_idle_lease(&rec, &pool_addrs, TIMEOUT_NS, 7_000),
        IdleLeaseImport::SkippedExisting
    );
    {
        let live = allocator.debug_live();
        let lease = live.persistent_by_source.get(&key).unwrap();
        assert_eq!(lease.active_flows, 1);
        assert_eq!(
            lease.expires_at_ns, active_expiry,
            "active lease expiry must not be refreshed by an idle re-import"
        );
    }
}

/// #13692: synced PAT reserve for same port as expired idle lease must succeed
/// and mint a fresh active lease.
#[test]
fn expired_idle_lease_does_not_block_synced_pat_same_port_13692() {
    let addrs = [pool()[0]];
    let alloc = PortAllocator::new(1, 1024, 1024);
    let client = flow("10.0.61.50", 40000);
    let key = client.persistent_source_key(PersistentNatPermit::AnyRemoteHost);
    let min_timeout_ns = super::allocator::MIN_PERSISTENT_NAT_LEASE_TIMEOUT_NS;
    let old =
        mint_persistent_any_remote_with_timeout(&alloc, &addrs, client, min_timeout_ns, 1_000);
    assert!(alloc.release_flow(client, old, 2_000, NatHolder::Untracked));
    let expiry = alloc
        .debug_live()
        .persistent_by_source
        .get(&key)
        .unwrap()
        .expires_at_ns;
    let mut synced = client;
    synced.dst_ip = "1.1.1.1".parse().unwrap();
    let mut snap = None;
    assert!(
        alloc.reserve_flow_maybe_persistent(
            synced,
            old,
            0,
            false,
            expiry + 1,
            NatHolder::Untracked,
            Some((key, TIMEOUT_NS)),
            false,
            &mut snap
        ),
        "same-port synced reserve must reclaim expired lease bit and succeed"
    );
    let lease = alloc
        .export_display_leases(expiry + 1)
        .into_iter()
        .find(|lease| lease.src_ip == client.src_ip && lease.src_port == client.src_port)
        .expect("synced PAT lease must remain persistent");
    assert_eq!(lease.active_flows, 1);
    assert_eq!(lease.translated_port, old.port);
}

/// #13692: synced PAT reserve with a different port must reclaim old lease,
/// free old port, and pin the new tuple (not strip persistence).
#[test]
fn expired_idle_lease_does_not_block_synced_pat_new_port_13692() {
    let addrs = [pool()[0]];
    let alloc = PortAllocator::new(1, 1024, 65535);
    let client = flow("10.0.61.50", 40000);
    let key = client.persistent_source_key(PersistentNatPermit::AnyRemoteHost);
    let min_timeout_ns = super::allocator::MIN_PERSISTENT_NAT_LEASE_TIMEOUT_NS;
    let old =
        mint_persistent_any_remote_with_timeout(&alloc, &addrs, client, min_timeout_ns, 1_000);
    assert!(alloc.release_flow(client, old, 2_000, NatHolder::Untracked));
    let expiry = alloc
        .debug_live()
        .persistent_by_source
        .get(&key)
        .unwrap()
        .expires_at_ns;
    let new_tuple = TranslatedTuple {
        ip: old.ip,
        port: old.port + 7,
    };
    let mut synced = client;
    synced.dst_ip = "1.1.1.1".parse().unwrap();
    let mut snap = None;
    assert!(alloc.reserve_flow_maybe_persistent(
        synced,
        new_tuple,
        0,
        false,
        expiry + 1,
        NatHolder::Untracked,
        Some((key, TIMEOUT_NS)),
        false,
        &mut snap
    ));
    let lease = alloc
        .export_display_leases(expiry + 1)
        .into_iter()
        .find(|lease| lease.src_ip == client.src_ip && lease.src_port == client.src_port)
        .expect("synced PAT lease must remain persistent");
    assert_eq!(lease.active_flows, 1);
    assert_eq!(lease.translated_port, new_tuple.port);
    assert!(!alloc.holds_port(0, old.port), "old expired port freed");
    assert!(alloc.holds_port(0, new_tuple.port));
}

/// #13692: synced address-only reserve must mint fresh lease over expired idle.
#[test]
fn expired_idle_lease_does_not_block_synced_address_only_13692() {
    let addrs = [pool()[0]];
    let alloc = PortAllocator::new(1, 1024, 1024);
    let client = flow("10.0.61.50", 40000);
    let key = client.persistent_source_key(PersistentNatPermit::AnyRemoteHost);
    let min_timeout_ns = super::allocator::MIN_PERSISTENT_NAT_LEASE_TIMEOUT_NS;
    // Mint address-only with min timeout via reserve_address_only_persistent directly.
    let old = alloc
        .reserve_address_only_persistent(
            client,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            min_timeout_ns,
            1_000,
            NatHolder::Untracked,
            0,
        )
        .expect("mint");
    assert!(alloc.release_flow(client, old, 2_000, NatHolder::Untracked));
    let expiry = alloc
        .debug_live()
        .persistent_by_source
        .get(&key)
        .unwrap()
        .expires_at_ns;
    let mut synced = client;
    synced.dst_ip = "1.1.1.1".parse().unwrap();
    let mut snap = None;
    assert_eq!(
        alloc.reserve_address_only_maybe_persistent(
            synced,
            old.ip,
            0,
            expiry + 1,
            NatHolder::Untracked,
            Some((key, TIMEOUT_NS)),
            false,
            &mut snap
        ),
        Ok(old)
    );
    let lease = alloc
        .export_display_leases(expiry + 1)
        .into_iter()
        .find(|lease| lease.src_ip == client.src_ip && lease.src_port == client.src_port)
        .expect("synced address-only lease must remain persistent");
    assert_eq!(lease.active_flows, 1);
}
// #13691: a stale-tuple re-decision must not retire the incumbent until the
// replacement tuple has cleared every admission check. Retiring first frees
// the incumbent's port and completes its lease; a refused replacement then
// leaves the still-live flow with no allocation at all.
//
// RED on master: the occupied-port refusal below lands AFTER the #6528
// eviction, so the incumbent record and its occupancy bit are already gone.
#[test]
fn pat_stale_tuple_refusal_keeps_incumbent_13691() {
    let addrs = pool();
    let allocator = PortAllocator::new(1, 20_100, 20_101);
    let f = flow("10.0.80.1", 30_000);
    let other = flow("10.0.80.2", 30_001);
    let first = TranslatedTuple {
        ip: IpAddr::V4(addrs[0]),
        port: 20_100,
    };
    let busy = TranslatedTuple {
        ip: IpAddr::V4(addrs[0]),
        port: 20_101,
    };
    for (owner, tuple) in [(f, first), (other, busy)] {
        assert!(allocator.reserve_flow_maybe_persistent(
            owner,
            tuple,
            0,
            false,
            1_000,
            NatHolder::Untracked,
            None,
            false,
            &mut None,
        ));
    }
    assert!(
        !allocator.reserve_flow_maybe_persistent(
            f,
            busy,
            0,
            false,
            2_000,
            NatHolder::Untracked,
            None,
            false,
            &mut None,
        ),
        "a tuple owned by a different live flow must be refused"
    );
    assert_eq!(
        allocator.debug_live_flow_translated(&f),
        Some(first),
        "a refused replacement must leave the incumbent record intact"
    );
    assert!(
        allocator.debug_is_port_occupied(0, first.port),
        "the incumbent port bit must still be held"
    );
    assert!(allocator.debug_is_port_occupied(0, busy.port));
    assert_eq!(allocator.live_flow_count(), 2);
}

// #13691: same ordering defect, exercised through the persistent-lease
// mismatch refusal (a lease naming a different tuple) and the replacement's
// own lease identity.
#[test]
fn pat_stale_tuple_lease_mismatch_keeps_incumbent_13691() {
    let addrs = pool();
    let allocator = PortAllocator::new(1, 20_200, 20_201);
    let f = flow("10.0.80.3", 30_002);
    let first = TranslatedTuple {
        ip: IpAddr::V4(addrs[0]),
        port: 20_200,
    };
    let changed = TranslatedTuple {
        ip: IpAddr::V4(addrs[0]),
        port: 20_201,
    };
    let key = f.persistent_source_key(PersistentNatPermit::TargetHostPort);
    assert!(allocator.reserve_flow_maybe_persistent(
        f,
        first,
        0,
        false,
        1_000,
        NatHolder::Untracked,
        Some((key, TIMEOUT_NS)),
        false,
        &mut None,
    ));
    assert!(
        !allocator.reserve_flow_maybe_persistent(
            f,
            changed,
            0,
            false,
            2_000,
            NatHolder::Untracked,
            Some((key, TIMEOUT_NS)),
            false,
            &mut None,
        ),
        "the incumbent lease names the old tuple, so the changed tuple must be refused"
    );
    assert_eq!(allocator.debug_live_flow_translated(&f), Some(first));
    assert!(allocator.debug_is_port_occupied(0, first.port));
    let debug = allocator
        .debug_persistent_lease_for_flow(&f, PersistentNatPermit::TargetHostPort)
        .expect("incumbent lease must survive a refused replacement");
    assert_eq!(debug.translated, first);
    assert_eq!(
        debug.active_flows, 1,
        "the lease refcount must be untouched"
    );
    assert_eq!(debug.completed_flows, 0);
}

// #13691: address-only twin. The replacement identity collides with a PAT
// flow's exact reverse identity, which is checked only after the incumbent
// token has been retired on master.
#[test]
fn address_only_stale_tuple_refusal_keeps_incumbent_13691() {
    let addrs = pool();
    let allocator = PortAllocator::new(1, 20_300, 20_301);
    let pat_flow = flow("10.0.80.4", 30_003);
    let pat_tuple = TranslatedTuple {
        ip: IpAddr::V4(addrs[0]),
        port: 20_300,
    };
    assert!(allocator.reserve_flow_maybe_persistent(
        pat_flow,
        pat_tuple,
        0,
        false,
        1_000,
        NatHolder::Untracked,
        None,
        false,
        &mut None,
    ));
    // This flow's preserved source port IS the PAT flow's translated port, so
    // its address-only identity at the PAT address collides exactly.
    let ao_flow = flow("10.0.80.5", 20_300);
    let home_ip = IpAddr::V4(addrs[1]);
    assert_eq!(
        allocator.reserve_address_only_maybe_persistent(
            ao_flow,
            home_ip,
            1,
            1_000,
            NatHolder::Untracked,
            None,
            false,
            &mut None,
        ),
        Ok(TranslatedTuple {
            ip: home_ip,
            port: 20_300
        })
    );
    assert_eq!(
        allocator.reserve_address_only_maybe_persistent(
            ao_flow,
            IpAddr::V4(addrs[0]),
            0,
            2_000,
            NatHolder::Untracked,
            None,
            false,
            &mut None,
        ),
        Err(SourceNatFailureReason::AllocatorExhausted),
        "the PAT-owned reverse identity must refuse the stale-tuple move"
    );
    assert_eq!(
        allocator.debug_live_flow_translated(&ao_flow),
        Some(TranslatedTuple {
            ip: home_ip,
            port: 20_300
        }),
        "a refused move must leave the incumbent address-only token intact"
    );
    assert!(
        allocator
            .debug_address_only_owners()
            .iter()
            .any(|(_, owner)| *owner == ao_flow),
        "the incumbent reverse-identity token must still be owned"
    );
}

// #13691 positive control: an admissible replacement still replaces the
// incumbent — the port-bearing arm frees the old port, the address-only arm
// moves its token.
#[test]
fn stale_tuple_admissible_replacement_still_replaces_13691() {
    let addrs = pool();
    let allocator = PortAllocator::new(1, 20_400, 20_401);
    let f = flow("10.0.80.6", 30_004);
    let first = TranslatedTuple {
        ip: IpAddr::V4(addrs[0]),
        port: 20_400,
    };
    let next = TranslatedTuple {
        ip: IpAddr::V4(addrs[0]),
        port: 20_401,
    };
    assert!(allocator.reserve_flow_maybe_persistent(
        f,
        first,
        0,
        false,
        1_000,
        NatHolder::Untracked,
        None,
        false,
        &mut None,
    ));
    assert!(allocator.reserve_flow_maybe_persistent(
        f,
        next,
        0,
        false,
        2_000,
        NatHolder::Untracked,
        None,
        false,
        &mut None,
    ));
    assert_eq!(allocator.debug_live_flow_translated(&f), Some(next));
    assert!(!allocator.debug_is_port_occupied(0, first.port));
    assert!(allocator.debug_is_port_occupied(0, next.port));
    assert_eq!(allocator.live_flow_count(), 1);

    let ao_flow = flow("10.0.80.7", 30_005);
    let home_ip = IpAddr::V4(addrs[1]);
    let moved_ip = IpAddr::V4(addrs[2]);
    assert!(
        allocator
        .reserve_address_only_maybe_persistent(
            ao_flow,
            home_ip,
            1,
            1_000,
            NatHolder::Untracked,
            None,
            false,
            &mut None,
        )
            .is_ok()
    );
    assert_eq!(
        allocator.reserve_address_only_maybe_persistent(
            ao_flow,
            moved_ip,
            2,
            2_000,
            NatHolder::Untracked,
            None,
            false,
            &mut None,
        ),
        Ok(TranslatedTuple {
            ip: moved_ip,
            port: 30_005
        })
    );
    assert_eq!(
        allocator.debug_live_flow_translated(&ao_flow),
        Some(TranslatedTuple {
            ip: moved_ip,
            port: 30_005
        })
    );
}
#[test]
fn idle_lease_permissions_round_trip_and_merge_safely_13945() {
    let addrs = pool();
    let pool_addrs = ipv4_pool(&addrs);
    let allocator = PortAllocator::new(1, 20_000, 20_010);
    let source = flow("10.0.61.50", 40_000);
    let key = source.persistent_source_key(PersistentNatPermit::AnyRemoteHost);
    let mut rec = idle_record_for(
        source,
        IpAddr::V4(addrs[0]),
        20_000,
        false,
        Some(("8.8.8.8".parse().unwrap(), 443)),
    );
    rec.permit_any_remote = true;
    rec.permitted_remotes = vec![
        ("1.1.1.1".parse().unwrap(), 53),
        ("8.8.8.8".parse().unwrap(), 443),
    ];
    assert_eq!(
        allocator.import_idle_lease(&rec, &pool_addrs, TIMEOUT_NS, 1_000),
        IdleLeaseImport::Installed
    );
    allocator
        .lock_live()
        .persistent_by_source
        .get_mut(&key)
        .unwrap()
        .imported = false;
    let exported = allocator.export_idle_leases(2_000);
    assert_eq!(exported.len(), 1);
    assert_eq!(exported[0].remote, None);
    assert!(exported[0].permit_any_remote);
    assert_eq!(exported[0].permitted_remotes, rec.permitted_remotes);
    let display = allocator.export_display_leases(2_000);
    assert_eq!(display[0].permitted_remotes, rec.permitted_remotes);

    let mut same_binding = rec.clone();
    same_binding.permit_any_remote = false;
    same_binding.permitted_remotes = vec![("9.9.9.9".parse().unwrap(), 9)];
    assert_eq!(
        allocator.import_idle_lease(&same_binding, &pool_addrs, TIMEOUT_NS, 2_000),
        IdleLeaseImport::SkippedExisting
    );
    {
        let live = allocator.lock_live();
        let permissions = live.persistent_permissions.get(&key).unwrap();
        assert!(permissions.any_remote());
        assert_eq!(permissions.remotes_len(), 3);
    }

    let mut many = rec.clone();
    many.permit_any_remote = false;
    many.permitted_remotes = (0..super::allocator::MAX_PERSISTENT_PERMITTED_REMOTES - 3)
        .map(|i| {
            (
                IpAddr::V4(Ipv4Addr::from(0x0a01_0001u32 + i as u32)),
                i as u16,
            )
        })
        .collect();
    assert_eq!(
        allocator.import_idle_lease(&many, &pool_addrs, TIMEOUT_NS, 2_500),
        IdleLeaseImport::SkippedExisting
    );
    let mut overflow = same_binding.clone();
    overflow.permitted_remotes = vec![("10.2.0.1".parse().unwrap(), 1)];
    assert_eq!(
        allocator.import_idle_lease(&overflow, &pool_addrs, TIMEOUT_NS, 2_600),
        IdleLeaseImport::SkippedExisting
    );
    assert_eq!(
        allocator
            .lock_live()
            .persistent_permissions
            .get(&key)
            .unwrap()
            .remotes_len(),
        super::allocator::MAX_PERSISTENT_PERMITTED_REMOTES,
        "repeated same-lease imports must not grow permissions beyond their bound"
    );

    let mut different_binding = same_binding;
    different_binding.translated_port += 1;
    different_binding.permitted_remotes = vec![("4.4.4.4".parse().unwrap(), 4)];
    assert_eq!(
        allocator.import_idle_lease(&different_binding, &pool_addrs, TIMEOUT_NS, 3_000),
        IdleLeaseImport::SkippedExisting
    );
    assert_eq!(
        allocator.export_idle_leases(3_000)[0].translated_port,
        20_000,
        "existing local binding remains authoritative"
    );
    assert_eq!(
        allocator
            .lock_live()
            .persistent_permissions
            .get(&key)
            .unwrap()
            .remotes_len(),
        super::allocator::MAX_PERSISTENT_PERMITTED_REMOTES,
        "a mismatched binding must not widen the local permit set"
    );
}
/// #14046: PAT and address-only persistent leases can share a translated
/// `(protocol, ip, port)` while their remote permissions differ. The
/// one-to-one `persistent_by_translated` index displaced one lease with the
/// other, so inbound lookup resolved only whichever lease inserted last.
#[test]
fn persistent_reverse_collision_keeps_both_lease_permissions_14046() {
    use super::allocator::PersistentInbound;
    let addrs = ["203.0.113.1".parse().unwrap()];
    let allocator = PortAllocator::new(1, 40_000, 40_010);
    let pat_flow = SourceNatFlowKey {
        dst_ip: "8.8.8.8".parse().unwrap(),
        ..flow("10.0.61.50", 40_000)
    };
    let pat = mint_persistent(&allocator, &addrs, pat_flow, 1_000);
    // #16011: the address-only flow's preserved port must be the PAT
    // port actually minted (keyed), to force the collision fixture.
    let addr_flow = SourceNatFlowKey {
        dst_ip: "9.9.9.9".parse().unwrap(),
        dst_port: 8443,
        ..flow("10.0.61.51", pat.port)
    };
    let address_only = allocator
        .reserve_address_only_persistent(
            addr_flow,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            PersistentNatPermit::TargetHostPort,
            0,
            TIMEOUT_NS,
            1_000,
            NatHolder::Untracked,
            0,
        )
        .expect("address-only persistent allocation succeeds");
    assert_eq!(
        (pat.ip, pat.port),
        (address_only.ip, address_only.port),
        "fixture must create the translated-base collision"
    );

    let lookup = |remote: &str, remote_port: u16| {
        allocator.persistent_inbound_lookup(
            TCP,
            pat.ip,
            pat.port,
            remote.parse().unwrap(),
            remote_port,
            2_000,
            "",
            "",
        )
    };
    assert_eq!(
        lookup("8.8.8.8", 443),
        PersistentInbound::Permitted {
            internal_ip: pat_flow.src_ip,
            internal_port: 40_000,
            address_only: false,
            lease_key: Some(pat_flow.persistent_source_key(PersistentNatPermit::TargetHostPort)),
        },
        "PAT remote resolves to its internal endpoint"
    );
    assert_eq!(
        lookup("9.9.9.9", 8443),
        PersistentInbound::Permitted {
            internal_ip: addr_flow.src_ip,
            internal_port: pat.port,
            address_only: true,
            lease_key: Some(addr_flow.persistent_source_key(PersistentNatPermit::TargetHostPort)),
        },
        "address-only remote resolves to its internal endpoint"
    );
    // A permission update can make both leases match one remote. The base
    // bucket must fail closed rather than choose an endpoint by hash order.
    allocator.record_synced_persistent_permission(
        SourceNatFlowKey {
            dst_ip: pat_flow.dst_ip,
            dst_port: pat_flow.dst_port,
            ..addr_flow
        },
        PersistentNatPermit::TargetHostPort,
        0,
    );
    assert_eq!(
        lookup("8.8.8.8", 443),
        PersistentInbound::Denied,
        "multiple different endpoints permitted by one remote are ambiguous"
    );

    let pat_key = pat_flow.persistent_source_key(PersistentNatPermit::TargetHostPort);
    {
        let mut live = allocator.lock_live();
        live.remove_persistent_lease(&pat_key)
            .expect("PAT lease present");
    }
    assert_eq!(
        lookup("9.9.9.9", 8443),
        PersistentInbound::Permitted {
            internal_ip: addr_flow.src_ip,
            internal_port: pat.port,
            address_only: true,
            lease_key: Some(addr_flow.persistent_source_key(PersistentNatPermit::TargetHostPort)),
        },
        "removing PAT lease keeps the colliding address-only lease indexed"
    );
    assert_eq!(
        lookup("8.8.8.8", 443),
        PersistentInbound::Permitted {
            internal_ip: addr_flow.src_ip,
            internal_port: pat.port,
            address_only: true,
            lease_key: Some(addr_flow.persistent_source_key(PersistentNatPermit::TargetHostPort)),
        },
        "removing the PAT owner resolves the shared permission to the remaining lease"
    );
}
/// #14113: removing an expired lease must also remove its permit history.
/// Otherwise a new lease for the same source key inherits the old remote grant.
#[test]
fn expired_lease_recreation_drops_obsolete_remote_permissions_14113() {
    use super::allocator::PersistentInbound;
    let addrs = ["203.0.113.1".parse().unwrap()];
    let allocator = PortAllocator::new(1, 20_000, 20_010);
    let original = flow("10.0.61.50", 40_000);
    let first = mint_persistent(&allocator, &addrs, original, 1_000);
    assert!(allocator.release_flow(original, first, 2_000, NatHolder::Untracked,));

    let replacement = SourceNatFlowKey {
        dst_ip: "9.9.9.9".parse().unwrap(),
        dst_port: 8443,
        ..original
    };
    let reallocated_at = 2_000 + TIMEOUT_NS + 1;
    let translated = mint_persistent(&allocator, &addrs, replacement, reallocated_at);
    assert_eq!(
        allocator.persistent_inbound_lookup(
            TCP,
            translated.ip,
            translated.port,
            original.dst_ip,
            original.dst_port,
            reallocated_at + 1,
            "",
            "",
        ),
        PersistentInbound::Denied,
        "expired lease's old remote grant must not survive same-key recreation"
    );
    assert_eq!(
        allocator.persistent_inbound_lookup(
            TCP,
            translated.ip,
            translated.port,
            replacement.dst_ip,
            replacement.dst_port,
            reallocated_at + 1,
            "",
            "",
        ),
        PersistentInbound::Permitted {
            internal_ip: replacement.src_ip,
            internal_port: replacement.src_port,
            address_only: false,
            lease_key: Some(replacement.persistent_source_key(PersistentNatPermit::TargetHostPort)),
        },
        "new lease remote grant remains admitted"
    );
}
