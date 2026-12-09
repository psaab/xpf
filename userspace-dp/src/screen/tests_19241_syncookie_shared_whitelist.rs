//! #19241: fail-on-revert and concurrency stress tests for the node-shared
//! lock-free SYN-cookie validated-client whitelist.
//!
//! Covers:
//! - Cache-line alignment and exact struct sizes (`CacheKeyState` 64 B,
//!   `SynCookieValidatedSlot` 128 B, `SynCookieValidatedSet` 576 B) + `Send + Sync`.
//! - Cross-worker post-RST reconnect admission for both IPv4 and IPv6 when the
//!   reconnect SYN arrives on a new ephemeral source port RSS-steered to a
//!   different worker.
//! - Coordinator-stamped `SynCookieProfileGenTracker` consistency when a worker
//!   skips intermediate `ArcSwap` forwarding rotations (no permanent `profile_gen`
//!   divergence and no missed disable/re-enable invalidations).
//! - Zone isolation and selective per-zone invalidation on reload without wiping
//!   unrelated zones.
//! - Publish-epoch monotonicity guard preventing a lagging worker from regressing
//!   hash keys or wiping entries validated under a newer publish.
//! - Multi-threaded lock-free stress test proving zero torn IPv6 / zone / gen
//!   false-positive hits under maximum 4-way set contention and concurrent key
//!   rotations / clears.

use super::packet::{PROTO_TCP, ScreenPacketInfo, ScreenProfile, ScreenVerdict, TCP_ACK, TCP_SYN};
use super::syncookie::{SynCookieAckVerdict, SynCookieClientKey, SynCookieCodec, syn_cookie_zone_tag};
use super::{ScreenState, SynCookieProfileGenTracker, SynCookieValidatedCache};
use rustc_hash::FxHashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier};

const NS: u64 = 1_000_000_000;

fn syn_cookie_profile(threshold: u32, syn_cookie: bool) -> ScreenProfile {
    let mut profile = ScreenProfile::default();
    profile.syn_flood_threshold = threshold;
    profile.syn_cookie = syn_cookie;
    profile
}

fn tcp_pkt(src: IpAddr, dst: IpAddr, src_port: u16, dst_port: u16, flags: u8) -> ScreenPacketInfo {
    ScreenPacketInfo {
        addr_family: match src {
            IpAddr::V4(_) => libc::AF_INET as u8,
            IpAddr::V6(_) => libc::AF_INET6 as u8,
        },
        protocol: PROTO_TCP,
        tcp_flags: flags,
        tcp_flags_unknown: false,
        src_ip: src,
        dst_ip: dst,
        src_port,
        dst_port,
        tcp_seq: 1,
        tcp_ack: 0,
        tcp_mss: 1460,
        pkt_len: 60,
        is_fragment: false,
        is_first_fragment: false,
        ip_ihl: 5,
        frag: None,
        ip_total_len: 60,
        ip_payload_len: 0,
        saw_ipv4_source_route: false,
        saw_ipv6_routing_header: false,
    }
}

#[test]
fn syncookie_validated_cache_layout_is_cache_line_aligned_19241() {
    let (hdr_sz, hdr_al, slot_sz, slot_al, set_sz, set_al) =
        SynCookieValidatedCache::debug_slot_size_and_align();
    assert_eq!(hdr_sz, 64, "CacheKeyState must fit in exactly one 64B cache line");
    assert_eq!(hdr_al, 64, "CacheKeyState must be 64B cache-line aligned");
    assert_eq!(
        slot_sz, 128,
        "SynCookieValidatedSlot must occupy exactly two 64B cache lines"
    );
    assert_eq!(
        slot_al, 64,
        "SynCookieValidatedSlot must be 64B cache-line aligned"
    );
    assert_eq!(
        set_sz, 576,
        "SynCookieValidatedSet must be 4x128B slots + 1x64B isolated set clock"
    );
    assert_eq!(
        set_al, 64,
        "SynCookieValidatedSet must be 64B cache-line aligned"
    );

    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<SynCookieValidatedCache>();
}

/// Fail-on-revert for #19241: a client challenged and validated on worker A
/// receives TCP RST and reconnects on a NEW ephemeral source port RSS-steered
/// to worker B (which is also over its attack threshold). Worker B MUST admit
/// the reconnect via `SynCookieBypass` for both IPv4 and IPv6, while an
/// unvalidated client on worker B still gets challenged, and the entry expires
/// across workers at the 64-second TTL boundary.
#[test]
fn cross_worker_post_rst_reconnect_hits_shared_whitelist_v4_and_v6_19241() {
    let shared_cache = Arc::new(SynCookieValidatedCache::default());
    let mut tracker = SynCookieProfileGenTracker::default();
    let master_key = [0x42u8; 16];

    let mut profiles = FxHashMap::default();
    profiles.insert("untrust".to_string(), syn_cookie_profile(1, true));
    let gens = tracker.reconcile(&profiles);
    shared_cache.sync_hash_keys_for_epoch(
        1,
        Some(SynCookieCodec::new(master_key).cache_hash_keys()),
    );

    let mut worker_a = ScreenState::with_shared_syn_cookie_validated(Arc::clone(&shared_cache));
    let mut worker_b = ScreenState::with_shared_syn_cookie_validated(Arc::clone(&shared_cache));
    for w in [&mut worker_a, &mut worker_b] {
        w.set_syn_cookie_cache_publish_epoch(1);
        w.update_profiles_with_gens(profiles.clone(), gens.as_ref());
        w.update_syn_cookie_master_key(Some(master_key));
        w.set_syn_cookie_full_epoch_for_test(10);
    }

    let cases: [(IpAddr, IpAddr, IpAddr); 2] = [
        (
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)),
        ),
        (
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x10)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0x20)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x99)),
        ),
    ];

    for (idx, (client_ip, server_ip, stranger_ip)) in cases.into_iter().enumerate() {
        let t = 640u64 + (idx as u64) * 200;
        // Push both workers over their per-(dst_ip, dst_port) attack threshold
        // of 1 for THIS destination service (#14635).
        let flood_src = match client_ip {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 9, 0, 0, 0, 0, 1)),
        };
        let flood_syn = tcp_pkt(flood_src, server_ip, 10000, 443, TCP_SYN);
        assert_eq!(
            worker_a.check_packet_with_zone_id("untrust", 7, &flood_syn, t),
            ScreenVerdict::Pass
        );
        assert_eq!(
            worker_b.check_packet_with_zone_id("untrust", 7, &flood_syn, t),
            ScreenVerdict::Pass
        );

        // Step 1: initial SYN lands on worker A -> challenged.
        let syn1 = tcp_pkt(client_ip, server_ip, 49152, 443, TCP_SYN);
        let challenge = match worker_a.check_packet_with_zone_id("untrust", 7, &syn1, t) {
            ScreenVerdict::SynCookieChallenge(c) => c,
            other => panic!("expected challenge on worker A for {client_ip}, got {other:?}"),
        };

        // Step 2: valid cookie ACK lands on worker A -> validated (and RST sent).
        let mut ack = syn1.clone();
        ack.tcp_flags = TCP_ACK;
        ack.tcp_ack = challenge.cookie_isn.wrapping_add(1);
        assert_eq!(
            worker_a.validate_syn_cookie_ack_on_session_miss("untrust", 7, &ack, t * NS, t),
            SynCookieAckVerdict::Validated
        );

        // Step 3: post-RST reconnect on a NEW ephemeral port lands on worker B
        // via 4-tuple RSS. Must bypass challenge on worker B immediately.
        let reconnect_syn = tcp_pkt(client_ip, server_ip, 52341, 443, TCP_SYN);
        assert_eq!(
            worker_b.check_packet_with_zone_id("untrust", 7, &reconnect_syn, t + 1),
            ScreenVerdict::SynCookieBypass,
            "reconnect SYN on new ephemeral port RSS-steered to worker B must hit shared whitelist for {client_ip}"
        );

        // Step 4: an unvalidated stranger on worker B must STILL be challenged.
        let stranger_syn = tcp_pkt(stranger_ip, server_ip, 52342, 443, TCP_SYN);
        assert!(
            matches!(
                worker_b.check_packet_with_zone_id("untrust", 7, &stranger_syn, t + 1),
                ScreenVerdict::SynCookieChallenge(_)
            ),
            "unvalidated client {stranger_ip} must still be challenged on worker B"
        );

        // Step 5: at the 64-second TTL boundary (t + 64), the shared entry expires
        // on worker B too (push worker B over threshold at t + 64 first).
        let flood_at_expiry = tcp_pkt(flood_src, server_ip, 10001, 443, TCP_SYN);
        let _ = worker_b.check_packet_with_zone_id("untrust", 7, &flood_at_expiry, t + 64);
        assert!(
            matches!(
                worker_b.check_packet_with_zone_id("untrust", 7, &reconnect_syn, t + 64),
                ScreenVerdict::SynCookieChallenge(_)
            ),
            "expired whitelist entry must be challenged again on worker B at t + EPOCH_SECS for {client_ip}"
        );
    }
}

/// Fail-on-revert for skipped `ArcSwap` rotations: if worker B misses an
/// intermediate disable->re-enable publish, coordinator-stamped `profile_gen`
/// keeps worker A and worker B in exact agreement AND invalidates pre-toggle
/// validations on both workers while leaving unrelated zones untouched.
#[test]
fn cross_worker_profile_gen_stays_consistent_across_skipped_rotation_19241() {
    let shared_cache = Arc::new(SynCookieValidatedCache::default());
    let mut tracker = SynCookieProfileGenTracker::default();
    let master_key = [0x77u8; 16];
    let hk = Some(SynCookieCodec::new(master_key).cache_hash_keys());

    // Publish 1: trust + dmz both enabled with threshold=1.
    let mut pub1 = FxHashMap::default();
    pub1.insert("trust".to_string(), syn_cookie_profile(1, true));
    pub1.insert("dmz".to_string(), syn_cookie_profile(1, true));
    let gens1 = tracker.reconcile(&pub1);
    shared_cache.sync_hash_keys_for_epoch(1, hk);

    let mut worker_a = ScreenState::with_shared_syn_cookie_validated(Arc::clone(&shared_cache));
    let mut worker_b = ScreenState::with_shared_syn_cookie_validated(Arc::clone(&shared_cache));
    for w in [&mut worker_a, &mut worker_b] {
        w.set_syn_cookie_cache_publish_epoch(1);
        w.update_profiles_with_gens(pub1.clone(), gens1.as_ref());
        w.update_syn_cookie_master_key(Some(master_key));
        w.set_syn_cookie_full_epoch_for_test(20);
    }

    let client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 44));
    let server = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44));
    let syn = tcp_pkt(client, server, 40000, 443, TCP_SYN);

    // Validate client in BOTH "trust" and "dmz" on worker A under Publish 1.
    for zone in ["trust", "dmz"] {
        assert_eq!(
            worker_a.check_packet_with_zone_id(zone, 1, &syn, 100),
            ScreenVerdict::Pass
        );
        let challenge = match worker_a.check_packet_with_zone_id(zone, 1, &syn, 100) {
            ScreenVerdict::SynCookieChallenge(c) => c,
            other => panic!("expected challenge in {zone}, got {other:?}"),
        };
        let mut ack = syn.clone();
        ack.tcp_flags = TCP_ACK;
        ack.tcp_ack = challenge.cookie_isn.wrapping_add(1);
        assert_eq!(
            worker_a.validate_syn_cookie_ack_on_session_miss(zone, 1, &ack, 100 * NS, 100),
            SynCookieAckVerdict::Validated
        );
    }

    // Publish 2: disable syn_cookie on "trust" ONLY ("dmz" untouched).
    let mut pub2 = pub1.clone();
    pub2.insert("trust".to_string(), syn_cookie_profile(1, false));
    let gens2 = tracker.reconcile(&pub2);
    shared_cache.sync_hash_keys_for_epoch(2, hk);

    // Publish 3: re-enable syn_cookie on "trust" with same threshold=1.
    let pub3 = pub1.clone();
    let gens3 = tracker.reconcile(&pub3);
    shared_cache.sync_hash_keys_for_epoch(3, hk);

    // Worker A observes Pub 2 -> Pub 3; Worker B SKIPS Pub 2 and jumps 1 -> 3.
    worker_a.set_syn_cookie_cache_publish_epoch(2);
    worker_a.update_profiles_with_gens(pub2, gens2.as_ref());
    worker_a.update_syn_cookie_master_key(Some(master_key));

    worker_a.set_syn_cookie_cache_publish_epoch(3);
    worker_a.update_profiles_with_gens(pub3.clone(), gens3.as_ref());
    worker_a.update_syn_cookie_master_key(Some(master_key));

    worker_b.set_syn_cookie_cache_publish_epoch(3);
    worker_b.update_profiles_with_gens(pub3, gens3.as_ref());
    worker_b.update_syn_cookie_master_key(Some(master_key));

    // (1) Unrelated zone "dmz" kept the same profile_gen across Pub 1 -> Pub 3,
    // so its validated client STILL hits on worker B.
    let retry_dmz = tcp_pkt(client, server, 40001, 443, TCP_SYN);
    assert_eq!(
        worker_b.check_packet_with_zone_id("dmz", 1, &retry_dmz, 105),
        ScreenVerdict::SynCookieBypass,
        "unrelated zone dmz must retain its shared whitelist entry across trust reload"
    );

    // (2) Pre-toggle "trust" validation MUST be a MISS on worker B even though
    // worker B skipped Pub 2 (first SYN at t=105 passes under fresh counter, not Bypass).
    let retry_trust = tcp_pkt(client, server, 40002, 443, TCP_SYN);
    assert_eq!(
        worker_b.check_packet_with_zone_id("trust", 1, &retry_trust, 105),
        ScreenVerdict::Pass,
        "worker B skipping intermediate disable must still invalidate pre-toggle trust entry"
    );

    // (3) Re-validate client in "trust" on worker A under Pub 3 -> worker B MUST
    // agree on the new profile_gen and return SynCookieBypass on a new port!
    let syn_a2 = tcp_pkt(client, server, 40003, 443, TCP_SYN);
    let _ = worker_a.check_packet_with_zone_id("trust", 1, &syn_a2, 106);
    let challenge = match worker_a.check_packet_with_zone_id("trust", 1, &syn_a2, 106) {
        ScreenVerdict::SynCookieChallenge(c) => c,
        other => panic!("expected challenge on worker A after Pub 3, got {other:?}"),
    };
    let mut ack2 = syn_a2.clone();
    ack2.tcp_flags = TCP_ACK;
    ack2.tcp_ack = challenge.cookie_isn.wrapping_add(1);
    assert_eq!(
        worker_a.validate_syn_cookie_ack_on_session_miss("trust", 1, &ack2, 106 * NS, 106),
        SynCookieAckVerdict::Validated
    );

    let retry_b_after_pub3 = tcp_pkt(client, server, 40004, 443, TCP_SYN);
    assert_eq!(
        worker_b.check_packet_with_zone_id("trust", 1, &retry_b_after_pub3, 106),
        ScreenVerdict::SynCookieBypass,
        "worker A and worker B must agree on coordinator-stamped profile_gen after skipped rotation"
    );
}

/// Zone isolation: validating a client in zone "trust" on worker A must never
/// whitelist that exact `(src_ip, dst_ip, dst_port)` in zone "dmz" on worker B.
#[test]
fn cross_worker_zone_isolation_holds_in_shared_cache_19241() {
    let shared_cache = Arc::new(SynCookieValidatedCache::default());
    let mut tracker = SynCookieProfileGenTracker::default();
    let master_key = [0x33u8; 16];

    let mut profiles = FxHashMap::default();
    profiles.insert("trust".to_string(), syn_cookie_profile(1, true));
    profiles.insert("dmz".to_string(), syn_cookie_profile(1, true));
    let gens = tracker.reconcile(&profiles);
    shared_cache.sync_hash_keys_for_epoch(
        1,
        Some(SynCookieCodec::new(master_key).cache_hash_keys()),
    );

    let mut worker_a = ScreenState::with_shared_syn_cookie_validated(Arc::clone(&shared_cache));
    let mut worker_b = ScreenState::with_shared_syn_cookie_validated(Arc::clone(&shared_cache));
    for w in [&mut worker_a, &mut worker_b] {
        w.set_syn_cookie_cache_publish_epoch(1);
        w.update_profiles_with_gens(profiles.clone(), gens.as_ref());
        w.update_syn_cookie_master_key(Some(master_key));
        w.set_syn_cookie_full_epoch_for_test(30);
    }

    let client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77));
    let server = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    let syn = tcp_pkt(client, server, 50000, 443, TCP_SYN);

    // Validate in "trust" on worker A.
    assert_eq!(
        worker_a.check_packet_with_zone_id("trust", 1, &syn, 200),
        ScreenVerdict::Pass
    );
    let challenge = match worker_a.check_packet_with_zone_id("trust", 1, &syn, 200) {
        ScreenVerdict::SynCookieChallenge(c) => c,
        other => panic!("expected challenge, got {other:?}"),
    };
    let mut ack = syn.clone();
    ack.tcp_flags = TCP_ACK;
    ack.tcp_ack = challenge.cookie_isn.wrapping_add(1);
    assert_eq!(
        worker_a.validate_syn_cookie_ack_on_session_miss("trust", 1, &ack, 200 * NS, 200),
        SynCookieAckVerdict::Validated
    );

    // Same client hitting "dmz" on worker B must NOT bypass; second SYN gets challenged.
    let dmz_syn = tcp_pkt(client, server, 50001, 443, TCP_SYN);
    assert_eq!(
        worker_b.check_packet_with_zone_id("dmz", 2, &dmz_syn, 200),
        ScreenVerdict::Pass
    );
    assert!(
        matches!(
            worker_b.check_packet_with_zone_id("dmz", 2, &dmz_syn, 200),
            ScreenVerdict::SynCookieChallenge(_)
        ),
        "whitelist entry in trust must never admit traffic in dmz"
    );
}

/// Publish-epoch guard: a lagging worker applying an older `publish_epoch` with
/// `None` (or an older key) must not regress hash keys or wipe entries written
/// under a newer coordinator publish.
#[test]
fn lagging_worker_older_publish_epoch_cannot_wipe_newer_key_19241() {
    let cache = SynCookieValidatedCache::new(64, 64);
    let key1 = SynCookieCodec::new([0x11u8; 16]).cache_hash_keys();
    let key2 = SynCookieCodec::new([0x22u8; 16]).cache_hash_keys();
    let ztag = syn_cookie_zone_tag("trust");
    let client = SynCookieClientKey {
        src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 55)),
        dst_port: 443,
    };

    // Coordinator publishes epoch 1 (key1), epoch 2 (None), epoch 3 (key2).
    cache.sync_hash_keys_for_epoch(1, Some(key1));
    cache.sync_hash_keys_for_epoch(2, None);
    cache.sync_hash_keys_for_epoch(3, Some(key2));

    // Worker A on epoch 3 inserts a validated client.
    cache.insert(ztag, 1, client, 100);
    assert!(cache.contains_valid(ztag, 1, client, 100));

    // Lagging worker B delivers stale epoch 2 (None), epoch 1 (key1), and a
    // default/uninitialized epoch 0 (None). None of them may regress or wipe
    // epoch 3's key state or validated entries.
    cache.sync_hash_keys_for_epoch(2, None);
    assert!(
        cache.contains_valid(ztag, 1, client, 100),
        "stale epoch 2 None must not wipe entries validated under epoch 3"
    );
    cache.sync_hash_keys_for_epoch(1, Some(key1));
    assert!(
        cache.contains_valid(ztag, 1, client, 100),
        "stale epoch 1 key must not regress epoch 3 hash keys or wipe entries"
    );
    cache.sync_hash_keys_for_epoch(0, None);
    assert!(
        cache.contains_valid(ztag, 1, client, 100),
        "epoch 0 (default ForwardingState) must not bypass min_epoch guard once coordinator-managed"
    );

    // A genuinely newer epoch 4 (None) DOES clear fail-closed.
    cache.sync_hash_keys_for_epoch(4, None);
    assert!(
        !cache.contains_valid(ztag, 1, client, 100),
        "newer epoch 4 None must clear the shared cache fail-closed"
    );

    // Explicit clear() also invalidates live entries in O(1).
    cache.sync_hash_keys_for_epoch(5, Some(key2));
    cache.insert(ztag, 1, client, 100);
    assert!(cache.contains_valid(ztag, 1, client, 100));
    cache.clear();
    assert_eq!(cache.len(), 0);
    assert!(!cache.contains_valid(ztag, 1, client, 100));
}

/// Fail-on-revert for live key removal (`K1 -> None`) and live key rotation
/// (`K1 -> K2`) while a lagging worker still holds `K1` (#19241 Fold 1).
///
/// Trace A (`K1 -> None`): Coordinator advances the shared cache to `None`
/// before Worker B rotates its `RuntimeView`. Worker B validates an in-flight
/// `K1` ACK — `insert_for_keys(hk(K1))` MUST refuse to insert, Worker B's
/// lookup MUST fail closed, and a worker with `syn_cookie_codec == None` MUST
/// return `Drop("syn-cookie-unavailable")` rather than `SynCookieBypass`.
///
/// Trace B (`K1 -> K2`): Coordinator rotates the shared cache to `K2` before
/// Worker B rotates. Worker B validates an in-flight `K1` ACK —
/// `insert_for_keys(hk(K1))` MUST NOT poison `K2`'s generation, so Worker A
/// (already on `K2`) still challenges the client instead of bypassing.
#[test]
fn lagging_worker_revoked_or_rotated_key_ack_cannot_poison_cache_19241() {
    let shared_cache = Arc::new(SynCookieValidatedCache::default());
    let mut tracker = SynCookieProfileGenTracker::default();
    let key1 = [0x11u8; 16];
    let key2 = [0x22u8; 16];
    let hk1 = SynCookieCodec::new(key1).cache_hash_keys();
    let hk2 = SynCookieCodec::new(key2).cache_hash_keys();

    let mut profiles = FxHashMap::default();
    profiles.insert("untrust".to_string(), syn_cookie_profile(1, true));
    let gens = tracker.reconcile(&profiles);
    shared_cache.sync_hash_keys_for_epoch(1, Some(hk1));

    let mut worker_a = ScreenState::with_shared_syn_cookie_validated(Arc::clone(&shared_cache));
    let mut worker_b = ScreenState::with_shared_syn_cookie_validated(Arc::clone(&shared_cache));
    for w in [&mut worker_a, &mut worker_b] {
        w.set_syn_cookie_cache_publish_epoch(1);
        w.update_profiles_with_gens(profiles.clone(), gens.as_ref());
        w.update_syn_cookie_master_key(Some(key1));
        w.set_syn_cookie_full_epoch_for_test(10);
    }

    let client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 88));
    let server = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88));
    let flood = tcp_pkt(
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88)),
        server,
        10000,
        443,
        TCP_SYN,
    );
    let t = 640u64;
    assert_eq!(
        worker_a.check_packet_with_zone_id("untrust", 7, &flood, t),
        ScreenVerdict::Pass
    );
    assert_eq!(
        worker_b.check_packet_with_zone_id("untrust", 7, &flood, t),
        ScreenVerdict::Pass
    );

    // Mint a valid K1 challenge on Worker B before key removal.
    let syn1 = tcp_pkt(client, server, 49152, 443, TCP_SYN);
    let challenge = match worker_b.check_packet_with_zone_id("untrust", 7, &syn1, t) {
        ScreenVerdict::SynCookieChallenge(c) => c,
        other => panic!("expected K1 challenge on worker B, got {other:?}"),
    };
    let mut ack_k1 = syn1.clone();
    ack_k1.tcp_flags = TCP_ACK;
    ack_k1.tcp_ack = challenge.cookie_isn.wrapping_add(1);

    // --- Trace A: Coordinator removes master key (K1 -> None) at epoch 2 ---
    shared_cache.sync_hash_keys_for_epoch(2, None);
    worker_a.set_syn_cookie_cache_publish_epoch(2);
    worker_a.update_syn_cookie_master_key(None);

    // Lagging Worker B (still on K1, epoch 1) processes the in-flight K1 ACK.
    assert_eq!(
        worker_b.validate_syn_cookie_ack_on_session_miss("untrust", 7, &ack_k1, t * NS, t),
        SynCookieAckVerdict::Validated
    );
    assert_eq!(
        shared_cache.len(),
        0,
        "lagging K1 worker must NOT insert into shared cache after K1 -> None"
    );

    // Worker A (now on None) MUST fail closed with Drop("syn-cookie-unavailable"),
    // never SynCookieBypass.
    let retry_syn = tcp_pkt(client, server, 49153, 443, TCP_SYN);
    assert_eq!(
        worker_a.check_packet_with_zone_id("untrust", 7, &retry_syn, t + 1),
        ScreenVerdict::Drop("syn-cookie-unavailable"),
        "worker with syn_cookie_codec == None must drop syn-cookie-unavailable, never bypass"
    );
    // Even lagging Worker B's own lookup must fail closed while shared cache has !key_present.
    assert!(
        matches!(
            worker_b.check_packet_with_zone_id("untrust", 7, &retry_syn, t + 1),
            ScreenVerdict::SynCookieChallenge(_)
        ),
        "lagging K1 worker must fail closed on cache lookup once shared cache moved to None"
    );

    // --- Trace B: Coordinator rotates to K2 at epoch 3 before Worker B rotates ---
    shared_cache.sync_hash_keys_for_epoch(3, Some(hk2));
    worker_a.set_syn_cookie_cache_publish_epoch(3);
    worker_a.update_syn_cookie_master_key(Some(key2));

    // Lagging Worker B (still holding K1) processes the K1 ACK again:
    // insert_for_keys(hk1) sees shared cache is on hk2 and MUST NOT poison K2!
    assert_eq!(
        worker_b.validate_syn_cookie_ack_on_session_miss("untrust", 7, &ack_k1, (t + 2) * NS, t + 2),
        SynCookieAckVerdict::Validated
    );
    assert_eq!(
        shared_cache.len(),
        0,
        "lagging K1 worker must NOT poison K2 cache generation with a K1 ACK"
    );
    let retry_syn2 = tcp_pkt(client, server, 49154, 443, TCP_SYN);
    assert!(
        matches!(
            worker_a.check_packet_with_zone_id("untrust", 7, &retry_syn2, t + 2),
            ScreenVerdict::SynCookieChallenge(_)
        ),
        "worker A on K2 must challenge client rather than accepting a poisoned K1 entry"
    );
}

/// Multi-threaded concurrency stress test: 4 writers + 4 readers hammer a
/// single 4-way set (capacity 4 = maximum slot contention) with distinct
/// 128-bit IPv6 addresses, 128-bit zone tags, and profile generations while a
/// key-rotation/clear thread periodically rotates keys.
///
/// Proves ZERO torn-read false-positive hits (e.g., upper 64 bits of one IPv6
/// address combined with lower 64 bits of another, or mismatched zone/gen).
#[test]
fn multithreaded_concurrent_ipv6_stress_has_zero_torn_hits_19241() {
    let cache = Arc::new(SynCookieValidatedCache::new(4, 64));
    let stop = Arc::new(AtomicBool::new(false));
    let torn_hits = Arc::new(AtomicU64::new(0));
    let valid_hits = Arc::new(AtomicU64::new(0));

    fn mk_ipv6(hi_id: u64, lo_id: u64) -> IpAddr {
        let mut bytes = [0u8; 16];
        bytes[0..8].copy_from_slice(&(0x2001_0db8_0000_0000u64 | hi_id).to_be_bytes());
        bytes[8..16].copy_from_slice(&(0xface_0000_0000_0000u64 | lo_id).to_be_bytes());
        IpAddr::V6(Ipv6Addr::from(bytes))
    }

    fn mk_entry(id: u64) -> ([u64; 2], u64, SynCookieClientKey) {
        let ztag = [0x1111_0000_0000_0000u64 | id, 0x2222_0000_0000_0000u64 | id];
        let profile_gen = 100 + id;
        let client = SynCookieClientKey {
            src_ip: mk_ipv6(id, id),
            dst_ip: mk_ipv6(id + 1000, id + 1000),
            dst_port: 1000 + id as u16,
        };
        (ztag, profile_gen, client)
    }

    let barrier = Arc::new(Barrier::new(9));
    let mut handles = Vec::new();

    // 4 writer threads cycling IDs 1..=16 into the same 4-way set.
    for wid in 0..4u64 {
        let cache = Arc::clone(&cache);
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            for iter in 0..25_000u64 {
                let id = 1 + ((wid * 4 + iter) % 16);
                let (ztag, pgen, client) = mk_entry(id);
                cache.insert(ztag, pgen, client, 100 + (iter & 7));
            }
        }));
    }

    // 1 key-rotation / clear thread periodically rotating hash keys & clearing
    // while writers and readers hammer the cache concurrently.
    {
        let cache = Arc::clone(&cache);
        let stop = Arc::clone(&stop);
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            let mut round = 0u64;
            while !stop.load(Ordering::Relaxed) && round < 40 {
                if round % 5 == 0 {
                    cache.clear();
                } else {
                    cache.set_hash_keys([
                        0x1000_0000_0000_0001u64.wrapping_add(round),
                        0x2000_0000_0000_0002u64.wrapping_add(round),
                    ]);
                }
                std::thread::yield_now();
                round += 1;
            }
        }));
    }

    // 4 reader threads checking both chimera (impossible) keys and real keys.
    for rid in 0..4u64 {
        let cache = Arc::clone(&cache);
        let stop = Arc::clone(&stop);
        let torn_hits = Arc::clone(&torn_hits);
        let valid_hits = Arc::clone(&valid_hits);
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            let mut iter = 0u64;
            while !stop.load(Ordering::Relaxed) || iter < 20_000 {
                let a = 1 + ((rid + iter) % 16);
                let b = 1 + ((a + (iter % 15)) % 16);
                debug_assert_ne!(a, b);

                // Chimera 1: split IPv6 src (hi from a, lo from b).
                let (ztag_a, pgen_a, client_a) = mk_entry(a);
                let mut chimera_src = client_a;
                chimera_src.src_ip = mk_ipv6(a, b);
                if cache.contains_valid(ztag_a, pgen_a, chimera_src, 100) {
                    torn_hits.fetch_add(1, Ordering::Relaxed);
                }

                // Chimera 2: split zone_tag ([a, b]).
                if cache.contains_valid([ztag_a[0], 0x2222_0000_0000_0000u64 | b], pgen_a, client_a, 100) {
                    torn_hits.fetch_add(1, Ordering::Relaxed);
                }

                // Chimera 3: src from a, dst from b.
                let (_, _, client_b) = mk_entry(b);
                let mut chimera_dst = client_a;
                chimera_dst.dst_ip = client_b.dst_ip;
                if cache.contains_valid(ztag_a, pgen_a, chimera_dst, 100) {
                    torn_hits.fetch_add(1, Ordering::Relaxed);
                }

                // Chimera 4: valid key a with profile_gen b.
                if cache.contains_valid(ztag_a, 100 + b, client_a, 100) {
                    torn_hits.fetch_add(1, Ordering::Relaxed);
                }

                // Real lookup for a (may hit or miss depending on eviction).
                if cache.contains_valid(ztag_a, pgen_a, client_a, 100) {
                    valid_hits.fetch_add(1, Ordering::Relaxed);
                }
                iter += 1;
            }
        }));
    }

    // Join the 4 writer threads first, then signal rotator + readers to wind down.
    for h in handles.drain(0..4) {
        h.join().expect("writer thread");
    }
    stop.store(true, Ordering::Release);
    for h in handles {
        h.join().expect("reader/rotator thread");
    }

    assert_eq!(
        torn_hits.load(Ordering::Relaxed),
        0,
        "concurrent lock-free readers must NEVER observe a torn IPv6/zone/gen hit"
    );
    assert!(
        valid_hits.load(Ordering::Relaxed) > 0,
        "readers must observe live cross-thread hits during concurrent writes"
    );
    assert!(
        cache.len() <= 4,
        "4-way single-set cache must stay bounded at <= 4 entries"
    );
}

/// Multi-threaded 6-worker visibility test matching the 6-queue production
/// topology: every worker inserts its own distinct validated clients, then
/// every peer worker verifies 100% visibility across the shared cache.
#[test]
fn multithreaded_six_worker_cross_visibility_19241() {
    const WORKERS: usize = 6;
    const PER_WORKER: usize = 32;
    let cache = Arc::new(SynCookieValidatedCache::default());
    let ztag = syn_cookie_zone_tag("untrust");
    let barrier = Arc::new(Barrier::new(WORKERS));

    let handles: Vec<_> = (0..WORKERS)
        .map(|wid| {
            let cache = Arc::clone(&cache);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                for i in 0..PER_WORKER {
                    let client = SynCookieClientKey {
                        src_ip: IpAddr::V4(Ipv4Addr::new(10, wid as u8, (i / 256) as u8, i as u8)),
                        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                        dst_port: 443,
                    };
                    cache.insert(ztag, 1, client, 500);
                }
                barrier.wait();
                // Every worker checks ALL clients inserted by EVERY OTHER worker.
                for peer in 0..WORKERS {
                    for i in 0..PER_WORKER {
                        let client = SynCookieClientKey {
                            src_ip: IpAddr::V4(Ipv4Addr::new(
                                10,
                                peer as u8,
                                (i / 256) as u8,
                                i as u8,
                            )),
                            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                            dst_port: 443,
                        };
                        assert!(
                            cache.contains_valid(ztag, 1, client, 501),
                            "worker {wid} missed client ({peer}, {i}) validated on peer worker"
                        );
                    }
                }
            })
        })
        .collect();

    for h in handles {
        h.join().expect("worker thread");
    }
    assert_eq!(cache.len(), WORKERS * PER_WORKER);
}
