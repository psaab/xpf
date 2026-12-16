//! #19242: O(1), zero-allocation per-`(dst_ip, dst_port)` SYN-cookie activation
//! and SYN-flood alarm cadence tables (`BoundedDstTtlMap`).
//!
//! Pins:
//! - Exact expiry parity and oldest-entry reclamation order in O(1) without
//!   walking all 4096 entries (`HashMap::retain` eliminated).
//! - Tombstone-free backward-shift deletion under heavy rolling eviction churn
//!   with zero heap reallocations after profile install.
//! - Sibling `syn_alarm_last_emit_per_dst` capacity cap, expiry reclamation,
//!   and suppression of the >4096-key per-packet alarm storm.
//! - End-to-end `ZoneScreenState::syn_flood_gate` / `reconcile_substate` /
//!   `validate_syn_cookie_ack_on_session_miss` parity.
//! - Bounded O(1) per-call probe work and ns/pkt microbenchmark comparing 1 vs
//!   4096 live entries in both `syn_cookie_active_per_dst` and
//!   `syn_alarm_last_emit_per_dst`.

use super::dst_ttl_map::{BoundedDstTtlMap, SYN_PER_DST_CAP};
use super::zone::{SynFloodGate, ZoneScreenState};
use super::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

fn dst_key_for_index(idx: usize) -> (IpAddr, u16) {
    let bank = ((idx >> 16) & 0xff) as u8;
    let hi = ((idx >> 8) & 0xff) as u8;
    let lo = (idx & 0xff) as u8;
    if idx % 4 == 0 {
        (
            IpAddr::V6(Ipv6Addr::new(
                0x2001,
                0x0db8,
                0,
                0,
                0,
                u16::from(bank),
                u16::from(hi),
                u16::from(lo) + 1,
            )),
            1000u16.wrapping_add(idx as u16),
        )
    } else {
        (
            IpAddr::V4(Ipv4Addr::new(198, 51u8.wrapping_add(bank), hi, lo)),
            2000u16.wrapping_add(idx as u16),
        )
    }
}

fn syn_pkt(src_ip: IpAddr, dst_ip: IpAddr, dst_port: u16) -> ScreenPacketInfo {
    ScreenPacketInfo {
        addr_family: match dst_ip {
            IpAddr::V4(_) => libc::AF_INET as u8,
            IpAddr::V6(_) => libc::AF_INET6 as u8,
        },
        protocol: PROTO_TCP,
        tcp_flags: TCP_SYN,
        tcp_flags_unknown: false,
        src_ip,
        dst_ip,
        src_port: 40000,
        dst_port,
        tcp_seq: 1,
        tcp_ack: 0,
        tcp_mss: 1460,
        pkt_len: 60,
        is_fragment: false,
        is_first_fragment: false,
        ip_ihl: 5,
        frag: None,
        ip_total_len: 40,
        ip_payload_len: 20,
        saw_ipv4_source_route: false,
        saw_ipv6_routing_header: false,
    }
}

fn trigger_cookie_activation(
    zstate: &mut ZoneScreenState,
    dst: (IpAddr, u16),
    now_secs: u64,
) -> SynFloodGate {
    let src = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    let pkt = syn_pkt(src, dst.0, dst.1);
    let now_ns = now_secs * NANOS_PER_SEC;
    let mut last = SynFloodGate::Admit { alarm: false };
    // With `syn_flood_threshold = 1`, always send 2 SYNs so the per-dst CMS
    // cell genuinely crosses `over_attack` (`> 1`) rather than stopping early
    // on a #20061 8x zone-ceiling challenge on SYN #1 (which intentionally does
    // not insert into `syn_cookie_active_per_dst`).
    for _ in 0..2 {
        last = zstate.syn_flood_gate(&pkt, now_ns, now_secs, true, false, true);
    }
    last
}

fn trigger_alarm_band(zstate: &mut ZoneScreenState, dst: (IpAddr, u16), now_secs: u64) -> bool {
    let src = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11));
    let pkt = syn_pkt(src, dst.0, dst.1);
    let now_ns = now_secs * NANOS_PER_SEC;
    // With `syn_flood_alarm_threshold = 1` and high attack threshold, at most
    // 2 SYNs push any key into `over_alarm && !over_attack`.
    for _ in 0..2 {
        match zstate.syn_flood_gate(&pkt, now_ns, now_secs, false, false, true) {
            SynFloodGate::Admit { alarm: true } => return true,
            SynFloodGate::Admit { alarm: false } => {}
            _ => panic!("unexpected non-admit verdict in alarm band"),
        }
    }
    false
}

#[test]
fn bounded_dst_ttl_map_reclaims_oldest_expired_entry_in_o1_19242() {
    let mut map = BoundedDstTtlMap::with_seed(0x1924_2001_u64);
    assert!(map.is_empty());
    assert_eq!(map.capacity(), SYN_PER_DST_CAP);
    assert_eq!(map.bucket_count(), SYN_PER_DST_CAP * 2);
    let ptrs_before = map.backing_ptrs();

    // Fill all 4096 entries at t = 100 (expiry = 164).
    for i in 0..SYN_PER_DST_CAP {
        let key = dst_key_for_index(i);
        assert!(map.upsert(key, 100, 164));
    }
    assert_eq!(map.len(), SYN_PER_DST_CAP);
    assert!(!map.is_empty());
    map.assert_invariants();

    // Refresh #0 at t = 105 (expiry = 169): moves #0 behind #1..4095 so #1 is
    // now the earliest-expiring entry.
    assert!(map.upsert(dst_key_for_index(0), 105, 169));
    // Refresh #2..4095 at t = 106 (expiry = 170): #1 is now the UNIQUE oldest
    // entry (expiry = 164).
    for i in 2..SYN_PER_DST_CAP {
        assert!(map.upsert(dst_key_for_index(i), 106, 170));
    }
    map.assert_invariants();

    // At t = 163, EVERY entry is still unexpired: 4097th key must be refused
    // without evicting any live entry.
    let overflow_key = dst_key_for_index(SYN_PER_DST_CAP);
    assert!(!map.upsert(overflow_key, 163, 227));
    assert!(!map.is_active(&overflow_key, 163));
    assert!(map.is_active(&dst_key_for_index(0), 163));
    assert!(map.is_active(&dst_key_for_index(1), 163));
    assert!(map.is_active(&dst_key_for_index(2), 163));

    // At t = 164, #1 is expired (164 <= 164) while #0 (169) and #2..4095 (170)
    // remain live: inserting #4097 immediately reclaims #1 in O(1).
    assert!(map.upsert(overflow_key, 164, 228));
    assert!(map.is_active(&overflow_key, 164));
    assert!(!map.is_active(&dst_key_for_index(1), 164));
    assert!(map.is_active(&dst_key_for_index(0), 164));
    assert!(map.is_active(&dst_key_for_index(2), 164));
    assert!(map.is_active(&dst_key_for_index(SYN_PER_DST_CAP - 1), 164));
    assert_eq!(map.len(), SYN_PER_DST_CAP);
    map.assert_invariants();

    // Fast-path refresh with identical expiry leaves invariants intact.
    assert!(map.upsert(overflow_key, 164, 228));
    assert!(map.last_probe_steps() < 64);

    // Clear resets to empty in place with zero reallocation.
    map.clear();
    assert!(map.is_empty());
    assert_eq!(map.len(), 0);
    assert!(!map.is_active(&overflow_key, 164));
    map.assert_invariants();
    assert_eq!(map.backing_ptrs(), ptrs_before);
}

#[test]
fn bounded_dst_ttl_map_tombstone_free_under_heavy_churn_19242() {
    let mut map = BoundedDstTtlMap::with_seed(0x1924_2002_u64);
    let ptrs_before = map.backing_ptrs();

    // Fill to capacity at t = 100 (expiry = 164).
    for i in 0..SYN_PER_DST_CAP {
        assert!(map.upsert(dst_key_for_index(i), 100, 164));
    }
    map.assert_invariants();

    // Perform 12 full-table waves of rolling evictions (49,152 evictions,
    // >> hashbrown's ~3072 tombstone rehash threshold) and verify zero
    // reallocations, strict invariants, and bounded probe lengths throughout.
    let waves = 12usize;
    let churn_iters = waves * SYN_PER_DST_CAP;
    let mut max_steps = 0usize;
    let mut total_steps = 0usize;
    for step in 0..churn_iters {
        let wave = step / SYN_PER_DST_CAP;
        let now_secs = 200 + (wave as u64) * SynCookieCodec::EPOCH_SECS;
        let until_secs = now_secs + SynCookieCodec::EPOCH_SECS;
        let key = dst_key_for_index(SYN_PER_DST_CAP + step);
        assert!(
            map.upsert(key, now_secs, until_secs),
            "oldest slot must be expired and reclaimable at step {step}"
        );
        let probes = map.last_probe_steps();
        max_steps = max_steps.max(probes);
        total_steps += probes;
        if (step + 1) % (SYN_PER_DST_CAP * 4) == 0 {
            map.assert_invariants();
        }
    }
    map.assert_invariants();
    assert_eq!(map.backing_ptrs(), ptrs_before);
    assert_eq!(map.len(), SYN_PER_DST_CAP);

    let avg_steps = (total_steps as f64) / (churn_iters as f64);
    assert!(
        avg_steps < 16.0 && max_steps < 256,
        "tombstone-free eviction must stay strictly O(1): avg={avg_steps:.2} max={max_steps}"
    );

    // Every one of the final wave's 4096 keys is live at the final timestamp;
    // all earlier waves were evicted.
    let final_now = 200 + ((waves - 1) as u64) * SynCookieCodec::EPOCH_SECS;
    let first_surviving = SYN_PER_DST_CAP + churn_iters - SYN_PER_DST_CAP;
    for idx in first_surviving..(first_surviving + SYN_PER_DST_CAP) {
        assert!(map.is_active(&dst_key_for_index(idx), final_now));
    }
    assert!(!map.is_active(&dst_key_for_index(0), final_now));
    assert!(!map.is_active(&dst_key_for_index(first_surviving - 1), final_now));
}

#[test]
fn syn_flood_gate_cookie_per_dst_cap_and_expiry_parity_19242() {
    let mut profile = ScreenProfile::default();
    profile.syn_cookie = true;
    profile.syn_flood_threshold = 1;
    let mut zstate = ZoneScreenState::from_profile("trust", profile);
    let ptrs_before = zstate
        .syn_cookie_active_per_dst
        .as_ref()
        .expect("pre-allocated when syn_cookie && threshold > 0")
        .backing_ptrs();

    // Activate 4096 distinct (dst_ip, dst_port) keys at t = 100 (until = 164).
    for i in 0..SYN_PER_DST_CAP {
        let gate = trigger_cookie_activation(&mut zstate, dst_key_for_index(i), 100);
        assert!(matches!(gate, SynFloodGate::MintChallenge));
    }
    assert_eq!(
        zstate.syn_cookie_active_per_dst.as_ref().unwrap().len(),
        SYN_PER_DST_CAP
    );

    // Refresh #0 at t = 105 (until = 169) and #2..4095 at t = 106 (until = 170)
    // so #1 is the sole entry expiring at t = 164.
    assert!(matches!(
        trigger_cookie_activation(&mut zstate, dst_key_for_index(0), 105),
        SynFloodGate::MintChallenge
    ));
    for i in 2..SYN_PER_DST_CAP {
        assert!(matches!(
            trigger_cookie_activation(&mut zstate, dst_key_for_index(i), 106),
            SynFloodGate::MintChallenge
        ));
    }

    // At t = 163, all 4096 entries are unexpired: #4097 still gets challenged
    // on over_attack, but obeys capacity cap without evicting live keys.
    let overflow = dst_key_for_index(SYN_PER_DST_CAP);
    assert!(matches!(
        trigger_cookie_activation(&mut zstate, overflow, 163),
        SynFloodGate::MintChallenge
    ));
    assert!(!zstate.is_syn_cookie_active_for_dst(overflow, 163));
    assert!(zstate.is_syn_cookie_active_for_dst(dst_key_for_index(1), 163));

    // At t = 164, #1 expired: #4097 immediately reclaims #1 in O(1) and becomes
    // locally active while #0 and #2..4095 remain active.
    assert!(matches!(
        trigger_cookie_activation(&mut zstate, overflow, 164),
        SynFloodGate::MintChallenge
    ));
    assert!(zstate.is_syn_cookie_active_for_dst(overflow, 164));
    assert!(!zstate.is_syn_cookie_active_for_dst(dst_key_for_index(1), 164));
    assert!(zstate.is_syn_cookie_active_for_dst(dst_key_for_index(0), 164));
    assert!(zstate.is_syn_cookie_active_for_dst(dst_key_for_index(SYN_PER_DST_CAP - 1), 164));
    assert_eq!(
        zstate
            .syn_cookie_active_per_dst
            .as_ref()
            .unwrap()
            .backing_ptrs(),
        ptrs_before
    );

    // Reconcile lifecycle: unrelated edit preserves live entries; activation
    // slice change clears in place without reallocation; audit mode drops the
    // table to None.
    zstate.reconcile_substate(false);
    assert!(zstate.is_syn_cookie_active_for_dst(overflow, 164));

    zstate.profile.syn_flood_threshold = 2;
    zstate.reconcile_substate(true);
    assert!(!zstate.is_syn_cookie_active_for_dst(overflow, 164));
    assert_eq!(
        zstate
            .syn_cookie_active_per_dst
            .as_ref()
            .unwrap()
            .backing_ptrs(),
        ptrs_before
    );

    zstate.profile.alarm_without_drop = true;
    zstate.reconcile_substate(false);
    assert!(zstate.syn_cookie_active_per_dst.is_none());

    // Forced-latch test seam still works when no per-dst entries exist.
    let mut state = ScreenState::new();
    let mut p = ScreenProfile::default();
    p.syn_cookie = true;
    p.syn_flood_threshold = 10;
    let mut map = FxHashMap::default();
    map.insert("trust".to_string(), p);
    state.update_profiles(map);
    state.update_syn_cookie_master_key(Some([0x42u8; 16]));
    state.set_syn_cookie_full_epoch_for_test(10);
    state.force_syn_cookie_active_for_test("trust", 200);
    let mut bad_ack = syn_pkt(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50)),
        443,
    );
    bad_ack.tcp_flags = TCP_ACK;
    bad_ack.tcp_ack = 0xdead_beef;
    assert_eq!(
        state.validate_syn_cookie_ack_on_session_miss(
            "trust",
            1,
            &bad_ack,
            100 * NANOS_PER_SEC,
            100
        ),
        SynCookieAckVerdict::Invalid
    );
}

#[test]
fn syn_flood_gate_alarm_per_dst_cap_and_no_storm_19242() {
    let mut profile = ScreenProfile::default();
    profile.syn_flood_threshold = 100_000;
    profile.syn_flood_alarm_threshold = 1;
    profile.syn_cookie = false;
    let mut zstate = ZoneScreenState::from_profile("trust", profile);
    assert!(zstate.syn_cookie_active_per_dst.is_none());
    let ptrs_before = zstate
        .syn_alarm_last_emit_per_dst
        .as_ref()
        .expect("pre-allocated when alarm threshold > 0 in enforce mode")
        .backing_ptrs();

    // Fill all 4096 alarm slots at t = 100: each distinct service raises ONCE.
    for i in 0..SYN_PER_DST_CAP {
        let key = dst_key_for_index(i);
        assert!(
            trigger_alarm_band(&mut zstate, key, 100),
            "key {i} must emit its 1/sec alarm"
        );
        // Repeat in the same second must be suppressed.
        let pkt = syn_pkt(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)), key.0, key.1);
        assert!(matches!(
            zstate.syn_flood_gate(&pkt, 100 * NANOS_PER_SEC, 100, false, false, true),
            SynFloodGate::Admit { alarm: false }
        ));
    }
    assert_eq!(
        zstate.syn_alarm_last_emit_per_dst.as_ref().unwrap().len(),
        SYN_PER_DST_CAP
    );

    // #19242 Lens-3 regression: 4097th+ key in the SAME second must NOT cause
    // a per-packet alarm storm or walk the 4096-entry map.
    let overflow = dst_key_for_index(SYN_PER_DST_CAP);
    let overflow_pkt = syn_pkt(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)),
        overflow.0,
        overflow.1,
    );
    let mut overflow_alarms = 0usize;
    let mut max_probes = 0usize;
    for _ in 0..1000 {
        if matches!(
            zstate.syn_flood_gate(&overflow_pkt, 100 * NANOS_PER_SEC, 100, false, false, true),
            SynFloodGate::Admit { alarm: true }
        ) {
            overflow_alarms += 1;
        }
        max_probes = max_probes.max(
            zstate
                .syn_alarm_last_emit_per_dst
                .as_ref()
                .unwrap()
                .last_probe_steps(),
        );
    }
    assert_eq!(
        overflow_alarms, 0,
        "saturated alarm table must suppress overflow alarms in the same second"
    );
    assert!(
        max_probes < 64,
        "overflow lookup must stay O(1): {max_probes}"
    );

    // Advance by 1 second (t = 101): all t = 100 entries expired -> #4097
    // immediately reclaims an expired slot in O(1), raises ONCE, then suppresses.
    assert!(trigger_alarm_band(&mut zstate, overflow, 101));
    assert!(matches!(
        zstate.syn_flood_gate(&overflow_pkt, 101 * NANOS_PER_SEC, 101, false, false, true),
        SynFloodGate::Admit { alarm: false }
    ));
    assert_eq!(
        zstate
            .syn_alarm_last_emit_per_dst
            .as_ref()
            .unwrap()
            .backing_ptrs(),
        ptrs_before
    );

    // Disabling alarm threshold drops the table to None.
    zstate.profile.syn_flood_alarm_threshold = 0;
    zstate.reconcile_substate(false);
    assert!(zstate.syn_alarm_last_emit_per_dst.is_none());
}

#[test]
fn syn_flood_gate_o1_bounded_work_and_zero_alloc_at_cap_19242() {
    const ITERS: usize = 100_000;
    let src = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));

    // --- 1) Cookie-active map: 1 live entry vs 4096 live entries ---
    let mut p_cookie = ScreenProfile::default();
    p_cookie.syn_cookie = true;
    p_cookie.syn_flood_threshold = 1;

    let mut z_one = ZoneScreenState::from_profile("trust", p_cookie.clone());
    let key0 = dst_key_for_index(0);
    assert!(matches!(
        trigger_cookie_activation(&mut z_one, key0, 100),
        SynFloodGate::MintChallenge
    ));
    let ptrs_one = z_one
        .syn_cookie_active_per_dst
        .as_ref()
        .unwrap()
        .backing_ptrs();
    let pkt0 = syn_pkt(src, key0.0, key0.1);
    let t0 = Instant::now();
    for _ in 0..ITERS {
        let gate = z_one.syn_flood_gate(&pkt0, 100 * NANOS_PER_SEC, 100, true, false, true);
        assert!(matches!(gate, SynFloodGate::MintChallenge));
    }
    let elapsed_one_ns = t0.elapsed().as_nanos() as f64 / (ITERS as f64);
    assert_eq!(
        z_one
            .syn_cookie_active_per_dst
            .as_ref()
            .unwrap()
            .backing_ptrs(),
        ptrs_one
    );

    let mut z_full = ZoneScreenState::from_profile("trust", p_cookie);
    let ptrs_full = z_full
        .syn_cookie_active_per_dst
        .as_ref()
        .unwrap()
        .backing_ptrs();
    for i in 0..SYN_PER_DST_CAP {
        assert!(matches!(
            trigger_cookie_activation(&mut z_full, dst_key_for_index(i), 100),
            SynFloodGate::MintChallenge
        ));
    }
    assert_eq!(
        z_full.syn_cookie_active_per_dst.as_ref().unwrap().len(),
        SYN_PER_DST_CAP
    );

    // Flood 100k over-threshold SYNs at cap rotating across all 4096 live keys
    // AND 4096 distinct overflow keys (cache-realistic mix of hits and full
    // misses). Every call must stay O(1) with zero allocs.
    let live_pkts: Vec<ScreenPacketInfo> = (0..SYN_PER_DST_CAP)
        .map(|i| {
            let k = dst_key_for_index(i);
            syn_pkt(src, k.0, k.1)
        })
        .collect();
    let overflow_pkts: Vec<ScreenPacketInfo> = (0..SYN_PER_DST_CAP)
        .map(|i| {
            let k = dst_key_for_index(SYN_PER_DST_CAP + i);
            assert!(matches!(
                trigger_cookie_activation(&mut z_full, k, 100),
                SynFloodGate::MintChallenge
            ));
            syn_pkt(src, k.0, k.1)
        })
        .collect();
    let mut max_cookie_probes = 0usize;
    let mut sum_cookie_probes = 0usize;
    let t1 = Instant::now();
    for i in 0..ITERS {
        let idx = (i >> 1) & (SYN_PER_DST_CAP - 1);
        let pkt = if (i & 1) == 0 {
            &live_pkts[idx]
        } else {
            &overflow_pkts[idx]
        };
        let gate = z_full.syn_flood_gate(pkt, 100 * NANOS_PER_SEC, 100, true, false, true);
        assert!(matches!(gate, SynFloodGate::MintChallenge));
        let steps = z_full
            .syn_cookie_active_per_dst
            .as_ref()
            .unwrap()
            .last_probe_steps();
        max_cookie_probes = max_cookie_probes.max(steps);
        sum_cookie_probes += steps;
    }
    let elapsed_full_ns = t1.elapsed().as_nanos() as f64 / (ITERS as f64);
    let avg_cookie_probes = (sum_cookie_probes as f64) / (ITERS as f64);
    assert_eq!(
        z_full
            .syn_cookie_active_per_dst
            .as_ref()
            .unwrap()
            .backing_ptrs(),
        ptrs_full
    );
    assert!(
        avg_cookie_probes < 8.0 && max_cookie_probes < 128,
        "cookie map at cap must be O(1): avg={avg_cookie_probes:.2} max={max_cookie_probes}"
    );
    assert!(
        t1.elapsed().as_secs() < 10,
        "100k flood SYNs at cap took {:?} (expected O(1) ms)",
        t1.elapsed()
    );

    // --- 2) Sibling alarm-cadence map: 1 live entry vs 4096 live entries ---
    let mut p_alarm = ScreenProfile::default();
    p_alarm.syn_flood_threshold = 1_000_000;
    p_alarm.syn_flood_alarm_threshold = 1;
    p_alarm.syn_cookie = false;

    let mut za_one = ZoneScreenState::from_profile("trust", p_alarm.clone());
    assert!(trigger_alarm_band(&mut za_one, key0, 100));
    let ta0 = Instant::now();
    for _ in 0..ITERS {
        let gate = za_one.syn_flood_gate(&pkt0, 100 * NANOS_PER_SEC, 100, false, false, true);
        assert!(matches!(gate, SynFloodGate::Admit { alarm: false }));
    }
    let alarm_one_ns = ta0.elapsed().as_nanos() as f64 / (ITERS as f64);

    let mut za_full = ZoneScreenState::from_profile("trust", p_alarm);
    let ptrs_alarm = za_full
        .syn_alarm_last_emit_per_dst
        .as_ref()
        .unwrap()
        .backing_ptrs();
    for i in 0..SYN_PER_DST_CAP {
        assert!(trigger_alarm_band(&mut za_full, dst_key_for_index(i), 100));
    }
    // Prime CMS for overflow keys into alarm band.
    for pkt in &overflow_pkts {
        let _ = za_full.syn_flood_gate(pkt, 100 * NANOS_PER_SEC, 100, false, false, true);
        let _ = za_full.syn_flood_gate(pkt, 100 * NANOS_PER_SEC, 100, false, false, true);
    }
    let mut max_alarm_probes = 0usize;
    let mut sum_alarm_probes = 0usize;
    let ta1 = Instant::now();
    for i in 0..ITERS {
        let idx = (i >> 1) & (SYN_PER_DST_CAP - 1);
        let pkt = if (i & 1) == 0 {
            &live_pkts[idx]
        } else {
            &overflow_pkts[idx]
        };
        let gate = za_full.syn_flood_gate(pkt, 100 * NANOS_PER_SEC, 100, false, false, true);
        assert!(matches!(gate, SynFloodGate::Admit { alarm: false }));
        let steps = za_full
            .syn_alarm_last_emit_per_dst
            .as_ref()
            .unwrap()
            .last_probe_steps();
        max_alarm_probes = max_alarm_probes.max(steps);
        sum_alarm_probes += steps;
    }
    let alarm_full_ns = ta1.elapsed().as_nanos() as f64 / (ITERS as f64);
    let avg_alarm_probes = (sum_alarm_probes as f64) / (ITERS as f64);
    assert_eq!(
        za_full
            .syn_alarm_last_emit_per_dst
            .as_ref()
            .unwrap()
            .backing_ptrs(),
        ptrs_alarm
    );
    assert!(
        avg_alarm_probes < 8.0 && max_alarm_probes < 128,
        "alarm map at cap must be O(1): avg={avg_alarm_probes:.2} max={max_alarm_probes}"
    );

    eprintln!(
        "#19242 bench: cookie_1={elapsed_one_ns:.1}ns/pkt cookie_4096={elapsed_full_ns:.1}ns/pkt \
         (avg_probes={avg_cookie_probes:.2} max={max_cookie_probes}) | \
         alarm_1={alarm_one_ns:.1}ns/pkt alarm_4096={alarm_full_ns:.1}ns/pkt \
         (avg_probes={avg_alarm_probes:.2} max={max_alarm_probes})"
    );
}

#[test]
fn bounded_dst_ttl_map_wraparound_backward_shift_and_nonmonotonic_order_19242() {
    let mut map = BoundedDstTtlMap::with_seed(0x1924_2003_u64);
    let last_bucket = map.bucket_count() - 1; // 8191

    // Collect keys that hash directly to buckets 8191, 0, and 1 so we build a
    // cluster wrapping across `8191 -> 0 -> 1 -> 2` exercising both branches
    // (`dist_hole < dist_cur` true and false) of backward-shift deletion.
    let mut home_last = Vec::new();
    let mut home_zero = Vec::new();
    let mut home_one = Vec::new();
    let mut probe_idx = 0usize;
    while home_last.len() < 3 || home_zero.len() < 2 || home_one.len() < 1 {
        let k = dst_key_for_index(probe_idx);
        let h = map.home_bucket_for_test(&k);
        if h == last_bucket && home_last.len() < 3 {
            home_last.push(k);
        } else if h == 0 && home_zero.len() < 2 {
            home_zero.push(k);
        } else if h == 1 && home_one.len() < 1 {
            home_one.push(k);
        }
        probe_idx += 1;
    }

    // Insert home_last[0] at bucket 8191 with the earliest expiry (110), then
    // place home_zero[0] at bucket 0 (home=0, must NOT shift across 8191!),
    // home_last[1] at bucket 1 (home=8191, MUST shift across wrap to 8191!),
    // home_one[0] at bucket 2 (home=1, MUST shift to 1!), home_last[2] at
    // bucket 3 (home=8191, MUST shift to 2!), and home_zero[1] at bucket 4
    // (home=0, MUST shift to 3!).
    assert!(map.upsert(home_last[0], 100, 110));
    assert!(map.upsert(home_zero[0], 100, 200));
    assert!(map.upsert(home_last[1], 100, 200));
    assert!(map.upsert(home_one[0], 100, 200));
    assert!(map.upsert(home_last[2], 100, 200));
    assert!(map.upsert(home_zero[1], 100, 200));

    // Fill the remaining slots to 4096 with expiry 200 (skipping our 6 cluster
    // keys so home_last[0] stays the unique head at expiry 110).
    let cluster = [
        home_last[0],
        home_zero[0],
        home_last[1],
        home_one[0],
        home_last[2],
        home_zero[1],
    ];
    let mut fill_idx = 1_000_000usize;
    while map.len() < SYN_PER_DST_CAP {
        let k = dst_key_for_index(fill_idx);
        fill_idx += 1;
        if cluster.contains(&k) {
            continue;
        }
        assert!(map.upsert(k, 100, 200));
    }
    map.assert_invariants();

    // Evict home_last[0] (at bucket 8191) at t = 110 -> backward-shift deletion
    // MUST bridge the 8191 -> 0 wrap boundary while keeping home_zero[0] at 0.
    let replacement = dst_key_for_index(fill_idx);
    assert!(map.upsert(replacement, 110, 220));
    assert!(!map.is_active(&home_last[0], 110));
    assert!(map.is_active(&replacement, 110));
    for k in &cluster[1..] {
        assert!(
            map.is_active(k, 110),
            "wraparound survivor {k:?} must remain reachable after 8191->0 shift"
        );
    }
    map.assert_invariants();

    // Exercise arbitrary non-monotonic interior inserts & updates (cold path):
    // list invariants (strictly non-decreasing `until_secs`) must hold at every
    // step.
    let mut nm = BoundedDstTtlMap::with_seed(0x1924_2004_u64);
    let seq = [
        (0usize, 100u64, 300u64),
        (1, 100, 100),
        (2, 100, 200),
        (3, 100, 150),
        (4, 100, 250),
        (5, 100, 175),
        (6, 100, 225),
    ];
    for (i, now, until) in seq {
        assert!(nm.upsert(dst_key_for_index(i), now, until));
        nm.assert_invariants();
    }
    // Interior upward and downward updates.
    assert!(nm.upsert(dst_key_for_index(3), 100, 220));
    nm.assert_invariants();
    assert!(nm.upsert(dst_key_for_index(0), 100, 180));
    nm.assert_invariants();
    assert!(nm.upsert(dst_key_for_index(4), 100, 90));
    nm.assert_invariants();
    assert!(nm.upsert(dst_key_for_index(1), 100, 350));
    nm.assert_invariants();
}

#[test]
fn zone_profile_lifecycle_and_alarm_predicate_19242() {
    // (a) Default profile leaves both per-dst maps None (0 bytes allocated).
    let z_default = ZoneScreenState::from_profile("trust", ScreenProfile::default());
    assert!(z_default.syn_cookie_active_per_dst.is_none());
    assert!(z_default.syn_alarm_last_emit_per_dst.is_none());

    // (d) Junos default (`alarm_threshold >= attack_threshold`, e.g. 512 > 200
    // or 200 == 200) leaves `syn_alarm_last_emit_per_dst` None on both
    // `from_profile` and `reconcile_substate`.
    let mut p_junos_default = ScreenProfile::default();
    p_junos_default.syn_cookie = true;
    p_junos_default.syn_flood_threshold = 200;
    p_junos_default.syn_flood_alarm_threshold = 512;
    let mut z_junos = ZoneScreenState::from_profile("trust", p_junos_default);
    assert!(z_junos.syn_cookie_active_per_dst.is_some());
    assert!(z_junos.syn_alarm_last_emit_per_dst.is_none());
    z_junos.profile.syn_flood_alarm_threshold = 200; // equal -> still unreachable
    z_junos.reconcile_substate(false);
    assert!(z_junos.syn_alarm_last_emit_per_dst.is_none());
    z_junos.profile.syn_flood_alarm_threshold = 199; // strictly less -> allocates
    z_junos.reconcile_substate(false);
    assert!(z_junos.syn_alarm_last_emit_per_dst.is_some());

    // (b) & (c) Full lifecycle transitions via `ScreenState::update_profiles`:
    // alarm_without_drop true -> false, syn_flood_threshold 0 -> >0 -> 0, and
    // syn_cookie false -> true -> false.
    let mut state = ScreenState::new();
    state.update_syn_cookie_master_key(Some([0x55u8; 16]));
    let install = |state: &mut ScreenState, profile: ScreenProfile| {
        let mut m = FxHashMap::default();
        m.insert("trust".to_string(), profile);
        state.update_profiles(m);
    };

    // Start in audit mode (`alarm_without_drop = true`): both maps None.
    let mut p = ScreenProfile::default();
    p.syn_cookie = true;
    p.syn_flood_threshold = 4;
    p.syn_flood_alarm_threshold = 2;
    p.alarm_without_drop = true;
    install(&mut state, p.clone());
    {
        let z = state.zones.get("trust").unwrap();
        assert!(z.syn_cookie_active_per_dst.is_none());
        assert!(z.syn_alarm_last_emit_per_dst.is_none());
    }

    // Transition `alarm_without_drop: true -> false`: re-allocates both maps
    // and enforces per-dst alarms + cookie activation.
    p.alarm_without_drop = false;
    install(&mut state, p.clone());
    {
        let z = state.zones.get("trust").unwrap();
        assert!(z.syn_cookie_active_per_dst.is_some());
        assert!(z.syn_alarm_last_emit_per_dst.is_some());
    }
    let key = dst_key_for_index(42);
    let pkt = syn_pkt(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), key.0, key.1);
    // 3rd SYN crosses alarm_threshold=2 (<= attack_threshold=4) -> raises alarm.
    for _ in 0..3 {
        assert_eq!(state.check_packet("trust", &pkt, 100), ScreenVerdict::Pass);
    }
    assert!(state.take_syn_alarm_event());
    // 4th SYN still in alarm band (==4) -> suppressed by per-dst alarm map.
    assert_eq!(state.check_packet("trust", &pkt, 100), ScreenVerdict::Pass);
    assert!(!state.take_syn_alarm_event());
    // 5th SYN crosses attack_threshold=4 -> MintChallenge & activates key.
    assert!(matches!(
        state.check_packet("trust", &pkt, 100),
        ScreenVerdict::SynCookieChallenge(_)
    ));
    assert!(
        state
            .zones
            .get("trust")
            .unwrap()
            .is_syn_cookie_active_for_dst(key, 100)
    );

    // Transition `syn_cookie: true -> false` -> drops cookie map, keeps alarm map.
    p.syn_cookie = false;
    install(&mut state, p.clone());
    {
        let z = state.zones.get("trust").unwrap();
        assert!(z.syn_cookie_active_per_dst.is_none());
        assert!(z.syn_alarm_last_emit_per_dst.is_some());
    }

    // Transition `syn_cookie: false -> true` -> re-allocates cookie map.
    p.syn_cookie = true;
    install(&mut state, p.clone());
    assert!(
        state
            .zones
            .get("trust")
            .unwrap()
            .syn_cookie_active_per_dst
            .is_some()
    );

    // Transition `syn_flood_threshold: >0 -> 0 -> >0` -> drops both, then
    // re-allocates both.
    p.syn_flood_threshold = 0;
    install(&mut state, p.clone());
    {
        let z = state.zones.get("trust").unwrap();
        assert!(z.syn_cookie_active_per_dst.is_none());
        assert!(z.syn_alarm_last_emit_per_dst.is_none());
    }
    p.syn_flood_threshold = 4;
    install(&mut state, p);
    {
        let z = state.zones.get("trust").unwrap();
        assert!(z.syn_cookie_active_per_dst.is_some());
        assert!(z.syn_alarm_last_emit_per_dst.is_some());
    }
}
