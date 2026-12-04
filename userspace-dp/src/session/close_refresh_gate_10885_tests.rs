// #10885: closing-entry refresh is gated on close progress and direction.
//
// Before this, EVERY hit on a closing entry reset `last_seen_ns` and reapplied
// the close window (the slow-path `lookup`), the flow-cache keepalive
// (`touch_if_stale`) touched without close-state checks, and the GC companion
// probe (`companion_keeps_alive`) retained closed state without considering
// reset or FIN direction. Repeated matching traffic therefore kept RST/FIN
// state alive indefinitely.

// The gate: an RST-aborted entry never slides; a FIN half-close slides only
// from the non-FINed direction (`!fin_own`); companion retention allows a fresh
// non-FINed half to keep its FINed peer alive, but not vice versa. In-window
// close traffic still forwards — only the timer stops sliding.

// Loaded as a sibling submodule via `#[path]` from session/mod.rs.
//

use super::tests::{install_forward_reverse_pair, key_v4};
use super::*;
use crate::tcp_flags::{TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST};

const DATA: u32 = 100;

/// Distinct close windows so a half-close landing on the wrong one is named by
/// the value (same idiom as the #7342 fixtures).
const CLOSING_SECS: u64 = 7;
const TIME_WAIT_SECS: u64 = 150;

fn configured() -> SessionTimeouts {
    SessionTimeouts::default().with_tcp_session_windows(TcpSessionWindowSecs {
        initial: 45,
        closing: CLOSING_SECS,
        time_wait: TIME_WAIT_SECS,
        time_wait_session_ageout: false,
        time_wait_apply_to_half_closed: false,
        fin_invalidate_session: false,
    })
}

/// A flow first admitted by FIN has one FINed direction, not two: the reverse
/// companion receives the same install flags but must classify that FIN as its
/// peer's. This is necessary for the non-FINed side to keep a half-close alive.
#[test]
fn fresh_fin_install_seeds_the_observed_direction_10885() {
    let forward = key_v4();
    let mut table = SessionTable::new();
    let t0 = 10_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_FIN);

    let fwd = table.entry_by_key(&forward).expect("forward seed");
    assert!(fwd.fin_own);
    assert!(!fwd.fin_peer);
    let rev = table.entry_by_key(&reverse).expect("reverse seed");
    assert!(!rev.fin_own, "the companion did not observe a FIN itself");
    assert!(rev.fin_peer, "the companion knows its peer observed a FIN");

    // A packet from the actual non-FINed side still refreshes the seeded
    // half-close rather than being mistaken for a retransmission on both sides.
    let hit_ns = t0 + 1_000_000_000;
    assert!(table.lookup(&reverse, hit_ns, TCP_ACK).is_some());
    assert_eq!(
        table
            .entry_by_key(&reverse)
            .expect("reverse hit")
            .last_seen_ns,
        hit_ns
    );
}

/// Acceptance core: RST-aborted state reaps in ~2-4s even under hits at 1.5s
/// intervals (three orders of magnitude inside the old infinite hold).
///
/// RED pre-fix: each in-window hit re-stamps `last_seen_ns`, so the
/// post-hit assertion fails and neither half ever reaps.
#[test]
fn rst_hits_at_half_window_intervals_do_not_keep_state_alive_10885() {
    let forward = key_v4();
    let mut table = SessionTable::new();
    let t0 = 10_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_ACK);

    // The RST aborts both halves onto the 2s window, stamped at the RST.
    let rst_ns = t0 + 1_000_000_000;
    assert!(table.lookup(&forward, rst_ns, TCP_RST).is_some());
    for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
        let e = table.entry_by_key(key).expect("entry after rst");
        assert!(e.closing && e.reset, "{label}: a rst marks closing+reset");
        assert_eq!(e.last_seen_ns, rst_ns, "{label}: stamped at the rst");
        assert_eq!(
            e.expires_after_ns, TCP_RST_TIMEOUT_NS,
            "{label}: a rst aborts onto the 2s window"
        );
    }

    // In-window traffic still forwards (the fix gates the timer, not the hit)...
    let hit_ns = rst_ns + 1_500_000_000;
    table.last_gc_ns = hit_ns - SESSION_GC_INTERVAL_NS;
    let expired = table.expire_stale_entries(hit_ns);
    assert!(expired.is_empty(), "1.5s into a 2s window nothing reaps");
    assert!(table.lookup(&forward, hit_ns, TCP_ACK).is_some());
    assert!(table.lookup(&reverse, hit_ns, TCP_ACK).is_some());
    // ...but must NOT slide the abort window.
    for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
        assert_eq!(
            table
                .entry_by_key(key)
                .expect("live in-window")
                .last_seen_ns,
            rst_ns,
            "{label}: an in-window hit on a reset entry must not re-stamp last_seen"
        );
    }

    // At rst+3s — inside the ~2-4s acceptance bound — both halves reap despite
    // the continuous traffic above.
    let reap_ns = rst_ns + 3_000_000_000;
    assert!(
        table.lookup(&forward, reap_ns, TCP_ACK).is_none(),
        "traffic past the fixed RST deadline is no longer admitted"
    );
    table.last_gc_ns = reap_ns - SESSION_GC_INTERVAL_NS;
    let expired = table.expire_stale_entries(reap_ns);
    assert_eq!(
        expired.len(),
        2,
        "both reset halves must reap at rst+3s despite hits every 1.5s"
    );
    assert!(table.entry_by_key(&forward).is_none());
    assert!(table.entry_by_key(&reverse).is_none());
}

/// A FIN half-close slides only from the non-FINed direction on bare
/// ACKs: the peer may still be sending, while the FINed side's ACKs
/// must not extend the window. Data-bearing segments are the #14935
/// exception pinned separately below.
///
/// RED pre-fix: the FINed-side hit re-stamps `last_seen_ns`.
#[test]
fn half_close_slides_only_from_the_non_fined_direction_10885() {
    let forward = key_v4();
    let mut table = SessionTable::new();
    let t0 = 10_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_ACK);

    // Forward FINs: forward is the FINed side, reverse is not.
    let fin_ns = t0 + 1_000_000_000;
    assert!(table.lookup(&forward, fin_ns, TCP_FIN).is_some());
    assert!(
        table.entry_by_key(&forward).expect("fwd").fin_own,
        "precondition: the FINing direction records fin_own"
    );
    assert!(
        !table.entry_by_key(&reverse).expect("rev").fin_own,
        "precondition: the other direction has not FINed"
    );

    // FINed-side bare ACKs still forward in-window but do not slide...
    let fin_retrans_ns = fin_ns + 500_000_000;
    assert!(table.lookup_with_payload(&forward, fin_retrans_ns, TCP_FIN, 0).is_some());
    assert_eq!(
        table.entry_by_key(&forward).expect("fwd").last_seen_ns,
        fin_ns,
        "a retransmitted FIN from the same direction must not slide"
    );
    let fwd_hit_ns = fin_ns + 1_000_000_000;
    assert!(table.lookup_with_payload(&forward, fwd_hit_ns, TCP_ACK, 0).is_some());
    assert_eq!(
        table.entry_by_key(&forward).expect("fwd").last_seen_ns,
        fin_ns,
        "bare ACKs from the FINed direction must not slide the close window"
    );

    // ...while the non-FINed direction keeps sliding (legitimate half-close).
    let rev_hit_ns = fin_ns + 2_000_000_000;
    assert!(table.lookup_with_payload(&reverse, rev_hit_ns, TCP_ACK, 0).is_some());
    assert_eq!(
        table.entry_by_key(&reverse).expect("rev").last_seen_ns,
        rev_hit_ns,
        "hits from the non-FINed direction must keep sliding the half-close window"
    );
}

/// #14935: data-bearing segments re-stamp a CLOSING entry from EITHER
/// direction (including the FIN-owning side still draining), at intervals
/// past FIN+30s both halves stay alive, and once data stops both reap at
/// last-data + closing window. Bare ACKs keep the fixed fuse.
///
/// RED pre-fix (payload ignored): the FINed-side data hit does not
/// re-stamp, so the first assertion fails and the pair reaps mid-transfer.
#[test]
fn data_bearing_segments_restamp_closing_past_fuse_14935() {
    let forward = key_v4();
    let mut table = SessionTable::new();
    table.set_timeouts(configured());
    let t0 = 10_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_ACK);
    let fin_ns = t0 + 1_000_000_000;
    assert!(table.lookup(&forward, fin_ns, TCP_FIN).is_some());
    let data1 = fin_ns + 3_000_000_000;
    assert!(table.lookup_with_payload(&forward, data1, TCP_ACK | TCP_PSH, DATA).is_some());
    assert_eq!(
        table.entry_by_key(&forward).expect("fwd").last_seen_ns, data1,
        "data from the FINed direction must re-stamp the CLOSING entry"
    );
    assert_eq!(
        table.entry_by_key(&forward).expect("fwd").expires_after_ns,
        CLOSING_SECS * 1_000_000_000,
        "payload refresh stays on the CLOSING window, not established"
    );
    let data2 = fin_ns + 5_000_000_000;
    assert!(table.lookup_with_payload(&reverse, data2, TCP_ACK | TCP_PSH, DATA).is_some());
    assert_eq!(table.entry_by_key(&reverse).expect("rev").last_seen_ns, data2);
    let ack_ns = fin_ns + 6_000_000_000;
    assert!(table.lookup_with_payload(&forward, ack_ns, TCP_ACK, 0).is_some());
    assert_eq!(
        table.entry_by_key(&forward).expect("fwd").last_seen_ns, data1,
        "bare ACK from FINed side keeps the fixed fuse"
    );
    let mut now = data2;
    for _ in 0..6 {
        now += 3_000_000_000;
        assert!(table.lookup_with_payload(&forward, now, TCP_ACK | TCP_PSH, DATA).is_some(),
            "FINed-side data at {now} must still be admitted past the fuse");
        assert!(table.lookup_with_payload(&reverse, now, TCP_ACK | TCP_PSH, DATA).is_some());
        table.last_gc_ns = now - SESSION_GC_INTERVAL_NS;
        let expired = table.expire_stale_entries(now);
        assert!(expired.is_empty(), "active closing flow must not reap at {now}");
    }
    assert!(now > fin_ns + CLOSING_SECS * 1_000_000_000, "test must cross the fuse");
    let reap_ns = now + CLOSING_SECS * 1_000_000_000 + SESSION_GC_INTERVAL_NS_FOR_TEST + 1;
    table.last_gc_ns = reap_ns - SESSION_GC_INTERVAL_NS;
    let expired = table.expire_stale_entries(reap_ns);
    assert_eq!(expired.len(), 2, "quiet closing pair reaps at last-data+window");
}

/// #14935: TIME_WAIT (both FINs) and RST keep the fixed fuse even on
/// data-bearing segments.
#[test]
fn time_wait_and_rst_data_do_not_slide_14935() {
    let forward = key_v4();
    let t0 = 10_000_000_000u64;
    let mut table = SessionTable::new();
    table.set_timeouts(configured());
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_ACK);
    assert!(table.lookup(&forward, t0 + 1_000_000_000, TCP_FIN).is_some());
    let fin2 = t0 + 2_000_000_000;
    assert!(table.lookup(&reverse, fin2, TCP_FIN).is_some());
    let hit = fin2 + 1_000_000_000;
    assert!(table.lookup_with_payload(&forward, hit, TCP_ACK | TCP_PSH, DATA).is_some());
    assert!(table.lookup_with_payload(&reverse, hit, TCP_ACK | TCP_PSH, DATA).is_some());
    for (label, key) in [("fwd", &forward), ("rev", &reverse)] {
        assert_eq!(table.entry_by_key(key).expect(label).last_seen_ns, fin2,
            "{label}: TIME_WAIT data must not slide");
    }
    let mut table = SessionTable::new();
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_ACK);
    let rst_ns = t0 + 1_000_000_000;
    assert!(table.lookup(&forward, rst_ns, TCP_RST).is_some());
    let hit = rst_ns + 1_000_000_000;
    assert!(table.lookup_with_payload(&forward, hit, TCP_ACK | TCP_PSH, DATA).is_some());
    assert!(table.lookup_with_payload(&reverse, hit, TCP_ACK | TCP_PSH, DATA).is_some());
    for (label, key) in [("fwd", &forward), ("rev", &reverse)] {
        assert_eq!(table.entry_by_key(key).expect(label).last_seen_ns, rst_ns,
            "{label}: RST data must not slide");
    }
}

/// #14935: flow-cache keepalive with payload progress re-stamps the
/// FINed side of a half-close; without payload it stays frozen, and
/// TIME_WAIT/RST stay frozen even with payload.
#[test]
fn flow_cache_payload_keepalive_restamps_closing_14935() {
    let forward = key_v4();
    let t0 = 10_000_000_000u64;
    let mut table = SessionTable::new();
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_ACK);
    let fin_ns = t0 + 1_000_000_000;
    assert!(table.lookup(&forward, fin_ns, TCP_FIN).is_some());
    let ka_ns = fin_ns + 8_000_000_000;
    assert!(table.touch_if_stale_with_payload(&forward, ka_ns, TCP_ACK, 0));
    assert_eq!(table.entry_by_key(&forward).expect("fwd").last_seen_ns, fin_ns);
    assert!(table.touch_if_stale_with_payload(&forward, ka_ns, TCP_ACK | TCP_PSH, DATA));
    assert_eq!(table.entry_by_key(&forward).expect("fwd").last_seen_ns, ka_ns,
        "payload keepalive must re-stamp the FINed side");
    let _ = reverse;
    let mut table = SessionTable::new();
    table.set_timeouts(configured());
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_ACK);
    assert!(table.lookup(&forward, t0 + 1_000_000_000, TCP_FIN).is_some());
    let fin2 = t0 + 2_000_000_000;
    assert!(table.lookup(&reverse, fin2, TCP_FIN).is_some());
    let ka2 = fin2 + 40_000_000_000;
    assert!(table.touch_if_stale_with_payload(&forward, ka2, TCP_ACK | TCP_PSH, DATA));
    assert_eq!(table.entry_by_key(&forward).expect("fwd").last_seen_ns, fin2,
        "TIME_WAIT payload keepalive must not slide");
}

/// Once both directions have FINed (TIME_WAIT) neither side slides.
///
/// RED pre-fix: both hits re-stamp.
#[test]
fn time_wait_hits_do_not_slide_either_half_10885() {
    let forward = key_v4();
    let mut table = SessionTable::new();
    table.set_timeouts(configured());
    let t0 = 10_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_ACK);

    assert!(
        table
            .lookup(&forward, t0 + 1_000_000_000, TCP_FIN)
            .is_some()
    );
    // The second FIN is close progress: it stamps BOTH halves (matched entry
    // plus the #4109 companion propagation) onto the TIME_WAIT window.
    let fin2_ns = t0 + 2_000_000_000;
    assert!(table.lookup(&reverse, fin2_ns, TCP_FIN).is_some());
    for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
        let e = table.entry_by_key(key).expect("entry after second fin");
        assert_eq!(
            e.expires_after_ns,
            TIME_WAIT_SECS * 1_000_000_000,
            "{label}: precondition: both FINed is TIME_WAIT"
        );
        assert_eq!(
            e.last_seen_ns, fin2_ns,
            "{label}: precondition: the completing FIN stamps"
        );
    }

    let hit_ns = t0 + 3_000_000_000;
    assert!(table.lookup(&forward, hit_ns, TCP_ACK).is_some());
    assert!(table.lookup(&reverse, hit_ns, TCP_ACK).is_some());
    for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
        assert_eq!(
            table
                .entry_by_key(key)
                .expect("live in-window")
                .last_seen_ns,
            fin2_ns,
            "{label}: TIME_WAIT hits must not slide either half"
        );
    }
}

/// Control: reordered pre-FIN data (plain ACKs on an open entry) still
/// refreshes, and close progress (a FIN / the completing second FIN) still
/// stamps. Guards against an over-broad gate that stops all closing refresh.
///
/// GREEN pre- and post-fix by design.
#[test]
fn pre_fin_data_and_close_progress_still_refresh_10885() {
    let forward = key_v4();
    let mut table = SessionTable::new();
    table.set_timeouts(configured());
    let t0 = 10_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_ACK);

    // Open-entry data slides the idle window.
    let data_ns = t0 + 5_000_000_000;
    assert!(table.lookup(&forward, data_ns, TCP_ACK).is_some());
    assert_eq!(
        table.entry_by_key(&forward).expect("fwd").last_seen_ns,
        data_ns,
        "pre-FIN data must keep refreshing an open entry"
    );

    // The first FIN is close progress: it stamps and demotes to CLOSING.
    let fin1_ns = t0 + 6_000_000_000;
    assert!(table.lookup(&forward, fin1_ns, TCP_FIN).is_some());
    let e = table.entry_by_key(&forward).expect("fwd after fin");
    assert_eq!(e.last_seen_ns, fin1_ns, "the closing FIN must stamp");
    assert_eq!(
        e.expires_after_ns,
        CLOSING_SECS * 1_000_000_000,
        "one FIN is CLOSING"
    );

    // The completing second FIN is close progress too: it stamps TIME_WAIT.
    let fin2_ns = t0 + 7_000_000_000;
    assert!(table.lookup(&reverse, fin2_ns, TCP_FIN).is_some());
    let e = table.entry_by_key(&reverse).expect("rev after second fin");
    assert_eq!(e.last_seen_ns, fin2_ns, "the completing FIN must stamp");
    assert_eq!(
        e.expires_after_ns,
        TIME_WAIT_SECS * 1_000_000_000,
        "a FIN in both directions is TIME_WAIT"
    );
}

/// The flow-cache keepalive reports a closing entry live (it still serves
/// in-window traffic) but must not re-stamp it — except from the non-FINed
/// direction of a half-close, mirroring the slow path.
///
/// RED pre-fix: the reset and FINed-side touches re-stamp.
#[test]
fn flow_cache_keepalive_respects_close_state_10885() {
    // A reset entry: live, but frozen. The 2s window's staleness threshold is
    // 0.5s, so a touch at +1s is stale-eligible and would re-stamp pre-fix.
    let forward = key_v4();
    let mut table = SessionTable::new();
    let t0 = 10_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_ACK);
    let rst_ns = t0 + 1_000_000_000;
    assert!(table.lookup(&forward, rst_ns, TCP_RST).is_some());
    let ka_ns = rst_ns + 1_000_000_000;
    for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
        assert!(
            table.touch_if_stale(key, ka_ns),
            "{label}: a reset entry inside its window is still live"
        );
        assert_eq!(
            table.entry_by_key(key).expect("live").last_seen_ns,
            rst_ns,
            "{label}: the keepalive must not slide a reset entry"
        );
    }

    // A FIN half-close: the FINed side is frozen, the non-FINed side slides.
    // The default 30s close window's threshold is 7.5s; +8s is stale-eligible.
    let mut table = SessionTable::new();
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_ACK);
    let fin_ns = t0 + 1_000_000_000;
    assert!(table.lookup(&forward, fin_ns, TCP_FIN).is_some());
    let ka_ns = fin_ns + 8_000_000_000;
    assert!(table.touch_if_stale(&forward, ka_ns));
    assert_eq!(
        table.entry_by_key(&forward).expect("fwd").last_seen_ns,
        fin_ns,
        "the keepalive must not slide the FINed side of a half-close"
    );
    assert!(table.touch_if_stale(&reverse, ka_ns));
    assert_eq!(
        table.entry_by_key(&reverse).expect("rev").last_seen_ns,
        ka_ns,
        "the keepalive must keep sliding the non-FINed side of a half-close"
    );
}

/// Companion retention follows close direction: a live non-FINed half may
/// keep its FINed peer alive, but traffic on the FINed side cannot keep the
/// non-FINed peer alive. RST has no half-close companion retention.
#[test]
fn companion_retention_respects_close_state_and_direction_10885() {
    let forward = key_v4();
    let t0 = 10_000_000_000u64;

    // Legitimate half-close: traffic from the non-FINed reverse direction
    // slides its own window and keeps the FINed forward half alive.
    let mut table = SessionTable::new();
    table.set_timeouts(configured());
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_ACK);
    let fin_ns = t0 + 1_000_000_000;
    assert!(table.lookup(&forward, fin_ns, TCP_FIN).is_some());
    let active_ns = t0 + 10_000_000_000; // FINed half is past its 7s window.
    for hit_ns in [t0 + 4_000_000_000, t0 + 7_000_000_000, active_ns] {
        assert!(
            table.lookup(&reverse, hit_ns, TCP_ACK).is_some(),
            "non-FINed direction stays active throughout the close window"
        );
    }
    table.last_gc_ns = active_ns - SESSION_GC_INTERVAL_NS;
    let _ = table.expire_stale_entries(active_ns);
    assert_eq!(
        table
            .entry_by_key(&forward)
            .expect("retained FINed half")
            .last_seen_ns,
        active_ns,
        "fresh non-FINed companion may keep the FINed half alive"
    );

    // Reverse direction is now quiet. A cache keepalive on the FINed forward
    // side must neither stamp it nor make it a fresh companion for reverse.
    let fin_side_ns = active_ns + 2_000_000_000;
    assert!(table.touch_if_stale(&forward, fin_side_ns));
    assert_eq!(
        table.entry_by_key(&forward).expect("live").last_seen_ns,
        active_ns,
        "a FINed-side keepalive must not re-stamp the retained half"
    );

    // Once the actual non-FINed activity expires, both halves age out despite
    // the FIN-side cache hit; the companion probe cannot make freshness.
    let idle_ns = active_ns + CLOSING_SECS * 1_000_000_000 + SESSION_GC_INTERVAL_NS_FOR_TEST + 1;
    table.last_gc_ns = idle_ns - SESSION_GC_INTERVAL_NS;
    let expired = table.expire_stale_entries(idle_ns);
    assert_eq!(expired.len(), 2, "both quiet half-close entries reap");
    assert!(table.entry_by_key(&forward).is_none());
    assert!(table.entry_by_key(&reverse).is_none());

    // Reset is never extended by companion retention, even if just one half
    // had recent activity at the time of the RST.
    let mut table = SessionTable::new();
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_ACK);
    let rst_ns = t0 + 1_000_000_000;
    assert!(table.lookup(&forward, rst_ns, TCP_RST).is_some());
    let reset_idle_ns = rst_ns + TCP_RST_TIMEOUT_NS + SESSION_GC_INTERVAL_NS_FOR_TEST + 1;
    table.last_gc_ns = reset_idle_ns - SESSION_GC_INTERVAL_NS;
    let expired = table.expire_stale_entries(reset_idle_ns);
    assert_eq!(expired.len(), 2, "reset halves reap on the abort window");
    assert!(table.entry_by_key(&forward).is_none());
    assert!(table.entry_by_key(&reverse).is_none());
}

/// #13682 (D12-13) retargeted in #17092: the pre-verdict probe is now the
/// fully read-only authority lookup (`Defer::All`, #13938) — the former
/// close-only deferring lookup had no production caller.
/// A foreign-zone RST/FIN that will be dropped must not slide a closing
/// entry's deadline while it waits, nor stamp any close state.
///
/// RED pre-#13938-fix: the deferring RST/FIN hits below re-stamp the
/// reverse half.
#[test]
fn deferring_lookup_foreign_close_segments_do_not_slide_closing_13682() {
    let forward = key_v4();
    let mut table = SessionTable::new();
    table.set_timeouts(configured());
    let t0 = 10_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_ACK);

    // Owner FIN half-closes: forward is FINed, reverse is the non-FINed half.
    let fin_ns = t0 + 1_000_000_000;
    assert!(table.lookup(&forward, fin_ns, TCP_FIN).is_some());
    let rev_before = table.entry_by_key(&reverse).expect("reverse half-close");
    assert!(!rev_before.fin_own && !rev_before.reset && rev_before.closing);
    let rev_stamp = rev_before.last_seen_ns;
    let rev_window = rev_before.expires_after_ns;

    // A foreign RST/FIN pair arrives through the read-only authority probe
    // (pre-verdict). The verdict will drop them; they must not slide the
    // deadline.
    for (label, flags) in [("rst", TCP_RST), ("fin", TCP_FIN)] {
        let hit_ns = rev_stamp + 1_000_000_000;
        assert!(matches!(
            table.lookup_with_origin_deferring_authority_with_payload(&reverse, hit_ns, flags, 0),
            SessionExpiryProbe::Live(_)
        ));
        let rev = table.entry_by_key(&reverse).expect("reverse after deferring hit");
        assert_eq!(
            rev.last_seen_ns, rev_stamp,
            "{label}: a deferred (pre-verdict) close segment must not slide the closing deadline"
        );
        assert_eq!(
            rev.expires_after_ns, rev_window,
            "{label}: a deferred close segment must not re-apply the close window"
        );
        assert!(
            !rev.fin_own && !rev.reset,
            "{label}: the read-only probe must not stamp close state either"
        );
    }

    // Control: ordinary (non-closing) traffic from the non-FINed direction
    // through the Owner replay (production `Defer::None` path) still slides
    // the half-close, exactly as the inline path does (#10885) — the gate
    // targets closing segments, not lookups themselves.
    let ack_ns = rev_stamp + 2_000_000_000;
    table.apply_deferred_owner_hit(&reverse, ack_ns, TCP_ACK);
    assert_eq!(
        table.entry_by_key(&reverse).expect("reverse ack").last_seen_ns,
        ack_ns,
        "control: non-closing Owner replay still refreshes the half-close"
    );
}

/// The same FIN that cannot extend a foreign entry's deadline must still
/// be applied after an Owner verdict via the production replay
/// (`apply_deferred_owner_hit`, #17092 retarget). This pins owner-path
/// parity when close progress arrives on the non-FINed half of a
/// half-closed pair.
#[test]
fn deferred_owner_fin_still_advances_half_close_to_time_wait_13682() {
    let forward = key_v4();
    let mut table = SessionTable::new();
    table.set_timeouts(configured());
    let t0 = 20_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_ACK);

    let first_fin_ns = t0 + 1_000_000_000;
    assert!(table.lookup(&forward, first_fin_ns, TCP_FIN).is_some());
    let second_fin_ns = t0 + 2_000_000_000;
    assert!(matches!(
        table.lookup_with_origin_deferring_authority_with_payload(&reverse, second_fin_ns, TCP_FIN, 0),
        SessionExpiryProbe::Live(_)
    ));
    let before_owner_apply = table.entry_by_key(&reverse).expect("deferred reverse");
    assert!(!before_owner_apply.fin_own);
    assert_eq!(before_owner_apply.last_seen_ns, first_fin_ns);

    table.apply_deferred_owner_hit(&reverse, second_fin_ns, TCP_FIN);

    for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
        let entry = table.entry_by_key(key).expect("live time-wait half");
        assert_eq!(entry.last_seen_ns, second_fin_ns, "{label}: owner FIN stamped");
        assert_eq!(
            entry.expires_after_ns,
            TIME_WAIT_SECS * 1_000_000_000,
            "{label}: owner FIN advanced both halves to TIME_WAIT"
        );
    }
}

/// #14937 (shared-scope / deferred-owner path): a CLOSING entry hit
/// through the deferring-authority lookup with payload, then replayed
/// via `apply_deferred_owner_hit_with_payload`, re-stamps from the
/// FINed direction. The payload-less replay (the removed shim's
/// behavior) must NOT slide — this is the fabric/shared-scope leg
/// that stayed frozen while direct hits slid.
///
/// RED on the payload-less replay alone: `last_seen_ns` stays at FIN.
#[test]
fn deferred_owner_payload_replay_restamps_closing_14937() {
    let forward = key_v4();
    let mut table = SessionTable::new();
    table.set_timeouts(configured());
    let t0 = 30_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_ACK);
    let fin_ns = t0 + 1_000_000_000;
    assert!(table.lookup(&forward, fin_ns, TCP_FIN).is_some());
    let hit_ns = fin_ns + 3_000_000_000;
    assert!(matches!(
        table.lookup_with_origin_deferring_authority_with_payload(
            &forward, hit_ns, TCP_ACK | TCP_PSH, DATA
        ),
        SessionExpiryProbe::Live(_)
    ));
    assert_eq!(
        table.entry_by_key(&forward).expect("fwd").last_seen_ns, fin_ns,
        "deferring probe is read-only even with payload"
    );
    table.apply_deferred_owner_hit_with_payload(&forward, hit_ns, TCP_ACK | TCP_PSH, 0);
    assert_eq!(
        table.entry_by_key(&forward).expect("fwd").last_seen_ns, fin_ns,
        "payload-less owner replay must not slide the FINed side"
    );
    table.apply_deferred_owner_hit_with_payload(&forward, hit_ns, TCP_ACK | TCP_PSH, DATA);
    let e = table.entry_by_key(&forward).expect("fwd after replay");
    assert_eq!(e.last_seen_ns, hit_ns, "payload owner replay must re-stamp CLOSING");
    assert_eq!(
        e.expires_after_ns,
        CLOSING_SECS * 1_000_000_000,
        "payload replay stays on the CLOSING window"
    );
    let _ = reverse;
}

/// #14937 (belt-and-braces): even when every hit misses payload
/// progress (payload_len=0 throughout — the unstamped-worker case),
/// a CLOSING pair whose forward counters keep advancing must not be
/// reaped as idle. Traffic is FINed-side only, so
/// `companion_keeps_alive` refuses (FIN-owning companion) — only the
/// counters check saves the pair. Once accounting stops, both
/// halves reap.
///
/// RED without the expiry retention: the pair reaps at FIN+window.
#[test]
fn closing_counters_retention_keeps_active_pair_14937() {
    let forward = key_v4();
    let mut table = SessionTable::new();
    table.set_timeouts(configured());
    let t0 = 40_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_ACK);
    let fin_ns = t0 + 1_000_000_000;
    assert!(table.lookup(&forward, fin_ns, TCP_FIN).is_some());
    let mut now = fin_ns;
    for _ in 0..4 {
        now += 3_000_000_000;
        // GC first (1s cadence in production): the counters check
        // must retain the crossed half before the next hit's
        // live-deadline gate would refuse it.
        table.last_gc_ns = now - SESSION_GC_INTERVAL_NS;
        let expired = table.expire_stale_entries(now);
        assert!(
            expired.is_empty(),
            "active CLOSING pair must not reap at {now} (counters retention)"
        );
        assert!(table.lookup_with_payload(&forward, now, TCP_ACK, 0).is_some());
        table.account_packet(&forward, 1500, TCP_ACK, 0);
    }
    assert!(now > fin_ns + CLOSING_SECS * 1_000_000_000);
    assert!(
        table.session_counters(&forward).is_some_and(|c| c.fwd_packets + c.rev_packets > 0),
        "fixture: forward counters must prove traffic"
    );
    // Quiet: first quiet GC observes the last counter advance and
    // retains once; the next sees static counters and reaps both.
    let reap_ns = now + CLOSING_SECS * 1_000_000_000 + SESSION_GC_INTERVAL_NS_FOR_TEST + 1;
    table.last_gc_ns = reap_ns - SESSION_GC_INTERVAL_NS;
    let _ = table.expire_stale_entries(reap_ns);
    let reap2_ns = reap_ns + CLOSING_SECS * 1_000_000_000 + SESSION_GC_INTERVAL_NS_FOR_TEST;
    table.last_gc_ns = reap2_ns - SESSION_GC_INTERVAL_NS;
    let expired = table.expire_stale_entries(reap2_ns);
    assert_eq!(expired.len(), 2, "quiet CLOSING pair reaps together");
    let _ = reverse;
}

/// #16489 mode 0 (control): a CLOSING pair with NO accounted packets
/// at all reaps at FIN+window+GC. This shape was already correct
/// pre-fix (total==0 short-circuits the retention) and must stay so.
#[test]
fn closing_idle_no_counters_reaps_at_window_16489() {
    let forward = key_v4();
    let mut table = SessionTable::new();
    table.set_timeouts(configured());
    let t0 = 50_000_000_000u64;
    let _reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_ACK);
    let fin_ns = t0 + 1_000_000_000;
    assert!(table.lookup(&forward, fin_ns, TCP_FIN).is_some());
    let reap_ns = fin_ns + CLOSING_SECS * 1_000_000_000 + SESSION_GC_INTERVAL_NS_FOR_TEST + 1;
    table.last_gc_ns = reap_ns - SESSION_GC_INTERVAL_NS;
    let expired = table.expire_stale_entries(reap_ns);
    assert_eq!(expired.len(), 2, "mode0: silent pair with no counters reaps at FIN+window");
}

/// #16489 mode 1: pre-FIN data only, then silence. The historic
/// volume (and the FIN packet itself, accounted after its lookup as
/// in production) must NOT manufacture freshness: the pair reaps at
/// FIN+window+GC, not one window later.
///
/// RED pre-fix: `closing_counters_seen` starts at 0, so the first
/// crossed expiry check sees total>baseline and retains once.
#[test]
fn closing_idle_pre_fin_data_reaps_at_window_16489() {
    let forward = key_v4();
    let mut table = SessionTable::new();
    table.set_timeouts(configured());
    let t0 = 60_000_000_000u64;
    let _reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_ACK);
    // Pre-FIN traffic in both directions.
    table.account_packet(&forward, 1500, TCP_ACK, 0);
    table.account_packet(&_reverse, 1500, TCP_ACK, 0);
    let fin_ns = t0 + 1_000_000_000;
    assert!(table.lookup(&forward, fin_ns, TCP_FIN).is_some());
    // The FIN packet itself is accounted after its forwarding pass.
    table.account_packet(&forward, 60, TCP_FIN, 0);
    let reap_ns = fin_ns + CLOSING_SECS * 1_000_000_000 + SESSION_GC_INTERVAL_NS_FOR_TEST + 1;
    table.last_gc_ns = reap_ns - SESSION_GC_INTERVAL_NS;
    let expired = table.expire_stale_entries(reap_ns);
    assert_eq!(expired.len(), 2, "mode1: pre-FIN volume must not retain a silent CLOSING pair past one window");
}

/// #16489 mode 2: only the FIN packet accounted, then silence.
/// Same expectation as mode 1.
///
/// RED pre-fix for the same zero-baseline reason.
#[test]
fn closing_idle_fin_only_reaps_at_window_16489() {
    let forward = key_v4();
    let mut table = SessionTable::new();
    table.set_timeouts(configured());
    let t0 = 70_000_000_000u64;
    let _reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_ACK);
    let fin_ns = t0 + 1_000_000_000;
    assert!(table.lookup(&forward, fin_ns, TCP_FIN).is_some());
    table.account_packet(&forward, 60, TCP_FIN, 0);
    let reap_ns = fin_ns + CLOSING_SECS * 1_000_000_000 + SESSION_GC_INTERVAL_NS_FOR_TEST + 1;
    table.last_gc_ns = reap_ns - SESSION_GC_INTERVAL_NS;
    let expired = table.expire_stale_entries(reap_ns);
    assert_eq!(expired.len(), 2, "mode2: FIN-only accounting must not retain a silent CLOSING pair past one window");
}

/// #16489: a synced import that arrives CLOSING with carried counters
/// baselines at that total, so the peer's pre-close volume does not
/// grant an extra window after failover; genuine post-import packets
/// still retain via the #14937 check.
#[test]
fn closing_synced_import_baselines_at_carried_total_16489() {
    use super::ctx::SessionInstall;
    use super::tests::{decision, metadata};
    let forward = key_v4();
    let reverse = reverse_session_key(&forward, NatDecision::default());
    let mut table = SessionTable::new();
    table.set_timeouts(configured());
    let t0 = 80_000_000_000u64;
    let mk = |key: SessionKey, is_reverse: bool| SessionInstall {
        key,
        decision: decision(),
        metadata: {
            let mut m = metadata();
            m.is_reverse = is_reverse;
            m
        },
        source_nat_static: None,
        origin: SessionOrigin::SyncImport,
        now_ns: t0,
        protocol: PROTO_TCP,
        tcp_flags: TCP_ACK,
        generation: 0,
        session_id: 0,
        tcp_close_class: TcpCloseClass::Closing.to_wire(),
        tcp_handshake_state: 0,
            persistent_lease_hold: None,
        fwd_packets: 5,
        rev_packets: 3,
    };
    assert!(table.upsert_synced_with_origin(mk(forward.clone(), false), false));
    assert!(table.upsert_synced_with_origin(mk(reverse.clone(), true), false));
    let fwd = table.entry_by_key(&forward).expect("imported forward");
    assert!(fwd.closing && !fwd.reset, "fixture: imported pair is CLOSING");
    assert_eq!(fwd.closing_counters_seen, 8, "baseline seeds at the carried total");
    // Silent: reaps one close window after import.
    let reap_ns = t0 + CLOSING_SECS * 1_000_000_000 + SESSION_GC_INTERVAL_NS_FOR_TEST + 1;
    table.last_gc_ns = reap_ns - SESSION_GC_INTERVAL_NS;
    let expired = table.expire_stale_entries(reap_ns);
    assert_eq!(expired.len(), 2, "silent imported CLOSING pair reaps at one window");
}

/// #19086: `companion_keeps_alive` must honour the expiring row's terminal
/// state (RST or both-FIN TIME_WAIT), so a mixed-state established companion
/// never slides a TIME_WAIT forward's `last_seen_ns` or keeps it past its
/// fixed fuse, while normal ESTABLISHED and single-FIN half-close companions
/// remain kept alive.
#[test]
fn companion_keeps_alive_honours_both_fin_time_wait_and_preserves_established_19086() {
    use super::ctx::SessionInstall;
    use super::tests::{decision, metadata};

    const SEC: u64 = 1_000_000_000;

    // Part 1: TIME_WAIT (both-FIN) forward + imported ESTABLISHED non-closing reverse.
    let forward = key_v4();
    let mut table = SessionTable::new();
    table.set_timeouts(configured());
    let t0 = 100 * SEC;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_ACK);

    let t_fin1 = t0 + SEC;
    let t_fin2 = t0 + 2 * SEC;
    assert!(table.lookup(&forward, t_fin1, TCP_FIN | TCP_ACK).is_some());
    assert!(table.lookup(&reverse, t_fin2, TCP_FIN | TCP_ACK).is_some());
    {
        let fwd = table.entry_by_key(&forward).expect("TIME_WAIT forward");
        assert!(fwd.closing && fwd.fin_own && fwd.fin_peer && !fwd.reset);
        assert_eq!(fwd.last_seen_ns, t_fin2);
        assert_eq!(fwd.expires_after_ns, TIME_WAIT_SECS * SEC);
    }

    // Reverse half is absent, then a delayed pre-close import installs an
    // ESTABLISHED non-closing reverse with a newer `last_seen_ns`.
    table.delete(&reverse);
    let t_import = t_fin2 + 50 * SEC;
    assert!(table.upsert_synced_with_origin(
        SessionInstall {
            key: reverse.clone(),
            decision: decision(),
            metadata: {
                let mut m = metadata();
                m.is_reverse = true;
                m
            },
            source_nat_static: None,
            origin: SessionOrigin::SyncImport,
            now_ns: t_import,
            protocol: PROTO_TCP,
            tcp_flags: TCP_ACK,
            generation: 0,
            session_id: 0,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 1,
            rev_packets: 1,
        },
        false,
    ));
    {
        let rev = table.entry_by_key(&reverse).expect("imported established reverse");
        assert!(rev.established && !rev.handshake_pending && !rev.closing && !rev.reset);
        assert_eq!(rev.last_seen_ns, t_import);
    }

    // Cross the TIME_WAIT forward's fixed fuse while the imported reverse is
    // still well inside its established window.
    let reap_ns = t_fin2 + TIME_WAIT_SECS * SEC + SESSION_GC_INTERVAL_NS_FOR_TEST + 1;
    table.last_gc_ns = reap_ns - SESSION_GC_INTERVAL_NS;
    let expired = table.expire_stale_entries(reap_ns);
    assert!(
        table.entry_by_key(&forward).is_none(),
        "#19086: TIME_WAIT forward must reap at its fixed fuse despite an ESTABLISHED reverse (last_seen_ns={:?})",
        table.entry_by_key(&forward).map(|e| e.last_seen_ns)
    );
    assert!(
        expired.iter().any(|d| d.key == forward),
        "#19086: TIME_WAIT forward must emit its expiry delta at the fixed fuse"
    );

    // Part 2 (control): a normal non-terminal ESTABLISHED forward IS kept alive
    // by its active ESTABLISHED reverse companion.
    let mut est_table = SessionTable::new();
    let est_fwd = key_v4();
    let est_rev = install_forward_reverse_pair(&mut est_table, &est_fwd, t0, TCP_ACK);
    let est_window = est_table.entry_by_key(&est_fwd).expect("est fwd").expires_after_ns;
    let t_rev_hit = t0 + est_window / 2;
    assert!(est_table.lookup(&est_rev, t_rev_hit, TCP_ACK).is_some());
    let est_check_ns = t0 + est_window + SESSION_GC_INTERVAL_NS_FOR_TEST + 1;
    est_table.last_gc_ns = est_check_ns - SESSION_GC_INTERVAL_NS;
    let est_expired = est_table.expire_stale_entries(est_check_ns);
    assert!(est_expired.is_empty(), "control: ESTABLISHED pair must not prematurely expire");
    assert_eq!(
        est_table.entry_by_key(&est_fwd).expect("est fwd kept").last_seen_ns,
        t_rev_hit,
        "control: ESTABLISHED forward must be kept alive and re-stamped from its active reverse"
    );

    // Part 3 (control): a single-FIN half-closed forward IS still kept alive by
    // its active non-FINed reverse companion.
    let mut hc_table = SessionTable::new();
    hc_table.set_timeouts(configured());
    let hc_fwd = key_v4();
    let hc_rev = install_forward_reverse_pair(&mut hc_table, &hc_fwd, t0, TCP_ACK);
    assert!(hc_table.lookup(&hc_fwd, t_fin1, TCP_FIN | TCP_ACK).is_some());
    let t_hc_rev = t_fin1 + (CLOSING_SECS - 1) * SEC;
    assert!(hc_table.lookup(&hc_rev, t_hc_rev, TCP_ACK).is_some());
    let hc_check_ns = t_fin1 + CLOSING_SECS * SEC + SESSION_GC_INTERVAL_NS_FOR_TEST + 1;
    hc_table.last_gc_ns = hc_check_ns - SESSION_GC_INTERVAL_NS;
    let hc_expired = hc_table.expire_stale_entries(hc_check_ns);
    assert!(hc_expired.is_empty(), "control: single-FIN half-close must stay alive while non-FINed peer is active");
    assert_eq!(
        hc_table.entry_by_key(&hc_fwd).expect("hc fwd kept").last_seen_ns,
        t_hc_rev,
        "control: single-FIN forward must still be refreshed by its non-FINed reverse"
    );
}
