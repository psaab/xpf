//! Regression tests for Batch 4 PPTP HA failover, inbox fairness, and
//! cross-worker liveness: `#20076`, `#20077`, `#20296`.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use crate::session::pptp::{
    ASSOCIATION_IDLE_TIMEOUT_NS, ControlChannelId, PptpAssociations, PptpCall, PptpCallDisconnect,
};
use crate::session::pptp_control::{
    PENDING_CONTROL_CAPACITY, PPTP_CONTROL_PORT, PendingControlSegment, PptpControlInbox,
};
use crate::session::pptp_liveness::PptpSharedLiveness;

const SEC: u64 = 1_000_000_000;

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn call_req_payload(call_id: u16) -> Vec<u8> {
    // Valid RFC 2637 Outgoing-Call-Request header (168 bytes, ctrl_type = 7).
    let mut buf = vec![0u8; 168];
    buf[0..2].copy_from_slice(&168u16.to_be_bytes());
    buf[2..4].copy_from_slice(&1u16.to_be_bytes()); // MSG_TYPE_CONTROL
    buf[4..8].copy_from_slice(&0x1a2b_3c4du32.to_be_bytes()); // MAGIC_COOKIE
    buf[8..10].copy_from_slice(&7u16.to_be_bytes()); // Outgoing-Call-Request
    buf[12..14].copy_from_slice(&call_id.to_be_bytes());
    buf
}

fn cdn_payload(call_id: u16) -> Vec<u8> {
    // Valid RFC 2637 Call-Disconnect-Notify header (148 bytes, ctrl_type = 13).
    let mut buf = vec![0u8; 148];
    buf[0..2].copy_from_slice(&148u16.to_be_bytes());
    buf[2..4].copy_from_slice(&1u16.to_be_bytes());
    buf[4..8].copy_from_slice(&0x1a2b_3c4du32.to_be_bytes());
    buf[8..10].copy_from_slice(&13u16.to_be_bytes()); // Call-Disconnect-Notify
    buf[12..14].copy_from_slice(&call_id.to_be_bytes());
    buf
}

#[test]
fn post_failover_synced_pptp_association_retires_on_cdn_close_and_reuse_20076() {
    let pac = v4(10, 0, 1, 10);
    let pns = v4(198, 51, 100, 20);
    let ctrl = ControlChannelId::new(pac, 50_001, pns, PPTP_CONTROL_PORT);
    let t0 = 100 * SEC;

    // 1. Failover prewarm installs control-less synced association (pac=100, pns=200).
    let mut assoc = PptpAssociations::default();
    let old_call = PptpCall::new(pac, 100, pns, 200);
    let old_handle = assoc
        .install_synced_association(old_call, t0)
        .expect("synced association install");
    assert_eq!(assoc.resolve_and_touch(pac, pns, 200, t0 + SEC), Some(old_handle));

    // 2. One-sided call-ID reuse on live control channel (pac=100 reused, pns=300 new)
    //    MUST evict stale control-less synced record and install cleanly!
    let new_call = PptpCall::new(pac, 100, pns, 300);
    let new_handle = assoc
        .install(new_call, ctrl, t0 + 2 * SEC)
        .expect("#20076: live replacement reusing one alias must evict stale synced record");
    assert_ne!(new_handle, old_handle);
    assert!(!assoc.has_handle(old_handle));
    assert_eq!(
        assoc.resolve_and_touch(pac, pns, 300, t0 + 3 * SEC),
        Some(new_handle),
        "#20076: forward GRE must resolve to replacement handle"
    );
    assert_eq!(
        assoc.resolve_and_touch(pns, pac, 100, t0 + 3 * SEC),
        Some(new_handle),
        "#20076: reverse GRE must resolve to replacement handle"
    );

    // Delayed stale CDN (timestamp BEFORE new_call learned_ns) MUST NOT delete new_call!
    assert!(
        !assoc.forget_call_disconnected_by(PptpCallDisconnect {
            allocator: pac,
            call_id: 100,
            control: ctrl,
            disconnected_ns: t0 + SEC,
        }),
        "#20076: delayed stale CDN must respect learned_ns timestamp fence"
    );
    assert!(assoc.has_handle(new_handle));

    // Fresh CDN removes new_call cleanly.
    assert!(assoc.forget_call_disconnected_by(PptpCallDisconnect {
        allocator: pac,
        call_id: 100,
        control: ctrl,
        disconnected_ns: t0 + 4 * SEC,
    }));
    assert!(!assoc.has_handle(new_handle));

    // 3. Control-less synced association also retires directly on CDN and control close!
    let synced2 = PptpCall::new(pac, 101, pns, 201);
    let h2 = assoc.install_synced_association(synced2, t0 + 10 * SEC).unwrap();
    assert!(
        assoc.forget_call_disconnected_by(PptpCallDisconnect {
            allocator: pac,
            call_id: 101,
            control: ctrl,
            disconnected_ns: t0 + 11 * SEC,
        }),
        "#20076: CDN must remove post-failover control-less synced association"
    );
    assert!(!assoc.has_handle(h2));

    let synced3 = PptpCall::new(pac, 102, pns, 202);
    let h3 = assoc.install_synced_association(synced3, t0 + 20 * SEC).unwrap();
    assert_eq!(
        assoc.forget_control_channel_learned_by(ctrl, t0 + 21 * SEC),
        1,
        "#20076: control channel close must remove control-less synced associations for same peers"
    );
    assert!(!assoc.has_handle(h3));
}

#[test]
fn flooding_pptp_channel_cannot_starve_other_clients_setup_or_teardown_20077() {
    let inbox = PptpControlInbox::default();
    let flood_src = v4(10, 0, 1, 1);
    let victim_src = v4(10, 0, 1, 2);
    let server = v4(198, 51, 100, 1);

    // Channel A floods 100 header-valid Call-Requests (> 64 global inbox cap).
    for i in 0..100u16 {
        let _ = inbox.push(PendingControlSegment {
            src: flood_src,
            dst: server,
            src_port: 40_000,
            dst_port: PPTP_CONTROL_PORT,
            captured_ns: 10 * SEC + i as u64,
            epoch: 1,
            payload: call_req_payload(1000 + i),
        });
    }
    assert_eq!(inbox.pending_len(), PENDING_CONTROL_CAPACITY);

    // Channel B sends Call-Request, Call-Reply, AND Call-Disconnect-Notify while A is full!
    assert!(
        inbox.push(PendingControlSegment {
            src: victim_src,
            dst: server,
            src_port: 41_000,
            dst_port: PPTP_CONTROL_PORT,
            captured_ns: 11 * SEC,
            epoch: 1,
            payload: call_req_payload(42),
        }),
        "#20077: channel B Call-Request must be admitted despite channel A saturation"
    );
    assert!(
        inbox.push(PendingControlSegment {
            src: victim_src,
            dst: server,
            src_port: 41_000,
            dst_port: PPTP_CONTROL_PORT,
            captured_ns: 11 * SEC + 1,
            epoch: 1,
            payload: cdn_payload(42),
        }),
        "#20077: channel B teardown CDN must be admitted despite channel A saturation"
    );

    // Channel A floods 50 MORE messages — MUST NOT evict channel B's messages!
    for i in 0..50u16 {
        assert!(
            !inbox.push(PendingControlSegment {
                src: flood_src,
                dst: server,
                src_port: 40_000,
                dst_port: PPTP_CONTROL_PORT,
                captured_ns: 12 * SEC + i as u64,
                epoch: 1,
                payload: call_req_payload(2000 + i),
            }),
            "#20077: flooding channel A must not evict channel B"
        );
    }
    assert_eq!(inbox.pending_len(), PENDING_CONTROL_CAPACITY);

    let drained = inbox.take_pending_in_domain(20 * SEC, 1);
    let victim_msgs = drained.iter().filter(|(_, s)| s.src == victim_src).count();
    assert_eq!(
        victim_msgs, 2,
        "#20077: both channel B messages must survive A's sustained flood to drain"
    );
}

#[test]
fn pptp_association_replicas_share_node_wide_gre_liveness_across_workers_20296() {
    let liveness = Arc::new(PptpSharedLiveness::default());
    let mut worker_a = PptpAssociations::default();
    let mut worker_b = PptpAssociations::default();
    worker_a.set_shared_liveness(Arc::clone(&liveness));
    worker_b.set_shared_liveness(Arc::clone(&liveness));

    let pac = v4(10, 0, 2, 10);
    let pns = v4(198, 51, 100, 30);
    let ctrl = ControlChannelId::new(pac, 51_001, pns, PPTP_CONTROL_PORT);
    let call = PptpCall::new(pac, 500, pns, 600);
    let t0 = 100 * SEC;

    // Broadcast install to both workers.
    let ha = worker_a.install(call, ctrl, t0).unwrap();
    let hb = worker_b.install(call, ctrl, t0).unwrap();
    assert_eq!(ha, hb);

    // For 16 minutes (> 15-min ASSOCIATION_IDLE_TIMEOUT_NS), GRE traffic lands
    // ONLY on Worker A; Worker B sweeps expire_idle periodically without GRE hits!
    for minute in 1..=16u64 {
        let now = t0 + minute * 60 * SEC;
        assert_eq!(
            worker_a.resolve_and_touch(pac, pns, 600, now),
            Some(ha),
            "Worker A carries GRE at minute {minute}"
        );
        assert_eq!(
            worker_a.expire_idle(now, ASSOCIATION_IDLE_TIMEOUT_NS),
            0
        );
        assert_eq!(
            worker_b.expire_idle(now, ASSOCIATION_IDLE_TIMEOUT_NS),
            0,
            "#20296: non-GRE Worker B must NOT expire live call at minute {minute}"
        );
    }

    // At minute 16, GRE moves to Worker B: MUST still resolve cleanly!
    let t_move = t0 + 16 * 60 * SEC + 5 * SEC;
    assert_eq!(
        worker_b.resolve_and_touch(pac, pns, 600, t_move),
        Some(hb),
        "#20296: GRE moving to Worker B after 16 min of Worker A traffic must still resolve"
    );

    // Once BOTH workers are genuinely idle past ASSOCIATION_IDLE_TIMEOUT_NS, BOTH expire!
    let t_idle = t_move + ASSOCIATION_IDLE_TIMEOUT_NS + 2 * SEC;
    assert_eq!(worker_a.expire_idle(t_idle, ASSOCIATION_IDLE_TIMEOUT_NS), 1);
    assert_eq!(worker_b.expire_idle(t_idle, ASSOCIATION_IDLE_TIMEOUT_NS), 1);
    assert_eq!(
        liveness.tracked_count(),
        0,
        "#20296: shared liveness clock must prune cleanly once all replicas expire"
    );
}

#[test]
fn subsecond_gre_stream_advances_shared_liveness_across_workers_20296() {
    let liveness = Arc::new(PptpSharedLiveness::default());
    let mut worker_a = PptpAssociations::default();
    let mut worker_b = PptpAssociations::default();
    worker_a.set_shared_liveness(Arc::clone(&liveness));
    worker_b.set_shared_liveness(Arc::clone(&liveness));

    let pac = v4(10, 0, 2, 11);
    let pns = v4(198, 51, 100, 31);
    let ctrl = ControlChannelId::new(pac, 51_002, pns, PPTP_CONTROL_PORT);
    let call = PptpCall::new(pac, 510, pns, 610);
    let t0 = 100 * SEC;

    let ha = worker_a.install(call, ctrl, t0).unwrap();
    let hb = worker_b.install(call, ctrl, t0).unwrap();
    assert_eq!(ha, hb);

    // Simulate a 10 pps (100 ms inter-packet gap < 1 s throttle!) GRE stream on
    // Worker A spanning 16 minutes (> 15-min ASSOCIATION_IDLE_TIMEOUT_NS).
    // Before the `last_shared_publish_ns` fix, `now_ns - prev_seen == 100 ms`
    // stayed below the 1 s throttle forever and Worker B expired at 15 min!
    let step_ns = 100_000_000u64; // 100 ms (10 pps)
    let total_steps = 16 * 60 * 10; // 16 minutes at 10 pps = 9600 packets
    let mut last_now = t0;
    for step in 1..=total_steps {
        let now = t0 + step * step_ns;
        last_now = now;
        assert_eq!(worker_a.resolve_and_touch(pac, pns, 610, now), Some(ha));
        // Sweep Worker B once per minute.
        if step % 600 == 0 {
            assert_eq!(
                worker_b.expire_idle(now, ASSOCIATION_IDLE_TIMEOUT_NS),
                0,
                "#20296: sub-second GRE stream on Worker A must advance shared clock and keep Worker B alive at step {step}"
            );
        }
    }
    assert_eq!(
        worker_b.resolve_and_touch(pac, pns, 610, last_now + SEC),
        Some(hb),
        "#20296: Worker B must still resolve the call after 16 min of 10 pps GRE on Worker A"
    );
}

#[test]
fn install_error_for_control_honors_learned_ns_fence_on_synced_collision_20076() {
    let mut table = PptpAssociations::default();
    let pac = v4(10, 0, 2, 12);
    let pns = v4(198, 51, 100, 32);
    let ctrl = ControlChannelId::new(pac, 51_003, pns, PPTP_CONTROL_PORT);
    let synced_call = PptpCall::new(pac, 700, pns, 800);
    let reused_call = PptpCall::new(pac, 700, pns, 801);
    let t_synced = 200 * SEC;

    table.install_synced_association(synced_call, t_synced).unwrap();
    // Stale retry stamped BEFORE `t_synced` must still see AllocatorCollision
    // (matches `evict_stale_synced_collision_owners` `rec.learned_ns <= now_ns`).
    assert!(
        table
            .install_error_for_control(reused_call, ctrl, t_synced - SEC)
            .is_some(),
        "#20076: pre-sync retry timestamp must not report evictable collision"
    );
    // Fresh retry at/after `t_synced` may cleanly supersede the control-less synced call.
    assert!(
        table
            .install_error_for_control(reused_call, ctrl, t_synced + SEC)
            .is_none(),
        "#20076: post-sync control install must classify synced collision as superseding"
    );
}
