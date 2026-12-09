//! #19310: synthetic `best-effort` queue ID selection must consult the global
//! forwarding-class table so it never aliases another class's global queue ID.
//!
//! Global ingress BA classifiers map each forwarding class to its GLOBAL
//! `queue_id` from `forwarding_classes`. When an interface's scheduler-map
//! omits `"best-effort"`, picking the lowest interface-unused `queue_id`
//! without checking `class_to_queue` aliases another unmaterialized class's
//! global ID: `queue_id_bitmap` marks that global ID materialized, steering BA
//! traffic of the unmaterialized class into the uncapped synthetic queue
//! (bypassing an exact-capped default queue, diverging from filter
//! classification) and matching `queue_id == final_class_queue_id` in
//! `resolve_cos_priority_class_lp_rewrite` (re-marking the unmaterialized class
//! with `best-effort`'s rewrite rule).

use super::*;
use crate::filter::TermMatchExtra;
use crate::{
    ClassOfServiceSnapshot, CoSDSCPClassifierEntrySnapshot, CoSDSCPClassifierSnapshot,
    CoSDSCPRewriteRuleEntrySnapshot, CoSDSCPRewriteRuleSnapshot, CoSForwardingClassSnapshot,
    CoSSchedulerMapEntrySnapshot, CoSSchedulerMapSnapshot, CoSSchedulerSnapshot,
    FirewallFilterSnapshot, FirewallTermSnapshot,
};

const EGRESS: i32 = 202;
const INGRESS: u32 = 5;

fn fc(name: &str, queue: i32) -> CoSForwardingClassSnapshot {
    CoSForwardingClassSnapshot {
        name: name.into(),
        queue,
    }
}

fn sched(name: &str, priority: &str, rate: u64, exact: bool) -> CoSSchedulerSnapshot {
    CoSSchedulerSnapshot {
        name: name.into(),
        priority: priority.into(),
        transmit_rate_bytes: rate,
        transmit_rate_exact: exact,
        buffer_size_bytes: 128_000,
        ..Default::default()
    }
}

fn map_entry(forwarding_class: &str, scheduler: &str) -> CoSSchedulerMapEntrySnapshot {
    CoSSchedulerMapEntrySnapshot {
        forwarding_class: forwarding_class.into(),
        scheduler: scheduler.into(),
    }
}

fn dscp_entry(fc_name: &str, dscp: u8) -> CoSDSCPClassifierEntrySnapshot {
    CoSDSCPClassifierEntrySnapshot {
        forwarding_class: fc_name.into(),
        loss_priority: "low".into(),
        dscp_values: vec![dscp],
    }
}

fn rewrite_entry(fc_name: &str, dscp: u8) -> CoSDSCPRewriteRuleEntrySnapshot {
    CoSDSCPRewriteRuleEntrySnapshot {
        forwarding_class: fc_name.into(),
        loss_priority: "low".into(),
        dscp_value: dscp,
    }
}

fn tcp_flow_key(dst_port: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        src_port: 40_000,
        dst_port,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn wire_meta(dscp: u8) -> UserspaceDpMeta {
    UserspaceDpMeta {
        ingress_ifindex: INGRESS,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        dscp,
        ..Default::default()
    }
}

/// #19310 Fix Acceptance Criteria:
/// Global classes `{q0: be (exact 10m), q1: ef (omitted from WAN map), q2: af}`.
/// `resolve_cos_tx_selection` for DSCP EF must clamp to queue 0 (matching filter
/// classification) and must NOT inherit `best-effort`'s DSCP rewrite.
#[test]
fn unmaterialized_ef_clamps_to_renamed_q0_default_not_synthetic_alias_19310() {
    let snapshot = ConfigSnapshot {
        interfaces: vec![
            InterfaceSnapshot {
                name: "lan0.0".into(),
                ifindex: INGRESS as i32,
                filter_input_v4: "in-ef-19310".into(),
                cos_dscp_classifier: "ba-19310".into(),
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "wan0.0".into(),
                ifindex: EGRESS,
                cos_shaping_rate_bytes_per_sec: 100_000_000,
                cos_scheduler_map: "wan-map".into(),
                cos_dscp_classifier: "ba-19310".into(),
                cos_dscp_rewrite_rule: "wan-rw".into(),
                ..Default::default()
            },
        ],
        filters: vec![FirewallFilterSnapshot {
            name: "in-ef-19310".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "mark-ef".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["5060".into()],
                    action: "accept".into(),
                    forwarding_class: "ef".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "rest".into(),
                    action: "accept".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        class_of_service: Some(ClassOfServiceSnapshot {
            forwarding_classes: vec![fc("be", 0), fc("ef", 1), fc("af", 2)],
            schedulers: vec![
                sched("be-exact-10m", "low", 1_250_000, true),
                sched("af-low", "low", 0, false),
            ],
            scheduler_maps: vec![CoSSchedulerMapSnapshot {
                name: "wan-map".into(),
                entries: vec![map_entry("be", "be-exact-10m"), map_entry("af", "af-low")],
            }],
            dscp_classifiers: vec![CoSDSCPClassifierSnapshot {
                name: "ba-19310".into(),
                entries: vec![dscp_entry("ef", 46), dscp_entry("af", 10)],
            }],
            dscp_rewrite_rules: vec![CoSDSCPRewriteRuleSnapshot {
                name: "wan-rw".into(),
                entries: vec![
                    rewrite_entry("best-effort", 0),
                    rewrite_entry("be", 8),
                    rewrite_entry("af", 18),
                ],
            }],
            ..Default::default()
        }),
        ..Default::default()
    };

    let forwarding = build_forwarding_state(&snapshot);
    let iface = forwarding
        .cos
        .interfaces
        .get(&EGRESS)
        .expect("wan0.0 CoS config");

    assert_eq!(iface.default_queue, 0, "renamed q0 `be` must stay default");
    assert_eq!(
        iface.queue_id_bitmap[0] & (1_u64 << 1),
        0,
        "unmaterialized global queue 1 (`ef`) must NOT be set in queue_id_bitmap"
    );
    assert!(
        !iface.queues.iter().any(|q| q.queue_id == 1),
        "queue 1 (`ef`) must NOT be materialized by synthetic best-effort; queues={:?}",
        iface
            .queues
            .iter()
            .map(|q| (q.queue_id, q.forwarding_class.as_str()))
            .collect::<Vec<_>>()
    );

    // Transit BA EF packet (non-5060 port so filter does not override).
    let ba_ef_key = tcp_flow_key(443);
    let ba_ef_meta = wire_meta(46);
    let fresh = resolve_cos_tx_selection(
        &forwarding,
        EGRESS,
        ba_ef_meta,
        Some(&ba_ef_key),
        TermMatchExtra::default(),
    );
    assert_eq!(
        fresh.queue_id,
        Some(0),
        "BA DSCP EF (omitted from WAN map) must clamp to default queue 0, not synthetic alias 1"
    );
    assert_eq!(
        fresh.dscp_rewrite, None,
        "unmaterialized EF without its own rewrite entry must NOT inherit best-effort (0) or be (8)"
    );

    // Cached seed + cache hit + flowless + locally generated parity.
    let cached = resolve_cached_cos_tx_selection(&forwarding, EGRESS, ba_ef_meta, &ba_ef_key);
    assert_eq!(
        cached.queue_id,
        Some(0),
        "cached seed BA EF must clamp to q0"
    );
    assert_eq!(
        cached.dscp_rewrite, None,
        "cached seed BA EF must not inherit best-effort rewrite"
    );
    let hit =
        reclassify_cached_ba_queue_and_lp_rewrite(&forwarding, EGRESS, 46, 0, false, INGRESS, 0, 0);
    assert_eq!(
        hit,
        Some((0, None)),
        "cache-hit BA EF must clamp to q0 without rewrite"
    );
    let flowless = resolve_cos_tx_selection(
        &forwarding,
        EGRESS,
        ba_ef_meta,
        None,
        TermMatchExtra::default(),
    );
    assert_eq!(
        flowless.queue_id,
        Some(0),
        "flowless BA EF must clamp to q0"
    );
    assert_eq!(
        flowless.dscp_rewrite, None,
        "flowless BA EF must not inherit best-effort rewrite"
    );
    let local_ef = UserspaceDpMeta {
        ingress_ifindex: 0,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        dscp: 46,
        ..Default::default()
    };
    assert_eq!(
        resolve_cos_queue_id(&forwarding, EGRESS, local_ef, None),
        Some(0),
        "locally generated DSCP EF must clamp to q0 in egress table too"
    );

    // Filter `then forwarding-class ef` (port 5060) must agree with BA on q0 & None rewrite.
    let filter_ef_key = tcp_flow_key(5060);
    let filter_ef = resolve_cos_tx_selection(
        &forwarding,
        EGRESS,
        wire_meta(0),
        Some(&filter_ef_key),
        TermMatchExtra::default(),
    );
    assert_eq!(
        filter_ef.queue_id,
        Some(0),
        "filter EF clamps to default q0"
    );
    assert_eq!(
        filter_ef.dscp_rewrite, None,
        "filter EF without rewrite entry must not inherit best-effort or be"
    );

    // Control: materialized `af` (q2) routes to q2 with its own rewrite DSCP 18.
    let af_sel = resolve_cos_tx_selection(
        &forwarding,
        EGRESS,
        wire_meta(10),
        Some(&ba_ef_key),
        TermMatchExtra::default(),
    );
    assert_eq!(af_sel.queue_id, Some(2));
    assert_eq!(af_sel.dscp_rewrite, Some(18));
}

/// Global `voice` on queue 0, WAN scheduler-map only defines `ef` on queue 1
/// (strict-high): synthetic `best-effort` MUST NOT claim queue 0 (aliasing
/// `voice`) and BA traffic for `voice` must route cleanly to the interface
/// default queue without inheriting `best-effort`'s DSCP rewrite.
#[test]
fn synthetic_best_effort_does_not_alias_global_q0_voice_when_map_has_only_ef_19310() {
    let snapshot = ConfigSnapshot {
        interfaces: vec![
            InterfaceSnapshot {
                name: "lan0.0".into(),
                ifindex: INGRESS as i32,
                cos_dscp_classifier: "ba-voice-ef".into(),
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "wan0.0".into(),
                ifindex: EGRESS,
                cos_shaping_rate_bytes_per_sec: 100_000_000,
                cos_scheduler_map: "ef-only".into(),
                cos_dscp_rewrite_rule: "wan-rw".into(),
                ..Default::default()
            },
        ],
        class_of_service: Some(ClassOfServiceSnapshot {
            forwarding_classes: vec![fc("voice", 0), fc("ef", 1)],
            schedulers: vec![sched("ef-sh", "strict-high", 0, false)],
            scheduler_maps: vec![CoSSchedulerMapSnapshot {
                name: "ef-only".into(),
                entries: vec![map_entry("ef", "ef-sh")],
            }],
            dscp_classifiers: vec![CoSDSCPClassifierSnapshot {
                name: "ba-voice-ef".into(),
                entries: vec![dscp_entry("voice", 40), dscp_entry("ef", 46)],
            }],
            dscp_rewrite_rules: vec![CoSDSCPRewriteRuleSnapshot {
                name: "wan-rw".into(),
                entries: vec![rewrite_entry("best-effort", 0), rewrite_entry("ef", 46)],
            }],
            ..Default::default()
        }),
        ..Default::default()
    };

    let forwarding = build_forwarding_state(&snapshot);
    let iface = forwarding
        .cos
        .interfaces
        .get(&EGRESS)
        .expect("wan0.0 CoS config");

    let synth = iface
        .queues
        .iter()
        .find(|q| q.forwarding_class == "best-effort")
        .expect("ef-only map needs a synthetic low-priority best-effort queue");
    assert_eq!(
        synth.queue_id, 2,
        "synthetic best-effort must skip globally claimed q0 (voice) and q1 (ef)"
    );
    assert!(!synth.guarantee_enabled && !synth.exact);
    assert_eq!(iface.default_queue, 2);
    assert_eq!(
        iface.queue_id_bitmap[0] & 1,
        0,
        "global q0 (voice) must NOT appear materialized in queue_id_bitmap"
    );

    let key = tcp_flow_key(443);
    // Unmaterialized `voice` (global q0) clamps to default q2 without bleaching to DSCP 0.
    let voice_sel = resolve_cos_tx_selection(
        &forwarding,
        EGRESS,
        wire_meta(40),
        Some(&key),
        TermMatchExtra::default(),
    );
    assert_eq!(voice_sel.queue_id, Some(2));
    assert_eq!(
        voice_sel.dscp_rewrite, None,
        "unmaterialized voice (q0) must NOT alias synthetic best-effort's DSCP 0 rewrite"
    );

    // Unclassified packet lands on synthetic best-effort (q2) and receives best-effort's rewrite.
    let unclass_sel = resolve_cos_tx_selection(
        &forwarding,
        EGRESS,
        wire_meta(0),
        Some(&key),
        TermMatchExtra::default(),
    );
    assert_eq!(unclass_sel.queue_id, Some(2));
    assert_eq!(unclass_sel.dscp_rewrite, Some(0));

    // Materialized `ef` routes to q1 with its own rewrite.
    let ef_sel = resolve_cos_tx_selection(
        &forwarding,
        EGRESS,
        wire_meta(46),
        Some(&key),
        TermMatchExtra::default(),
    );
    assert_eq!(ef_sel.queue_id, Some(1));
    assert_eq!(ef_sel.dscp_rewrite, Some(46));

    // Materialized queue-0 class with non-low priority (`strict-high` / `high`):
    // `has_queue_zero_low` is false, so synthetic `best-effort` MUST still be
    // synthesized at a globally unclaimed id (2) rather than defaulting
    // unclassified traffic into strict-high queue 0 or aliasing unmaterialized q1.
    let mut q0_strict_high = snapshot;
    let cos = q0_strict_high
        .class_of_service
        .as_mut()
        .expect("fixture has class_of_service");
    cos.schedulers
        .push(sched("voice-sh", "strict-high", 0, false));
    cos.scheduler_maps[0].entries = vec![map_entry("voice", "voice-sh")];
    let fwd_q0_sh = build_forwarding_state(&q0_strict_high);
    let iface_q0_sh = fwd_q0_sh
        .cos
        .interfaces
        .get(&EGRESS)
        .expect("wan0.0 CoS config");
    let synth_q0_sh = iface_q0_sh
        .queues
        .iter()
        .find(|q| q.forwarding_class == "best-effort")
        .expect("strict-high q0 map still needs synthetic low-priority best-effort");
    assert_eq!(
        synth_q0_sh.queue_id, 2,
        "synthetic best-effort must skip materialized strict-high q0 (voice) and unmaterialized q1 (ef)"
    );
    assert_eq!(iface_q0_sh.default_queue, 2);
    assert_eq!(
        iface_q0_sh.queue_id_bitmap[0] & (1_u64 << 1),
        0,
        "unmaterialized q1 (ef) must remain clear in queue_id_bitmap"
    );
    let ef_clamped = resolve_cos_tx_selection(
        &fwd_q0_sh,
        EGRESS,
        wire_meta(46),
        Some(&key),
        TermMatchExtra::default(),
    );
    assert_eq!(ef_clamped.queue_id, Some(2));
    assert_eq!(
        ef_clamped.dscp_rewrite,
        Some(46),
        "omitted ef keeps its own class-keyed rewrite without aliasing synthetic q2"
    );
}

/// Edge case: ALL 8 classic queue IDs `0..=7` are occupied in the global class
/// table (none named `"best-effort"`) while the interface only binds queue 1
/// (`strict-high`). Synthetic `best-effort` must choose queue 8 (not alias any
/// of `0..=7`), and all unmaterialized classes must clamp to queue 8 without
/// inheriting `best-effort`'s DSCP rewrite.
#[test]
fn synthetic_best_effort_escapes_when_all_eight_global_qids_occupied_19310() {
    let forwarding_classes: Vec<_> = (0..8).map(|q| fc(&format!("c{q}"), q)).collect();
    let snapshot = ConfigSnapshot {
        interfaces: vec![
            InterfaceSnapshot {
                name: "lan0.0".into(),
                ifindex: INGRESS as i32,
                cos_dscp_classifier: "ba-all8".into(),
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "wan0.0".into(),
                ifindex: EGRESS,
                cos_shaping_rate_bytes_per_sec: 100_000_000,
                cos_scheduler_map: "only-c1".into(),
                cos_dscp_rewrite_rule: "wan-rw".into(),
                ..Default::default()
            },
        ],
        class_of_service: Some(ClassOfServiceSnapshot {
            forwarding_classes,
            schedulers: vec![sched("c1-sh", "strict-high", 0, false)],
            scheduler_maps: vec![CoSSchedulerMapSnapshot {
                name: "only-c1".into(),
                entries: vec![map_entry("c1", "c1-sh")],
            }],
            dscp_classifiers: vec![CoSDSCPClassifierSnapshot {
                name: "ba-all8".into(),
                entries: vec![
                    dscp_entry("c0", 40),
                    dscp_entry("c1", 46),
                    dscp_entry("c7", 26),
                ],
            }],
            dscp_rewrite_rules: vec![CoSDSCPRewriteRuleSnapshot {
                name: "wan-rw".into(),
                entries: vec![rewrite_entry("best-effort", 0)],
            }],
            ..Default::default()
        }),
        ..Default::default()
    };

    let forwarding = build_forwarding_state(&snapshot);
    let iface = forwarding
        .cos
        .interfaces
        .get(&EGRESS)
        .expect("wan0.0 CoS config");

    let synth = iface
        .queues
        .iter()
        .find(|q| q.forwarding_class == "best-effort")
        .expect("synthetic best-effort queue");
    assert_eq!(
        synth.queue_id, 8,
        "when global classes claim 0..=7, synthetic best-effort must select queue 8"
    );
    assert_eq!(iface.default_queue, 8);
    assert_eq!(
        iface.queue_id_bitmap[0],
        (1_u64 << 1) | (1_u64 << 8),
        "only materialized c1 (1) and synthetic best-effort (8) bits may be set"
    );

    let key = tcp_flow_key(443);
    for (label, dscp) in [("c0", 40_u8), ("c7", 26_u8)] {
        let sel = resolve_cos_tx_selection(
            &forwarding,
            EGRESS,
            wire_meta(dscp),
            Some(&key),
            TermMatchExtra::default(),
        );
        assert_eq!(sel.queue_id, Some(8), "{label} must clamp to default q8");
        assert_eq!(
            sel.dscp_rewrite, None,
            "{label} must not inherit best-effort DSCP rewrite"
        );
    }

    let c1_sel = resolve_cos_tx_selection(
        &forwarding,
        EGRESS,
        wire_meta(46),
        Some(&key),
        TermMatchExtra::default(),
    );
    assert_eq!(c1_sel.queue_id, Some(1));

    let unclass_sel = resolve_cos_tx_selection(
        &forwarding,
        EGRESS,
        wire_meta(0),
        Some(&key),
        TermMatchExtra::default(),
    );
    assert_eq!(unclass_sel.queue_id, Some(8));
    assert_eq!(unclass_sel.dscp_rewrite, Some(0));
}

/// Explicit `"best-effort"` in the global class table:
/// - Part A: When the interface needs a synthetic fallback (only `ef` strict-high),
///   synthetic `"best-effort"` reuses `"best-effort"`'s OWN global queue id (3)
///   rather than aliasing `voice` (0).
/// - Part B: When the interface already has a queue-0 `low`-priority class (`be`,
///   exact 10m) and omits `"best-effort"`, no ghost synthetic `"best-effort"` queue
///   is synthesized — both BA and filter `"best-effort"` traffic clamp to `be` (q0)
///   while preserving `"best-effort"`'s own class-keyed DSCP rewrite (#13968).
#[test]
fn explicit_global_best_effort_reused_when_needed_and_clamped_when_q0_low_exists_19310() {
    // Part A: WAN only materializes `ef` (q5, strict-high); global has q0=voice, q3=best-effort.
    let snap_a = ConfigSnapshot {
        interfaces: vec![
            InterfaceSnapshot {
                name: "lan0.0".into(),
                ifindex: INGRESS as i32,
                cos_dscp_classifier: "ba-a".into(),
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "wan0.0".into(),
                ifindex: EGRESS,
                cos_shaping_rate_bytes_per_sec: 100_000_000,
                cos_scheduler_map: "ef-only".into(),
                cos_dscp_rewrite_rule: "wan-rw".into(),
                ..Default::default()
            },
        ],
        class_of_service: Some(ClassOfServiceSnapshot {
            forwarding_classes: vec![fc("voice", 0), fc("best-effort", 3), fc("ef", 5)],
            schedulers: vec![sched("ef-sh", "strict-high", 0, false)],
            scheduler_maps: vec![CoSSchedulerMapSnapshot {
                name: "ef-only".into(),
                entries: vec![map_entry("ef", "ef-sh")],
            }],
            dscp_classifiers: vec![CoSDSCPClassifierSnapshot {
                name: "ba-a".into(),
                entries: vec![
                    dscp_entry("voice", 40),
                    dscp_entry("best-effort", 12),
                    dscp_entry("ef", 46),
                ],
            }],
            dscp_rewrite_rules: vec![CoSDSCPRewriteRuleSnapshot {
                name: "wan-rw".into(),
                entries: vec![rewrite_entry("best-effort", 4)],
            }],
            ..Default::default()
        }),
        ..Default::default()
    };

    let fwd_a = build_forwarding_state(&snap_a);
    let iface_a = fwd_a.cos.interfaces.get(&EGRESS).expect("wan0.0 CoS");
    let synth_a = iface_a
        .queues
        .iter()
        .find(|q| q.forwarding_class == "best-effort")
        .expect("synthetic best-effort");
    assert_eq!(
        synth_a.queue_id, 3,
        "synthetic best-effort should reuse best-effort's own global q3, not alias voice q0"
    );
    assert_eq!(iface_a.default_queue, 3);
    assert_eq!(
        iface_a.queue_id_bitmap[0] & 1,
        0,
        "voice q0 must not be set"
    );

    let key = tcp_flow_key(443);
    let voice_a = resolve_cos_tx_selection(
        &fwd_a,
        EGRESS,
        wire_meta(40),
        Some(&key),
        TermMatchExtra::default(),
    );
    assert_eq!(voice_a.queue_id, Some(3));
    assert_eq!(
        voice_a.dscp_rewrite, None,
        "voice (q0) must not inherit best-effort's rewrite"
    );
    let be_a = resolve_cos_tx_selection(
        &fwd_a,
        EGRESS,
        wire_meta(12),
        Some(&key),
        TermMatchExtra::default(),
    );
    assert_eq!(be_a.queue_id, Some(3));
    assert_eq!(be_a.dscp_rewrite, Some(4));

    // Part B: WAN materializes `be` (q0, low, exact 10m) and `ef` (q5), omitting `best-effort` (q3).
    let snap_b = ConfigSnapshot {
        interfaces: vec![
            InterfaceSnapshot {
                name: "lan0.0".into(),
                ifindex: INGRESS as i32,
                filter_input_v4: "in-be-19310".into(),
                cos_dscp_classifier: "ba-b".into(),
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "wan0.0".into(),
                ifindex: EGRESS,
                cos_shaping_rate_bytes_per_sec: 100_000_000,
                cos_scheduler_map: "be-ef".into(),
                cos_dscp_rewrite_rule: "wan-rw".into(),
                ..Default::default()
            },
        ],
        filters: vec![FirewallFilterSnapshot {
            name: "in-be-19310".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "mark-be".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["5060".into()],
                    action: "accept".into(),
                    forwarding_class: "best-effort".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "rest".into(),
                    action: "accept".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        class_of_service: Some(ClassOfServiceSnapshot {
            forwarding_classes: vec![fc("be", 0), fc("best-effort", 3), fc("ef", 5)],
            schedulers: vec![
                sched("be-exact", "low", 1_250_000, true),
                sched("ef-sh", "strict-high", 0, false),
            ],
            scheduler_maps: vec![CoSSchedulerMapSnapshot {
                name: "be-ef".into(),
                entries: vec![map_entry("be", "be-exact"), map_entry("ef", "ef-sh")],
            }],
            dscp_classifiers: vec![CoSDSCPClassifierSnapshot {
                name: "ba-b".into(),
                entries: vec![dscp_entry("best-effort", 12), dscp_entry("ef", 46)],
            }],
            dscp_rewrite_rules: vec![CoSDSCPRewriteRuleSnapshot {
                name: "wan-rw".into(),
                entries: vec![rewrite_entry("best-effort", 4)],
            }],
            ..Default::default()
        }),
        ..Default::default()
    };

    let fwd_b = build_forwarding_state(&snap_b);
    let iface_b = fwd_b.cos.interfaces.get(&EGRESS).expect("wan0.0 CoS");
    assert_eq!(iface_b.default_queue, 0);
    assert_eq!(
        iface_b.queue_id_bitmap[0] & (1_u64 << 3),
        0,
        "omitted best-effort (q3) must not get a ghost uncapped synthetic queue beside q0 low `be`"
    );
    let ba_be_b = resolve_cos_tx_selection(
        &fwd_b,
        EGRESS,
        wire_meta(12),
        Some(&key),
        TermMatchExtra::default(),
    );
    assert_eq!(
        ba_be_b.queue_id,
        Some(0),
        "omitted BA best-effort must clamp to default q0 (`be`, exact 10m)"
    );
    assert_eq!(
        ba_be_b.dscp_rewrite,
        Some(4),
        "omitted best-effort retains its own class-keyed DSCP rewrite (#13968)"
    );
    let filter_be_key = tcp_flow_key(5060);
    let filter_be_b = resolve_cos_tx_selection(
        &fwd_b,
        EGRESS,
        wire_meta(0),
        Some(&filter_be_key),
        TermMatchExtra::default(),
    );
    assert_eq!(
        filter_be_b.queue_id,
        Some(0),
        "omitted filter best-effort must clamp to default q0 (`be`), matching BA"
    );
    assert_eq!(filter_be_b.dscp_rewrite, Some(4));
}

/// When all 256 global queue IDs (`0..=255`) are occupied by non-`"best-effort"`
/// classes and an interface only binds a single `high`-priority class, the
/// builder must fail closed with `CosNoLowPriorityDefaultQueue` rather than
/// aliasing another class's global ID. Control: binding a `medium-low` queue
/// succeeds cleanly without aliasing any global ID.
#[test]
fn all_256_global_qids_occupied_without_best_effort_fails_closed_for_high_only_map_19310() {
    let forwarding_classes: Vec<_> = (0u16..=u8::MAX.into())
        .map(|q| fc(&format!("c{q}"), i32::from(q)))
        .collect();
    let high_only = ConfigSnapshot {
        interfaces: vec![InterfaceSnapshot {
            name: "wan0.0".into(),
            ifindex: EGRESS,
            cos_shaping_rate_bytes_per_sec: 10_000_000,
            cos_scheduler_map: "high-only".into(),
            ..Default::default()
        }],
        class_of_service: Some(ClassOfServiceSnapshot {
            forwarding_classes: forwarding_classes.clone(),
            schedulers: vec![sched("hi", "high", 0, false)],
            scheduler_maps: vec![CoSSchedulerMapSnapshot {
                name: "high-only".into(),
                entries: vec![map_entry("c1", "hi")],
            }],
            ..Default::default()
        }),
        ..Default::default()
    };

    match try_build_forwarding_state_with_policy_counters(
        &high_only,
        &PolicyCounterStore::default(),
    ) {
        Err(crate::policy::SnapshotIntegrityError::CosNoLowPriorityDefaultQueue {
            scheduler_map,
        }) => assert_eq!(scheduler_map, "high-only"),
        Err(other) => panic!("expected CosNoLowPriorityDefaultQueue, got {other:?}"),
        Ok(_) => panic!(
            "all-256-global-qids map with only a high-priority queue must fail closed, not alias c0"
        ),
    }

    // Control: adding a medium-low queue provides a safe default without needing any synthetic ID.
    let with_medium_low = ConfigSnapshot {
        interfaces: vec![InterfaceSnapshot {
            name: "wan0.0".into(),
            ifindex: EGRESS,
            cos_shaping_rate_bytes_per_sec: 10_000_000,
            cos_scheduler_map: "hi-and-ml".into(),
            ..Default::default()
        }],
        class_of_service: Some(ClassOfServiceSnapshot {
            forwarding_classes,
            schedulers: vec![
                sched("hi", "high", 0, false),
                sched("ml", "medium-low", 0, false),
            ],
            scheduler_maps: vec![CoSSchedulerMapSnapshot {
                name: "hi-and-ml".into(),
                entries: vec![map_entry("c1", "hi"), map_entry("c5", "ml")],
            }],
            ..Default::default()
        }),
        ..Default::default()
    };
    let fwd = try_build_forwarding_state_with_policy_counters(
        &with_medium_low,
        &PolicyCounterStore::default(),
    )
    .expect("medium-low queue satisfies default requirement without synthetic alias");
    let iface = fwd.cos.interfaces.get(&EGRESS).expect("wan0.0 CoS");
    assert_eq!(iface.default_queue, 5);
    assert_eq!(iface.queues.len(), 2);
}

/// Shaping-only interface (no scheduler-map) when global class `voice` owns
/// queue 0: synthetic sole `best-effort` must take queue 1 (not alias queue 0)
/// so BA `voice` traffic is not bleached by `best-effort`'s rewrite rule.
/// Also verifies that a classifier-only interface (no shaping, no scheduler-map)
/// targeting `voice` on queue 0 is not falsely admitted.
#[test]
fn empty_scheduler_map_shaping_only_avoids_aliasing_global_q0_voice_19310() {
    let snapshot = ConfigSnapshot {
        interfaces: vec![
            InterfaceSnapshot {
                name: "lan0.0".into(),
                ifindex: INGRESS as i32,
                cos_dscp_classifier: "ba-voice".into(),
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "wan0.0".into(),
                ifindex: EGRESS,
                cos_shaping_rate_bytes_per_sec: 10_000_000,
                cos_dscp_rewrite_rule: "wan-rw".into(),
                ..Default::default()
            },
        ],
        class_of_service: Some(ClassOfServiceSnapshot {
            forwarding_classes: vec![fc("voice", 0)],
            dscp_classifiers: vec![CoSDSCPClassifierSnapshot {
                name: "ba-voice".into(),
                entries: vec![dscp_entry("voice", 40)],
            }],
            dscp_rewrite_rules: vec![CoSDSCPRewriteRuleSnapshot {
                name: "wan-rw".into(),
                entries: vec![rewrite_entry("best-effort", 0)],
            }],
            ..Default::default()
        }),
        ..Default::default()
    };

    let forwarding = build_forwarding_state(&snapshot);
    assert!(
        !forwarding.cos.interfaces.contains_key(&(INGRESS as i32)),
        "classifier-only interface targeting global q0 `voice` (not best-effort) must not admit"
    );
    let iface = forwarding
        .cos
        .interfaces
        .get(&EGRESS)
        .expect("shaped wan0.0 CoS");
    assert_eq!(iface.queues.len(), 1);
    assert_eq!(
        iface.queues[0].queue_id, 1,
        "sole synthetic best-effort must skip global q0 owned by voice"
    );
    assert!(iface.queues[0].guarantee_enabled);
    assert_eq!(iface.default_queue, 1);

    let key = tcp_flow_key(443);
    let voice_sel = resolve_cos_tx_selection(
        &forwarding,
        EGRESS,
        wire_meta(40),
        Some(&key),
        TermMatchExtra::default(),
    );
    assert_eq!(voice_sel.queue_id, Some(1));
    assert_eq!(
        voice_sel.dscp_rewrite, None,
        "voice (q0) must not inherit best-effort DSCP 0 on a shaping-only interface"
    );
}
