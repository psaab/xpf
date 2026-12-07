//! #19468 (#16506 residual): drain-time per-queue uniform DSCP rewrite fallback
//! must NOT re-mark packets whose final forwarding-class the classifier
//! deliberately left unrewritten (`dscp_rewrite == None`).
//!
//! Covers:
//! - Uniform `best-effort` rewrite-rule (both explicit all-4-LP `low..high -> 0`
//!   and wildcard no-LP `-> 0`) with an unmaterialized `expedited-forwarding`
//!   (voice) class absent from the rewrite-rule, clamped/pinned to q0 via BA
//!   classification AND via firewall-filter `then forwarding-class`.
//! - All 6 CoS egress paths (exact local FIFO, exact local flow-fair, exact
//!   prepared FIFO, exact prepared flow-fair, non-exact `submit_local`,
//!   non-exact `submit_prepared`) plus direct non-CoS bypass (`transmit_batch`,
//!   `transmit_prepared_queue`).
//! - Both IPv4 and IPv6 wire packets (verifying emitted UMEM DSCP bits, ECN
//!   preservation, and IPv4 header checksum validity).
//! - Live (`resolve_cos_tx_selection`) and cached
//!   (`resolve_cached_cos_tx_selection`, `reclassify_cached_ba_queue_and_lp_rewrite`,
//!   `reclassify_cached_cos_lp_rewrite`) classification parity.
//! - Filter/policer DSCP rewrite precedence over rewrite-rules and unmarked
//!   classes, plus HPC zero-bloat layout invariants.

use super::*;
use crate::afxdp::cos::builders::build_cos_interface_runtime;
use crate::afxdp::forwarding_build::build_forwarding_state;
use crate::afxdp::tx::cos_classify::{
    reclassify_cached_ba_queue_and_lp_rewrite, reclassify_cached_cos_lp_rewrite,
    resolve_cached_cos_tx_selection, resolve_cos_tx_selection,
};
use crate::afxdp::types::{PreparedTxRecycle, PreparedTxRequest, TxRequest};
use crate::afxdp::umem::MmapArea;
use crate::afxdp::{UserspaceDpMeta, XdpDesc};
use crate::filter::TermMatchExtra;
use crate::session::SessionKey;
use crate::{
    ClassOfServiceSnapshot, CoSDSCPClassifierEntrySnapshot, CoSDSCPClassifierSnapshot,
    CoSDSCPRewriteRuleEntrySnapshot, CoSDSCPRewriteRuleSnapshot, CoSForwardingClassSnapshot,
    CoSSchedulerMapEntrySnapshot, CoSSchedulerMapSnapshot, CoSSchedulerSnapshot, ConfigSnapshot,
    FirewallFilterSnapshot, FirewallTermSnapshot, InterfaceSnapshot,
};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const INGRESS_PHYS: u32 = 5;
const INGRESS_UNIT: i32 = 101;
const EGRESS_IF: i32 = 202;

#[derive(Clone, Copy)]
enum UniformRuleKind {
    /// Four explicit loss-priority entries (low, medium-low, medium-high, high) -> 0.
    ExplicitAllFourLps,
    /// Single wildcard entry (empty loss_priority) -> 0.
    Wildcard,
}

fn build_uniform_be_snapshot(rule_kind: UniformRuleKind, exact_q0: bool) -> ConfigSnapshot {
    let rewrite_entries = match rule_kind {
        UniformRuleKind::ExplicitAllFourLps => ["low", "medium-low", "medium-high", "high"]
            .into_iter()
            .map(|lp| CoSDSCPRewriteRuleEntrySnapshot {
                forwarding_class: "best-effort".into(),
                loss_priority: lp.into(),
                dscp_value: 0,
            })
            .collect(),
        UniformRuleKind::Wildcard => vec![CoSDSCPRewriteRuleEntrySnapshot {
            forwarding_class: "best-effort".into(),
            loss_priority: String::new(),
            dscp_value: 0,
        }],
    };
    let v4_filter = FirewallFilterSnapshot {
        name: "pin-ef-v4".into(),
        family: "inet".into(),
        terms: vec![
            FirewallTermSnapshot {
                name: "pin-ef-unmarked".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["5060".into()],
                action: "accept".into(),
                forwarding_class: "expedited-forwarding".into(),
                ..Default::default()
            },
            FirewallTermSnapshot {
                name: "pin-ef-with-dscp".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["5061".into()],
                action: "accept".into(),
                forwarding_class: "expedited-forwarding".into(),
                dscp_rewrite: Some(34),
                ..Default::default()
            },
            FirewallTermSnapshot {
                name: "be-with-filter-dscp".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["5062".into()],
                action: "accept".into(),
                forwarding_class: "best-effort".into(),
                dscp_rewrite: Some(34),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let v6_filter = FirewallFilterSnapshot {
        name: "pin-ef-v6".into(),
        family: "inet6".into(),
        terms: v4_filter.terms.clone(),
        ..Default::default()
    };

    ConfigSnapshot {
        interfaces: vec![
            InterfaceSnapshot {
                name: "ge-0/0/0.0".into(),
                ifindex: INGRESS_UNIT,
                parent_ifindex: INGRESS_PHYS as i32,
                vlan_id: 0,
                filter_input_v4: "pin-ef-v4".into(),
                filter_input_v6: "pin-ef-v6".into(),
                cos_dscp_classifier: "ba19468".into(),
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/1.0".into(),
                ifindex: EGRESS_IF,
                cos_shaping_rate_bytes_per_sec: 100_000_000,
                cos_shaping_burst_bytes: 256_000,
                cos_scheduler_map: "wan-map".into(),
                cos_dscp_rewrite_rule: "uniform-be-bleach".into(),
                ..Default::default()
            },
        ],
        filters: vec![v4_filter, v6_filter],
        class_of_service: Some(ClassOfServiceSnapshot {
            forwarding_classes: vec![
                CoSForwardingClassSnapshot {
                    name: "best-effort".into(),
                    queue: 0,
                },
                CoSForwardingClassSnapshot {
                    name: "expedited-forwarding".into(),
                    queue: 5,
                },
            ],
            dscp_classifiers: vec![CoSDSCPClassifierSnapshot {
                name: "ba19468".into(),
                entries: vec![
                    // DSCP 10 -> best-effort (q0); DSCP 46 -> unmaterialized EF (q5 -> clamped q0).
                    // DSCP 24 is intentionally unmapped (unclassified / no-class -> default q0).
                    CoSDSCPClassifierEntrySnapshot {
                        forwarding_class: "best-effort".into(),
                        loss_priority: "low".into(),
                        dscp_values: vec![10],
                    },
                    CoSDSCPClassifierEntrySnapshot {
                        forwarding_class: "expedited-forwarding".into(),
                        loss_priority: "low".into(),
                        dscp_values: vec![46],
                    },
                ],
            }],
            schedulers: vec![CoSSchedulerSnapshot {
                name: "be-sched".into(),
                priority: "low".into(),
                transmit_rate_bytes: 50_000_000,
                transmit_rate_exact: exact_q0,
                buffer_size_bytes: 256_000,
                ..Default::default()
            }],
            // Only `best-effort` (q0) is materialized; `expedited-forwarding` (q5)
            // is deliberately unmaterialized so both BA voice and filter EF clamp to q0.
            scheduler_maps: vec![CoSSchedulerMapSnapshot {
                name: "wan-map".into(),
                entries: vec![CoSSchedulerMapEntrySnapshot {
                    forwarding_class: "best-effort".into(),
                    scheduler: "be-sched".into(),
                }],
            }],
            dscp_rewrite_rules: vec![CoSDSCPRewriteRuleSnapshot {
                name: "uniform-be-bleach".into(),
                entries: rewrite_entries,
            }],
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn ipv4_key(src_port: u16, dst_port: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 100)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        src_port,
        dst_port,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn ipv6_key(src_port: u16, dst_port: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 100)),
        dst_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 200)),
        src_port,
        dst_port,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn meta_for(is_v6: bool, dscp: u8) -> UserspaceDpMeta {
    UserspaceDpMeta {
        ingress_ifindex: INGRESS_PHYS,
        ingress_vlan_id: 0,
        addr_family: if is_v6 {
            libc::AF_INET6 as u8
        } else {
            libc::AF_INET as u8
        },
        protocol: PROTO_TCP,
        dscp,
        ..Default::default()
    }
}

/// Build a valid Ethernet + IPv4 + TCP packet carrying `dscp` and ECN `ecn`
/// (with a computed IPv4 header checksum).
fn build_eth_ipv4_tcp_pkt(dscp: u8, ecn: u8, tag: u16) -> Vec<u8> {
    let mut pkt = vec![0u8; 14 + 20 + 20];
    pkt[12] = 0x08;
    pkt[13] = 0x00;
    let ip = &mut pkt[14..34];
    ip[0] = 0x45;
    ip[1] = ((dscp & 0x3f) << 2) | (ecn & 0x03);
    let total_len: u16 = 40;
    ip[2..4].copy_from_slice(&total_len.to_be_bytes());
    ip[4..6].copy_from_slice(&tag.to_be_bytes());
    ip[8] = 64;
    ip[9] = PROTO_TCP;
    ip[12..16].copy_from_slice(&[10, 0, 61, 100]);
    ip[16..20].copy_from_slice(&[172, 16, 80, 200]);
    let mut sum: u32 = 0;
    for chunk in ip.chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    ip[10..12].copy_from_slice(&csum.to_be_bytes());
    // Minimal TCP header ports
    pkt[34..36].copy_from_slice(&tag.to_be_bytes());
    pkt[36..38].copy_from_slice(&443u16.to_be_bytes());
    pkt[46] = 0x50;
    pkt
}

/// Build a valid Ethernet + IPv6 + TCP packet carrying `dscp` and ECN `ecn`.
fn build_eth_ipv6_tcp_pkt(dscp: u8, ecn: u8, tag: u16) -> Vec<u8> {
    let mut pkt = vec![0u8; 14 + 40 + 20];
    pkt[12] = 0x86;
    pkt[13] = 0xdd;
    let tc = ((dscp & 0x3f) << 2) | (ecn & 0x03);
    let ip = &mut pkt[14..54];
    ip[0] = 0x60 | (tc >> 4);
    ip[1] = (tc & 0x0f) << 4;
    let payload_len: u16 = 20;
    ip[4..6].copy_from_slice(&payload_len.to_be_bytes());
    ip[6] = PROTO_TCP;
    ip[7] = 64;
    ip[8..24].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 100).octets());
    ip[24..40].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 200).octets());
    pkt[54..56].copy_from_slice(&tag.to_be_bytes());
    pkt[56..58].copy_from_slice(&443u16.to_be_bytes());
    pkt[66] = 0x50;
    pkt
}

fn read_wire_dscp_and_ecn(bytes: &[u8], is_v6: bool) -> (u8, u8) {
    if is_v6 {
        let ip = &bytes[14..54];
        let tc = ((ip[0] & 0x0f) << 4) | (ip[1] >> 4);
        (tc >> 2, tc & 0x03)
    } else {
        let ip = &bytes[14..34];
        // Also assert the IPv4 header checksum remains valid after any rewrite.
        let mut sum: u32 = 0;
        for chunk in ip.chunks_exact(2) {
            sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        assert_eq!(
            sum as u16, 0xffff,
            "IPv4 header checksum corrupted after DSCP rewrite"
        );
        (ip[1] >> 2, ip[1] & 0x03)
    }
}

struct ClassifiedCase {
    label: &'static str,
    is_v6: bool,
    initial_dscp: u8,
    expected_wire_dscp: u8,
    key: SessionKey,
    queue_id: u8,
    dscp_rewrite: Option<u8>,
}

fn classify_cases_for_family(
    forwarding: &crate::afxdp::ForwardingState,
    is_v6: bool,
) -> Vec<ClassifiedCase> {
    let make_key = |sport: u16, dport: u16| {
        if is_v6 {
            ipv6_key(sport, dport)
        } else {
            ipv4_key(sport, dport)
        }
    };

    // 1. Unmaterialized BA voice (DSCP 46 -> EF q5, clamped to q0): must NOT be rewritten.
    let ba_voice_key = make_key(10_001, 443);
    let ba_voice_meta = meta_for(is_v6, 46);
    let ba_voice_live = resolve_cos_tx_selection(
        forwarding,
        EGRESS_IF,
        ba_voice_meta,
        Some(&ba_voice_key),
        TermMatchExtra::default(),
    );
    let ba_voice_cached =
        resolve_cached_cos_tx_selection(forwarding, EGRESS_IF, ba_voice_meta, &ba_voice_key);
    let ba_voice_hit = reclassify_cached_ba_queue_and_lp_rewrite(
        forwarding,
        EGRESS_IF,
        46,
        0,
        false,
        INGRESS_PHYS,
        0,
        0,
    )
    .expect("BA voice cache hit");
    assert_eq!(ba_voice_live.queue_id, Some(0));
    assert_eq!(ba_voice_live.dscp_rewrite, None);
    assert_eq!(ba_voice_cached.queue_id, Some(0));
    assert_eq!(ba_voice_cached.dscp_rewrite, None);
    assert_eq!(ba_voice_hit, (0, None));

    // 2. Filter-pinned unmaterialized EF (dport 5060, wire DSCP 46 -> pinned to q0):
    // must NOT be rewritten.
    let filter_ef_key = make_key(10_002, 5060);
    let filter_ef_meta = meta_for(is_v6, 46);
    let filter_ef_live = resolve_cos_tx_selection(
        forwarding,
        EGRESS_IF,
        filter_ef_meta,
        Some(&filter_ef_key),
        TermMatchExtra::default(),
    );
    let filter_ef_cached =
        resolve_cached_cos_tx_selection(forwarding, EGRESS_IF, filter_ef_meta, &filter_ef_key);
    let filter_ef_lp_hit = reclassify_cached_cos_lp_rewrite(
        forwarding,
        EGRESS_IF,
        0,
        46,
        0,
        false,
        INGRESS_PHYS,
        0,
        0,
        filter_ef_cached.filter_class_queue_id,
    );
    assert_eq!(filter_ef_live.queue_id, Some(0));
    assert_eq!(filter_ef_live.dscp_rewrite, None);
    assert_eq!(filter_ef_cached.queue_id, Some(0));
    assert_eq!(filter_ef_cached.dscp_rewrite, None);
    assert_eq!(filter_ef_lp_hit, None);

    // 3. Unclassified (no-class) packet in q0 (wire DSCP 24, unmapped by BA and filter):
    // MUST still be rewritten to 0 via the queue-keyed unclassified arm.
    let unclass_key = make_key(10_003, 443);
    let unclass_meta = meta_for(is_v6, 24);
    let unclass_live = resolve_cos_tx_selection(
        forwarding,
        EGRESS_IF,
        unclass_meta,
        Some(&unclass_key),
        TermMatchExtra::default(),
    );
    let unclass_cached =
        resolve_cached_cos_tx_selection(forwarding, EGRESS_IF, unclass_meta, &unclass_key);
    let unclass_hit = reclassify_cached_ba_queue_and_lp_rewrite(
        forwarding,
        EGRESS_IF,
        24,
        0,
        false,
        INGRESS_PHYS,
        0,
        0,
    )
    .expect("unclassified cache hit");
    assert_eq!(unclass_live.queue_id, Some(0));
    assert_eq!(unclass_live.dscp_rewrite, Some(0));
    assert_eq!(unclass_cached.queue_id, Some(0));
    assert_eq!(unclass_cached.dscp_rewrite, Some(0));
    assert_eq!(unclass_hit, (0, Some(0)));

    // 4. Materialized best-effort BA packet (wire DSCP 10 -> q0): rewritten to 0.
    let be_key = make_key(10_004, 443);
    let be_meta = meta_for(is_v6, 10);
    let be_live = resolve_cos_tx_selection(
        forwarding,
        EGRESS_IF,
        be_meta,
        Some(&be_key),
        TermMatchExtra::default(),
    );
    assert_eq!(be_live.queue_id, Some(0));
    assert_eq!(be_live.dscp_rewrite, Some(0));

    vec![
        ClassifiedCase {
            label: "unmaterialized BA voice",
            is_v6,
            initial_dscp: 46,
            expected_wire_dscp: 46,
            key: ba_voice_key,
            queue_id: ba_voice_live.queue_id.unwrap(),
            dscp_rewrite: ba_voice_live.dscp_rewrite,
        },
        ClassifiedCase {
            label: "unmaterialized filter-pinned EF",
            is_v6,
            initial_dscp: 46,
            expected_wire_dscp: 46,
            key: filter_ef_key,
            queue_id: filter_ef_live.queue_id.unwrap(),
            dscp_rewrite: filter_ef_live.dscp_rewrite,
        },
        ClassifiedCase {
            label: "unclassified default-q0 packet",
            is_v6,
            initial_dscp: 24,
            expected_wire_dscp: 0,
            key: unclass_key,
            queue_id: unclass_live.queue_id.unwrap(),
            dscp_rewrite: unclass_live.dscp_rewrite,
        },
        ClassifiedCase {
            label: "materialized BA best-effort packet",
            is_v6,
            initial_dscp: 10,
            expected_wire_dscp: 0,
            key: be_key,
            queue_id: be_live.queue_id.unwrap(),
            dscp_rewrite: be_live.dscp_rewrite,
        },
    ]
}

fn make_pkt_bytes(case: &ClassifiedCase, idx: usize) -> Vec<u8> {
    let ecn = 0b10; // ECT(0) — must survive untouched across every rewrite / non-rewrite.
    let tag = 0x2000 + idx as u16;
    if case.is_v6 {
        build_eth_ipv6_tcp_pkt(case.initial_dscp, ecn, tag)
    } else {
        build_eth_ipv4_tcp_pkt(case.initial_dscp, ecn, tag)
    }
}

fn make_local_req(case: &ClassifiedCase, bytes: Vec<u8>, now_ns: u64) -> TxRequest {
    TxRequest {
        bytes: bytes.into(),
        expected_ports: None,
        expected_addr_family: if case.is_v6 {
            libc::AF_INET6 as u8
        } else {
            libc::AF_INET as u8
        },
        expected_protocol: PROTO_TCP,
        flow_key: Some(case.key.clone()),
        egress_ifindex: EGRESS_IF,
        cos_queue_id: Some(case.queue_id),
        dscp_rewrite: case.dscp_rewrite,
        mirror_clone: false,
        overlap_admissions: None,
        enqueue_ns: now_ns,
    }
}

fn stage_prepared_req(
    area: &MmapArea,
    offset: u64,
    case: &ClassifiedCase,
    bytes: &[u8],
    now_ns: u64,
) -> PreparedTxRequest {
    let dst = unsafe { area.slice_mut_unchecked(offset as usize, bytes.len()) }
        .expect("prepared test UMEM slice");
    dst.copy_from_slice(bytes);
    PreparedTxRequest {
        offset,
        len: bytes.len() as u32,
        recycle: PreparedTxRecycle::FreeTxFrame,
        expected_ports: None,
        expected_addr_family: if case.is_v6 {
            libc::AF_INET6 as u8
        } else {
            libc::AF_INET as u8
        },
        expected_protocol: PROTO_TCP,
        flow_key: Some(case.key.clone()),
        egress_ifindex: EGRESS_IF,
        cos_queue_id: Some(case.queue_id),
        dscp_rewrite: case.dscp_rewrite,
        mirror_clone: false,
        overlap_admissions: None,
        enqueue_ns: now_ns,
    }
}

fn make_binding_for_cos_cfg(
    cfg: &crate::afxdp::types::CoSInterfaceConfig,
    flow_fair: bool,
    now_ns: u64,
) -> BindingWorker {
    let mut root = build_cos_interface_runtime(cfg, now_ns);
    root.tokens = 1_000_000;
    root.queues[0].hot.tokens = 1_000_000;
    root.queues[0].hot.runnable = true;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;
    if flow_fair {
        enable_test_flow_fair(&mut root.queues[0]);
    }
    let fast_interfaces = test_cos_fast_interfaces(
        EGRESS_IF,
        EGRESS_IF,
        0,
        vec![(0, test_queue_fast_path(false, 0, None, None))],
        None,
        None,
    );
    let fast_path = fast_interfaces
        .get(&EGRESS_IF)
        .expect("test fast path")
        .clone();
    BindingWorker::new_for_cos_drain_test(0, 0, EGRESS_IF, root, fast_path)
}

fn q0_mut(binding: &mut BindingWorker) -> &mut crate::afxdp::types::CoSQueueRuntime {
    &mut binding
        .cos
        .cos_interfaces
        .get_mut(&EGRESS_IF)
        .expect("EGRESS_IF CoS runtime")
        .queues[0]
}

fn assert_all_six_cos_paths_preserve_unmarked_class_dscp(rule_kind: UniformRuleKind) {
    let now_ns = 1_000_000_000u64;
    let exact_forwarding = build_forwarding_state(&build_uniform_be_snapshot(rule_kind, true));
    let nonexact_forwarding = build_forwarding_state(&build_uniform_be_snapshot(rule_kind, false));
    let exact_cfg = exact_forwarding
        .cos
        .interfaces
        .get(&EGRESS_IF)
        .expect("exact CoS iface");
    let nonexact_cfg = nonexact_forwarding
        .cos
        .interfaces
        .get(&EGRESS_IF)
        .expect("nonexact CoS iface");

    let mut cases = classify_cases_for_family(&exact_forwarding, false);
    cases.extend(classify_cases_for_family(&exact_forwarding, true));

    // 1 & 2: Exact Local (FIFO and flow-fair) via `service_exact_local_queue_direct`.
    for flow_fair in [false, true] {
        for (idx, case) in cases.iter().enumerate() {
            let mut binding = make_binding_for_cos_cfg(exact_cfg, flow_fair, now_ns);
            let pkt = make_pkt_bytes(case, idx);
            let expected_offset = *binding
                .tx_pipeline
                .free_tx_frames
                .front()
                .expect("free tx frame");
            let req = make_local_req(case, pkt.clone(), now_ns);
            let len = req.bytes.len() as u64;
            let q0 = q0_mut(&mut binding);
            q0.hot.queued_bytes = len;
            cos_queue_push_back(q0, crate::afxdp::types::CoSPendingTxItem::Local(req));
            let mut shared_recycles = Vec::new();
            let outcome = service_exact_local_queue_direct(
                &mut binding,
                EGRESS_IF,
                0,
                1_000_000,
                now_ns,
                &mut shared_recycles,
            );
            assert!(
                matches!(outcome, ExactServiceOutcome::Sent),
                "exact local (flow_fair={flow_fair}) must progress for {}",
                case.label
            );
            let staged = binding
                .umem
                .area()
                .slice(expected_offset as usize, pkt.len())
                .expect("staged local UMEM slice");
            let (wire_dscp, wire_ecn) = read_wire_dscp_and_ecn(staged, case.is_v6);
            assert_eq!(
                wire_dscp, case.expected_wire_dscp,
                "#19468 exact local (flow_fair={flow_fair}, v6={}) {}: wrong wire DSCP",
                case.is_v6, case.label
            );
            assert_eq!(wire_ecn, 0b10, "ECN bits must stay intact");
        }
    }

    // 3 & 4: Exact Prepared (FIFO and flow-fair) via `service_exact_prepared_queue_direct`.
    for flow_fair in [false, true] {
        for (idx, case) in cases.iter().enumerate() {
            let mut binding = make_binding_for_cos_cfg(exact_cfg, flow_fair, now_ns);
            let pkt = make_pkt_bytes(case, idx);
            let prep_offset = binding
                .tx_pipeline
                .free_tx_frames
                .pop_front()
                .expect("prepared UMEM offset");
            let req = stage_prepared_req(binding.umem.area(), prep_offset, case, &pkt, now_ns);
            let len = req.len as u64;
            let q0 = q0_mut(&mut binding);
            q0.hot.queued_bytes = len;
            cos_queue_push_back(q0, crate::afxdp::types::CoSPendingTxItem::Prepared(req));
            let mut shared_recycles = Vec::new();
            let outcome = service_exact_prepared_queue_direct(
                &mut binding,
                EGRESS_IF,
                0,
                1_000_000,
                now_ns,
                &mut shared_recycles,
            );
            assert!(
                matches!(outcome, ExactServiceOutcome::Sent),
                "exact prepared (flow_fair={flow_fair}) must progress for {}",
                case.label
            );
            let staged = binding
                .umem
                .area()
                .slice(prep_offset as usize, pkt.len())
                .expect("staged prepared UMEM slice");
            let (wire_dscp, wire_ecn) = read_wire_dscp_and_ecn(staged, case.is_v6);
            assert_eq!(
                wire_dscp, case.expected_wire_dscp,
                "#19468 exact prepared (flow_fair={flow_fair}, v6={}) {}: wrong wire DSCP",
                case.is_v6, case.label
            );
            assert_eq!(wire_ecn, 0b10, "ECN bits must stay intact");
        }
    }

    // 5: Non-exact Local CoSBatch (`submit_local`).
    for (idx, case) in cases.iter().enumerate() {
        let mut binding = make_binding_for_cos_cfg(nonexact_cfg, false, now_ns);
        let pkt = make_pkt_bytes(case, idx);
        let expected_offset = *binding
            .tx_pipeline
            .free_tx_frames
            .front()
            .expect("free tx frame");
        let req = make_local_req(case, pkt.clone(), now_ns);
        let len = req.bytes.len() as u64;
        q0_mut(&mut binding).hot.queued_bytes = len;
        let items = VecDeque::from([req]);
        let mut shared_recycles = Vec::new();
        let progressed = submit_local(
            &mut binding,
            EGRESS_IF,
            0,
            CoSServicePhase::Surplus,
            len,
            ResidualSurplusReservation::default(),
            items,
            now_ns,
            &mut shared_recycles,
        );
        assert!(progressed, "submit_local must progress for {}", case.label);
        let staged = binding
            .umem
            .area()
            .slice(expected_offset as usize, pkt.len())
            .expect("submit_local staged UMEM slice");
        let (wire_dscp, wire_ecn) = read_wire_dscp_and_ecn(staged, case.is_v6);
        assert_eq!(
            wire_dscp, case.expected_wire_dscp,
            "#19468 submit_local (v6={}) {}: wrong wire DSCP",
            case.is_v6, case.label
        );
        assert_eq!(wire_ecn, 0b10, "ECN bits must stay intact");
    }

    // 6: Non-exact Prepared CoSBatch (`submit_prepared`).
    for (idx, case) in cases.iter().enumerate() {
        let mut binding = make_binding_for_cos_cfg(nonexact_cfg, false, now_ns);
        let pkt = make_pkt_bytes(case, idx);
        let prep_offset = binding
            .tx_pipeline
            .free_tx_frames
            .pop_front()
            .expect("prepared UMEM offset");
        let req = stage_prepared_req(binding.umem.area(), prep_offset, case, &pkt, now_ns);
        let len = req.len as u64;
        q0_mut(&mut binding).hot.queued_bytes = len;
        let items = VecDeque::from([req]);
        let mut shared_recycles = Vec::new();
        let progressed = submit_prepared(
            &mut binding,
            EGRESS_IF,
            0,
            CoSServicePhase::Surplus,
            len,
            ResidualSurplusReservation::default(),
            items,
            now_ns,
            &mut shared_recycles,
        );
        assert!(
            progressed,
            "submit_prepared must progress for {}",
            case.label
        );
        let staged = binding
            .umem
            .area()
            .slice(prep_offset as usize, pkt.len())
            .expect("submit_prepared staged UMEM slice");
        let (wire_dscp, wire_ecn) = read_wire_dscp_and_ecn(staged, case.is_v6);
        assert_eq!(
            wire_dscp, case.expected_wire_dscp,
            "#19468 submit_prepared (v6={}) {}: wrong wire DSCP",
            case.is_v6, case.label
        );
        assert_eq!(wire_ecn, 0b10, "ECN bits must stay intact");
    }

    // 7: Direct non-CoS bypass (`transmit_batch` & `transmit_prepared_queue`)
    // must match the CoS drain/submit wire DSCP identically.
    for (idx, case) in cases.iter().enumerate() {
        // Direct local bypass
        let mut binding = make_binding_for_cos_cfg(nonexact_cfg, false, now_ns);
        let pkt = make_pkt_bytes(case, idx);
        let expected_offset = *binding
            .tx_pipeline
            .free_tx_frames
            .front()
            .expect("free tx frame");
        let mut pending = VecDeque::from([make_local_req(case, pkt.clone(), now_ns)]);
        let mut shared_recycles = Vec::new();
        let (pkts, _) = transmit_batch(&mut binding, &mut pending, now_ns, &mut shared_recycles)
            .expect("direct local transmit");
        assert_eq!(pkts, 1);
        let staged = binding
            .umem
            .area()
            .slice(expected_offset as usize, pkt.len())
            .expect("direct local UMEM slice");
        let (wire_dscp, wire_ecn) = read_wire_dscp_and_ecn(staged, case.is_v6);
        assert_eq!(
            wire_dscp, case.expected_wire_dscp,
            "#19468 direct local bypass (v6={}) {}",
            case.is_v6, case.label
        );
        assert_eq!(wire_ecn, 0b10, "ECN bits must stay intact");

        // Direct prepared bypass
        let mut binding = make_binding_for_cos_cfg(nonexact_cfg, false, now_ns);
        let prep_offset = binding
            .tx_pipeline
            .free_tx_frames
            .pop_front()
            .expect("prepared UMEM offset");
        let mut pending = VecDeque::from([stage_prepared_req(
            binding.umem.area(),
            prep_offset,
            case,
            &pkt,
            now_ns,
        )]);
        let (pkts, _) =
            transmit_prepared_queue(&mut binding, &mut pending, now_ns, &mut shared_recycles)
                .expect("direct prepared transmit");
        assert_eq!(pkts, 1);
        let staged = binding
            .umem
            .area()
            .slice(prep_offset as usize, pkt.len())
            .expect("direct prepared UMEM slice");
        let (wire_dscp, wire_ecn) = read_wire_dscp_and_ecn(staged, case.is_v6);
        assert_eq!(
            wire_dscp, case.expected_wire_dscp,
            "#19468 direct prepared bypass (v6={}) {}",
            case.is_v6, case.label
        );
        assert_eq!(wire_ecn, 0b10, "ECN bits must stay intact");
    }

    // 8: Mirror clones (`mirror_clone: true, dscp_rewrite: None`) queued onto
    // a uniform-bleach analyzer q0 must retain their original wire DSCP (46).
    for is_v6 in [false, true] {
        let pkt = if is_v6 {
            build_eth_ipv6_tcp_pkt(46, 0b10, 0x3333)
        } else {
            build_eth_ipv4_tcp_pkt(46, 0b10, 0x3333)
        };
        let mut binding = make_binding_for_cos_cfg(nonexact_cfg, false, now_ns);
        // `new_for_cos_drain_test` seeds 64 free TX frames (== MIRROR_TX_FRAME_RESERVE);
        // add one more valid UMEM frame so the mirror-reserve gate admits the clone.
        binding
            .tx_pipeline
            .free_tx_frames
            .push_back(64u64 << UMEM_FRAME_SHIFT);
        let expected_offset = *binding
            .tx_pipeline
            .free_tx_frames
            .front()
            .expect("free tx frame");
        let len = pkt.len() as u64;
        q0_mut(&mut binding).hot.queued_bytes = len;
        let mirror_req = TxRequest {
            bytes: pkt.clone().into(),
            expected_ports: None,
            expected_addr_family: if is_v6 {
                libc::AF_INET6 as u8
            } else {
                libc::AF_INET as u8
            },
            expected_protocol: PROTO_TCP,
            flow_key: None,
            egress_ifindex: EGRESS_IF,
            cos_queue_id: Some(0),
            dscp_rewrite: None,
            mirror_clone: true,
            overlap_admissions: None,
            enqueue_ns: now_ns,
        };
        let mut shared_recycles = Vec::new();
        assert!(submit_local(
            &mut binding,
            EGRESS_IF,
            0,
            CoSServicePhase::Surplus,
            len,
            ResidualSurplusReservation::default(),
            VecDeque::from([mirror_req]),
            now_ns,
            &mut shared_recycles,
        ));
        let staged = binding
            .umem
            .area()
            .slice(expected_offset as usize, pkt.len())
            .expect("mirror submit_local UMEM slice");
        let (wire_dscp, wire_ecn) = read_wire_dscp_and_ecn(staged, is_v6);
        assert_eq!(
            wire_dscp, 46,
            "#19468 mirror clone (v6={is_v6}) must keep original DSCP 46"
        );
        assert_eq!(wire_ecn, 0b10, "mirror ECN bits must stay intact");
    }
}

/// RED-on-revert (#19468): uniform 4-LP best-effort rewrite (`low..high -> 0`)
/// must NOT bleach an unmaterialized BA voice or filter-pinned EF packet
/// sharing q0 across local+prepared, FIFO+flow-fair, and non-exact submit
/// paths, while an unclassified (no-class) packet in q0 is still rewritten to 0.
#[test]
fn cos_drain_uniform_explicit_four_lp_be_preserves_unmarked_class_dscp_19468() {
    assert_all_six_cos_paths_preserve_unmarked_class_dscp(UniformRuleKind::ExplicitAllFourLps);
}

/// RED-on-revert (#19468): wildcard best-effort rewrite (no explicit LP -> 0)
/// obeys the identical contract across all drain/submit/bypass paths.
#[test]
fn cos_drain_uniform_wildcard_be_preserves_unmarked_class_dscp_19468() {
    assert_all_six_cos_paths_preserve_unmarked_class_dscp(UniformRuleKind::Wildcard);
}

/// Filter `then dscp` (evaluated live and cached) and a three-color-policer
/// `dscp_rewrite` (metered through `ThreeColorPolicerState` and folded with
/// `flow_cache_hit`'s `policer.or(filter).or(cos)` precedence) stay intact
/// through exact prepared flow-fair drain and non-exact `submit_local`.
#[test]
fn cos_drain_filter_and_policer_dscp_precedence_preserved_19468() {
    let now_ns = 1_000_000_000u64;
    let forwarding =
        build_forwarding_state(&build_uniform_be_snapshot(UniformRuleKind::Wildcard, true));
    let cfg = forwarding
        .cos
        .interfaces
        .get(&EGRESS_IF)
        .expect("exact CoS iface");

    for is_v6 in [false, true] {
        let make_key = |sport: u16, dport: u16| {
            if is_v6 {
                ipv6_key(sport, dport)
            } else {
                ipv4_key(sport, dport)
            }
        };

        // 1. Filter `then forwarding-class expedited-forwarding` + `then dscp 34`
        // (unmaterialized class absent from rewrite-rule, clamped to q0):
        // filter DSCP rewrite 34 MUST apply on the wire.
        let ef_dscp_key = make_key(20_001, 5061);
        let ef_dscp_meta = meta_for(is_v6, 46);
        let ef_live = resolve_cos_tx_selection(
            &forwarding,
            EGRESS_IF,
            ef_dscp_meta,
            Some(&ef_dscp_key),
            TermMatchExtra::default(),
        );
        let ef_cached =
            resolve_cached_cos_tx_selection(&forwarding, EGRESS_IF, ef_dscp_meta, &ef_dscp_key);
        assert_eq!(ef_live.queue_id, Some(0));
        assert_eq!(ef_live.dscp_rewrite, Some(34));
        assert_eq!(ef_cached.dscp_rewrite, Some(34));
        assert_eq!(ef_cached.filter_dscp_rewrite, Some(34));

        // 2. Filter `then forwarding-class best-effort` + `then dscp 34`
        // (best-effort has uniform rewrite -> 0): filter DSCP 34 MUST win over
        // best-effort's rewrite-rule 0.
        let be_dscp_key = make_key(20_002, 5062);
        let be_dscp_meta = meta_for(is_v6, 10);
        let be_live = resolve_cos_tx_selection(
            &forwarding,
            EGRESS_IF,
            be_dscp_meta,
            Some(&be_dscp_key),
            TermMatchExtra::default(),
        );
        let be_cached =
            resolve_cached_cos_tx_selection(&forwarding, EGRESS_IF, be_dscp_meta, &be_dscp_key);
        assert_eq!(be_live.queue_id, Some(0));
        assert_eq!(be_live.dscp_rewrite, Some(34));
        assert_eq!(be_cached.dscp_rewrite, Some(34));
        assert_eq!(be_cached.filter_dscp_rewrite, Some(34));

        // 3. Real ThreeColorPolicerState yellow marking (22) outranks both
        // filter DSCP (34) and best-effort's rewrite-rule (0) under
        // `flow_cache_hit`'s `policer_action.dscp_rewrite.or(filter).or(cos)`.
        let policer = crate::filter::ThreeColorPolicerState::sr_tcm_with_treatments(
            1,
            10,
            200,
            true,
            crate::filter::ThreeColorTreatments {
                yellow: crate::filter::ColorTreatment::rewrite(22),
                ..Default::default()
            },
        )
        .expect("three-color policer");
        let policer_decision = policer.meter(now_ns, 54, crate::filter::PacketColor::Green);
        assert_eq!(policer_decision.color, crate::filter::PacketColor::Yellow);
        assert_eq!(policer_decision.dscp_rewrite, Some(22));
        let effective_policer_dscp = policer_decision
            .dscp_rewrite
            .or(be_cached.filter_dscp_rewrite)
            .or(be_cached.dscp_rewrite);
        assert_eq!(effective_policer_dscp, Some(22));

        let precedence_cases = [
            ClassifiedCase {
                label: "filter dscp on unmaterialized EF",
                is_v6,
                initial_dscp: 46,
                expected_wire_dscp: 34,
                key: ef_dscp_key,
                queue_id: 0,
                dscp_rewrite: ef_live.dscp_rewrite,
            },
            ClassifiedCase {
                label: "filter dscp overrides BE rewrite-rule",
                is_v6,
                initial_dscp: 10,
                expected_wire_dscp: 34,
                key: be_dscp_key,
                queue_id: 0,
                dscp_rewrite: be_live.dscp_rewrite,
            },
            ClassifiedCase {
                label: "policer dscp overrides filter and rewrite-rule",
                is_v6,
                initial_dscp: 10,
                expected_wire_dscp: 22,
                key: make_key(20_003, 5062),
                queue_id: 0,
                dscp_rewrite: effective_policer_dscp,
            },
        ];

        for (idx, case) in precedence_cases.iter().enumerate() {
            // Exact prepared flow-fair drain
            let mut binding = make_binding_for_cos_cfg(cfg, true, now_ns);
            let pkt = make_pkt_bytes(case, idx);
            let prep_offset = binding
                .tx_pipeline
                .free_tx_frames
                .pop_front()
                .expect("prepared UMEM offset");
            let req = stage_prepared_req(binding.umem.area(), prep_offset, case, &pkt, now_ns);
            let q0 = q0_mut(&mut binding);
            q0.hot.queued_bytes = req.len as u64;
            cos_queue_push_back(q0, crate::afxdp::types::CoSPendingTxItem::Prepared(req));
            let mut shared_recycles = Vec::new();
            let outcome = service_exact_prepared_queue_direct(
                &mut binding,
                EGRESS_IF,
                0,
                1_000_000,
                now_ns,
                &mut shared_recycles,
            );
            assert!(matches!(outcome, ExactServiceOutcome::Sent));
            let staged = binding
                .umem
                .area()
                .slice(prep_offset as usize, pkt.len())
                .expect("staged UMEM slice");
            let (wire_dscp, wire_ecn) = read_wire_dscp_and_ecn(staged, is_v6);
            assert_eq!(
                wire_dscp, case.expected_wire_dscp,
                "#19468 precedence (v6={is_v6}) {}",
                case.label
            );
            assert_eq!(wire_ecn, 0b10, "ECN bits must stay intact");

            // Non-exact local submit
            let mut binding = make_binding_for_cos_cfg(cfg, false, now_ns);
            let expected_offset = *binding
                .tx_pipeline
                .free_tx_frames
                .front()
                .expect("free tx frame");
            let req = make_local_req(case, pkt.clone(), now_ns);
            let len = req.bytes.len() as u64;
            q0_mut(&mut binding).hot.queued_bytes = len;
            let mut shared_recycles = Vec::new();
            assert!(submit_local(
                &mut binding,
                EGRESS_IF,
                0,
                CoSServicePhase::Surplus,
                len,
                ResidualSurplusReservation::default(),
                VecDeque::from([req]),
                now_ns,
                &mut shared_recycles,
            ));
            let staged = binding
                .umem
                .area()
                .slice(expected_offset as usize, pkt.len())
                .expect("submit_local UMEM slice");
            let (wire_dscp, wire_ecn) = read_wire_dscp_and_ecn(staged, is_v6);
            assert_eq!(
                wire_dscp, case.expected_wire_dscp,
                "#19468 submit_local precedence (v6={is_v6}) {}",
                case.label
            );
            assert_eq!(wire_ecn, 0b10, "ECN bits must stay intact");
        }
    }
}

/// HPC invariant (#19468): removing the per-queue drain DSCP fallback adds
/// zero bytes to `TxRequest`, `PreparedTxRequest`, or `CoSQueueConfigState`
/// and keeps `CoSQueueConfigState` within one 64-byte cache line.
#[test]
fn cos_dscp_rewrite_removal_preserves_hot_struct_layout_19468() {
    assert!(
        std::mem::size_of::<crate::afxdp::types::CoSQueueConfigState>() <= 64,
        "CoSQueueConfigState must fit in a single 64-byte cache line, got {} bytes",
        std::mem::size_of::<crate::afxdp::types::CoSQueueConfigState>()
    );
    // Pin that `XdpDesc` stays 16 bytes and `TxRequest`/`PreparedTxRequest`
    // retain their existing footprint (no extra DSCP tri-state flag bloat).
    assert_eq!(std::mem::size_of::<XdpDesc>(), 16);
    assert!(
        std::mem::size_of::<PreparedTxRequest>() <= 304,
        "PreparedTxRequest unexpectedly grew past 304 bytes: {} bytes",
        std::mem::size_of::<PreparedTxRequest>()
    );
    assert!(
        std::mem::size_of::<TxRequest>() <= 320,
        "TxRequest unexpectedly grew past 320 bytes: {} bytes",
        std::mem::size_of::<TxRequest>()
    );
}
