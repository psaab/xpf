//! Regression tests for #20197: BA classifier trust (DSCP, inet-precedence,
//! 802.1p) bound to a stacked 802.1ad QinQ logical unit must take effect across
//! first-packet, flow-cache seed (including `ba_reclassify`), flowless, and
//! mirror paths.

use super::*;
use crate::afxdp::forwarding::resolve_ingress_logical_ifindex_with_frame;
use crate::afxdp::mirror::mirror_cos_queue_id_with_frame;
use crate::{
    ClassOfServiceSnapshot, CoSDSCPClassifierEntrySnapshot, CoSDSCPClassifierSnapshot,
    CoSDSCPRewriteRuleEntrySnapshot, CoSDSCPRewriteRuleSnapshot, CoSForwardingClassSnapshot,
    CoSIEEE8021ClassifierEntrySnapshot, CoSIEEE8021ClassifierSnapshot,
    CoSINetPrecedenceClassifierEntrySnapshot, CoSINetPrecedenceClassifierSnapshot,
    CoSSchedulerMapEntrySnapshot, CoSSchedulerMapSnapshot, CoSSchedulerSnapshot, ConfigSnapshot,
    InterfaceSnapshot,
};
use std::net::{IpAddr, Ipv4Addr};

fn qinq_packet(outer_vid: u16, inner_vid: u16, pcp: u8, dscp: u8) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // dst mac
    pkt.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]); // src mac
    // Outer 802.1ad tag (0x88a8)
    pkt.extend_from_slice(&0x88a8u16.to_be_bytes());
    let outer_tci = (u16::from(pcp & 0x07) << 13) | (outer_vid & 0x0fff);
    pkt.extend_from_slice(&outer_tci.to_be_bytes());
    // Inner 802.1Q tag (0x8100)
    pkt.extend_from_slice(&0x8100u16.to_be_bytes());
    let inner_tci = (u16::from(pcp & 0x07) << 13) | (inner_vid & 0x0fff);
    pkt.extend_from_slice(&inner_tci.to_be_bytes());
    // IPv4 EtherType
    pkt.extend_from_slice(&0x0800u16.to_be_bytes());
    // Minimal 20B IPv4 + 8B UDP header
    let mut ip = [0u8; 28];
    ip[0] = 0x45;
    ip[1] = dscp << 2;
    ip[2..4].copy_from_slice(&28u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = PROTO_UDP;
    ip[12..16].copy_from_slice(&[10, 0, 0, 1]);
    ip[16..20].copy_from_slice(&[10, 0, 0, 2]);
    ip[20..22].copy_from_slice(&12345u16.to_be_bytes());
    ip[22..24].copy_from_slice(&5201u16.to_be_bytes());
    ip[24..26].copy_from_slice(&8u16.to_be_bytes());
    pkt.extend_from_slice(&ip);
    pkt
}

fn qinq_ba_forwarding(
    dscp_cls: &str,
    inet_prec_cls: &str,
    ieee_cls: &str,
) -> ForwardingState {
    let parent = InterfaceSnapshot {
        name: "ge-0/0/0".into(),
        linux_name: "ge-0-0-0".into(),
        ifindex: 10,
        parent_ifindex: 10,
        is_unit: Some(false),
        ..Default::default()
    };
    let qinq_unit = InterfaceSnapshot {
        name: "ge-0/0/0.100".into(),
        linux_name: "ge-0-0-0.100".into(),
        ifindex: 10_100,
        parent_ifindex: 10,
        vlan_id: 100,
        inner_vlan_id: 200,
        is_unit: Some(true),
        cos_dscp_classifier: dscp_cls.into(),
        cos_inet_precedence_classifier: inet_prec_cls.into(),
        cos_ieee8021_classifier: ieee_cls.into(),
        ..Default::default()
    };
    let egress = InterfaceSnapshot {
        name: "ge-0/0/1.0".into(),
        linux_name: "ge-0-0-1".into(),
        ifindex: 202,
        parent_ifindex: 202,
        is_unit: Some(true),
        cos_shaping_rate_bytes_per_sec: 10_000_000,
        cos_scheduler_map: "wan-map".into(),
        cos_dscp_rewrite_rule: "ba-rw".into(),
        ..Default::default()
    };

    let snap = ConfigSnapshot {
        interfaces: vec![parent, qinq_unit, egress],
        class_of_service: Some(ClassOfServiceSnapshot {
            forwarding_classes: vec![
                CoSForwardingClassSnapshot {
                    name: "best-effort".into(),
                    queue: 0,
                },
                CoSForwardingClassSnapshot {
                    name: "expedited-forwarding".into(),
                    queue: 3,
                },
            ],
            dscp_classifiers: vec![CoSDSCPClassifierSnapshot {
                name: "qinq-dscp".into(),
                entries: vec![CoSDSCPClassifierEntrySnapshot {
                    forwarding_class: "expedited-forwarding".into(),
                    loss_priority: "high".into(),
                    dscp_values: vec![46],
                }],
            }],
            inet_precedence_classifiers: vec![CoSINetPrecedenceClassifierSnapshot {
                name: "qinq-prec".into(),
                entries: vec![CoSINetPrecedenceClassifierEntrySnapshot {
                    forwarding_class: "expedited-forwarding".into(),
                    loss_priority: "high".into(),
                    precedences: vec![5], // DSCP 40..47 -> precedence 5
                }],
            }],
            ieee8021_classifiers: vec![CoSIEEE8021ClassifierSnapshot {
                name: "qinq-pcp".into(),
                entries: vec![CoSIEEE8021ClassifierEntrySnapshot {
                    forwarding_class: "expedited-forwarding".into(),
                    loss_priority: "high".into(),
                    code_points: vec![5],
                }],
            }],
            schedulers: vec![
                CoSSchedulerSnapshot {
                    name: "be-sched".into(),
                    priority: "low".into(),
                    transmit_rate_bytes: 4_000_000,
                    buffer_size_bytes: 128_000,
                    ..Default::default()
                },
                CoSSchedulerSnapshot {
                    name: "ef-sched".into(),
                    priority: "high".into(),
                    transmit_rate_bytes: 6_000_000,
                    buffer_size_bytes: 64_000,
                    ..Default::default()
                },
            ],
            scheduler_maps: vec![CoSSchedulerMapSnapshot {
                name: "wan-map".into(),
                entries: vec![
                    CoSSchedulerMapEntrySnapshot {
                        forwarding_class: "best-effort".into(),
                        scheduler: "be-sched".into(),
                    },
                    CoSSchedulerMapEntrySnapshot {
                        forwarding_class: "expedited-forwarding".into(),
                        scheduler: "ef-sched".into(),
                    },
                ],
            }],
            dscp_rewrite_rules: vec![CoSDSCPRewriteRuleSnapshot {
                name: "ba-rw".into(),
                entries: vec![
                    CoSDSCPRewriteRuleEntrySnapshot {
                        forwarding_class: "best-effort".into(),
                        loss_priority: "low".into(),
                        dscp_value: 0,
                    },
                    CoSDSCPRewriteRuleEntrySnapshot {
                        forwarding_class: "expedited-forwarding".into(),
                        loss_priority: "high".into(),
                        dscp_value: 44,
                    },
                ],
            }],
            ..Default::default()
        }),
        ..Default::default()
    };
    build_forwarding_state(&snap)
}

#[test]
fn qinq_logical_unit_ba_classifiers_apply_across_all_tx_selection_paths_20197() {
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        src_port: 12345,
        dst_port: 5201,
        routing_domain: 0,
        discriminator: Default::default(),
    };

    let cases = [
        ("dscp", "qinq-dscp", "", "", 46u8, 0u8),
        ("inet-precedence", "", "qinq-prec", "", 40u8, 0u8),
        ("802.1p", "", "", "qinq-pcp", 0u8, 5u8),
    ];

    for (label, dscp_cls, prec_cls, pcp_cls, dscp, pcp) in cases {
        let forwarding = qinq_ba_forwarding(dscp_cls, prec_cls, pcp_cls);
        let pkt = qinq_packet(100, 200, pcp, dscp);
        let logical = resolve_ingress_logical_ifindex_with_frame(&forwarding, 10, 100, &pkt);
        assert_eq!(
            logical,
            Some(10_100),
            "{label}: QinQ unit must resolve to synthetic logical ifindex 10100"
        );

        let meta = UserspaceDpMeta {
            ingress_ifindex: 10,
            ingress_vlan_id: 100,
            ingress_pcp: pcp,
            ingress_vlan_present: 1,
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_UDP,
            dscp,
            l3_offset: 22,
            l4_offset: 42,
            pkt_len: pkt.len() as u16,
            ..Default::default()
        };

        // 1. Live first-packet flow-keyed path.
        let live = resolve_cos_tx_selection_at_prenat_with_logical(
            &forwarding,
            202,
            meta,
            Some(&key),
            Some(&key),
            crate::filter::TermMatchExtra::default(),
            1_000_000,
            None,
            None,
            logical,
        );
        assert_eq!(
            live.queue_id,
            Some(3),
            "{label}: first-packet QinQ BA classification must select EF queue 3"
        );
        assert_eq!(
            live.dscp_rewrite,
            Some(44),
            "{label}: first-packet QinQ BA loss-priority rewrite must select DSCP 44"
        );

        // 2. Flow-cache seed path (also verifies `ba_reclassify` is armed!).
        let cached = resolve_cached_cos_tx_selection_prenat_with_logical(
            &forwarding,
            202,
            meta,
            &key,
            &key,
            logical,
        );
        assert_eq!(
            cached.queue_id,
            Some(3),
            "{label}: cached QinQ BA seed must select EF queue 3"
        );
        assert_eq!(
            cached.dscp_rewrite,
            Some(44),
            "{label}: cached QinQ BA seed must apply LP-high DSCP rewrite 44"
        );
        assert!(
            cached.ba_reclassify,
            "{label}: cached QinQ BA seed must arm ba_reclassify for subsequent hits"
        );

        // 3. Flowless live path.
        let flowless = resolve_cos_tx_selection_at_prenat_with_logical(
            &forwarding,
            202,
            meta,
            None,
            None,
            crate::filter::TermMatchExtra::default(),
            1_000_000,
            Some(&key),
            Some(&key),
            logical,
        );
        assert_eq!(
            flowless.queue_id,
            Some(3),
            "{label}: flowless QinQ BA path must select EF queue 3"
        );

        // 4. Mirror path.
        let mirror_q = mirror_cos_queue_id_with_frame(
            &forwarding,
            202,
            &pkt,
            crate::afxdp::types::ForwardPacketMeta::from(meta),
            Some(&key),
        );
        assert_eq!(
            mirror_q,
            Some(3),
            "{label}: mirror QinQ BA path must select EF queue 3"
        );
    }
}
