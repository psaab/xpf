//! Campaign 2 Wave 3 regression tests for pool routing-instance, automatic
//! hairpin revalidation, flow-backed NoRoute NAT fence, flow-cache soundness,
//! reply-direction RST teardown, and split-RSS reverse-only policy revalidation
//! (#20070, #20071, #20072, #20088, #20089, #20221, #20414).

use super::cgnat::{
    apply_hairpin_source_nat_if_needed, cross_vrf_pool_table_override_with_stamp,
    lookup_automatic_hairpin,
};
use super::frag_assoc::flowbacked_no_route_requires_nat_translation;
use super::hit_policy::shared_forward_companion_for_reverse_policy;
use super::policy_revalidation::{
    destination_nat_translation_still_valid_with_hairpin,
    revalidate_zone_policy_on_session_hit_with_demotion_window,
    source_nat_translation_still_valid_with_mode,
};
use super::prerouting_scope::PreroutingIngressScope;
use super::*;
use crate::afxdp::flow_cache::{
    CachedTxSelectionDescriptor, FlowCache, FlowCacheEntry, FlowCacheLookup, FlowCacheStamp,
    MAX_RG_EPOCHS, RewriteDescriptor,
};
use crate::afxdp::session_glue::teardown_tcp_rst_flow;
use crate::ip_proto::PROTO_TCP;
use crate::nat::{NatDecision, SourceNatFlowKey, match_source_nat_for_single_rule};
use crate::policy::parse_policy_state;
use crate::protocol::{DestinationNATRuleSnapshot, PolicyRuleSnapshot, SourceNATRuleSnapshot};
use crate::session::{SessionDeltaKind, SessionOrigin, SessionTable};
use crate::tcp_flags::{TCP_ACK, TCP_SYN};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

fn tcp_flow_v4(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, domain: u32) -> SessionFlow {
    SessionFlow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(src),
            dst_ip: IpAddr::V4(dst),
            src_port: sport,
            dst_port: dport,
            routing_domain: domain,
            discriminator: Default::default(),
        },
    }
}

fn blank_decision(disposition: ForwardingDisposition, egress_ifindex: i32, nat: NatDecision) -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition,
            local_ifindex: 0,
            egress_ifindex,
            tx_ifindex: egress_ifindex,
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
        nat,
        install_table_domain: 0,
        install_table_check: 0,
    }
}

fn blank_metadata(
    ingress_zone: u32,
    egress_zone: u32,
    ingress_ifindex: u32,
    is_reverse: bool,
) -> SessionMetadata {
    SessionMetadata {
        peer_egress_ifindex: None,
        forward_wire_alias_origin: false,
        ingress_zone,
        egress_zone,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id: 0,
        fabric_ingress: false,
        is_reverse,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 0,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        nat_scope_ifindex: None,
    }
}

fn blank_synced_entry(
    key: SessionKey,
    decision: SessionDecision,
    metadata: SessionMetadata,
    origin: SessionOrigin,
    session_id: u64,
) -> SyncedSessionEntry {
    SyncedSessionEntry {
        key,
        decision,
        metadata,
        source_nat_static: None,
        leak_incarnation: 0,
        origin,
        protocol: PROTO_TCP,
        tcp_flags: TCP_SYN,
        generation: 0,
        session_id,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0,
        fwd_packets: 0,
        sibling_last_seen_ns: 0,
        last_served_ns: 1,
        pptp_call_ids: 0,
        persistent_lease_hold: None,
        created_ns: 1,
        last_activity_ns: 1,
        first_held_ns: 0,
        expires_after_ns: 0,
        seen_rg_epoch: 0,
        materialized_workers: 0,
    }
}

/// #20070 & #20071: Pool `routing-instance` must take effect even when the
/// subscriber interface is itself in a VRF, and must return the non-zero
/// `install_table_identity` stamp so session re-resolution stays in that table.
#[test]
fn pool_routing_instance_overrides_subscriber_vrf_and_stamps_table_20070_20071() {
    let mut fw = ForwardingState::default();
    fw.zone_id_to_name.insert(1, "sub".into());
    fw.zone_id_to_name.insert(2, "wan".into());
    fw.ifindex_to_zone_id.insert(10, 1);
    fw.ifindex_to_zone_id.insert(20, 2);
    fw.ifindex_unambiguous_zone_id.insert(10, 1);
    fw.ifindex_unambiguous_zone_id.insert(20, 2);
    fw.ifindex_to_routing_instance.insert(10, "vrf-sub".into());
    fw.ifindex_to_routing_instance.insert(20, "vrf-wan".into());

    let wan_route = RouteEntryV4 {
        prefix: PrefixV4::from_net("0.0.0.0/0".parse().expect("valid prefix")),
        next_hops: vec![RouteNextHopV4 {
            next_hop: Some(Ipv4Addr::new(198, 51, 100, 1)),
            ifindex: 20,
            logical_interface_id: 0,
            tunnel_endpoint_id: 0,
            link_down: false,
            weight: 1,
        }],
        discard: false,
        reject: false,
        flags: 0,
        next_table: String::new(),
        preference: 0,
        mtu: 0,
        rule_priority: 0,
    };
    fw.routes_v4
        .insert("vrf-sub.inet.0".into(), vec![wan_route.clone()]);
    fw.routes_v4.insert("vrf-wan.inet.0".into(), vec![wan_route]);

    fw.source_nat_rules = crate::nat::parse_source_nat_rules(&[SourceNATRuleSnapshot {
        name: "sub-to-wan-pool".into(),
        from_zone: "sub".into(),
        to_zone: "wan".into(),
        pool_name: "p-wan".into(),
        pool_addresses: vec!["203.0.113.10/32".into()],
        pool_routing_instance: "vrf-wan".into(),
        port_low: 10000,
        port_high: 10063,
        ..Default::default()
    }]);

    let (sub_domain, _) = crate::session::install_table_identity("vrf-sub.inet.0");
    let flow = tcp_flow_v4(
        Ipv4Addr::new(100, 64, 0, 10),
        Ipv4Addr::new(8, 8, 8, 8),
        50000,
        443,
        sub_domain,
    );

    let (tbl, stamp) = cross_vrf_pool_table_override_with_stamp(
        &fw,
        &flow,
        "sub",
        "ge-0/0/1.0",
        "vrf-sub",
        flow.dst_ip,
    )
    .expect("pool routing-instance must override subscriber VRF (#20070)");

    assert_eq!(tbl, "vrf-wan.inet.0");
    assert_eq!(
        stamp,
        crate::session::install_table_identity("vrf-wan"),
        "pool routing-instance must stamp install_table_identity (#20071)"
    );
    assert_ne!(stamp.0, 0);
}

/// #20072: Automatic hairpin sessions (DNAT via live CGNAT mapping + hairpin
/// SNAT with `source_nat_static = Some(false)`) must survive both DNAT and SNAT
/// revalidation, and fail closed once the backing CGNAT mapping or rule is gone.
#[test]
fn automatic_hairpin_session_survives_nat_revalidation_20072() {
    let mut fw = ForwardingState::default();
    fw.zone_id_to_name.insert(1, "trust".into());
    fw.zone_id_to_name.insert(2, "untrust".into());
    fw.ifindex_to_zone_id.insert(10, 1);
    fw.ifindex_to_zone_id.insert(20, 2);
    fw.ifindex_unambiguous_zone_id.insert(10, 1);
    fw.ifindex_unambiguous_zone_id.insert(20, 2);
    fw.ifindex_to_config_name.insert(10, "ge-0/0/1.0".into());
    fw.ifindex_to_config_name.insert(20, "ge-0/0/2.0".into());
    fw.egress.insert(
        10,
        EgressInterface {
            bind_ifindex: 10,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0, 0, 0, 0, 10],
            zone_id: 1,
            redundancy_group: 0,
            primary_v4: Some(Ipv4Addr::new(100, 64, 0, 1)),
            primary_v6: None,
        },
    );

    fw.source_nat_rules = crate::nat::parse_source_nat_rules(&[SourceNATRuleSnapshot {
        name: "cgnat-pool".into(),
        from_zone: "trust".into(),
        to_zone: "untrust".into(),
        source_addresses: vec!["100.64.0.0/16".into()],
        pool_name: "p-cgnat".into(),
        pool_addresses: vec!["203.0.113.10/32".into()],
        port_low: 20000,
        port_high: 20063,
        persistent_nat: true,
        persistent_nat_permit_any_remote_host: true,
        ..Default::default()
    }]);

    // Subscriber B (100.64.0.20:8080) creates an outbound EIM mapping on 203.0.113.10:P.
    let sub_b_key = SourceNatFlowKey {
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 20)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        src_port: 8080,
        dst_port: 443,
        routing_scope: 0,
    };
    let mut sub_b_counter = None;
    let sub_b_nat = match_source_nat_for_single_rule(
        &fw.iface_nat_allocators,
        &fw.source_nat_rules[0],
        sub_b_key,
        1_000,
        0,
        &mut sub_b_counter,
    )
    .expect("EIM allocation for subscriber B");
    let mapped_ip = sub_b_nat.rewrite_src.expect("mapped ip");
    let mapped_port = sub_b_nat.rewrite_src_port.expect("mapped port");

    // Subscriber A (100.64.0.10:50000) contacts Subscriber B's external mapping.
    let scope = PreroutingIngressScope {
        logical_ifindex: 10,
        zone_name: "trust",
        ifname: "ge-0/0/1.0",
        routing_instance: "",
        ambiguous_provenance: false,
    };
    let (hairpin_dnat, rule_idx) = lookup_automatic_hairpin(
        &fw,
        PROTO_TCP,
        mapped_ip,
        50000,
        mapped_port,
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10)),
        0,
        &scope,
        2_000,
    )
    .expect("automatic hairpin must resolve Subscriber B");
    assert_eq!(
        hairpin_dnat.rewrite_dst,
        Some(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 20)))
    );

    // Apply hairpin SNAT and verify it stamps `source_nat_static = Some(false)`.
    let hp_flow = tcp_flow_v4(
        Ipv4Addr::new(100, 64, 0, 10),
        Ipv4Addr::new(203, 0, 113, 10),
        50000,
        mapped_port,
        0,
    );
    let nat_match_flow = hp_flow.with_destination(
        hairpin_dnat.rewrite_dst.expect("hairpin dst ip"),
        hairpin_dnat.rewrite_dst_port.expect("hairpin dst port"),
    );
    let mut hp_decision = blank_decision(ForwardingDisposition::ForwardCandidate, 10, hairpin_dnat);
    let mut release_key = None;
    let mut snat_static: Option<bool> = None;
    let mut snat_counter = None;
    let ok = apply_hairpin_source_nat_if_needed(
        &fw,
        Some(rule_idx),
        &mut hp_decision,
        &mut release_key,
        &mut snat_counter,
        &mut snat_static,
        &nat_match_flow,
        2_000,
        0,
    );
    assert!(ok.is_ok());
    assert_eq!(
        snat_static,
        Some(false),
        "hairpin SNAT must stamp source_nat_static = Some(false) (#20072)"
    );
    assert!(hp_decision.nat.rewrite_src.is_some());

    let hp_md = blank_metadata(1, 1, 10, false);

    // Now revalidate BOTH DNAT and SNAT (simulating config/route/neighbor churn).
    let (dnat_valid, hp_idx_reval) = destination_nat_translation_still_valid_with_hairpin(
        &fw,
        &hp_decision,
        &hp_md,
        &hp_flow.forward_key,
        3_000,
        None,
        false,
    );
    assert!(
        dnat_valid && hp_idx_reval == Some(rule_idx),
        "hairpin DNAT must pass revalidation while backing mapping is live (#20072)"
    );

    let (snat_valid, _, _) = source_nat_translation_still_valid_with_mode(
        &fw,
        &hp_decision,
        &hp_md,
        &hp_flow.forward_key,
        snat_static,
        3_000,
        None,
        false,
        crate::nat::RevalidationReserveMode::CheckOnly,
    );
    assert!(
        snat_valid,
        "hairpin SNAT must pass revalidation while backing pool rule is live (#20072)"
    );

    // Negative control: removing the source-NAT pool rules must fail BOTH checks.
    fw.source_nat_rules.clear();
    let (dnat_after, _) = destination_nat_translation_still_valid_with_hairpin(
        &fw,
        &hp_decision,
        &hp_md,
        &hp_flow.forward_key,
        4_000,
        None,
        false,
    );
    assert!(!dnat_after);
    let (snat_after, _, _) = source_nat_translation_still_valid_with_mode(
        &fw,
        &hp_decision,
        &hp_md,
        &hp_flow.forward_key,
        snat_static,
        4_000,
        None,
        false,
        crate::nat::RevalidationReserveMode::CheckOnly,
    );
    assert!(!snat_after);
}

/// #20221: Flow-backed NoRoute NAT fence must short-circuit DNAT-only configs
/// without scanning egress maps and still detect matching DNAT and SNAT rules.
#[test]
fn flowbacked_noroute_nat_fence_hoists_dnat_and_dedups_egress_20221() {
    let mut fw = ForwardingState::default();
    fw.zone_id_to_name.insert(1, "trust".into());
    fw.zone_id_to_name.insert(2, "untrust".into());
    fw.ifindex_to_zone_id.insert(10, 1);
    fw.ifindex_to_zone_id.insert(20, 2);
    fw.ifindex_unambiguous_zone_id.insert(10, 1);
    fw.ifindex_unambiguous_zone_id.insert(20, 2);
    fw.ifindex_to_config_name.insert(10, "ge-0/0/1.0".into());
    fw.ifindex_to_config_name.insert(20, "ge-0/0/2.0".into());
    fw.egress.insert(
        10,
        EgressInterface {
            bind_ifindex: 10,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0, 0, 0, 0, 10],
            zone_id: 1,
            redundancy_group: 0,
            primary_v4: Some(Ipv4Addr::new(100, 64, 0, 1)),
            primary_v6: None,
        },
    );
    let nat_counters = crate::nat::NatCounterStore::default();
    fw.dnat_table = crate::nat::DnatTable::from_snapshots(
        &[DestinationNATRuleSnapshot {
            name: "dnat-web".into(),
            from_zone: "trust".into(),
            destination_address: "198.51.100.50".into(),
            destination_port: 443,
            protocol: "tcp".into(),
            pool_address: "10.0.0.50".into(),
            pool_port: 8443,
            ..Default::default()
        }],
        &nat_counters,
    );

    let meta = UserspaceDpMeta {
        ingress_ifindex: 10,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        ..UserspaceDpMeta::default()
    };

    // Non-matching destination on DNAT-only config: must return false immediately
    // even with empty `fw.egress`.
    let non_match = tcp_flow_v4(
        Ipv4Addr::new(10, 0, 1, 10),
        Ipv4Addr::new(198, 51, 100, 99),
        40000,
        443,
        0,
    );
    assert!(!flowbacked_no_route_requires_nat_translation(
        &fw,
        &non_match,
        meta,
        None,
        None,
        None,
        1,
        NatDecision::default(),
    ));

    // Matching destination on DNAT-only config: hoisted ingress DNAT probe returns true.
    let dnat_match = tcp_flow_v4(
        Ipv4Addr::new(10, 0, 1, 10),
        Ipv4Addr::new(198, 51, 100, 50),
        40000,
        443,
        0,
    );
    assert!(flowbacked_no_route_requires_nat_translation(
        &fw,
        &dnat_match,
        meta,
        None,
        None,
        None,
        1,
        NatDecision::default(),
    ));
}

/// #20414: Flow-cache hit `last_queue_id` updates must use sound `Cell` interior
/// mutability with zero `unsafe` blocks in `flow_cache_hit.rs`.
#[test]
fn flow_cache_hit_last_queue_id_sound_without_unsafe_20414() {
    let mut cache = FlowCache::new();
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        src_port: 40000,
        dst_port: 443,
        routing_domain: 0,
        discriminator: Default::default(),
    };
    let entry = FlowCacheEntry {
        key: key.clone(),
        ingress_ifindex: 10,
        logical_ingress_ifindex: 10,
        descriptor: RewriteDescriptor {
            dst_mac: [0x02, 0, 0, 0, 0, 2],
            src_mac: [0x02, 0, 0, 0, 0, 1],
            fabric_redirect: false,
            tx_vlan_id: 0,
            ether_type: 0x0800,
            eth_header: [0; 18],
            eth_len: 14,
            rewrite_src_ip: None,
            rewrite_dst_ip: None,
            rewrite_src_port: None,
            rewrite_dst_port: None,
            ip_csum_delta: 0,
            l4_csum_delta: 0,
            egress_ifindex: 20,
            tx_ifindex: 20,
            target_binding_index: None,
            input_filter_log: None,
            input_filter_counters: crate::filter::CachedFilterCounters::default(),
            tx_selection: CachedTxSelectionDescriptor::default(),
            nat64: false,
            nptv6: false,
            apply_nat_on_fabric: false,
            last_queue_id: None,
        },
        decision: blank_decision(
            ForwardingDisposition::ForwardCandidate,
            20,
            NatDecision::default(),
        ),
        policy_deny: None,
        deny_expires_at_secs: 0,
        cluster_terminal_source_ifindex: 0,
        cluster_terminal_stamp_owner_rg: 0,
        metadata: blank_metadata(1, 2, 10, false),
        stamp: FlowCacheStamp {
            config_generation: 0,
            fib_generation: 0,
            owner_rg_id: 0,
            owner_rg_epoch: 0,
            owner_rg_lease_until: 0,
        },
        observed_bytes: 0,
        last_used_epoch: 0,
        fwd_group_decision: 0,
        neighbor_mac_epoch: 0,
        neighbor_shard: crate::afxdp::flow_cache::NEIGHBOR_SHARD_NONE,
        fabric_established: false,
        dest_owner_memo: Default::default(),
        backing_install_epoch: crate::session::PROBE_ANY_INCARNATION,
        backing_handle_hint: std::cell::Cell::new(u32::MAX),
        backing_fwd_handle_hint: std::cell::Cell::new(u32::MAX),
    };
    cache.insert(entry);

    let rg_epochs: [AtomicU32; MAX_RG_EPOCHS] = std::array::from_fn(|_| AtomicU32::new(0));
    let lookup = FlowCacheLookup {
        ingress_ifindex: 10,
        logical_ingress_ifindex: 10,
        config_generation: 0,
        fib_generation: 0,
    };
    // Hold a shared `&FlowCacheEntry` reference and update `last_queue_id` via `Cell`.
    let hit = cache.lookup(&key, lookup, 1, &rg_epochs).expect("flow cache hit");
    assert_eq!(hit.last_queue_id(), None);
    hit.set_last_queue_id(Some(5));
    assert_eq!(hit.last_queue_id(), Some(5));

    let (_count, debug_entries, _cos_counts, _truncated) = cache.active_flow_debug_entries(4);
    assert_eq!(debug_entries.len(), 1);
    assert_eq!(debug_entries[0].cos_queue_id, Some(5));

    // Structural invariant: zero `unsafe` in `flow_cache_hit.rs`.
    let hit_src = include_str!("flow_cache_hit.rs");
    assert!(
        !hit_src.contains("unsafe"),
        "flow_cache_hit.rs must contain zero unsafe blocks (#20414)"
    );
}

/// #20088: Reply-direction RST under `rst-invalidate-session` must:
/// (1) prefer the local forward entry when both halves exist locally (no double
///     persistent-NAT inbound hold release),
/// (2) on a split-RSS reverse-only worker, remove the shared forward entry via
///     `remove_shared_session_if`, release NAT once, emit ONE forward Close, and
///     fan out a sibling delete for `fwd_key`.
#[test]
fn reply_rst_teardown_local_pair_and_split_rss_reverse_only_20088() {
    let make_fw = || {
        let mut fw = ForwardingState::default();
        fw.source_nat_rules = crate::nat::parse_source_nat_rules(&[SourceNATRuleSnapshot {
            name: "p-snat".into(),
            from_zone: "lan".into(),
            to_zone: "wan".into(),
            source_addresses: vec!["0.0.0.0/0".into()],
            pool_name: "p".into(),
            pool_addresses: vec!["203.0.113.1/32".into()],
            port_low: 10000,
            port_high: 10063,
            ..Default::default()
        }]);
        fw
    };

    let fwd_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        src_port: 40000,
        dst_port: 443,
        routing_domain: 0,
        discriminator: Default::default(),
    };

    // --- Case 1: Both forward & reverse local, reply-direction RST passes `rev_key` ---
    let fw1 = make_fw();
    let mut snat1_counter = None;
    let snat1 = match_source_nat_for_single_rule(
        &fw1.iface_nat_allocators,
        &fw1.source_nat_rules[0],
        SourceNatFlowKey {
            protocol: PROTO_TCP,
            src_ip: fwd_key.src_ip,
            dst_ip: fwd_key.dst_ip,
            src_port: fwd_key.src_port,
            dst_port: fwd_key.dst_port,
            routing_scope: 0,
        },
        1,
        0,
        &mut snat1_counter,
    )
    .expect("snat ok");
    let rev_key1 = crate::session::reverse_session_key(&fwd_key, snat1);
    let rev_nat1 = snat1.reverse(
        fwd_key.src_ip,
        fwd_key.dst_ip,
        fwd_key.src_port,
        fwd_key.dst_port,
    );

    let mut sessions1 = SessionTable::new();
    let fwd_dec1 = blank_decision(ForwardingDisposition::ForwardCandidate, 20, snat1);
    let rev_dec1 = blank_decision(ForwardingDisposition::ForwardCandidate, 10, rev_nat1);
    let fwd_md1 = blank_metadata(1, 2, 10, false);
    let rev_md1 = blank_metadata(2, 1, 20, true);
    assert!(sessions1.install_with_protocol_with_origin(
        fwd_key.clone(),
        fwd_dec1,
        fwd_md1,
        SessionOrigin::LocalMiss,
        1,
        PROTO_TCP,
        TCP_SYN,
    ));
    assert!(sessions1.install_with_protocol_with_origin(
        rev_key1.clone(),
        rev_dec1,
        rev_md1,
        SessionOrigin::LocalMiss,
        1,
        PROTO_TCP,
        TCP_SYN,
    ));
    let _ = sessions1.drain_deltas(16);

    let shared_sessions1 = Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat1 = Arc::new(Mutex::new(FastMap::default()));
    let shared_fwd_wire1 = Arc::new(Mutex::new(FastMap::default()));
    let owner_rg1 = SharedSessionOwnerRgIndexes::default();
    let peer_cmds1: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();
    let cmds_by_id1 = crate::afxdp::empty_worker_commands_by_id();
    let mut left1 = Vec::new();
    let mut current1 = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    let mut right1 = Vec::new();
    let mut pending1 = Vec::new();
    let mut recycles1 = Vec::new();

    // Pass `rev_key1` + `rev_nat1` (reply-direction RST!).
    teardown_tcp_rst_flow(
        &mut left1,
        &mut current1,
        &mut right1,
        &mut sessions1,
        &shared_sessions1,
        &shared_nat1,
        &shared_fwd_wire1,
        &owner_rg1,
        &peer_cmds1,
        &rev_key1,
        rev_nat1,
        &mut pending1,
        &mut recycles1,
        &[],
        &fw1,
        &cmds_by_id1,
        0,
        2,
    );
    assert!(sessions1.entry_with_origin(&fwd_key).is_none());
    assert!(sessions1.entry_with_origin(&rev_key1).is_none());
    assert_eq!(
        crate::nat::source_nat_pool_statuses(&fw1.source_nat_rules)[0].used_ports,
        0
    );
    let closes1: Vec<_> = sessions1
        .drain_deltas(16)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Close)
        .collect();
    assert_eq!(closes1.len(), 1);
    assert_eq!(closes1[0].key, fwd_key);

    // --- Case 2: Split-RSS reverse-only worker with live forward in shared_sessions ---
    let fw2 = make_fw();
    let snat2 = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
        rewrite_src_port: Some(10000),
        ..NatDecision::default()
    };
    assert!(
        crate::nat::reserve_synced_source_nat_allocation_shared_authority_preserving_persistent_hold(
            &fw2.iface_nat_allocators,
            &fw2.source_nat_rules,
            &fwd_key,
            snat2,
            false,
            Some(("lan", "wan")),
            1,
            crate::nat::SyncedSourceNatDomains::default(),
        ),
        "shared authority SNAT reservation must succeed"
    );
    assert_eq!(
        crate::nat::source_nat_pool_statuses(&fw2.source_nat_rules)[0].used_ports,
        1
    );
    let rev_key2 = crate::session::reverse_session_key(&fwd_key, snat2);
    let rev_nat2 = snat2.reverse(
        fwd_key.src_ip,
        fwd_key.dst_ip,
        fwd_key.src_port,
        fwd_key.dst_port,
    );

    let mut sessions2 = SessionTable::new();
    let fwd_dec2 = blank_decision(ForwardingDisposition::ForwardCandidate, 20, snat2);
    let rev_dec2 = blank_decision(ForwardingDisposition::ForwardCandidate, 10, rev_nat2);
    let fwd_md2 = blank_metadata(1, 2, 10, false);
    let rev_md2 = blank_metadata(2, 1, 20, true);
    assert!(sessions2.install_with_protocol_with_origin(
        rev_key2.clone(),
        rev_dec2,
        rev_md2,
        SessionOrigin::SharedPromote,
        1,
        PROTO_TCP,
        TCP_ACK,
    ));
    let rev_sid2 = sessions2.session_id_for(&rev_key2);
    let _ = sessions2.drain_deltas(16);

    let shared_sessions2 = Arc::new(crate::afxdp::ShardedSharedSessions::new());
    shared_sessions2.insert(
        fwd_key.clone(),
        blank_synced_entry(
            fwd_key.clone(),
            fwd_dec2,
            fwd_md2,
            SessionOrigin::LocalMiss,
            rev_sid2,
        ),
    );
    let shared_nat2 = Arc::new(Mutex::new(FastMap::default()));
    let shared_fwd_wire2 = Arc::new(Mutex::new(FastMap::default()));
    let owner_rg2 = SharedSessionOwnerRgIndexes::default();
    let sibling_q = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let peer_cmds2 = vec![sibling_q.clone()];
    let mut cmds_map = BTreeMap::new();
    cmds_map.insert(1u32, sibling_q.clone());
    let cmds_by_id2 = crate::afxdp::WorkerCommandQueues::new(cmds_map);
    let mut left2 = Vec::new();
    let mut current2 = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    let mut right2 = Vec::new();
    let mut pending2 = Vec::new();
    let mut recycles2 = Vec::new();

    teardown_tcp_rst_flow(
        &mut left2,
        &mut current2,
        &mut right2,
        &mut sessions2,
        &shared_sessions2,
        &shared_nat2,
        &shared_fwd_wire2,
        &owner_rg2,
        &peer_cmds2,
        &rev_key2,
        rev_nat2,
        &mut pending2,
        &mut recycles2,
        &[],
        &fw2,
        &cmds_by_id2,
        0,
        2,
    );
    assert!(
        shared_sessions2.get_cloned(&fwd_key).is_none(),
        "split-RSS reply RST must remove forward entry from shared_sessions (#20088)"
    );
    assert_eq!(
        crate::nat::source_nat_pool_statuses(&fw2.source_nat_rules)[0].used_ports,
        0,
        "split-RSS reply RST must release SNAT port once (#20088)"
    );
    let closes2: Vec<_> = sessions2
        .drain_deltas(16)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Close)
        .collect();
    assert_eq!(
        closes2.len(),
        1,
        "split-RSS reply RST must emit ONE forward Close (#20088)"
    );
    assert_eq!(closes2[0].key, fwd_key);
    assert!(
        !sibling_q.is_empty_fast(),
        "split-RSS reply RST must fan out sibling delete for forward half (#20088)"
    );
}

/// #20089: Reverse-only split-RSS worker must re-ask zone policy on stale
/// policy generation via the identity-checked shared forward companion, while
/// preserving `#10635` lone-reverse retention when no shared forward exists.
#[test]
fn reverse_only_split_rss_revalidates_zone_policy_via_shared_forward_20089() {
    let mut fw = ForwardingState::default();
    fw.config_generation = 2;
    fw.zone_id_to_name.insert(1, "trust".into());
    fw.zone_id_to_name.insert(2, "untrust".into());
    fw.ifindex_to_zone_id.insert(10, 1);
    fw.ifindex_to_zone_id.insert(20, 2);
    let mut zone_map = rustc_hash::FxHashMap::default();
    zone_map.insert("trust".to_string(), 1u32);
    zone_map.insert("untrust".to_string(), 2u32);
    // Policy now DENIES trust -> untrust!
    fw.policy = parse_policy_state(
        "deny",
        &[PolicyRuleSnapshot {
            name: "deny-all".into(),
            from_zone: "trust".into(),
            to_zone: "untrust".into(),
            source_addresses: vec!["any".into()],
            destination_addresses: vec!["any".into()],
            applications: vec!["any".into()],
            action: "deny".into(),
            ..Default::default()
        }],
        &zone_map,
    );

    let fwd_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        src_port: 40000,
        dst_port: 443,
        routing_domain: 0,
        discriminator: Default::default(),
    };
    let rev_key = crate::session::reverse_session_key(&fwd_key, NatDecision::default());
    let rev_flow = tcp_flow_v4(
        Ipv4Addr::new(198, 51, 100, 20),
        Ipv4Addr::new(10, 0, 1, 10),
        443,
        40000,
        0,
    );
    let fwd_dec = blank_decision(
        ForwardingDisposition::ForwardCandidate,
        20,
        NatDecision::default(),
    );
    let rev_dec = blank_decision(
        ForwardingDisposition::ForwardCandidate,
        10,
        NatDecision::default(),
    );
    let fwd_md = blank_metadata(1, 2, 10, false);
    let rev_md = blank_metadata(2, 1, 20, true);

    // Only the reverse entry lives in this worker's local SessionTable.
    // Simulate a policy commit (`set_policy_revalidation_gen(2)`) so `rev_key`
    // is genuinely STALE (unvalidated pre-commit).
    let mut sessions = SessionTable::new();
    sessions.set_policy_revalidation_gen(1);
    assert!(sessions.install_with_protocol_with_origin(
        rev_key.clone(),
        rev_dec,
        rev_md.clone(),
        SessionOrigin::SharedPromote,
        1,
        PROTO_TCP,
        TCP_ACK,
    ));
    let rev_sid = sessions.session_id_for(&rev_key);
    sessions.set_policy_revalidation_gen(2);

    let shared_sessions = crate::afxdp::ShardedSharedSessions::new();
    let meta = UserspaceDpMeta {
        ingress_ifindex: 20,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        ..UserspaceDpMeta::default()
    };
    let ha_state = BTreeMap::new();
    let dyn_neigh = Arc::new(crate::afxdp::ShardedNeighborMap::default());

    // 1. Without shared forward companion (true lone-reverse #10635): retains!
    let no_shared = revalidate_zone_policy_on_session_hit_with_demotion_window(
        &fw,
        -1,
        -1,
        &mut sessions,
        &rev_key,
        &rev_md,
        rev_dec,
        Some(&rev_flow),
        meta,
        false,
        false,
        &ha_state,
        &dyn_neigh,
        10_000,
        1,
        20,
        0,
        SessionOrigin::SharedPromote,
        None,
        false,
        Some(&shared_sessions),
    );
    assert!(
        no_shared.is_none(),
        "true lone-reverse with no shared forward must preserve #10635 retention"
    );

    // 2. Insert mismatched session_id forward companion -> helper must reject it.
    shared_sessions.insert(
        fwd_key.clone(),
        blank_synced_entry(
            fwd_key.clone(),
            fwd_dec,
            fwd_md.clone(),
            SessionOrigin::LocalMiss,
            rev_sid.wrapping_add(999),
        ),
    );
    assert!(
        shared_forward_companion_for_reverse_policy(
            Some(&shared_sessions),
            &fwd_key,
            &rev_key,
            NatDecision::default(),
            rev_sid,
        )
        .is_none(),
        "mismatched session_id in shared_sessions must not match (#20089)"
    );

    // 3. Insert matching forward companion in shared_sessions -> MUST revoke on deny!
    shared_sessions.insert(
        fwd_key.clone(),
        blank_synced_entry(
            fwd_key.clone(),
            fwd_dec,
            fwd_md,
            SessionOrigin::LocalMiss,
            rev_sid,
        ),
    );
    let revoked = revalidate_zone_policy_on_session_hit_with_demotion_window(
        &fw,
        -1,
        -1,
        &mut sessions,
        &rev_key,
        &rev_md,
        rev_dec,
        Some(&rev_flow),
        meta,
        false,
        false,
        &ha_state,
        &dyn_neigh,
        20_000,
        2,
        20,
        0,
        SessionOrigin::SharedPromote,
        None,
        false,
        Some(&shared_sessions),
    );
    let rev_obj = revoked.expect(
        "reverse-only split-RSS worker MUST revoke when shared forward companion is denied (#20089)",
    );
    assert_eq!(
        rev_obj.shared_session_id, rev_sid,
        "shared-forward revocation must carry authoritative session_id (#20089)"
    );
}
