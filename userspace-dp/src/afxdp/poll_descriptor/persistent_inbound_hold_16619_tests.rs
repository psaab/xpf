//! #16619: the poll-path inbound-hold gate must take the hold for an
//! inbound persistent session whose composed decision also carries a
//! source rewrite (inbound SNAT of the remote).
//!
//! These tests drive `acquire_persistent_inbound_hold` directly — the
//! exact function the poll loop calls at every anchoring install site —
//! with a `ForwardingState` carrying a real persistent pool rule whose
//! lease was minted outbound by the internal host and then released to
//! idle. Pre-fix the gate returned `false` whenever
//! `rewrite_src.is_some()`, so `acquire_took_hold` was false and the
//! binding expired under the live inbound session (the #15111 defect
//! surviving through its own exemption).

use super::super::test_fixtures::*;
use super::super::tests_support::*;
use super::*;
use crate::nat::PersistentNatPermit;
use crate::{
    FirewallFilterSnapshot, FirewallTermSnapshot, IpsecBindlessSelectorSnapshot, NeighborSnapshot,
    PolicyRuleSnapshot, SourceNATRuleSnapshot, ThreeColorPolicerSnapshot,
};
use std::net::{IpAddr, Ipv4Addr};

/// Build a forwarding state with one persistent pool rule and mint the
/// internal host's lease (10.0.1.100:12345 -> 203.0.113.10), releasing
/// the outbound flow so the lease is idle. Returns (forwarding, lease_key).
fn forwarding_with_idle_persistent_lease_16619() -> (ForwardingState, crate::nat::PersistentSourceKey) {
    let mut forwarding = ForwardingState::default();
    forwarding.source_nat_rules =
        crate::nat::parse_source_nat_rules(&[crate::SourceNATRuleSnapshot {
            name: "persistent-snat".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            pool_name: "persistent-pool".to_string(),
            pool_addresses: vec!["203.0.113.10".to_string()],
            port_low: 40000,
            port_high: 40010,
            persistent_nat: true,
            persistent_nat_permit_any_remote_host: true,
            persistent_nat_permit: "any-remote-host".to_string(),
            persistent_nat_inactivity_timeout: 1,
            ..crate::SourceNATRuleSnapshot::default()
        }]);
    // Mint X's lease outbound at t=1s, then release it to idle.
    let mut counter = None;
    let minted = match crate::nat::match_source_nat_result_for_tuple(
        &crate::nat::InterfaceNatAllocators::default(),
        &forwarding.source_nat_rules,
        &crate::nat::NatScopeCtx::default(),
        "lan",
        "wan",
        "10.0.1.100".parse().unwrap(),
        "8.8.8.8".parse().unwrap(),
        Some(6),
        12345,
        53,
        None,
        None,
        1_000_000_000,
        false,
        false,
        crate::nat::NatHolder::Untracked,
        &mut counter,
    ) {
        crate::nat::SourceNatLookup::Matched(d) => d,
        other => panic!("fixture: outbound mint must match, got {other:?}"),
    };
    let outbound_key = crate::session::SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: "10.0.1.100".parse().unwrap(),
        dst_ip: "8.8.8.8".parse().unwrap(),
        src_port: 12345,
        dst_port: 53,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    crate::nat::release_source_nat_allocation_for_worker(
        &crate::nat::InterfaceNatAllocators::default(),
        &forwarding.source_nat_rules,
        &outbound_key,
        minted,
        false,
        1_000_000_001,
        0,
    );
    let lease_key = crate::nat::PersistentSourceKey {
        protocol: 6,
        src_ip: "10.0.1.100".parse().unwrap(),
        src_port: 12345,
        routing_scope: 0,
        remote: None,
    };
    (forwarding, lease_key)
}

fn inbound_flows_16619(forwarding: &ForwardingState) -> Option<u32> {
    forwarding.source_nat_rules[0]
        .pool_allocator
        .debug_persistent_lease_for_flow(
            &crate::nat::SourceNatFlowKey {
                protocol: 6,
                src_ip: "10.0.1.100".parse().unwrap(),
                dst_ip: "8.8.8.8".parse().unwrap(),
                src_port: 12345,
                dst_port: 53,
                routing_scope: 0,
            },
            PersistentNatPermit::AnyRemoteHost,
        )
        .map(|l| l.inbound_flows)
}

/// #16619 acceptance arm: composed decision = persistent DNAT
/// (rewrite_dst=X) + inbound SNAT of the remote (rewrite_src set).
/// `acquire_took_hold` must be true and the lease must carry the hold.
#[test]
fn acquire_persistent_inbound_hold_with_snat_takes_hold_16619() {
    let (forwarding, lease_key) = forwarding_with_idle_persistent_lease_16619();
    assert_eq!(inbound_flows_16619(&forwarding), Some(0), "fixture: idle lease, no hold");

    let composed = crate::nat::NatDecision {
        rewrite_src: Some("198.51.100.1".parse().unwrap()),
        rewrite_src_port: Some(50000),
        rewrite_dst: Some("10.0.1.100".parse().unwrap()),
        rewrite_dst_port: Some(12345),
        ..crate::nat::NatDecision::default()
    };
    let took = acquire_persistent_inbound_hold(&forwarding, Some(lease_key), composed, 1_500_000_000);
    assert!(
        took.is_some(),
        "#16619: acquire_took_hold must be true for an inbound persistent session that is also source-NATed"
    );
    assert_eq!(
        inbound_flows_16619(&forwarding),
        Some(1),
        "#16619: the internal host's lease must carry the inbound hold"
    );

    // DNAT-only control still takes the hold (unchanged #15111 behavior).
    let (forwarding2, lease_key2) = forwarding_with_idle_persistent_lease_16619();
    let dnat_only = crate::nat::NatDecision {
        rewrite_dst: Some("10.0.1.100".parse().unwrap()),
        rewrite_dst_port: Some(12345),
        ..crate::nat::NatDecision::default()
    };
    assert!(
        acquire_persistent_inbound_hold(&forwarding2, Some(lease_key2), dnat_only, 1_500_000_000).is_some(),
        "#15111 control: DNAT-only inbound must still take the hold"
    );
    assert_eq!(inbound_flows_16619(&forwarding2), Some(1));
}

/// #16619: NAT64/NPTv6 exemptions are unchanged, and a decision that no
/// longer carries the persistent `rewrite_dst` (or no stored key) takes
/// no hold.
#[test]
fn acquire_persistent_inbound_hold_exemptions_unchanged_16619() {
    let (forwarding, lease_key) = forwarding_with_idle_persistent_lease_16619();
    let base = crate::nat::NatDecision {
        rewrite_src: Some("198.51.100.1".parse().unwrap()),
        rewrite_dst: Some("10.0.1.100".parse().unwrap()),
        rewrite_dst_port: Some(12345),
        ..crate::nat::NatDecision::default()
    };
    assert!(
        acquire_persistent_inbound_hold(
            &forwarding,
            Some(lease_key),
            crate::nat::NatDecision { nat64: true, ..base },
            1_500_000_000
        ).is_none(),
        "NAT64 exemption must stay exempt"
    );
    assert!(
        acquire_persistent_inbound_hold(
            &forwarding,
            Some(lease_key),
            crate::nat::NatDecision { nptv6: true, ..base },
            1_500_000_000
        ).is_none(),
        "NPTv6 exemption must stay exempt"
    );
    assert!(
        acquire_persistent_inbound_hold(
            &forwarding,
            Some(lease_key),
            crate::nat::NatDecision {
                rewrite_dst: None,
                rewrite_dst_port: None,
                ..base
            },
            1_500_000_000
        ).is_none(),
        "no rewrite_dst => no persistent lease to hold"
    );
    assert!(
        acquire_persistent_inbound_hold(&forwarding, None, base, 1_500_000_000).is_none(),
        "no stored lease key => no hold"
    );
    assert_eq!(
        inbound_flows_16619(&forwarding),
        Some(0),
        "exempt/refused acquires must not touch the lease"
    );
}

// =========================================================================
// #19299: session-miss refusal exits must never release an unacquired
// persistent-NAT inbound lease hold, and post-acquire refusal exits must
// roll back the newly acquired hold exactly once (never twice, never leak).
// =========================================================================

const PNAT_19299_NOW_MINT_NS: u64 = 1_000_000_000;
const PNAT_19299_NOW_IDLE_NS: u64 = 1_000_000_001;
const PNAT_19299_NOW_HOLD_NS: u64 = 1_500_000_000;
const PNAT_19299_NOW_PKT_NS: u64 = 2_000_000_000;

struct PersistentHoldFixture19299 {
    forwarding: ForwardingState,
    lease_key: crate::nat::PersistentSourceKey,
    outbound_flow: crate::nat::SourceNatFlowKey,
    mapped_ip: Ipv4Addr,
    mapped_port: u16,
}

impl PersistentHoldFixture19299 {
    fn inbound_flows(&self) -> Option<u32> {
        self.forwarding.source_nat_rules[0]
            .pool_allocator
            .debug_persistent_lease_for_flow(
                &self.outbound_flow,
                PersistentNatPermit::AnyRemoteHost,
            )
            .map(|l| l.inbound_flows)
    }

    fn in_expiry_index(&self) -> bool {
        self.forwarding.source_nat_rules[0]
            .pool_allocator
            .debug_lease_in_expiry_index(self.lease_key)
    }

    fn acquire_session_s1_hold(&self) -> crate::nat::PersistentLeaseHold {
        let internal_ip = self.lease_key.src_ip;
        let internal_port = self.lease_key.src_port;
        acquire_persistent_inbound_hold(
            &self.forwarding,
            Some(self.lease_key),
            crate::nat::NatDecision {
                rewrite_dst: Some(internal_ip),
                rewrite_dst_port: Some(internal_port),
                ..crate::nat::NatDecision::default()
            },
            PNAT_19299_NOW_HOLD_NS,
        )
        .expect("fixture: live session S1 must acquire persistent inbound hold")
    }
}

fn build_fixture_19299(
    internal_ip: Ipv4Addr,
    permit_wan_to_lan: bool,
    with_lan_neighbor: bool,
    with_composed_inbound_snat: bool,
    customize: impl FnOnce(&mut crate::protocol::ConfigSnapshot),
) -> PersistentHoldFixture19299 {
    let mut snapshot = nat_snapshot();
    snapshot.default_policy = "deny".to_string();
    snapshot.policies = vec![PolicyRuleSnapshot {
        name: "allow-lan-wan".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        application_terms: Vec::new(),
        action: "permit".to_string(),
        ..Default::default()
    }];
    if permit_wan_to_lan {
        snapshot.policies.push(PolicyRuleSnapshot {
            name: "allow-wan-lan".to_string(),
            from_zone: "wan".to_string(),
            to_zone: "lan".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            application_terms: Vec::new(),
            action: "permit".to_string(),
            ..Default::default()
        });
    }
    snapshot.source_nat_rules = vec![SourceNATRuleSnapshot {
        name: "persistent-snat".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        pool_name: "persistent-pool".to_string(),
        pool_addresses: vec!["203.0.113.10".to_string()],
        port_low: 40000,
        port_high: 40010,
        persistent_nat: true,
        persistent_nat_permit_any_remote_host: true,
        persistent_nat_permit: "any-remote-host".to_string(),
        persistent_nat_inactivity_timeout: 10,
        ..Default::default()
    }];
    if with_composed_inbound_snat {
        snapshot.source_nat_rules.push(SourceNATRuleSnapshot {
            name: "inbound-snat".to_string(),
            from_zone: "wan".to_string(),
            to_zone: "lan".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            pool_name: "inbound-snat-pool".to_string(),
            pool_addresses: vec!["198.18.0.10".to_string()],
            port_low: 41000,
            port_high: 41010,
            ..Default::default()
        });
    }
    if with_lan_neighbor {
        snapshot.neighbors.push(NeighborSnapshot {
            interface: "ge-0-0-1".to_string(),
            ifindex: 24,
            family: "inet".to_string(),
            ip: internal_ip.to_string(),
            mac: "00:aa:bb:cc:dd:ee".to_string(),
            state: "reachable".to_string(),
            router: false,
            link_local: false,
            ..Default::default()
        });
    }
    customize(&mut snapshot);
    let forwarding = build_forwarding_state(&snapshot);

    // Mint internal host's persistent lease outbound, then release to idle.
    let internal_port = 12345u16;
    let mut counter = None;
    let minted = match crate::nat::match_source_nat_result_for_tuple(
        &forwarding.iface_nat_allocators,
        &forwarding.source_nat_rules,
        &crate::nat::NatScopeCtx::default(),
        "lan",
        "wan",
        IpAddr::V4(internal_ip),
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        Some(crate::ip_proto::PROTO_TCP),
        internal_port,
        53,
        None,
        None,
        PNAT_19299_NOW_MINT_NS,
        false,
        false,
        crate::nat::NatHolder::Worker(0),
        &mut counter,
    ) {
        crate::nat::SourceNatLookup::Matched(d) => d,
        other => panic!("fixture: outbound mint must match, got {other:?}"),
    };
    let mapped_ip = match minted.rewrite_src {
        Some(IpAddr::V4(ip)) => ip,
        other => panic!("fixture: expected IPv4 mapped_ip, got {other:?}"),
    };
    let mapped_port = minted.rewrite_src_port.expect("fixture: mapped_port");
    let outbound_key = crate::session::SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: crate::ip_proto::PROTO_TCP,
        src_ip: IpAddr::V4(internal_ip),
        dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        src_port: internal_port,
        dst_port: 53,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    crate::nat::release_source_nat_allocation_for_worker(
        &forwarding.iface_nat_allocators,
        &forwarding.source_nat_rules,
        &outbound_key,
        minted,
        false,
        PNAT_19299_NOW_IDLE_NS,
        0,
    );
    let lease_key = crate::nat::PersistentSourceKey {
        protocol: crate::ip_proto::PROTO_TCP,
        src_ip: IpAddr::V4(internal_ip),
        src_port: internal_port,
        routing_scope: 0,
        remote: None,
    };
    let outbound_flow = crate::nat::SourceNatFlowKey {
        protocol: crate::ip_proto::PROTO_TCP,
        src_ip: IpAddr::V4(internal_ip),
        dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        src_port: internal_port,
        dst_port: 53,
        routing_scope: 0,
    };
    PersistentHoldFixture19299 {
        forwarding,
        lease_key,
        outbound_flow,
        mapped_ip,
        mapped_port,
    }
}

fn build_wan_vlan80_syn_19299(
    remote_ip: Ipv4Addr,
    remote_port: u16,
    mapped_ip: Ipv4Addr,
    mapped_port: u16,
    ttl: u8,
    resize_len: Option<usize>,
) -> (Vec<u8>, UserspaceDpMeta) {
    let mut frame = build_txn_tcp_syn_frame_v4(
        remote_ip,
        mapped_ip,
        remote_port,
        mapped_port,
        TCP_FLAG_SYN,
        TEST_WAN_MAC,
    );
    // Insert 802.1Q VLAN 80 tag to match `reth0.80` (ifindex 12, vlan 80).
    frame.splice(12..12, [0x81, 0x00, 0x00, 0x50]);
    if ttl != 64 {
        frame[18 + 8] = ttl;
        frame[18 + 10] = 0;
        frame[18 + 11] = 0;
        let ip_sum = checksum16(&frame[18..38]);
        frame[18 + 10] = (ip_sum >> 8) as u8;
        frame[18 + 11] = ip_sum as u8;
    }
    if let Some(len) = resize_len {
        frame.resize(len, 0);
    }
    let mut meta = txn_meta_v4(12, TCP_FLAG_SYN, frame.len() as u16);
    meta.ingress_vlan_id = 80;
    meta.ingress_vlan_present = 1;
    meta.l3_offset = 18;
    meta.l4_offset = 38;
    meta.payload_offset = 58;
    meta.pkt_len = frame.len() as u16;
    (frame, meta)
}

fn wan_binding_19299() -> BindingWorker {
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = std::sync::Arc::<str>::from("reth0.80");
    binding
}

/// #19299 leg 1 (policy deny): a transit policy-denied inbound miss NEVER
/// acquired a persistent inbound hold and must leave session S1's live hold
/// untouched (`inbound_flows == 1`, out of expiry index).
#[test]
fn policy_denied_inbound_miss_preserves_persistent_hold_19299() {
    let fixture = build_fixture_19299(
        Ipv4Addr::new(10, 0, 61, 100),
        false, // wan -> lan denied
        true,
        false,
        |_| {},
    );
    let _s1_hold = fixture.acquire_session_s1_hold();
    assert_eq!(fixture.inbound_flows(), Some(1));
    assert!(!fixture.in_expiry_index());

    let ha_state = txn_ha_state();
    let mut binding = wan_binding_19299();
    let mut sessions = SessionTable::new();
    let (frame, meta) = build_wan_vlan80_syn_19299(
        Ipv4Addr::new(198, 51, 100, 20),
        50000,
        fixture.mapped_ip,
        fixture.mapped_port,
        64,
        None,
    );

    let (_batch, dbg) = txn_run_descriptor_at(
        &mut binding,
        &mut sessions,
        &fixture.forwarding,
        &ha_state,
        &frame,
        meta,
        PNAT_19299_NOW_PKT_NS,
    );
    assert!(dbg.policy_deny >= 1, "wan->lan miss must hit policy deny");
    assert_eq!(sessions.len(), 0, "denied miss must not install a session");
    assert_eq!(
        fixture.inbound_flows(),
        Some(1),
        "#19299: policy-denied inbound miss must NOT decrement S1's persistent hold"
    );
    assert!(
        !fixture.in_expiry_index(),
        "#19299: held lease must remain out of the idle expiry index"
    );
}

/// #19299 leg 1 (LocalDelivery input-filter policer drop): a red policer drop
/// on a persistent-DNAT-to-local miss NEVER acquired a hold and must leave S1's
/// live hold untouched.
#[test]
fn local_delivery_policer_drop_preserves_persistent_hold_19299() {
    let fixture = build_fixture_19299(
        Ipv4Addr::new(10, 0, 61, 1), // firewall-local LAN interface IP -> LocalDelivery
        false,
        false,
        false,
        |snapshot| {
            snapshot.filters = vec![FirewallFilterSnapshot {
                name: "wan-in".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "police-tcp".into(),
                    protocols: vec!["tcp".into()],
                    policer: "wan-pol".into(),
                    action: "accept".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }];
            snapshot.three_color_policers = vec![ThreeColorPolicerSnapshot {
                name: "wan-pol".into(),
                mode: "single-rate".into(),
                color_blind: true,
                committed_rate_bytes_per_sec: 1,
                committed_burst_bytes: 500,
                peak_or_excess_burst_bytes: 50,
                then_action: "discard".into(),
                ..Default::default()
            }];
            for iface in snapshot.interfaces.iter_mut() {
                if iface.ifindex == 12 {
                    iface.filter_input_v4 = "wan-in".into();
                }
            }
        },
    );
    let _s1_hold = fixture.acquire_session_s1_hold();
    assert_eq!(fixture.inbound_flows(), Some(1));
    assert!(!fixture.in_expiry_index());

    let ha_state = txn_ha_state();
    let mut binding = wan_binding_19299();
    let mut sessions = SessionTable::new();
    let (frame, meta) = build_wan_vlan80_syn_19299(
        Ipv4Addr::new(198, 51, 100, 21),
        50001,
        fixture.mapped_ip,
        fixture.mapped_port,
        64,
        Some(900),
    );

    let (_batch, dbg) = txn_run_descriptor_at(
        &mut binding,
        &mut sessions,
        &fixture.forwarding,
        &ha_state,
        &frame,
        meta,
        PNAT_19299_NOW_PKT_NS,
    );
    assert_eq!(dbg.local, 1, "packet must enter LocalDelivery");
    assert_eq!(dbg.policy_deny, 1, "over-rate policer must drop packet");
    assert_eq!(sessions.len(), 0);
    assert_eq!(
        fixture.inbound_flows(),
        Some(1),
        "#19299: LocalDelivery policer drop must NOT decrement S1's persistent hold"
    );
    assert!(!fixture.in_expiry_index());
}

/// #19299 leg 1 (LocalMiss install refused): when session-table capacity
/// refuses a LocalMiss install, no hold was acquired yet; S1's live hold must
/// remain untouched.
#[test]
fn local_miss_install_refused_preserves_persistent_hold_19299() {
    let fixture = build_fixture_19299(
        Ipv4Addr::new(10, 0, 61, 1), // firewall-local LAN interface IP -> LocalDelivery
        false,
        false,
        false,
        |snapshot| {
            snapshot.policies.push(PolicyRuleSnapshot {
                name: "wan-to-host".to_string(),
                from_zone: "wan".to_string(),
                to_zone: "junos-host".to_string(),
                source_addresses: vec!["any".to_string()],
                destination_addresses: vec!["any".to_string()],
                applications: vec!["any".to_string()],
                application_terms: Vec::new(),
                action: "permit".to_string(),
                ..Default::default()
            });
        },
    );
    let _s1_hold = fixture.acquire_session_s1_hold();
    assert_eq!(fixture.inbound_flows(), Some(1));
    assert!(!fixture.in_expiry_index());

    let ha_state = txn_ha_state();
    let mut binding = wan_binding_19299();
    let mut sessions = SessionTable::new();
    sessions.set_max_sessions_for_test(0);
    let (frame, meta) = build_wan_vlan80_syn_19299(
        Ipv4Addr::new(198, 51, 100, 22),
        50002,
        fixture.mapped_ip,
        fixture.mapped_port,
        64,
        None,
    );

    let (_batch, _dbg) = txn_run_descriptor_at(
        &mut binding,
        &mut sessions,
        &fixture.forwarding,
        &ha_state,
        &frame,
        meta,
        PNAT_19299_NOW_PKT_NS,
    );
    assert!(
        sessions.admission_refused() >= 1,
        "at-cap LocalMiss must record admission refusal"
    );
    assert_eq!(sessions.len(), 0);
    assert_eq!(
        fixture.inbound_flows(),
        Some(1),
        "#19299: LocalMiss install refusal must NOT decrement S1's persistent hold"
    );
    assert!(!fixture.in_expiry_index());
}

/// #19299 leg 2 (admission refused after acquire): a permitted ForwardCandidate
/// miss acquires a hold before checking session capacity, then hits admission
/// refusal. It must roll back ONLY its own hold (leaving S1's hold at 1 and
/// out of the expiry index), and on an unheld lease must roll back cleanly to
/// 0 (no leak).
#[test]
fn admission_refused_permitted_miss_rolls_back_once_19299() {
    // Part A: S1 holds the lease (inbound_flows == 1).
    let fixture = build_fixture_19299(
        Ipv4Addr::new(10, 0, 61, 100),
        true, // wan -> lan permitted
        true,
        false,
        |_| {},
    );
    let _s1_hold = fixture.acquire_session_s1_hold();
    assert_eq!(fixture.inbound_flows(), Some(1));
    assert!(!fixture.in_expiry_index());

    let ha_state = txn_ha_state();
    let mut binding = wan_binding_19299();
    let mut sessions = SessionTable::new();
    sessions.set_max_sessions_for_test(0);
    let (frame, meta) = build_wan_vlan80_syn_19299(
        Ipv4Addr::new(198, 51, 100, 23),
        50003,
        fixture.mapped_ip,
        fixture.mapped_port,
        64,
        None,
    );

    let (_batch, _dbg) = txn_run_descriptor_at(
        &mut binding,
        &mut sessions,
        &fixture.forwarding,
        &ha_state,
        &frame,
        meta,
        PNAT_19299_NOW_PKT_NS,
    );
    assert!(
        sessions.admission_refused() >= 1,
        "at-cap ForwardCandidate must record admission refusal"
    );
    assert_eq!(sessions.len(), 0);
    assert_eq!(
        fixture.inbound_flows(),
        Some(1),
        "#19299: admission refusal after acquire must roll back ONCE, leaving S1's hold at 1"
    );
    assert!(
        !fixture.in_expiry_index(),
        "#19299: S1's held lease must remain out of the idle expiry index"
    );

    // Part B: idle lease (inbound_flows == 0) — newly acquired hold must roll
    // back to 0 and re-enter the expiry index (no leak, preserves #15111).
    let idle_fixture = build_fixture_19299(
        Ipv4Addr::new(10, 0, 61, 100),
        true,
        true,
        false,
        |_| {},
    );
    assert_eq!(idle_fixture.inbound_flows(), Some(0));
    assert!(idle_fixture.in_expiry_index());
    let mut binding2 = wan_binding_19299();
    let mut sessions2 = SessionTable::new();
    sessions2.set_max_sessions_for_test(0);
    let (frame2, meta2) = build_wan_vlan80_syn_19299(
        Ipv4Addr::new(198, 51, 100, 24),
        50004,
        idle_fixture.mapped_ip,
        idle_fixture.mapped_port,
        64,
        None,
    );
    let (_batch2, _dbg2) = txn_run_descriptor_at(
        &mut binding2,
        &mut sessions2,
        &idle_fixture.forwarding,
        &ha_state,
        &frame2,
        meta2,
        PNAT_19299_NOW_PKT_NS,
    );
    assert!(sessions2.admission_refused() >= 1);
    assert_eq!(
        idle_fixture.inbound_flows(),
        Some(0),
        "#15111/#19299: admission refusal on idle lease must roll back its acquired hold cleanly"
    );
    assert!(
        idle_fixture.in_expiry_index(),
        "#15111/#19299: idle lease must return to the expiry index after rollback"
    );
}

/// #19299 leg 2 (tuple-gate refused after acquire): a permitted
/// ForwardCandidate miss acquires a hold, then is refused by an active
/// teardown lease on `global_tuple_gate()`. Must roll back ONCE, leaving S1's
/// hold at 1.
#[test]
fn tuple_gate_refused_permitted_miss_rolls_back_once_19299() {
    let fixture = build_fixture_19299(
        Ipv4Addr::new(10, 0, 61, 100),
        true,
        true,
        false,
        |_| {},
    );
    let _s1_hold = fixture.acquire_session_s1_hold();
    assert_eq!(fixture.inbound_flows(), Some(1));
    assert!(!fixture.in_expiry_index());

    let remote_ip = Ipv4Addr::new(198, 51, 100, 25);
    let remote_port = 50005u16;
    let incoming_key = crate::session::SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: crate::ip_proto::PROTO_TCP,
        src_ip: IpAddr::V4(remote_ip),
        dst_ip: IpAddr::V4(fixture.mapped_ip),
        src_port: remote_port,
        dst_port: fixture.mapped_port,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let _gate_lease = crate::afxdp::bpf_map::global_tuple_gate()
        .acquire_lease([incoming_key])
        .expect("fixture: acquire exclusive tuple gate lease");

    let ha_state = txn_ha_state();
    let mut binding = wan_binding_19299();
    let mut sessions = SessionTable::new();
    let (frame, meta) = build_wan_vlan80_syn_19299(
        remote_ip,
        remote_port,
        fixture.mapped_ip,
        fixture.mapped_port,
        64,
        None,
    );

    let (_batch, _dbg) = txn_run_descriptor_at(
        &mut binding,
        &mut sessions,
        &fixture.forwarding,
        &ha_state,
        &frame,
        meta,
        PNAT_19299_NOW_PKT_NS,
    );
    assert!(
        sessions.admission_refused() >= 1,
        "contended tuple gate must refuse ForwardCandidate install"
    );
    assert_eq!(sessions.len(), 0);
    assert_eq!(
        fixture.inbound_flows(),
        Some(1),
        "#19299: tuple-gate refusal after acquire must roll back ONCE, leaving S1's hold at 1"
    );
    assert!(!fixture.in_expiry_index());
}

/// #19299 leg 2 (TTL=1 bounce after acquire with composed inbound SNAT): when
/// persistent DNAT is composed with inbound SNAT and the packet expires at
/// TTL=1, the composed SNAT rollback must NOT double-release S1's persistent
/// inbound hold.
#[test]
fn ttl_expire_composed_snat_rolls_back_persistent_hold_once_19299() {
    let fixture = build_fixture_19299(
        Ipv4Addr::new(10, 0, 61, 100),
        true,
        true,
        true, // composed inbound SNAT -> source_nat_release_key.is_some()
        |_| {},
    );
    let _s1_hold = fixture.acquire_session_s1_hold();
    assert_eq!(fixture.inbound_flows(), Some(1));
    assert!(!fixture.in_expiry_index());

    let ha_state = txn_ha_state();
    let mut binding = wan_binding_19299();
    let mut sessions = SessionTable::new();
    let (frame, meta) = build_wan_vlan80_syn_19299(
        Ipv4Addr::new(198, 51, 100, 26),
        50006,
        fixture.mapped_ip,
        fixture.mapped_port,
        1, // TTL=1 -> Time Exceeded bounce after acquire
        None,
    );

    let (_batch, _dbg) = txn_run_descriptor_at(
        &mut binding,
        &mut sessions,
        &fixture.forwarding,
        &ha_state,
        &frame,
        meta,
        PNAT_19299_NOW_PKT_NS,
    );
    assert_eq!(sessions.len(), 0, "TTL=1 bounce must not install a session");
    assert_eq!(
        fixture.inbound_flows(),
        Some(1),
        "#19299: TTL-exceeded rollback with composed SNAT must roll back ONCE, leaving S1's hold at 1"
    );
    assert!(!fixture.in_expiry_index());
    assert_eq!(
        fixture.forwarding.source_nat_rules[1]
            .pool_allocator
            .live_flow_count(),
        0,
        "composed inbound SNAT allocation must still be rolled back cleanly"
    );
}

/// #19299 leg 1 (MissingNeighbor post-SNAT IPsec selector fence): a
/// MissingNeighbor miss whose composed SNAT tuple hits the bindless IPsec
/// selector fence NEVER acquired a persistent inbound hold; neither the SNAT
/// rollback nor the fence exit may decrement S1's hold.
#[test]
fn missing_neighbor_ipsec_fence_preserves_persistent_hold_19299() {
    let fixture = build_fixture_19299(
        Ipv4Addr::new(10, 0, 61, 100),
        true,
        false, // no LAN neighbor -> MissingNeighbor
        true,  // composed inbound SNAT (198.18.0.10) triggers post-SNAT fence
        |snapshot| {
            snapshot.bindless_selector_fence_enabled = true;
            snapshot.bindless_selector_rows = vec![IpsecBindlessSelectorSnapshot {
                local_ts: "198.18.0.0/24".to_string(),
                remote_ts: "10.0.61.0/24".to_string(),
            }];
        },
    );
    let _s1_hold = fixture.acquire_session_s1_hold();
    assert_eq!(fixture.inbound_flows(), Some(1));
    assert!(!fixture.in_expiry_index());

    let ha_state = txn_ha_state();
    let mut binding = wan_binding_19299();
    let mut sessions = SessionTable::new();
    let (frame, meta) = build_wan_vlan80_syn_19299(
        Ipv4Addr::new(198, 51, 100, 27),
        50007,
        fixture.mapped_ip,
        fixture.mapped_port,
        64,
        None,
    );

    let (_batch, dbg) = txn_run_descriptor_at(
        &mut binding,
        &mut sessions,
        &fixture.forwarding,
        &ha_state,
        &frame,
        meta,
        PNAT_19299_NOW_PKT_NS,
    );
    assert!(
        dbg.policy_deny >= 1,
        "post-SNAT IPsec selector fence must deny the MissingNeighbor packet"
    );
    assert_eq!(sessions.len(), 0);
    assert_eq!(
        fixture.inbound_flows(),
        Some(1),
        "#19299: MissingNeighbor IPsec fence drop must NOT decrement S1's persistent hold"
    );
    assert!(!fixture.in_expiry_index());
    assert_eq!(
        fixture.forwarding.source_nat_rules[1]
            .pool_allocator
            .live_flow_count(),
        0,
        "composed inbound SNAT allocation must still be rolled back cleanly"
    );
}

/// #19299 leg 1 (MissingNeighbor seed refused): when at-cap session capacity
/// refuses the MissingNeighbor seed install, NO persistent inbound hold was
/// acquired yet; S1's hold must remain untouched (previously decremented TWICE
/// via both `rollback_persistent_inbound_hold` and
/// `rollback_source_nat_allocation_for_worker`).
#[test]
fn missing_neighbor_seed_refused_preserves_persistent_hold_19299() {
    let fixture = build_fixture_19299(
        Ipv4Addr::new(10, 0, 61, 100),
        true,
        false, // no LAN neighbor -> MissingNeighbor
        false,
        |_| {},
    );
    let _s1_hold = fixture.acquire_session_s1_hold();
    assert_eq!(fixture.inbound_flows(), Some(1));
    assert!(!fixture.in_expiry_index());

    let ha_state = txn_ha_state();
    let mut binding = wan_binding_19299();
    let mut sessions = SessionTable::new();
    sessions.set_max_sessions_for_test(0);
    let (frame, meta) = build_wan_vlan80_syn_19299(
        Ipv4Addr::new(198, 51, 100, 28),
        50008,
        fixture.mapped_ip,
        fixture.mapped_port,
        64,
        None,
    );

    let (_batch, _dbg) = txn_run_descriptor_at(
        &mut binding,
        &mut sessions,
        &fixture.forwarding,
        &ha_state,
        &frame,
        meta,
        PNAT_19299_NOW_PKT_NS,
    );
    assert!(
        sessions.admission_refused() >= 1,
        "at-cap MissingNeighbor seed must record admission refusal"
    );
    assert_eq!(sessions.len(), 0);
    assert_eq!(
        fixture.inbound_flows(),
        Some(1),
        "#19299: MissingNeighbor seed refusal must NOT decrement S1's persistent hold"
    );
    assert!(!fixture.in_expiry_index());
}

/// #19299 structural invariants:
/// - `AcquiredPersistentInboundHold` has zero size overhead over
///   `Option<PersistentLeaseHold>`.
/// - Double `rollback()` releases at most once.
/// - `commit()` transfers ownership so a subsequent `rollback()` is a no-op.
/// - `rollback_source_nat_allocation_for_worker` never touches a persistent
///   inbound lease hold (even when `nat.rewrite_dst` matches an active lease).
#[test]
fn acquired_persistent_inbound_hold_guard_invariants_19299() {
    assert_eq!(
        std::mem::size_of::<AcquiredPersistentInboundHold>(),
        std::mem::size_of::<Option<crate::nat::PersistentLeaseHold>>(),
        "#19299: AcquiredPersistentInboundHold must add zero runtime size overhead"
    );

    let fixture = build_fixture_19299(
        Ipv4Addr::new(10, 0, 61, 100),
        true,
        true,
        false,
        |_| {},
    );
    let _s1_hold = fixture.acquire_session_s1_hold();
    assert_eq!(fixture.inbound_flows(), Some(1));

    let dnat_decision = crate::nat::NatDecision {
        rewrite_dst: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 61, 100))),
        rewrite_dst_port: Some(12345),
        ..crate::nat::NatDecision::default()
    };

    // Double rollback on the same guard releases strictly once (2 -> 1 -> 1).
    let mut guard = AcquiredPersistentInboundHold::acquire(
        &fixture.forwarding,
        Some(fixture.lease_key),
        dnat_decision,
        PNAT_19299_NOW_PKT_NS,
    );
    assert_eq!(fixture.inbound_flows(), Some(2));
    guard.rollback(&fixture.forwarding, PNAT_19299_NOW_PKT_NS + 1);
    assert_eq!(fixture.inbound_flows(), Some(1));
    guard.rollback(&fixture.forwarding, PNAT_19299_NOW_PKT_NS + 2);
    assert_eq!(
        fixture.inbound_flows(),
        Some(1),
        "#19299: second rollback on the same guard must be a no-op"
    );

    // commit() transfers ownership; subsequent rollback() is a no-op.
    let mut guard2 = AcquiredPersistentInboundHold::acquire(
        &fixture.forwarding,
        Some(fixture.lease_key),
        dnat_decision,
        PNAT_19299_NOW_PKT_NS + 3,
    );
    assert_eq!(fixture.inbound_flows(), Some(2));
    let committed = guard2
        .commit()
        .expect("#19299: commit must yield the acquired recorded hold");
    guard2.rollback(&fixture.forwarding, PNAT_19299_NOW_PKT_NS + 4);
    assert_eq!(
        fixture.inbound_flows(),
        Some(2),
        "#19299: rollback after commit must not release the transferred hold"
    );
    // Cleanly release the committed hold to return to S1's single hold.
    rollback_recorded_persistent_inbound_hold(
        &fixture.forwarding,
        Some(committed),
        PNAT_19299_NOW_PKT_NS + 5,
    );
    assert_eq!(fixture.inbound_flows(), Some(1));

    // rollback_source_nat_allocation_for_worker must NEVER touch persistent
    // inbound holds even when `nat.rewrite_dst` names the held lease's host.
    let incoming_key = crate::session::SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: crate::ip_proto::PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
        dst_ip: IpAddr::V4(fixture.mapped_ip),
        src_port: 55555,
        dst_port: fixture.mapped_port,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    crate::nat::rollback_source_nat_allocation_for_worker(
        &fixture.forwarding.iface_nat_allocators,
        &fixture.forwarding.source_nat_rules,
        &incoming_key,
        dnat_decision,
        false,
        PNAT_19299_NOW_PKT_NS + 6,
        0,
    );
    assert_eq!(
        fixture.inbound_flows(),
        Some(1),
        "#19299: rollback_source_nat_allocation_for_worker must NEVER decrement a persistent inbound hold"
    );
    assert!(!fixture.in_expiry_index());
}
