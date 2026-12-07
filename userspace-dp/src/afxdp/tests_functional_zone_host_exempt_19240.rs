//! #19240: end-to-end `poll_descriptor` / `host_inbound_policy` verification
//! that a bound non-lifeline `functional-zone management` interface is exempt
//! from device-wide `to-zone junos-host` DENY policies (wildcard and global)
//! while still enforcing `host-inbound-traffic` and the `lo0` input filter.

use super::test_fixtures::*;
use super::tests_support::*;
use super::*;
use crate::policy::JUNOS_HOST_ZONE_NAME;
use crate::tcp_flags::TCP_ACK;
use crate::{FirewallFilterSnapshot, FirewallTermSnapshot, PolicyRuleSnapshot};
use std::net::Ipv4Addr;

const MGMT_IFINDEX: i32 = 24;
const WAN_IFINDEX: i32 = 12;
const MGMT_LOCAL: Ipv4Addr = Ipv4Addr::new(10, 0, 61, 1);
const MGMT_ADMIN: Ipv4Addr = Ipv4Addr::new(10, 0, 61, 10);
const MGMT_BLOCKED: Ipv4Addr = Ipv4Addr::new(10, 0, 61, 99);
const WAN_LOCAL: Ipv4Addr = Ipv4Addr::new(172, 16, 80, 8);
const WAN_CLIENT: Ipv4Addr = Ipv4Addr::new(172, 16, 80, 10);
const CLIENT_PORT: u16 = 54321;

fn wildcard_junos_host_deny() -> PolicyRuleSnapshot {
    PolicyRuleSnapshot {
        name: "any-to-junos-host-deny".to_string(),
        from_zone: "any".to_string(),
        to_zone: JUNOS_HOST_ZONE_NAME.to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        action: "deny".to_string(),
        ..Default::default()
    }
}

fn global_junos_host_deny() -> PolicyRuleSnapshot {
    PolicyRuleSnapshot {
        name: "global-to-junos-host-deny".to_string(),
        from_zone: "junos-global".to_string(),
        to_zone: "junos-global".to_string(),
        match_to_zones: vec![JUNOS_HOST_ZONE_NAME.to_string()],
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        action: "deny".to_string(),
        ..Default::default()
    }
}

fn mgmt_forwarding(mgmt_is_functional: bool, policies: Vec<PolicyRuleSnapshot>) -> ForwardingState {
    let mut s = nat_snapshot();
    s.source_nat_rules.clear();
    s.policies = policies;

    // Bind `reth1.0` (`ge-0-0-1`, non-lifeline bound port) to `management`.
    s.zones[0].name = "management".to_string();
    s.zones[0].functional = mgmt_is_functional;
    s.zones[0].host_inbound_configured = true;
    s.zones[0].host_inbound_system_services = vec!["ssh".to_string(), "ping".to_string()];
    s.interfaces[0].zone = "management".to_string();

    // Keep `reth0.80` (`ge-0-0-0.80`) as an ordinary security zone `wan`.
    s.zones[1].functional = false;
    s.zones[1].host_inbound_configured = true;
    s.zones[1].host_inbound_system_services = vec!["ssh".to_string(), "ping".to_string()];

    // Attach a `lo0` input filter discarding a specific management source IP.
    s.flow.lo0_filter_input_v4 = "protect-re".to_string();
    s.filters = vec![FirewallFilterSnapshot {
        name: "protect-re".to_string(),
        family: "inet".to_string(),
        terms: vec![
            FirewallTermSnapshot {
                name: "drop-blocked-admin".to_string(),
                source_addresses: vec!["10.0.61.99/32".to_string()],
                action: "discard".to_string(),
                ..Default::default()
            },
            FirewallTermSnapshot {
                name: "accept-rest".to_string(),
                action: "accept".to_string(),
                ..Default::default()
            },
        ],
        ..Default::default()
    }];

    build_forwarding_state(&s)
}

fn send_mgmt_tcp(
    fw: &ForwardingState,
    sessions: &mut SessionTable,
    src: Ipv4Addr,
    dport: u16,
    flags: u8,
) -> (BatchCounters, DebugPollCounters) {
    let frame = build_txn_tcp_syn_frame_v4(
        src,
        MGMT_LOCAL,
        CLIENT_PORT,
        dport,
        flags,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta = txn_meta_v4(MGMT_IFINDEX as u32, flags, frame.len() as u16);
    let mut b = BindingWorker::new_for_mirror_test(0, 0, MGMT_IFINDEX, 0);
    b.interface = Arc::<str>::from("reth1.0");
    let ha_state = txn_ha_state();
    txn_run_descriptor_checked(&mut b, sessions, fw, &ha_state, &frame, meta, true)
}

fn send_wan_tcp(
    fw: &ForwardingState,
    sessions: &mut SessionTable,
    src: Ipv4Addr,
    dport: u16,
    flags: u8,
) -> (BatchCounters, DebugPollCounters) {
    let frame = build_txn_tcp_syn_frame_v4(
        src,
        WAN_LOCAL,
        CLIENT_PORT,
        dport,
        flags,
        crate::afxdp::tests_support::TEST_WAN_MAC,
    );
    let mut meta = txn_meta_v4(WAN_IFINDEX as u32, flags, frame.len() as u16);
    meta.ingress_vlan_id = 80;
    let mut b = BindingWorker::new_for_mirror_test(0, 0, WAN_IFINDEX, 0);
    b.interface = Arc::<str>::from("reth0.80");
    let ha_state = txn_ha_state();
    txn_run_descriptor_checked(&mut b, sessions, fw, &ha_state, &frame, meta, true)
}

fn rule_hits(fw: &ForwardingState, name_substr: &str) -> u64 {
    crate::policy::flush_recorded_policy_hit_counters();
    fw.policy
        .rules
        .iter()
        .find(|r| r.rule_id.contains(name_substr))
        .map(|r| r.hit_counter.test_packet_count())
        .expect("expected policy rule in snapshot")
}

/// #19240: end-to-end poll-descriptor test on a bound `functional-zone
/// management` interface under BOTH `from-zone any to-zone junos-host DENY`
/// and global `match to-zone junos-host DENY`:
///   - SSH admitted by `host-inbound-traffic` + `lo0` delivers on miss AND
///     established session-hit without triggering `junos-host DENY` or
///     incrementing its hit counter.
///   - HTTPS (omitted from `host-inbound-traffic`) is still dropped by
///     `host-inbound-traffic`.
///   - SSH from a `lo0`-discarded source is still dropped by `lo0`.
///   - Positive control: SSH on ordinary security-zone `wan` in the same
///     snapshot IS dropped by `from-zone any to-zone junos-host DENY` and
///     increments its hit counter.
#[test]
fn functional_zone_mgmt_host_inbound_policy_and_lo0_enforced_under_junos_host_deny_19240() {
    let fw = mgmt_forwarding(
        true,
        vec![wildcard_junos_host_deny(), global_junos_host_deny()],
    );
    let mut sessions = SessionTable::new();
    sessions.set_max_sessions_for_test(16);

    // 1. Allowed SSH on functional-zone management: delivered and cached.
    let (batch, syn) = send_mgmt_tcp(&fw, &mut sessions, MGMT_ADMIN, 22, TCP_FLAG_SYN);
    assert_eq!(syn.local, 1, "management SSH SYN must reach LocalDelivery");
    assert_eq!(
        syn.policy_deny, 0,
        "device-wide junos-host DENY must not drop management SSH"
    );
    assert_eq!(syn.session_create, 1, "management SSH session must install");
    assert_eq!(batch.policy_denied_packets, 0);
    assert_eq!(batch.host_inbound_denied_packets, 0);
    assert_eq!(rule_hits(&fw, "any-to-junos-host-deny"), 0);
    assert_eq!(rule_hits(&fw, "global-to-junos-host-deny"), 0);

    // 2. Established session-hit ACK on functional-zone management: stays alive.
    let (batch_ack, ack) = send_mgmt_tcp(&fw, &mut sessions, MGMT_ADMIN, 22, TCP_ACK);
    assert_eq!(
        ack.session_hit, 1,
        "follow-up ACK must hit management SSH session"
    );
    assert_eq!(
        ack.local, 1,
        "established management SSH ACK must deliver locally"
    );
    assert_eq!(
        ack.policy_deny, 0,
        "established hit re-check must not drop management SSH"
    );
    assert_eq!(batch_ack.policy_denied_packets, 0);
    assert_eq!(rule_hits(&fw, "any-to-junos-host-deny"), 0);
    assert_eq!(rule_hits(&fw, "global-to-junos-host-deny"), 0);

    // 3. Disallowed service (HTTPS/443): still dropped by `host-inbound-traffic`.
    let (batch_https, https) = send_mgmt_tcp(&fw, &mut sessions, MGMT_ADMIN, 443, TCP_FLAG_SYN);
    assert_eq!(
        batch_https.host_inbound_denied_packets, 1,
        "host-inbound-traffic must still enforce disallowed services on functional-zone management"
    );
    assert_eq!(https.host_inbound_deny, 1);
    assert_eq!(https.session_create, 0);
    assert_eq!(batch_https.policy_denied_packets, 0);

    // 4. Blocked source (10.0.61.99) to allowed SSH: still dropped by `lo0` filter.
    let (batch_lo0, lo0) = send_mgmt_tcp(&fw, &mut sessions, MGMT_BLOCKED, 22, TCP_FLAG_SYN);
    assert_eq!(
        lo0.policy_deny, 1,
        "lo0 input filter discard must still drop on functional-zone management"
    );
    assert_eq!(lo0.session_create, 0);
    assert_eq!(batch_lo0.host_inbound_denied_packets, 0);
    assert_eq!(batch_lo0.policy_denied_packets, 0);
    assert_eq!(rule_hits(&fw, "any-to-junos-host-deny"), 0);
    assert_eq!(rule_hits(&fw, "global-to-junos-host-deny"), 0);

    // 5. Positive control: regular security zone `wan` IS denied by wildcard junos-host DENY.
    let (batch_wan, wan) = send_wan_tcp(&fw, &mut sessions, WAN_CLIENT, 22, TCP_FLAG_SYN);
    assert_eq!(
        wan.policy_deny, 1,
        "control: regular security zone wan must be denied by junos-host DENY"
    );
    assert_eq!(wan.session_create, 0);
    assert_eq!(batch_wan.policy_denied_packets, 1);
    assert_eq!(batch_wan.host_inbound_denied_packets, 0);
    assert_eq!(rule_hits(&fw, "any-to-junos-host-deny"), 1);
}

/// #19240: end-to-end poll-descriptor test with a global-only `match to-zone
/// junos-host DENY`: `functional-zone management` admits and sustains the SSH
/// session with zero rule hits, while the twin ordinary `security-zone
/// management` (`functional = false`) is denied and increments the global
/// rule's hit counter.
#[test]
fn functional_zone_mgmt_global_junos_host_deny_exempt_session_19240() {
    // Functional zone: exempt from global `to-zone junos-host` DENY.
    let fw_functional = mgmt_forwarding(true, vec![global_junos_host_deny()]);
    let mut sessions = SessionTable::new();
    sessions.set_max_sessions_for_test(16);

    let (batch_syn, syn) =
        send_mgmt_tcp(&fw_functional, &mut sessions, MGMT_ADMIN, 22, TCP_FLAG_SYN);
    assert_eq!(syn.local, 1);
    assert_eq!(syn.policy_deny, 0);
    assert_eq!(syn.session_create, 1);
    assert_eq!(batch_syn.policy_denied_packets, 0);
    assert_eq!(rule_hits(&fw_functional, "global-to-junos-host-deny"), 0);

    let (batch_ack, ack) = send_mgmt_tcp(&fw_functional, &mut sessions, MGMT_ADMIN, 22, TCP_ACK);
    assert_eq!(ack.session_hit, 1);
    assert_eq!(ack.local, 1);
    assert_eq!(ack.policy_deny, 0);
    assert_eq!(batch_ack.policy_denied_packets, 0);
    assert_eq!(rule_hits(&fw_functional, "global-to-junos-host-deny"), 0);

    // Positive control: identical zone with `functional = false` IS denied by the global rule.
    let fw_security = mgmt_forwarding(false, vec![global_junos_host_deny()]);
    let mut ctrl_sessions = SessionTable::new();
    ctrl_sessions.set_max_sessions_for_test(16);
    let (batch_ctrl, ctrl) = send_mgmt_tcp(
        &fw_security,
        &mut ctrl_sessions,
        MGMT_ADMIN,
        22,
        TCP_FLAG_SYN,
    );
    assert_eq!(
        ctrl.policy_deny, 1,
        "control: non-functional security-zone management must hit global junos-host DENY"
    );
    assert_eq!(ctrl.session_create, 0);
    assert_eq!(batch_ctrl.policy_denied_packets, 1);
    assert_eq!(rule_hits(&fw_security, "global-to-junos-host-deny"), 1);
}
