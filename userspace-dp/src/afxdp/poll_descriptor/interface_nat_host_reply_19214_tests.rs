//! #19214: regression and security-boundary tests for firewall-originated
//! TCP/UDP replies arriving on interface-SNAT addresses.
//!
//! Interface-SNAT primary addresses are excluded from `USERSPACE_LOCAL_V4/V6`
//! and routed into `USERSPACE_INTERFACE_NAT_V4/V6` so reverse-NAT repair can
//! run on session misses (#290). Replies to firewall-originated TCP/UDP flows
//! sourced from those addresses therefore arrive at the `poll_descriptor`
//! session-miss `LocalDelivery` gate with an ephemeral destination port.
//!
//! Post-fix, untranslated MAIN-table interface-NAT reply candidates whose
//! unambiguous destination owner zone denies `(protocol, dst_port)` skip
//! userspace `lo0` (avoiding `#3485` unsolicited-probe reflection/forging and
//! double-evaluation on genuine replies) and delegate via
//! `SlowPathOutlet::HostReply` (`xpf-usp2`) without setting
//! `host_inbound_gate_proof` and without caching a `LocalMiss` session. Kernel
//! `inet xpf_hostinbound` `chain host_reply_guard` (`hook input priority -5`,
//! strictly before `xpf_lo0` at 0 and `chain input` at 10) admits only `ct
//! state established,related ct direction reply` on `xpf-usp2` and drops every
//! other packet arriving on it.

use super::super::test_fixtures::*;
use super::super::tests_support::*;
use super::*;
use crate::{
    DestinationNATRuleSnapshot, FirewallFilterSnapshot, FirewallTermSnapshot, Nptv6RuleSnapshot,
    PolicyRuleSnapshot, SourceNATRuleSnapshot, TunnelEndpointSnapshot,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

const WAN_IFINDEX: u32 = 11; // parent physical bind port for reth0.80 (logical 12, vlan 80)
const WAN_VLAN_ID: u16 = 80;
const LAN_IFINDEX: u32 = 24;
const WAN_V4: Ipv4Addr = Ipv4Addr::new(172, 16, 80, 8);
const PEER_V4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 10);
const LAN_V4: Ipv4Addr = Ipv4Addr::new(10, 0, 61, 1);
const LAN_CLIENT_V4: Ipv4Addr = Ipv4Addr::new(10, 0, 61, 102);
const WAN_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0559, 0x8585, 0x0080, 0, 0, 0, 8);
const PEER_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x0010);
const WAN_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0x00, 0x80, 0x08];
const PEER_MAC: [u8; 6] = [0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5];

fn ping_only_wan_ifnat_snapshot() -> ConfigSnapshot {
    let mut snapshot = nat_snapshot();
    for zone in &mut snapshot.zones {
        if zone.name == "wan" {
            zone.host_inbound_configured = true;
            zone.host_inbound_system_services = vec!["ping".to_string()];
            zone.host_inbound_protocols.clear();
        }
    }
    snapshot
}

fn build_udp_frame_v4(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    dst_mac: [u8; 6],
) -> Vec<u8> {
    let payload = [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1];
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 20 + udp_len;
    let mut frame = Vec::with_capacity(14 + total_len as usize);
    write_eth_header(&mut frame, dst_mac, PEER_MAC, 0, 0x0800);
    let l3 = frame.len();
    frame.extend_from_slice(&[
        0x45,
        0x00,
        (total_len >> 8) as u8,
        total_len as u8,
        0x00,
        0x01,
        0x40,
        0x00,
        64,
        PROTO_UDP,
        0x00,
        0x00,
    ]);
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    let ip_csum = checksum16(&frame[l3..l3 + 20]);
    frame[l3 + 10] = (ip_csum >> 8) as u8;
    frame[l3 + 11] = ip_csum as u8;
    let l4 = frame.len();
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.extend_from_slice(&payload);
    let udp_csum = checksum16_ipv4(src, dst, PROTO_UDP, &frame[l4..]);
    frame[l4 + 6] = (udp_csum >> 8) as u8;
    frame[l4 + 7] = udp_csum as u8;
    frame
}

fn build_udp_frame_v6(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    dst_mac: [u8; 6],
) -> Vec<u8> {
    let payload = [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1];
    let udp_len = (8 + payload.len()) as u16;
    let mut frame = Vec::with_capacity(14 + 40 + udp_len as usize);
    write_eth_header(&mut frame, dst_mac, PEER_MAC, 0, 0x86dd);
    frame.extend_from_slice(&[
        0x60,
        0x00,
        0x00,
        0x00,
        (udp_len >> 8) as u8,
        udp_len as u8,
        PROTO_UDP,
        64,
    ]);
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    let l4 = frame.len();
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.extend_from_slice(&payload);
    let udp_csum = checksum16_ipv6(src, dst, PROTO_UDP, &frame[l4..]);
    frame[l4 + 6] = (udp_csum >> 8) as u8;
    frame[l4 + 7] = udp_csum as u8;
    frame
}

fn wan_meta_v4(protocol: u8, tcp_flags: u8, frame_len: usize) -> UserspaceDpMeta {
    let mut meta = txn_meta_v4(WAN_IFINDEX, tcp_flags, frame_len as u16);
    meta.ingress_vlan_id = WAN_VLAN_ID;
    meta.protocol = protocol;
    meta.payload_offset = if protocol == PROTO_UDP { 42 } else { 54 };
    meta
}

fn wan_meta_v6(protocol: u8, tcp_flags: u8, frame_len: usize) -> UserspaceDpMeta {
    let mut meta = txn_meta_v6(WAN_IFINDEX, frame_len);
    meta.ingress_vlan_id = WAN_VLAN_ID;
    meta.protocol = protocol;
    meta.tcp_flags = tcp_flags;
    meta.payload_offset = if protocol == PROTO_UDP { 62 } else { 74 };
    meta
}

fn run_one_packet_with_ha(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    ingress_ifindex: i32,
    iface_name: &str,
    frame: &[u8],
    meta: UserspaceDpMeta,
) -> (
    BatchCounters,
    DebugPollCounters,
    SessionTable,
    Arc<crate::slowpath::SlowPathReinjector>,
) {
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, ingress_ifindex, 0);
    binding.interface = Arc::<str>::from(iface_name);
    let mut sessions = SessionTable::new();
    let reinjector = Arc::new(crate::slowpath::SlowPathReinjector::new_without_worker(
        1500,
    ));
    let (batch, dbg) = txn_run_descriptor_with_reinjector(
        &mut binding,
        &mut sessions,
        forwarding,
        ha_state,
        frame,
        meta,
        &reinjector,
    );
    (batch, dbg, sessions, reinjector)
}

fn run_one_packet(
    forwarding: &ForwardingState,
    ingress_ifindex: i32,
    iface_name: &str,
    frame: &[u8],
    meta: UserspaceDpMeta,
) -> (
    BatchCounters,
    DebugPollCounters,
    SessionTable,
    Arc<crate::slowpath::SlowPathReinjector>,
) {
    let ha_state = txn_ha_state();
    run_one_packet_with_ha(
        forwarding,
        &ha_state,
        ingress_ifindex,
        iface_name,
        frame,
        meta,
    )
}

#[test]
fn is_tcp_host_reply_flags_matrix_19214() {
    for (flags, label) in [
        (0x12u8, "SYN|ACK"),
        (0x10u8, "ACK"),
        (0x18u8, "PSH|ACK"),
        (0x11u8, "FIN|ACK"),
        (0x04u8, "RST"),
        (0x14u8, "RST|ACK"),
    ] {
        assert!(
            is_tcp_host_reply_flags(flags, false),
            "{label} (0x{flags:02x}) must qualify as a TCP reply/teardown shape"
        );
        assert!(
            !is_tcp_host_reply_flags(flags, true),
            "{label} with unknown flags must fail closed"
        );
    }

    for (flags, label) in [
        (0x02u8, "SYN"),
        (0x0au8, "SYN|PSH"),
        (0x03u8, "SYN|FIN"),
        (0x06u8, "SYN|RST"),
        (0x13u8, "SYN|ACK|FIN"),
        (0x16u8, "SYN|ACK|RST"),
        (0x01u8, "bare FIN"),
        (0x05u8, "FIN|RST"),
        (0x15u8, "FIN|RST|ACK"),
        (0x00u8, "NULL"),
        (0x08u8, "PSH"),
        (0x20u8, "URG"),
        (0xc0u8, "ECE|CWR"),
    ] {
        assert!(
            !is_tcp_host_reply_flags(flags, false),
            "{label} (0x{flags:02x}) must NOT qualify as a TCP reply shape"
        );
    }
}

/// Core IPv4 TCP regression: on a ping-only WAN zone with interface-SNAT on
/// `WAN_V4`, peer replies (`SYN|ACK`, `ACK`, `FIN|ACK`, `RST`) to an ephemeral
/// port delegate to `xpf-usp2` (`HostReply`) without touching `xpf-usp1` or
/// `xpf-usp0` and without caching a `LocalMiss` session, while unsolicited
/// `SYN`, bare `FIN`, `FIN|RST`, and anomalous flags drop in userspace.
#[test]
fn ipv4_tcp_replies_delegate_and_unsolicited_syn_drops_19214() {
    let forwarding = build_forwarding_state(&ping_only_wan_ifnat_snapshot());
    assert!(
        interface_nat_local_resolution(&forwarding, IpAddr::V4(WAN_V4), None).is_some(),
        "precondition: WAN_V4 must be registered as interface-NAT"
    );

    for (flags, label) in [
        (0x12u8, "SYN|ACK"),
        (0x10u8, "ACK"),
        (0x11u8, "FIN|ACK"),
        (0x04u8, "RST"),
    ] {
        let frame = build_txn_tcp_syn_frame_v4(PEER_V4, WAN_V4, 443, 40000, flags, WAN_MAC);
        let meta = wan_meta_v4(PROTO_TCP, flags, frame.len());
        let (batch, dbg, sessions, reinjector) =
            run_one_packet(&forwarding, WAN_IFINDEX as i32, "reth0.80", &frame, meta);
        assert_eq!(
            batch.host_inbound_denied_packets, 0,
            "{label}: firewall-originated TCP reply must not be denied by host-inbound"
        );
        assert_eq!(
            dbg.host_inbound_deny, 0,
            "{label}: debug host_inbound_deny must stay 0"
        );
        assert_eq!(
            reinjector.host_reply_status().queued_packets,
            1,
            "{label}: reply must reinject via dedicated HostReply (xpf-usp2)"
        );
        assert_eq!(
            reinjector.adjudicated_status().queued_packets,
            0,
            "{label}: reply must NOT share Adjudicated (xpf-usp1 q0)"
        );
        assert_eq!(
            reinjector.delegated_status().queued_packets,
            0,
            "{label}: reply must NOT share Delegated (xpf-usp1)"
        );
        assert_eq!(
            reinjector.status().queued_packets,
            0,
            "{label}: unverified reply candidate must NEVER use Trusted (xpf-usp0)"
        );
        assert_eq!(
            sessions.len(),
            0,
            "{label}: delegated reply candidate must NOT cache a LocalMiss session"
        );
    }

    for (dst_port, flags, label) in [
        (22u16, TCP_FLAG_SYN, "unsolicited SYN :22"),
        (40000u16, TCP_FLAG_SYN, "unsolicited SYN :40000"),
        (40000u16, 0x01u8, "TCP bare FIN :40000"),
        (40000u16, 0x05u8, "TCP FIN|RST :40000"),
        (40000u16, 0x15u8, "TCP FIN|RST|ACK :40000"),
        (40000u16, 0x00u8, "TCP NULL :40000"),
        (40000u16, 0x08u8, "TCP pure PSH :40000"),
        (40000u16, 0x03u8, "TCP SYN|FIN :40000"),
        (40000u16, 0x16u8, "TCP SYN|ACK|RST :40000"),
    ] {
        let frame = build_txn_tcp_syn_frame_v4(PEER_V4, WAN_V4, 54321, dst_port, flags, WAN_MAC);
        let meta = wan_meta_v4(PROTO_TCP, flags, frame.len());
        let (batch, dbg, sessions, reinjector) =
            run_one_packet(&forwarding, WAN_IFINDEX as i32, "reth0.80", &frame, meta);
        assert_eq!(
            batch.host_inbound_denied_packets, 1,
            "{label}: must be denied by host-inbound in userspace"
        );
        assert_eq!(dbg.host_inbound_deny, 1, "{label}: host_inbound_deny");
        assert_eq!(reinjector.host_reply_status().queued_packets, 0, "{label}");
        assert_eq!(reinjector.adjudicated_status().queued_packets, 0, "{label}");
        assert_eq!(reinjector.delegated_status().queued_packets, 0, "{label}");
        assert_eq!(reinjector.status().queued_packets, 0, "{label}");
        assert_eq!(sessions.len(), 0, "{label}: must NOT install a session");
    }
}

/// Core IPv4 UDP regression: a UDP reply (`PEER:53 -> WAN_V4:40000`) on a
/// ping-only interface-SNAT zone delegates to `xpf-usp2` (`HostReply`) without
/// caching.
#[test]
fn ipv4_udp_reply_delegates_on_ping_only_interface_nat_19214() {
    let forwarding = build_forwarding_state(&ping_only_wan_ifnat_snapshot());
    let frame = build_udp_frame_v4(PEER_V4, WAN_V4, 53, 40000, WAN_MAC);
    let meta = wan_meta_v4(PROTO_UDP, 0, frame.len());
    let (batch, dbg, sessions, reinjector) =
        run_one_packet(&forwarding, WAN_IFINDEX as i32, "reth0.80", &frame, meta);
    assert_eq!(
        batch.host_inbound_denied_packets, 0,
        "UDP reply to interface-NAT ephemeral port must not be dropped by host-inbound"
    );
    assert_eq!(dbg.host_inbound_deny, 0);
    assert_eq!(
        reinjector.host_reply_status().queued_packets,
        1,
        "UDP reply must reinject via HostReply (xpf-usp2)"
    );
    assert_eq!(reinjector.adjudicated_status().queued_packets, 0);
    assert_eq!(reinjector.delegated_status().queued_packets, 0);
    assert_eq!(reinjector.status().queued_packets, 0);
    assert_eq!(sessions.len(), 0);
}

/// IPv6 parity: TCP replies (`SYN|ACK`, `ACK`, `FIN|ACK`, `RST`) and UDP
/// replies to `WAN_V6:40000` delegate to `xpf-usp2`; unsolicited TCP `SYN`
/// stays dropped in userspace.
#[test]
fn ipv6_tcp_and_udp_replies_delegate_and_syn_drops_19214() {
    let forwarding = build_forwarding_state(&ping_only_wan_ifnat_snapshot());
    assert!(
        interface_nat_local_resolution(&forwarding, IpAddr::V6(WAN_V6), None).is_some(),
        "precondition: WAN_V6 must be registered as interface-NAT"
    );

    for (flags, label) in [
        (0x12u8, "v6 SYN|ACK"),
        (0x10u8, "v6 ACK"),
        (0x11u8, "v6 FIN|ACK"),
        (0x04u8, "v6 RST"),
    ] {
        let frame = build_txn_tcp_frame_v6(PEER_V6, WAN_V6, 443, 40000, flags, WAN_MAC);
        let meta = wan_meta_v6(PROTO_TCP, flags, frame.len());
        let (batch, _, sessions, reinjector) =
            run_one_packet(&forwarding, WAN_IFINDEX as i32, "reth0.80", &frame, meta);
        assert_eq!(batch.host_inbound_denied_packets, 0, "{label}");
        assert_eq!(reinjector.host_reply_status().queued_packets, 1, "{label}");
        assert_eq!(reinjector.adjudicated_status().queued_packets, 0, "{label}");
        assert_eq!(reinjector.delegated_status().queued_packets, 0, "{label}");
        assert_eq!(reinjector.status().queued_packets, 0, "{label}");
        assert_eq!(sessions.len(), 0, "{label}");
    }

    let udp_frame = build_udp_frame_v6(PEER_V6, WAN_V6, 53, 40000, WAN_MAC);
    let udp_meta = wan_meta_v6(PROTO_UDP, 0, udp_frame.len());
    let (batch, _, sessions, reinjector) = run_one_packet(
        &forwarding,
        WAN_IFINDEX as i32,
        "reth0.80",
        &udp_frame,
        udp_meta,
    );
    assert_eq!(batch.host_inbound_denied_packets, 0, "v6 UDP reply");
    assert_eq!(reinjector.host_reply_status().queued_packets, 1);
    assert_eq!(reinjector.adjudicated_status().queued_packets, 0);
    assert_eq!(reinjector.delegated_status().queued_packets, 0);
    assert_eq!(reinjector.status().queued_packets, 0);
    assert_eq!(sessions.len(), 0);

    let syn_frame = build_txn_tcp_frame_v6(PEER_V6, WAN_V6, 54321, 22, TCP_FLAG_SYN, WAN_MAC);
    let syn_meta = wan_meta_v6(PROTO_TCP, TCP_FLAG_SYN, syn_frame.len());
    let (batch, _, sessions, reinjector) = run_one_packet(
        &forwarding,
        WAN_IFINDEX as i32,
        "reth0.80",
        &syn_frame,
        syn_meta,
    );
    assert_eq!(batch.host_inbound_denied_packets, 1);
    assert_eq!(reinjector.host_reply_status().queued_packets, 0);
    assert_eq!(reinjector.adjudicated_status().queued_packets, 0);
    assert_eq!(reinjector.delegated_status().queued_packets, 0);
    assert_eq!(reinjector.status().queued_packets, 0);
    assert_eq!(sessions.len(), 0);
}

/// `to-zone junos-host` parity with kernel `daemon_nft.go`:
/// 1. On a ping-only interface-SNAT WAN zone with `from-zone wan to-zone
///    junos-host then deny` (or `reject`), TCP `SYN|ACK` and UDP replies to
///    `:40000` delegate to `xpf-usp2` with zero `policy_denied_packets` and
///    zero forged reject RSTs.
/// 2. When `wan` admits `ssh`/`dns` and `junos-host` denies `wan`, unsolicited
///    TCP `SYN` to `:22` and unsolicited UDP to `:53` stay dropped in userspace.
/// 3. When a packet arrives on `lan` (`any-service`) with `from-zone lan
///    to-zone junos-host then deny` targeting ping-only `WAN_V4:40000`, it
///    delegates to `xpf-usp2` (never `xpf-usp0`, never cached).
/// 4. When `from-zone lan to-zone junos-host then permit` matches an admitted
///    reply-shaped packet (`LAN_CLIENT -> WAN_V4:40000`), its hit counter is
///    charged EXACTLY ONCE (the non-counting probe does not double-charge).
#[test]
fn junos_host_deny_reject_and_permit_counter_parity_19214() {
    for action in ["deny", "reject"] {
        let mut snapshot = ping_only_wan_ifnat_snapshot();
        snapshot.policies.push(PolicyRuleSnapshot {
            name: format!("wan-host-{action}"),
            from_zone: "wan".to_string(),
            to_zone: "junos-host".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            action: action.to_string(),
            ..Default::default()
        });
        let forwarding = build_forwarding_state(&snapshot);

        let tcp_frame = build_txn_tcp_syn_frame_v4(PEER_V4, WAN_V4, 443, 40000, 0x12, WAN_MAC);
        let tcp_meta = wan_meta_v4(PROTO_TCP, 0x12, tcp_frame.len());
        let (batch, dbg, sessions, reinjector) = run_one_packet(
            &forwarding,
            WAN_IFINDEX as i32,
            "reth0.80",
            &tcp_frame,
            tcp_meta,
        );
        assert_eq!(batch.policy_denied_packets, 0, "{action} TCP SYN|ACK");
        assert_eq!(batch.host_inbound_denied_packets, 0, "{action} TCP SYN|ACK");
        assert_eq!(dbg.tx, 0, "{action} TCP SYN|ACK must not emit reject RST");
        assert_eq!(reinjector.host_reply_status().queued_packets, 1);
        assert_eq!(reinjector.adjudicated_status().queued_packets, 0);
        assert_eq!(reinjector.delegated_status().queued_packets, 0);
        assert_eq!(reinjector.status().queued_packets, 0);
        assert_eq!(sessions.len(), 0);

        let udp_frame = build_udp_frame_v4(PEER_V4, WAN_V4, 53, 40000, WAN_MAC);
        let udp_meta = wan_meta_v4(PROTO_UDP, 0, udp_frame.len());
        let (batch, dbg, sessions, reinjector) = run_one_packet(
            &forwarding,
            WAN_IFINDEX as i32,
            "reth0.80",
            &udp_frame,
            udp_meta,
        );
        assert_eq!(batch.policy_denied_packets, 0, "{action} UDP reply");
        assert_eq!(batch.host_inbound_denied_packets, 0, "{action} UDP reply");
        assert_eq!(dbg.tx, 0, "{action} UDP reply must not emit reject");
        assert_eq!(reinjector.host_reply_status().queued_packets, 1);
        assert_eq!(reinjector.adjudicated_status().queued_packets, 0);
        assert_eq!(reinjector.delegated_status().queued_packets, 0);
        assert_eq!(reinjector.status().queued_packets, 0);
        assert_eq!(sessions.len(), 0);
    }

    // Security control: wan admits ssh + dns, junos-host denies wan.
    let mut snapshot = ping_only_wan_ifnat_snapshot();
    for zone in &mut snapshot.zones {
        if zone.name == "wan" {
            zone.host_inbound_system_services =
                vec!["ping".to_string(), "ssh".to_string(), "dns".to_string()];
        }
    }
    snapshot.policies.push(PolicyRuleSnapshot {
        name: "wan-host-deny".to_string(),
        from_zone: "wan".to_string(),
        to_zone: "junos-host".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        action: "deny".to_string(),
        ..Default::default()
    });
    let forwarding = build_forwarding_state(&snapshot);

    let syn_22 = build_txn_tcp_syn_frame_v4(PEER_V4, WAN_V4, 54321, 22, TCP_FLAG_SYN, WAN_MAC);
    let syn_meta = wan_meta_v4(PROTO_TCP, TCP_FLAG_SYN, syn_22.len());
    let (batch, _, sessions, reinjector) = run_one_packet(
        &forwarding,
        WAN_IFINDEX as i32,
        "reth0.80",
        &syn_22,
        syn_meta,
    );
    assert_eq!(batch.policy_denied_packets, 1);
    assert_eq!(reinjector.host_reply_status().queued_packets, 0);
    assert_eq!(reinjector.status().queued_packets, 0);
    assert_eq!(sessions.len(), 0);

    let udp_53 = build_udp_frame_v4(PEER_V4, WAN_V4, 54321, 53, WAN_MAC);
    let udp_meta = wan_meta_v4(PROTO_UDP, 0, udp_53.len());
    let (batch, _, sessions, reinjector) = run_one_packet(
        &forwarding,
        WAN_IFINDEX as i32,
        "reth0.80",
        &udp_53,
        udp_meta,
    );
    assert_eq!(batch.policy_denied_packets, 1);
    assert_eq!(reinjector.host_reply_status().queued_packets, 0);
    assert_eq!(reinjector.status().queued_packets, 0);
    assert_eq!(sessions.len(), 0);

    // Ephemeral UDP reply (:40000) on that same ssh+dns+junos-host-deny WAN
    // zone still delegates to xpf-usp2.
    let udp_40000 = build_udp_frame_v4(PEER_V4, WAN_V4, 53, 40000, WAN_MAC);
    let udp_40000_meta = wan_meta_v4(PROTO_UDP, 0, udp_40000.len());
    let (batch, _, sessions, reinjector) = run_one_packet(
        &forwarding,
        WAN_IFINDEX as i32,
        "reth0.80",
        &udp_40000,
        udp_40000_meta,
    );
    assert_eq!(batch.policy_denied_packets, 0);
    assert_eq!(reinjector.host_reply_status().queued_packets, 1);
    assert_eq!(reinjector.status().queued_packets, 0);
    assert_eq!(sessions.len(), 0);

    // Case 1B: arrival on `lan` (`any-service`) with `from-zone lan to-zone
    // junos-host deny` targeting ping-only `WAN_V4:40000` delegates via
    // `xpf-usp2` without setting Trusted proof or caching.
    let mut asym_snapshot = ping_only_wan_ifnat_snapshot();
    asym_snapshot.policies.push(PolicyRuleSnapshot {
        name: "lan-host-deny".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "junos-host".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        action: "deny".to_string(),
        ..Default::default()
    });
    let asym_forwarding = build_forwarding_state(&asym_snapshot);
    let asym_frame =
        build_txn_tcp_syn_frame_v4(LAN_CLIENT_V4, WAN_V4, 443, 40000, 0x12, TEST_LAN_MAC);
    let asym_meta = txn_meta_v4(LAN_IFINDEX, 0x12, asym_frame.len() as u16);
    let (batch, _, sessions, reinjector) = run_one_packet(
        &asym_forwarding,
        LAN_IFINDEX as i32,
        "reth1.0",
        &asym_frame,
        asym_meta,
    );
    assert_eq!(batch.policy_denied_packets, 0);
    assert_eq!(reinjector.host_reply_status().queued_packets, 1);
    assert_eq!(reinjector.adjudicated_status().queued_packets, 0);
    assert_eq!(reinjector.delegated_status().queued_packets, 0);
    assert_eq!(reinjector.status().queued_packets, 0);
    assert_eq!(sessions.len(), 0);

    // Permit counter non-double-charge pin: `from-zone lan to-zone junos-host
    // then permit` on an admitted reply-shaped packet must increment the permit
    // rule's hit counter EXACTLY ONCE (not twice via the non-counting probe).
    let mut permit_snapshot = ping_only_wan_ifnat_snapshot();
    permit_snapshot.policies.push(PolicyRuleSnapshot {
        name: "lan-host-permit".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "junos-host".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        action: "permit".to_string(),
        ..Default::default()
    });
    let permit_forwarding = build_forwarding_state(&permit_snapshot);
    let permit_frame =
        build_txn_tcp_syn_frame_v4(LAN_CLIENT_V4, WAN_V4, 443, 40000, 0x12, TEST_LAN_MAC);
    let permit_meta = txn_meta_v4(LAN_IFINDEX, 0x12, permit_frame.len() as u16);
    let (_batch, _, sessions, reinjector) = run_one_packet(
        &permit_forwarding,
        LAN_IFINDEX as i32,
        "reth1.0",
        &permit_frame,
        permit_meta,
    );
    assert_eq!(
        reinjector.status().queued_packets,
        1,
        "junos-host permitted LAN->WAN:40000 must stay on Trusted (xpf-usp0)"
    );
    assert_eq!(reinjector.host_reply_status().queued_packets, 0);
    assert_eq!(sessions.len(), 1);
    crate::policy::flush_recorded_policy_hit_counters();
    let permit_hits = permit_forwarding
        .policy
        .counter_snapshots()
        .into_iter()
        .find(|c| c.rule_id.contains("lan-host-permit"))
        .map(|c| c.packets)
        .unwrap_or(0);
    assert_eq!(
        permit_hits, 1,
        "junos-host permit rule hit counter must be charged exactly once"
    );
}

/// `#3485` preservation + no double-evaluation:
/// Delegated interface-NAT reply candidates MUST skip userspace `lo0` so that:
///   1. Unsolicited WAN probes delegated to `xpf-usp2` cannot trigger userspace
///      `lo0 then reject` reflection (`dbg.tx == 0`), `lo0` counter forging
///      (`lo0_count == 0`), or `lo0` policer exhaustion (kernel `inet
///      xpf_hostinbound` `chain host_reply_guard` at priority -5 drops every
///      non-reply packet on `xpf-usp2` strictly before `xpf_lo0` at priority 0).
///   2. Genuine replies evaluate `lo0` exactly once in kernel `xpf_lo0`.
///   3. Positive control: an admitted inbound packet (`lan -> WAN_V4:22`)
///      STILL triggers userspace `lo0` reject/counter enforcement.
#[test]
fn host_reply_skips_userspace_lo0_preserving_3485_and_no_double_eval_19214() {
    let mut snapshot = ping_only_wan_ifnat_snapshot();
    snapshot.flow.lo0_filter_input_v4 = "protect-re".to_string();
    snapshot.filters.push(FirewallFilterSnapshot {
        name: "protect-re".to_string(),
        family: "inet".to_string(),
        terms: vec![FirewallTermSnapshot {
            name: "reject-all".to_string(),
            count: "lo0-reject-cnt".to_string(),
            action: "reject".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    });
    let forwarding = build_forwarding_state(&snapshot);
    let lo0_count = || -> u64 {
        crate::filter::flush_recorded_filter_counters();
        forwarding
            .filter_state
            .filters
            .values()
            .find(|f| f.name.as_str() == "protect-re")
            .map(|f| f.terms[0].counter.packets.load(Ordering::Relaxed))
            .unwrap_or(0)
    };

    // Delegated WAN TCP SYN|ACK and UDP packets skip userspace lo0 (no counter,
    // no reject reflection) and go to xpf-usp2 where `inet xpf_hostinbound`
    // `chain host_reply_guard` (priority -5) drops non-replies strictly before
    // kernel `xpf_lo0` (priority 0).
    let tcp_frame = build_txn_tcp_syn_frame_v4(PEER_V4, WAN_V4, 443, 40000, 0x12, WAN_MAC);
    let tcp_meta = wan_meta_v4(PROTO_TCP, 0x12, tcp_frame.len());
    let (batch, dbg, sessions, reinjector) = run_one_packet(
        &forwarding,
        WAN_IFINDEX as i32,
        "reth0.80",
        &tcp_frame,
        tcp_meta,
    );
    assert_eq!(batch.host_inbound_denied_packets, 0);
    assert_eq!(
        dbg.tx, 0,
        "must not reflect userspace lo0 reject RST on WAN"
    );
    assert_eq!(lo0_count(), 0, "must not forge userspace lo0 counter");
    assert_eq!(reinjector.host_reply_status().queued_packets, 1);
    assert_eq!(reinjector.status().queued_packets, 0);
    assert_eq!(sessions.len(), 0);

    let udp_frame = build_udp_frame_v4(PEER_V4, WAN_V4, 53, 40000, WAN_MAC);
    let udp_meta = wan_meta_v4(PROTO_UDP, 0, udp_frame.len());
    let (batch, dbg, sessions, reinjector) = run_one_packet(
        &forwarding,
        WAN_IFINDEX as i32,
        "reth0.80",
        &udp_frame,
        udp_meta,
    );
    assert_eq!(batch.host_inbound_denied_packets, 0);
    assert_eq!(dbg.tx, 0, "must not reflect userspace lo0 reject on UDP");
    assert_eq!(lo0_count(), 0, "must not forge userspace lo0 counter");
    assert_eq!(reinjector.host_reply_status().queued_packets, 1);
    assert_eq!(sessions.len(), 0);

    // Positive control: an admitted LAN->WAN_V4:22 SYN still hits userspace lo0
    // reject and charges the lo0 counter.
    let admitted_syn =
        build_txn_tcp_syn_frame_v4(LAN_CLIENT_V4, WAN_V4, 55555, 22, TCP_FLAG_SYN, TEST_LAN_MAC);
    let admitted_meta = txn_meta_v4(LAN_IFINDEX, TCP_FLAG_SYN, admitted_syn.len() as u16);
    let (_batch, dbg, sessions, reinjector) = run_one_packet(
        &forwarding,
        LAN_IFINDEX as i32,
        "reth1.0",
        &admitted_syn,
        admitted_meta,
    );
    assert_eq!(dbg.policy_deny, 1, "admitted SYN must still drop on lo0");
    assert_eq!(
        lo0_count(),
        1,
        "admitted SYN must charge userspace lo0 counter"
    );
    assert_eq!(reinjector.status().queued_packets, 0);
    assert_eq!(reinjector.host_reply_status().queued_packets, 0);
    assert_eq!(sessions.len(), 0);
}

/// Cross-zone owner-admits security guard: if `lan` also owns an interface-SNAT
/// address (`LAN_V4`) and admits `dns` (UDP/53) + `ssh` (TCP/22), an attacker
/// arriving on ping-only `wan` sending unsolicited UDP/53 or TCP `SYN|ACK` to
/// `LAN_V4:22` MUST be dropped in userspace.
#[test]
fn cross_zone_owner_admitted_service_denied_in_userspace_19214() {
    let mut snapshot = ping_only_wan_ifnat_snapshot();
    for zone in &mut snapshot.zones {
        if zone.name == "lan" {
            zone.host_inbound_configured = true;
            zone.host_inbound_system_services =
                vec!["ping".to_string(), "ssh".to_string(), "dns".to_string()];
        }
    }
    snapshot.source_nat_rules.push(SourceNATRuleSnapshot {
        name: "snat-to-lan".to_string(),
        from_zone: "wan".to_string(),
        to_zone: "lan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        interface_mode: true,
        ..Default::default()
    });
    let forwarding = build_forwarding_state(&snapshot);
    assert!(
        interface_nat_local_resolution(&forwarding, IpAddr::V4(LAN_V4), None).is_some(),
        "precondition: LAN_V4 must be registered as interface-NAT"
    );

    let udp_53 = build_udp_frame_v4(PEER_V4, LAN_V4, 54321, 53, WAN_MAC);
    let udp_meta = wan_meta_v4(PROTO_UDP, 0, udp_53.len());
    let (batch, _, sessions, reinjector) = run_one_packet(
        &forwarding,
        WAN_IFINDEX as i32,
        "reth0.80",
        &udp_53,
        udp_meta,
    );
    assert_eq!(batch.host_inbound_denied_packets, 1);
    assert_eq!(reinjector.host_reply_status().queued_packets, 0);
    assert_eq!(reinjector.adjudicated_status().queued_packets, 0);
    assert_eq!(reinjector.delegated_status().queued_packets, 0);
    assert_eq!(reinjector.status().queued_packets, 0);
    assert_eq!(sessions.len(), 0);

    let tcp_22 = build_txn_tcp_syn_frame_v4(PEER_V4, LAN_V4, 54321, 22, 0x12, WAN_MAC);
    let tcp_meta = wan_meta_v4(PROTO_TCP, 0x12, tcp_22.len());
    let (batch, _, sessions, reinjector) = run_one_packet(
        &forwarding,
        WAN_IFINDEX as i32,
        "reth0.80",
        &tcp_22,
        tcp_meta,
    );
    assert_eq!(batch.host_inbound_denied_packets, 1);
    assert_eq!(reinjector.host_reply_status().queued_packets, 0);
    assert_eq!(reinjector.adjudicated_status().queued_packets, 0);
    assert_eq!(reinjector.delegated_status().queued_packets, 0);
    assert_eq!(reinjector.status().queued_packets, 0);
    assert_eq!(sessions.len(), 0);
}

/// Normal admitted inbound (#9637) preservation: when `lan` admits `dns` +
/// `ssh` and `wan` is ping-only, `CLIENT@lan -> WAN_V4:53` UDP and
/// `CLIENT@lan -> WAN_V4:22` TCP SYN take `Trusted` (`xpf-usp0`) and cache.
#[test]
fn admitted_cross_zone_inbound_stays_trusted_and_cached_19214() {
    let mut snapshot = ping_only_wan_ifnat_snapshot();
    for zone in &mut snapshot.zones {
        if zone.name == "lan" {
            zone.host_inbound_configured = true;
            zone.host_inbound_system_services =
                vec!["ping".to_string(), "ssh".to_string(), "dns".to_string()];
        }
    }
    let forwarding = build_forwarding_state(&snapshot);

    let udp_53 = build_udp_frame_v4(LAN_CLIENT_V4, WAN_V4, 55555, 53, TEST_LAN_MAC);
    let mut udp_meta = txn_meta_v4(LAN_IFINDEX, 0, udp_53.len() as u16);
    udp_meta.protocol = PROTO_UDP;
    udp_meta.payload_offset = 42;
    let (batch, _, sessions, reinjector) = run_one_packet(
        &forwarding,
        LAN_IFINDEX as i32,
        "reth1.0",
        &udp_53,
        udp_meta,
    );
    assert_eq!(batch.host_inbound_denied_packets, 0);
    assert_eq!(reinjector.status().queued_packets, 1);
    assert_eq!(reinjector.host_reply_status().queued_packets, 0);
    assert_eq!(reinjector.adjudicated_status().queued_packets, 0);
    assert_eq!(reinjector.delegated_status().queued_packets, 0);
    assert_eq!(sessions.len(), 1);

    let syn_22 =
        build_txn_tcp_syn_frame_v4(LAN_CLIENT_V4, WAN_V4, 55556, 22, TCP_FLAG_SYN, TEST_LAN_MAC);
    let syn_meta = txn_meta_v4(LAN_IFINDEX, TCP_FLAG_SYN, syn_22.len() as u16);
    let (batch, _, sessions, reinjector) = run_one_packet(
        &forwarding,
        LAN_IFINDEX as i32,
        "reth1.0",
        &syn_22,
        syn_meta,
    );
    assert_eq!(batch.host_inbound_denied_packets, 0);
    assert_eq!(reinjector.status().queued_packets, 1);
    assert_eq!(reinjector.host_reply_status().queued_packets, 0);
    assert_eq!(reinjector.adjudicated_status().queued_packets, 0);
    assert_eq!(reinjector.delegated_status().queued_packets, 0);
    assert_eq!(sessions.len(), 1);
}

/// Exclusion controls:
/// 1. Pre-routing DNAT to an interface-NAT local IP never delegates.
/// 2. Pre-routing NPTv6 inbound to an interface-NAT IPv6 IP never delegates.
/// 3. UDP to a configured WireGuard listener port never delegates — BOTH
///    same-zone (`wan -> WAN_V4:51820`) AND cross-zone (`lan -> WAN_V4:51820`
///    when `lan` denies WG).
#[test]
fn dnat_nptv6_and_cross_zone_wg_listener_never_delegate_19214() {
    // 1. DNAT-to-local exclusion.
    let mut dnat_snapshot = ping_only_wan_ifnat_snapshot();
    dnat_snapshot
        .destination_nat_rules
        .push(DestinationNATRuleSnapshot {
            name: "dnat-to-wan-self".to_string(),
            from_zone: "wan".to_string(),
            destination_address: "172.16.80.99".to_string(),
            protocol: "tcp".to_string(),
            destination_port: 40000,
            pool_address: WAN_V4.to_string(),
            pool_port: 40000,
            ..Default::default()
        });
    let dnat_forwarding = build_forwarding_state(&dnat_snapshot);
    let dnat_frame = build_txn_tcp_syn_frame_v4(
        PEER_V4,
        Ipv4Addr::new(172, 16, 80, 99),
        443,
        40000,
        0x12,
        WAN_MAC,
    );
    let dnat_meta = wan_meta_v4(PROTO_TCP, 0x12, dnat_frame.len());
    let (batch, _, sessions, reinjector) = run_one_packet(
        &dnat_forwarding,
        WAN_IFINDEX as i32,
        "reth0.80",
        &dnat_frame,
        dnat_meta,
    );
    assert_eq!(batch.host_inbound_denied_packets, 1);
    assert_eq!(reinjector.host_reply_status().queued_packets, 0);
    assert_eq!(reinjector.adjudicated_status().queued_packets, 0);
    assert_eq!(reinjector.delegated_status().queued_packets, 0);
    assert_eq!(reinjector.status().queued_packets, 0);
    assert_eq!(sessions.len(), 0);

    // 2. NPTv6 inbound exclusion: external prefix translates ONTO WAN_V6 (which
    //    is in `interface_nat_v6` and resolves to `LocalDelivery`). The
    //    `nptv6_inbound_hit` guard must keep it denied rather than delegating.
    let mut nptv6_snapshot = ping_only_wan_ifnat_snapshot();
    nptv6_snapshot.nptv6_rules.push(Nptv6RuleSnapshot {
        name: "nptv6-to-wan".to_string(),
        from_zone: "wan".to_string(),
        internal_prefix: "2001:559:8585:80::/64".to_string(),
        external_prefix: "2001:db8:80::/64".to_string(),
    });
    let nptv6_forwarding = build_forwarding_state(&nptv6_snapshot);
    let mut nptv6_ext_dst = WAN_V6;
    let _ = nptv6_forwarding
        .nptv6
        .translate_outbound_result(&mut nptv6_ext_dst, "wan");
    assert_ne!(
        nptv6_ext_dst, WAN_V6,
        "precondition: outbound NPTv6 must produce an external address distinct from WAN_V6"
    );
    let mut nptv6_probe_dst = nptv6_ext_dst;
    let _ = nptv6_forwarding
        .nptv6
        .translate_inbound_result(&mut nptv6_probe_dst, "wan");
    assert_eq!(
        nptv6_probe_dst, WAN_V6,
        "precondition: inbound NPTv6 must translate external address back onto WAN_V6"
    );
    let nptv6_frame = build_txn_tcp_frame_v6(PEER_V6, nptv6_ext_dst, 443, 40000, 0x12, WAN_MAC);
    let nptv6_meta = wan_meta_v6(PROTO_TCP, 0x12, nptv6_frame.len());
    let (batch, _, sessions, reinjector) = run_one_packet(
        &nptv6_forwarding,
        WAN_IFINDEX as i32,
        "reth0.80",
        &nptv6_frame,
        nptv6_meta,
    );
    assert_eq!(
        batch.host_inbound_denied_packets, 1,
        "NPTv6 inbound to local interface-NAT IP must stay denied"
    );
    assert_eq!(reinjector.host_reply_status().queued_packets, 0);
    assert_eq!(reinjector.status().queued_packets, 0);
    assert_eq!(sessions.len(), 0);

    // 3. Same-zone AND cross-zone WireGuard listener exclusion.
    let mut wg_snapshot = ping_only_wan_ifnat_snapshot();
    for zone in &mut wg_snapshot.zones {
        if zone.name == "lan" {
            zone.host_inbound_configured = true;
            zone.host_inbound_system_services = vec!["ping".to_string()];
        }
    }
    wg_snapshot.tunnel_endpoints.push(TunnelEndpointSnapshot {
        id: 1,
        interface: "wg0".to_string(),
        linux_name: "wg0".to_string(),
        ifindex: 50,
        zone: "wan".to_string(),
        mode: "wireguard".to_string(),
        outer_family: "inet".to_string(),
        source: WAN_V4.to_string(),
        destination: PEER_V4.to_string(),
        transport_table: "inet.0".to_string(),
        wg_listen_port: 51820,
        wg_local_privkey_hex: "a01010101010101010101010101010101010101010101010101010101010101a"
            .to_string(),
        wg_peers: vec![crate::protocol::snapshot::TunnelWgPeerSnapshot {
            wg_peer_pubkey_hex: "b02020202020202020202020202020202020202020202020202020202020202b"
                .to_string(),
            wg_allowed_ips: vec!["10.200.0.0/24".to_string()],
            wg_endpoint: format!("{PEER_V4}:51820"),
            ..Default::default()
        }],
        ..Default::default()
    });
    let wg_forwarding = build_forwarding_state(&wg_snapshot);
    assert!(
        crate::afxdp::wg::decap::is_configured_wg_listener_destination(
            51820,
            IpAddr::V4(WAN_V4),
            &wg_forwarding,
        ),
        "precondition: WAN_V4:51820 must register as a WG listener destination"
    );

    // Same-zone WAN arrival on WG listener port.
    let wg_wan = build_udp_frame_v4(PEER_V4, WAN_V4, 51820, 51820, WAN_MAC);
    let wg_wan_meta = wan_meta_v4(PROTO_UDP, 0, wg_wan.len());
    let (batch, _, sessions, reinjector) = run_one_packet(
        &wg_forwarding,
        WAN_IFINDEX as i32,
        "reth0.80",
        &wg_wan,
        wg_wan_meta,
    );
    assert_eq!(batch.host_inbound_denied_packets, 1);
    assert_eq!(reinjector.host_reply_status().queued_packets, 0);
    assert_eq!(reinjector.status().queued_packets, 0);
    assert_eq!(sessions.len(), 0);

    // Cross-zone LAN arrival targeting WAN_V4:51820 (ping-only LAN).
    let wg_lan = build_udp_frame_v4(LAN_CLIENT_V4, WAN_V4, 55555, 51820, TEST_LAN_MAC);
    let mut wg_lan_meta = txn_meta_v4(LAN_IFINDEX, 0, wg_lan.len() as u16);
    wg_lan_meta.protocol = PROTO_UDP;
    wg_lan_meta.payload_offset = 42;
    let (batch, _, sessions, reinjector) = run_one_packet(
        &wg_forwarding,
        LAN_IFINDEX as i32,
        "reth1.0",
        &wg_lan,
        wg_lan_meta,
    );
    assert_eq!(
        batch.host_inbound_denied_packets, 1,
        "cross-zone UDP to WG listener port must stay denied in userspace"
    );
    assert_eq!(reinjector.host_reply_status().queued_packets, 0);
    assert_eq!(reinjector.status().queued_packets, 0);
    assert_eq!(sessions.len(), 0);
}

/// Helper-level negative security invariants:
/// 1. Non-interface-NAT local IP (`LAN_V4` without interface-SNAT) -> false.
/// 2. Non-TCP/UDP protocols (ICMP, GRE, SCTP) -> false.
/// 3. Non-MAIN VRF table (`resolving_table = Some("vrf-blue.inet.0")`) and
///    VRF-bound owner interface -> false.
/// 4. Ambiguous / unzoned owner (`ifindex_unambiguous_zone_id` absent ->
///    `egress_zone_id == 0`) -> false (#6722/#7025 fail-closed).
/// 5. Tunnel owner (`tunnel_endpoint_id != 0`) -> false.
#[test]
fn predicate_negative_invariants_non_ifnat_proto_vrf_ambiguous_tunnel_19214() {
    let base = build_forwarding_state(&ping_only_wan_ifnat_snapshot());
    let base_ctx = InterfaceNatHostReplyContext {
        dst_ip: IpAddr::V4(WAN_V4),
        dst_port: 40000,
        protocol: PROTO_TCP,
        tcp_flags: 0x12,
        tcp_flags_unknown: false,
        has_inbound_nat_translation: false,
        resolving_table: None,
    };
    assert!(
        is_interface_nat_host_reply_delegation_candidate(&base, &base_ctx),
        "positive control: MAIN-table interface-NAT TCP SYN|ACK must qualify"
    );

    // 1. Non-interface-NAT local IP (LAN_V4 is not in interface_nat_v4).
    let mut non_ifnat = base_ctx;
    non_ifnat.dst_ip = IpAddr::V4(LAN_V4);
    assert!(
        !is_interface_nat_host_reply_delegation_candidate(&base, &non_ifnat),
        "non-interface-NAT local IP must return false"
    );

    // 2. Non-TCP/UDP protocols.
    for proto in [PROTO_ICMP, PROTO_ICMPV6, PROTO_GRE, 132u8 /* SCTP */] {
        let mut proto_ctx = base_ctx;
        proto_ctx.protocol = proto;
        assert!(
            !is_interface_nat_host_reply_delegation_candidate(&base, &proto_ctx),
            "protocol {proto} must return false"
        );
    }

    // 3. Non-MAIN VRF table AND VRF-bound owner interface.
    let mut vrf_ctx = base_ctx;
    vrf_ctx.resolving_table = Some("vrf-blue.inet.0");
    assert!(
        !is_interface_nat_host_reply_delegation_candidate(&base, &vrf_ctx),
        "non-MAIN resolving table must fail closed"
    );
    let mut vrf_owner = base.clone();
    let owner_ifindex = interface_nat_local_resolution(&vrf_owner, IpAddr::V4(WAN_V4), None)
        .expect("owner")
        .local_ifindex;
    vrf_owner
        .ifindex_to_routing_instance
        .insert(owner_ifindex, "vrf-blue".to_string());
    assert!(
        !is_interface_nat_host_reply_delegation_candidate(&vrf_owner, &base_ctx),
        "VRF-bound owner interface must fail closed"
    );

    // 4. Ambiguous owner (`egress_zone_id == 0`) must fail closed (#6722/#7025)
    // even if `egress[owner_ifindex].zone_id` is non-zero.
    let mut ambiguous = base.clone();
    ambiguous.ifindex_unambiguous_zone_id.remove(&owner_ifindex);
    assert_eq!(ambiguous.egress_zone_id(owner_ifindex), 0);
    assert!(
        !is_interface_nat_host_reply_delegation_candidate(&ambiguous, &base_ctx),
        "ambiguous owner_zone_id==0 must fail closed"
    );

    // 5. Tunnel owner (`tunnel_endpoint_id != 0`) must fail closed.
    let mut tunnel_owner = base.clone();
    tunnel_owner
        .tunnel_endpoint_by_ifindex
        .insert(owner_ifindex, 9);
    assert!(
        !is_interface_nat_host_reply_delegation_candidate(&tunnel_owner, &base_ctx),
        "tunnel owner (tunnel_endpoint_id != 0) must fail closed"
    );
}

/// HA standby control: when RG1 (owning `reth0.80`) is inactive/standby, the
/// post-HA `decision.resolution.disposition` is `HAInactive` (not
/// `LocalDelivery`), so `poll_descriptor` must NEVER run local-delivery gates
/// or delegate to `xpf-usp2` even though pre-HA `resolution` resolved local.
#[test]
fn ha_standby_never_delegates_host_reply_19214() {
    let forwarding = build_forwarding_state(&ping_only_wan_ifnat_snapshot());
    let mut ha_state = txn_ha_state();
    // RG1 owns reth0.80 (wan); mark RG1 standby/inactive.
    ha_state.insert(
        1,
        HAGroupRuntime {
            active: false,
            watchdog_timestamp: 1_000_000,
            ..Default::default()
        },
    );
    let frame = build_txn_tcp_syn_frame_v4(PEER_V4, WAN_V4, 443, 40000, 0x12, WAN_MAC);
    let meta = wan_meta_v4(PROTO_TCP, 0x12, frame.len());
    let (batch, _dbg, sessions, reinjector) = run_one_packet_with_ha(
        &forwarding,
        &ha_state,
        WAN_IFINDEX as i32,
        "reth0.80",
        &frame,
        meta,
    );
    assert_eq!(batch.host_inbound_denied_packets, 0);
    assert_eq!(
        reinjector.host_reply_status().queued_packets,
        0,
        "HA standby RG must not delegate to xpf-usp2"
    );
    assert_eq!(reinjector.adjudicated_status().queued_packets, 0);
    assert_eq!(reinjector.delegated_status().queued_packets, 0);
    assert_eq!(reinjector.status().queued_packets, 0);
    assert_eq!(sessions.len(), 0);
}

/// Queue & rate-limiter isolation: flooding `SlowPathOutlet::HostReply`
/// (`xpf-usp2`) hits its conservative lock-free rate limiter and bounded
/// channel WITHOUT affecting `Adjudicated` (`xpf-usp1` q0), `Delegated`
/// (`xpf-usp1` q1), or `Trusted` (`xpf-usp0`).
#[test]
fn host_reply_flood_never_starves_adjudicated_or_trusted_outlets_19214() {
    let reinjector = crate::slowpath::SlowPathReinjector::new_without_worker(1500);
    reinjector.set_host_reply_rate_limit_for_test(4, 1024 * 1024);

    let l3 = [0x45u8; 64];
    for _ in 0..4 {
        assert!(matches!(
            reinjector.try_enqueue_host_reply_slice(&l3),
            Ok(crate::slowpath::EnqueueOutcome::Accepted)
        ));
    }
    assert!(matches!(
        reinjector.try_enqueue_host_reply_slice(&l3),
        Ok(crate::slowpath::EnqueueOutcome::RateLimited)
    ));
    let hr = reinjector.host_reply_status();
    assert_eq!(hr.queued_packets, 4);
    assert_eq!(hr.rate_limited_packets, 1);
    assert_eq!(hr.dropped_packets, 1);

    // Sibling outlets (`Adjudicated`, `Delegated`, `Trusted`) remain untouched
    // and accept packets immediately with zero drops.
    assert!(matches!(
        reinjector.enqueue_adjudicated(vec![0x45u8; 64]),
        Ok(crate::slowpath::EnqueueOutcome::Accepted)
    ));
    assert!(matches!(
        reinjector.enqueue_delegated(vec![0x45u8; 64]),
        Ok(crate::slowpath::EnqueueOutcome::Accepted)
    ));
    assert!(matches!(
        reinjector.enqueue(vec![0x45u8; 64]),
        Ok(crate::slowpath::EnqueueOutcome::Accepted)
    ));
    assert_eq!(reinjector.adjudicated_status().dropped_packets, 0);
    assert_eq!(reinjector.adjudicated_status().queued_packets, 1);
    assert_eq!(reinjector.delegated_status().dropped_packets, 0);
    assert_eq!(reinjector.delegated_status().queued_packets, 1);
    assert_eq!(reinjector.status().dropped_packets, 0);
    assert_eq!(reinjector.status().queued_packets, 1);
}
