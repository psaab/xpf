//! #19462: descriptor-level regression suite for
//! `security flow tcp-session no-syn-check-in-tunnel`.
//!
//! Previously `poll_descriptor/mod.rs` passed only
//! `(meta.meta_flags & TUNNEL_DECAP_INGRESS_FLAG) != 0` into
//! `strict_syn_check_drops_new_flow_tunnel_with_payload`, so a plain-ingress
//! (LAN) mid-stream non-SYN TCP session miss egressing into a tunnel (native
//! GRE/WireGuard `tunnel_endpoint_id != 0`, IPsec `st0.*` `lladdrless_egress`,
//! or kernel-routed `tunnel_interfaces`) was dropped as `strict-syn-check` and
//! actively reset via `enqueue_session_miss_rst` whenever the ingress zone had
//! `tcp-rst` enabled.
use super::*;
use crate::afxdp::test_fixtures::{nat_snapshot, native_gre_snapshot, wg_outer_mtu_snapshot};
use crate::afxdp::tests_support::{
    TEST_LAN_MAC, build_txn_tcp_frame_v6, build_txn_tcp_syn_frame_v4, txn_ha_state, txn_meta_v4,
    txn_meta_v6, txn_run_descriptor, txn_run_descriptor_checked,
    txn_run_descriptor_with_reinjector_and_exceptions,
};
use crate::tcp_flags::{TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST};
use crate::{InterfaceAddressSnapshot, NeighborSnapshot, PolicyRuleSnapshot, RouteSnapshot};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

fn lan_to_gre_snapshot(
    no_syn_check_in_tunnel: bool,
    strict_syn_check: bool,
    lan_tcp_rst: bool,
) -> ConfigSnapshot {
    let mut snap = native_gre_snapshot(true);
    // #11054: outer GRE decap requires host-inbound admission on the underlay
    // zone (`wan`, `reth0.80`), matching `nat_snapshot()`.
    snap.zones[0].host_inbound_configured = true;
    snap.zones[0].host_inbound_system_services = vec!["any-service".to_string()];
    snap.zones.push(ZoneSnapshot {
        name: "lan".to_string(),
        id: 1,
        tcp_rst: lan_tcp_rst,
        ..Default::default()
    });
    // Place LAN + GRE in the default routing instance so LAN->GRE resolves in
    // inet.0 / inet6.0 cleanly on a plain LAN binding.
    snap.interfaces.push(InterfaceSnapshot {
        name: "reth1.0".to_string(),
        zone: "lan".to_string(),
        egress_zone: "lan".to_string(),
        linux_name: "ge-0-0-1".to_string(),
        ifindex: 24,
        mtu: 1500,
        redundancy_group: 1,
        hardware_addr: "02:bf:72:01:00:01".to_string(),
        addresses: vec![
            InterfaceAddressSnapshot {
                family: "inet".to_string(),
                address: "10.0.61.1/24".to_string(),
                scope: 0,
                ..Default::default()
            },
            InterfaceAddressSnapshot {
                family: "inet6".to_string(),
                address: "2001:db8:61::1/64".to_string(),
                scope: 0,
                ..Default::default()
            },
        ],
        ..Default::default()
    });
    if let Some(gre) = snap.interfaces.iter_mut().find(|i| i.ifindex == 362) {
        gre.routing_instance.clear();
        gre.egress_zone = "sfmix".to_string();
        gre.addresses.push(InterfaceAddressSnapshot {
            family: "inet6".to_string(),
            address: "2001:db8:192::2/64".to_string(),
            scope: 0,
            ..Default::default()
        });
    }
    snap.routes.push(RouteSnapshot {
        table: "inet.0".to_string(),
        family: "inet".to_string(),
        destination: "198.51.100.0/24".to_string(),
        next_hops: vec!["10.255.192.41".to_string()],
        ..Default::default()
    });
    snap.routes.push(RouteSnapshot {
        table: "inet6.0".to_string(),
        family: "inet6".to_string(),
        destination: "2001:db8:200::/48".to_string(),
        next_hops: vec!["2001:db8:192::1".to_string()],
        ..Default::default()
    });
    snap.neighbors.push(NeighborSnapshot {
        interface: "ge-0-0-1".to_string(),
        ifindex: 24,
        family: "inet".to_string(),
        ip: "10.0.61.102".to_string(),
        mac: "02:aa:bb:cc:dd:01".to_string(),
        state: "reachable".to_string(),
        ..Default::default()
    });
    snap.default_policy = "deny".to_string();
    snap.policies = vec![
        PolicyRuleSnapshot {
            name: "allow-lan-to-gre".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "sfmix".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            action: "permit".to_string(),
            ..Default::default()
        },
        PolicyRuleSnapshot {
            name: "allow-gre-to-lan".to_string(),
            from_zone: "sfmix".to_string(),
            to_zone: "lan".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            action: "permit".to_string(),
            ..Default::default()
        },
    ];
    snap.flow.tcp_no_syn_check_in_tunnel = no_syn_check_in_tunnel;
    snap.flow.tcp_strict_syn_check = strict_syn_check;
    snap
}

fn lan_to_wg_snapshot(no_syn_check_in_tunnel: bool, lan_tcp_rst: bool) -> ConfigSnapshot {
    let mut snap = wg_outer_mtu_snapshot();
    snap.zones.push(ZoneSnapshot {
        name: "lan".to_string(),
        id: 1,
        tcp_rst: lan_tcp_rst,
        ..Default::default()
    });
    snap.interfaces.push(InterfaceSnapshot {
        name: "reth1.0".to_string(),
        zone: "lan".to_string(),
        egress_zone: "lan".to_string(),
        linux_name: "ge-0-0-1".to_string(),
        ifindex: 24,
        mtu: 1500,
        redundancy_group: 1,
        hardware_addr: "02:bf:72:01:00:01".to_string(),
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".to_string(),
            address: "10.0.61.1/24".to_string(),
            scope: 0,
            ..Default::default()
        }],
        ..Default::default()
    });
    if let Some(wg) = snap.interfaces.iter_mut().find(|i| i.ifindex == 400) {
        wg.egress_zone = "sfmix".to_string();
    }
    snap.routes.push(RouteSnapshot {
        table: "inet.0".to_string(),
        family: "inet".to_string(),
        destination: "0.0.0.0/0".to_string(),
        next_hops: vec!["172.16.80.1@reth0.80".to_string()],
        ..Default::default()
    });
    snap.neighbors.push(NeighborSnapshot {
        interface: "ge-0-0-2.80".to_string(),
        ifindex: 12,
        family: "inet".to_string(),
        ip: "172.16.80.1".to_string(),
        mac: "00:11:22:33:44:55".to_string(),
        state: "reachable".to_string(),
        router: true,
        ..Default::default()
    });
    snap.default_policy = "deny".to_string();
    snap.policies = vec![PolicyRuleSnapshot {
        name: "allow-lan-to-wg".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "sfmix".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        action: "permit".to_string(),
        ..Default::default()
    }];
    snap.flow.tcp_no_syn_check_in_tunnel = no_syn_check_in_tunnel;
    snap
}

#[test]
fn lan_to_gre_tunnel_midstream_ack_honors_no_syn_check_in_tunnel_19462() {
    // 1) Knob ON + ingress zone tcp-rst ON: mid-stream ACK entering native GRE
    //    tunnel must be admitted (session created, forwarded via tunnel_endpoint_id=1,
    //    no strict-syn-check drop, no TCP RST emitted).
    {
        let snap = lan_to_gre_snapshot(true, false, true);
        let forwarding = build_forwarding_state(&snap);
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
        binding.interface = Arc::<str>::from("ge-0-0-1");
        let mut sessions = SessionTable::new();
        let frame = build_txn_tcp_syn_frame_v4(
            Ipv4Addr::new(10, 0, 61, 102),
            Ipv4Addr::new(198, 51, 100, 20),
            49152,
            443,
            TCP_ACK | TCP_PSH,
            TEST_LAN_MAC,
        );
        let meta = txn_meta_v4(24, TCP_ACK | TCP_PSH, frame.len() as u16);

        let (batch, dbg) = txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &frame,
            meta,
            true,
        );
        assert_eq!(dbg.rx, 1);
        assert_eq!(
            batch.screen_drops, 0,
            "#19462: LAN->GRE mid-stream ACK must not be dropped when no-syn-check-in-tunnel is enabled"
        );
        assert!(
            binding.tx_pipeline.pending_tx_local.is_empty(),
            "#19462: admitted LAN->GRE mid-stream ACK must not emit a zone tcp-rst"
        );
        assert!(
            sessions.len() >= 1,
            "#19462: admitted LAN->GRE mid-stream ACK must install a session"
        );
        assert_eq!(
            binding.scratch.scratch_forwards.len(),
            1,
            "#19462: admitted LAN->GRE mid-stream ACK must queue a tunnel forward"
        );
        assert_eq!(
            binding.scratch.scratch_forwards[0]
                .decision
                .resolution
                .tunnel_endpoint_id,
            1
        );
    }

    // 2) Knob OFF + ingress zone tcp-rst ON: same LAN->GRE mid-stream ACK MUST
    //    still drop as strict-syn-check AND emit a TCP RST.
    {
        let snap = lan_to_gre_snapshot(false, false, true);
        let forwarding = build_forwarding_state(&snap);
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
        binding.interface = Arc::<str>::from("ge-0-0-1");
        let mut sessions = SessionTable::new();
        let frame = build_txn_tcp_syn_frame_v4(
            Ipv4Addr::new(10, 0, 61, 102),
            Ipv4Addr::new(198, 51, 100, 20),
            49152,
            443,
            TCP_ACK,
            TEST_LAN_MAC,
        );
        let meta = txn_meta_v4(24, TCP_ACK, frame.len() as u16);

        let (batch, dbg) = txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &frame,
            meta,
            true,
        );
        assert_eq!(dbg.rx, 1);
        assert_eq!(batch.screen_drops, 1);
        assert_eq!(sessions.len(), 0);
        assert_eq!(binding.scratch.scratch_forwards.len(), 0);
        assert_eq!(
            binding.tx_pipeline.pending_tx_local.len(),
            1,
            "#19462: dropped LAN->GRE miss with knob OFF and tcp-rst ON must emit RST"
        );
        let reply = &binding.tx_pipeline.pending_tx_local[0].bytes;
        assert_ne!(reply[14 + 20 + 13] & TCP_RST, 0, "reply must set TCP_RST");
    }

    // 3) Knob OFF + ingress zone tcp-rst OFF: silent strict-syn-check drop.
    {
        let snap = lan_to_gre_snapshot(false, false, false);
        let forwarding = build_forwarding_state(&snap);
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
        binding.interface = Arc::<str>::from("ge-0-0-1");
        let mut sessions = SessionTable::new();
        let frame = build_txn_tcp_syn_frame_v4(
            Ipv4Addr::new(10, 0, 61, 102),
            Ipv4Addr::new(198, 51, 100, 20),
            49152,
            443,
            TCP_ACK,
            TEST_LAN_MAC,
        );
        let meta = txn_meta_v4(24, TCP_ACK, frame.len() as u16);

        let (batch, _) = txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &frame,
            meta,
            true,
        );
        assert_eq!(batch.screen_drops, 1);
        assert!(binding.tx_pipeline.pending_tx_local.is_empty());
        assert_eq!(sessions.len(), 0);
    }

    // 4) Strict-wins precedence (lenient legacy config with strict-syn-check +
    //    no-syn-check-in-tunnel) and closing misses (FIN|ACK, RST) remain fail-closed.
    for (label, strict, flags, expect_rst) in [
        ("strict overrides tunnel opt-out", true, TCP_ACK, true),
        (
            "closing FIN|ACK drops in tunnel",
            false,
            TCP_FIN | TCP_ACK,
            true,
        ),
        (
            "closing RST drops silently in tunnel",
            false,
            TCP_RST,
            false,
        ),
    ] {
        let snap = lan_to_gre_snapshot(true, strict, true);
        let forwarding = build_forwarding_state(&snap);
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
        binding.interface = Arc::<str>::from("ge-0-0-1");
        let mut sessions = SessionTable::new();
        let frame = build_txn_tcp_syn_frame_v4(
            Ipv4Addr::new(10, 0, 61, 102),
            Ipv4Addr::new(198, 51, 100, 20),
            49153,
            443,
            flags,
            TEST_LAN_MAC,
        );
        let meta = txn_meta_v4(24, flags, frame.len() as u16);

        let (batch, _) = txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &frame,
            meta,
            true,
        );
        assert_eq!(batch.screen_drops, 1, "{label}");
        assert_eq!(sessions.len(), 0, "{label}");
        assert_eq!(
            binding.tx_pipeline.pending_tx_local.len(),
            usize::from(expect_rst),
            "{label}: unexpected RST count"
        );
    }
}

#[test]
fn lan_to_gre_tunnel_ipv6_midstream_ack_honors_no_syn_check_in_tunnel_19462() {
    let src = "2001:db8:61::102".parse::<Ipv6Addr>().unwrap();
    let dst = "2001:db8:200::20".parse::<Ipv6Addr>().unwrap();

    for (no_syn_in_tunnel, expect_admit) in [(true, true), (false, false)] {
        let snap = lan_to_gre_snapshot(no_syn_in_tunnel, false, true);
        let forwarding = build_forwarding_state(&snap);
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
        binding.interface = Arc::<str>::from("ge-0-0-1");
        let mut sessions = SessionTable::new();
        let frame = build_txn_tcp_frame_v6(src, dst, 49200, 443, TCP_ACK, TEST_LAN_MAC);
        let mut meta = txn_meta_v6(24, frame.len());
        meta.tcp_flags = TCP_ACK;

        let (batch, dbg) = txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &frame,
            meta,
            true,
        );
        assert_eq!(dbg.rx, 1);
        if expect_admit {
            assert_eq!(
                batch.screen_drops, 0,
                "screen_drops={} policy_deny={} no_route={} missing_neigh={}",
                batch.screen_drops, dbg.policy_deny, dbg.no_route, dbg.missing_neigh
            );
            assert!(binding.tx_pipeline.pending_tx_local.is_empty());
            assert!(
                sessions.len() >= 1,
                "sessions={} forwards={} policy_deny={} no_route={} missing_neigh={} local={} host_inbound_deny={}",
                sessions.len(),
                binding.scratch.scratch_forwards.len(),
                dbg.policy_deny,
                dbg.no_route,
                dbg.missing_neigh,
                dbg.local,
                dbg.host_inbound_deny
            );
            assert_eq!(binding.scratch.scratch_forwards.len(), 1);
            assert_eq!(
                binding.scratch.scratch_forwards[0]
                    .decision
                    .resolution
                    .tunnel_endpoint_id,
                1
            );
        } else {
            assert_eq!(batch.screen_drops, 1);
            assert_eq!(sessions.len(), 0);
            assert_eq!(binding.tx_pipeline.pending_tx_local.len(), 1);
            let reply = &binding.tx_pipeline.pending_tx_local[0].bytes;
            assert_ne!(
                reply[14 + 40 + 13] & TCP_RST,
                0,
                "IPv6 session-miss reply must set TCP_RST"
            );
        }
    }
}

#[test]
fn lan_to_wg_tunnel_midstream_ack_honors_no_syn_check_in_tunnel_19462() {
    for (no_syn_in_tunnel, expect_admit) in [(true, true), (false, false)] {
        let snap = lan_to_wg_snapshot(no_syn_in_tunnel, true);
        let forwarding = build_forwarding_state(&snap);
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
        binding.interface = Arc::<str>::from("ge-0-0-1");
        let mut sessions = SessionTable::new();
        let frame = build_txn_tcp_syn_frame_v4(
            Ipv4Addr::new(10, 0, 61, 102),
            Ipv4Addr::new(10, 123, 0, 20),
            49300,
            443,
            TCP_ACK,
            TEST_LAN_MAC,
        );
        let meta = txn_meta_v4(24, TCP_ACK, frame.len() as u16);

        let (batch, dbg) = txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &frame,
            meta,
            true,
        );
        assert_eq!(dbg.rx, 1);
        if expect_admit {
            assert_eq!(
                batch.screen_drops, 0,
                "screen_drops={} policy_deny={} no_route={} missing_neigh={}",
                batch.screen_drops, dbg.policy_deny, dbg.no_route, dbg.missing_neigh
            );
            assert!(binding.tx_pipeline.pending_tx_local.is_empty());
            assert!(
                sessions.len() >= 1,
                "sessions={} forwards={} policy_deny={} no_route={} missing_neigh={} local={} host_inbound_deny={}",
                sessions.len(),
                binding.scratch.scratch_forwards.len(),
                dbg.policy_deny,
                dbg.no_route,
                dbg.missing_neigh,
                dbg.local,
                dbg.host_inbound_deny
            );
            assert_eq!(binding.scratch.scratch_forwards.len(), 1);
            assert_eq!(
                binding.scratch.scratch_forwards[0]
                    .decision
                    .resolution
                    .tunnel_endpoint_id,
                1
            );
        } else {
            assert_eq!(batch.screen_drops, 1);
            assert_eq!(sessions.len(), 0);
            assert_eq!(binding.tx_pipeline.pending_tx_local.len(), 1);
        }
    }
}

#[test]
fn lan_to_ipsec_xfrmi_midstream_ack_honors_no_syn_check_in_tunnel_19462() {
    use crate::slowpath::SlowPathReinjector;

    for (no_syn_in_tunnel, expect_admit) in [(true, true), (false, false)] {
        let mut snap = nat_snapshot();
        snap.zones[0].tcp_rst = true;
        snap.default_policy = "deny".to_string();
        snap.source_nat_rules.clear();
        snap.policies = vec![PolicyRuleSnapshot {
            name: "allow-lan-to-vpn".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            action: "permit".to_string(),
            ..Default::default()
        }];
        // Real Go snapshot shape for an IPsec st0.* xfrmi: `tunnel: false`,
        // `secure_tunnel: true`, `tunnel_endpoint_id == 0`.
        snap.interfaces.push(InterfaceSnapshot {
            name: "st0.0".to_string(),
            zone: "wan".to_string(),
            egress_zone: "wan".to_string(),
            linux_name: "xfrm0".to_string(),
            ifindex: 42,
            redundancy_group: 1,
            mtu: 1400,
            tunnel: false,
            secure_tunnel: true,
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".to_string(),
                address: "10.5.5.1/30".to_string(),
                scope: 0,
                ..Default::default()
            }],
            ..Default::default()
        });
        snap.routes.push(RouteSnapshot {
            table: "inet.0".to_string(),
            family: "inet".to_string(),
            destination: "192.168.99.0/24".to_string(),
            next_hops: vec!["10.5.5.2".to_string()],
            preference: 5,
            ..Default::default()
        });
        snap.flow.tcp_no_syn_check_in_tunnel = no_syn_in_tunnel;

        let forwarding = build_forwarding_state(&snap);
        assert!(forwarding.lladdrless_egress.contains(&42));
        assert!(!forwarding.tunnel_interfaces.contains(&42));
        // Standalone HA map so MAC-less `st0.0` (`tunnel: false`, no egress row)
        // stays `MissingNeighbor` instead of demoting to `HAInactive` on rg=0,
        // proving `lladdrless_egress` works independently of `tunnel_interfaces`.
        let ha_state = BTreeMap::new();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
        binding.interface = Arc::<str>::from("ge-0-0-1");
        let mut sessions = SessionTable::new();
        let reinjector = Arc::new(SlowPathReinjector::new_without_worker(1500));
        reinjector.enable_test_packet_capture();
        let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

        let frame = build_txn_tcp_syn_frame_v4(
            Ipv4Addr::new(10, 0, 61, 102),
            Ipv4Addr::new(192, 168, 99, 10),
            49400,
            443,
            TCP_ACK,
            TEST_LAN_MAC,
        );
        let meta = txn_meta_v4(24, TCP_ACK, frame.len() as u16);
        let (batch, dbg) = txn_run_descriptor_with_reinjector_and_exceptions(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &frame,
            meta,
            &reinjector,
            &exceptions,
        );
        assert_eq!(dbg.rx, 1);
        if expect_admit {
            assert_eq!(
                batch.screen_drops, 0,
                "screen_drops={} policy_deny={} no_route={} missing_neigh={}",
                batch.screen_drops, dbg.policy_deny, dbg.no_route, dbg.missing_neigh
            );
            assert!(
                binding.tx_pipeline.pending_tx_local.is_empty(),
                "pending_tx_local={}",
                binding.tx_pipeline.pending_tx_local.len()
            );
            assert_eq!(
                batch.session_creates,
                1,
                "session_creates={} sessions={} neighbor_miss={} route_miss={} policy_deny={} no_route={} missing_neigh={} forward={} local={}",
                batch.session_creates,
                sessions.len(),
                batch.neighbor_miss_packets,
                batch.route_miss_packets,
                dbg.policy_deny,
                dbg.no_route,
                dbg.missing_neigh,
                dbg.forward,
                dbg.local
            );
            assert!(sessions.len() >= 1);
        } else {
            assert_eq!(batch.screen_drops, 1);
            assert_eq!(sessions.len(), 0);
            assert_eq!(binding.tx_pipeline.pending_tx_local.len(), 1);
        }
    }
}

#[test]
fn plain_to_plain_still_drops_and_resets_with_no_syn_check_in_tunnel_19462() {
    // Non-tunnel control: enabling `no-syn-check-in-tunnel` must NEVER weaken
    // SYN-first enforcement or zone `tcp-rst` on plain-to-plain transit traffic.
    let mut snap = nat_snapshot();
    snap.zones[0].tcp_rst = true;
    snap.flow.tcp_no_syn_check_in_tunnel = true;
    let forwarding = build_forwarding_state(&snap);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(198, 51, 100, 20),
        49500,
        443,
        TCP_ACK,
        TEST_LAN_MAC,
    );
    let meta = txn_meta_v4(24, TCP_ACK, frame.len() as u16);

    let (batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );
    assert_eq!(dbg.rx, 1);
    assert_eq!(batch.screen_drops, 1);
    assert_eq!(sessions.len(), 0);
    assert_eq!(binding.scratch.scratch_forwards.len(), 0);
    assert_eq!(
        binding.tx_pipeline.pending_tx_local.len(),
        1,
        "plain->plain mid-stream ACK must still drop and emit zone tcp-rst"
    );
    let reply = &binding.tx_pipeline.pending_tx_local[0].bytes;
    assert_ne!(reply[14 + 20 + 13] & TCP_RST, 0);
}

#[test]
fn tunnel_decapped_to_lan_still_honors_no_syn_check_in_tunnel_19462() {
    // Existing decap direction control: real outer IPv6-GRE arrival decapped by
    // `stage_native_gre_decap` (`TUNNEL_DECAP_INGRESS_FLAG`) egressing a plain
    // LAN interface (`tunnel_endpoint_id == 0`) stays admitted when enabled and
    // dropped when disabled.
    let inner_eth = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(198, 51, 100, 20),
        Ipv4Addr::new(10, 0, 61, 102),
        443,
        49600,
        TCP_ACK,
        [0u8; 6],
    );
    let inner_ip = &inner_eth[14..];
    let mut gre_payload = Vec::with_capacity(4 + inner_ip.len());
    gre_payload.extend_from_slice(&[0x00, 0x00, 0x08, 0x00]); // flagless GRE, IPv4
    gre_payload.extend_from_slice(inner_ip);

    let outer_src = "2602:ffd3:0:2::7".parse::<Ipv6Addr>().unwrap();
    let outer_dst = "2001:559:8585:80::8".parse::<Ipv6Addr>().unwrap();
    let mut outer_frame = Vec::with_capacity(18 + 40 + gre_payload.len());
    // Ethernet + 802.1Q VLAN 80 -> reth0.80 MAC 02:bf:72:00:50:08
    outer_frame.extend_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]);
    outer_frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    outer_frame.extend_from_slice(&[0x81, 0x00, 0x00, 80, 0x86, 0xdd]);
    // Outer IPv6 header (next header = GRE 47)
    let v6_payload_len = gre_payload.len() as u16;
    outer_frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    outer_frame.extend_from_slice(&v6_payload_len.to_be_bytes());
    outer_frame.push(PROTO_GRE);
    outer_frame.push(64);
    outer_frame.extend_from_slice(&outer_src.octets());
    outer_frame.extend_from_slice(&outer_dst.octets());
    outer_frame.extend_from_slice(&gre_payload);

    for (no_syn_in_tunnel, expect_admit) in [(true, true), (false, false)] {
        let snap = lan_to_gre_snapshot(no_syn_in_tunnel, false, true);
        let forwarding = build_forwarding_state(&snap);
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 6, 0);
        binding.interface = Arc::<str>::from("ge-0-0-2");
        let mut sessions = SessionTable::new();
        let meta = UserspaceDpMeta {
            magic: USERSPACE_META_MAGIC,
            version: USERSPACE_META_VERSION,
            length: std::mem::size_of::<UserspaceDpMeta>() as u16,
            ingress_ifindex: 6,
            ingress_vlan_id: 80,
            ingress_vlan_present: 1,
            l3_offset: 18,
            l4_offset: 58,
            payload_offset: 62,
            pkt_len: outer_frame.len() as u16,
            addr_family: libc::AF_INET6 as u8,
            protocol: PROTO_GRE,
            config_generation: 7,
            fib_generation: 9,
            ..UserspaceDpMeta::default()
        };

        let (batch, dbg) = txn_run_descriptor(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &outer_frame,
            meta,
        );
        assert_eq!(dbg.rx, 1);
        if expect_admit {
            assert_eq!(
                batch.screen_drops, 0,
                "screen_drops={} policy_deny={} no_route={} missing_neigh={}",
                batch.screen_drops, dbg.policy_deny, dbg.no_route, dbg.missing_neigh
            );
            assert!(binding.tx_pipeline.pending_tx_local.is_empty());
            assert!(
                sessions.len() >= 1,
                "sessions={} forwards={} policy_deny={} no_route={} missing_neigh={} local={} host_inbound_deny={}",
                sessions.len(),
                binding.scratch.scratch_forwards.len(),
                dbg.policy_deny,
                dbg.no_route,
                dbg.missing_neigh,
                dbg.local,
                dbg.host_inbound_deny
            );
            assert_eq!(binding.scratch.scratch_forwards.len(), 1);
            assert_eq!(
                binding.scratch.scratch_forwards[0]
                    .decision
                    .resolution
                    .tunnel_endpoint_id,
                0
            );
        } else {
            assert_eq!(batch.screen_drops, 1);
            assert_eq!(sessions.len(), 0);
            assert!(
                binding.tx_pipeline.pending_tx_local.is_empty(),
                "decapped arrival suppresses reflected RST at reject_reply (#12864)"
            );
        }
    }
}
