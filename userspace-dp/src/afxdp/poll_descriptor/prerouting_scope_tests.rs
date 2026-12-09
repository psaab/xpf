// ===================================================================
// #5802 — the pre-routing DNAT / static-NAT / NPTv6 scope must key on
// the LOGICAL VLAN unit that received the frame, resolved through
// `prerouting_ingress_scope` (which uses `resolve_ingress_logical_-
// ifindex`), NOT the raw physical `meta.ingress_ifindex`. The three
// scope maps (`ifindex_to_zone_id` / `ifindex_to_config_name` /
// `ifindex_to_routing_instance`) are keyed by the logical unit ifindex;
// a VLAN sub-interface's physical parent maps only to its FIRST unit.
// Scoping the pre-routing NAT on the physical parent let a packet on
// one VLAN unit match another unit's scoped NAT rule (or miss its own)
// on a trunk whose units sit in distinct zones / interfaces — a NAT
// scope-escape ahead of the correct logical zone policy.
// ===================================================================
use super::*;

#[cfg(test)]
mod prerouting_scope_tests {
    use super::*;
    use crate::test_zone_ids::{TEST_LAN_ZONE_ID, TEST_WAN_ZONE_ID};
    use std::net::{IpAddr, Ipv4Addr};
    use super::super::tests_support::*;

    /// nat_snapshot() already carries reth0.80 (logical 12, parent 11,
    /// VID 80, zone `wan`, the parent's FIRST sub-interface). Add reth0.50
    /// (logical 13, parent 11, VID 50, zone `lan`) so the physical parent
    /// 11 carries TWO VLAN units in DISTINCT zones. Add two scoped inbound
    /// destination-translation rules so both escape directions are covered:
    ///   - a port-based DNAT scoped `from zone wan` (unit-A's zone), and
    ///   - a static (1:1) DNAT scoped `from interface reth0.50` (unit-B's
    ///     OWN interface).
    fn two_vlan_scoped_nat_snapshot() -> crate::ConfigSnapshot {
        let mut snap = crate::afxdp::test_fixtures::nat_snapshot();
        snap.interfaces.push(crate::InterfaceSnapshot {
            name: "reth0.50".to_string(),
            zone: "lan".to_string(),
            linux_name: "ge-0-0-0.50".to_string(),
            ifindex: 13,
            parent_ifindex: 11,
            redundancy_group: 1,
            vlan_id: 50,
            hardware_addr: "02:bf:72:00:50:08".to_string(),
            addresses: vec![crate::InterfaceAddressSnapshot {
                family: "inet".to_string(),
                address: "172.16.50.8/24".to_string(),
                scope: 0,
            ..Default::default()
        }],
            ..Default::default()
        });
        // Port DNAT scoped to unit-A's zone (wan): 172.16.80.200:443/tcp.
        snap.destination_nat_rules
            .push(crate::DestinationNATRuleSnapshot {
                name: "dnat-from-wan".to_string(),
                from_zone: "wan".to_string(),
                destination_address: "172.16.80.200".to_string(),
                destination_port: 443,
                protocol: "tcp".to_string(),
                pool_address: "10.0.61.200".to_string(),
                pool_port: 8443,
                ..Default::default()
            });
        // Static (1:1) DNAT scoped to unit-B's OWN interface (reth0.50).
        snap.static_nat_rules.push(crate::StaticNATRuleSnapshot {
            name: "static-from-reth0-50".to_string(),
            from_interface: "reth0.50".to_string(),
            external_ip: "172.16.50.200".to_string(),
            internal_ip: "10.0.61.201".to_string(),
            ..Default::default()
        });
        snap
    }

    /// #5802 fail-on-revert (wrong-APPLY escape). A DNAT scoped `from zone
    /// wan` must translate only traffic whose LOGICAL ingress unit is in
    /// `wan`. A frame arriving on the VID-50 unit (zone `lan`) must be
    /// scoped OUT. Reverting the fix to scope on the physical parent 11 —
    /// which inherits unit-A's first-unit `wan` zone — makes the VID-50
    /// frame WRONGLY match unit-A's DNAT (NAT applied outside its
    /// configured `from zone`), so the unit-B assertion goes RED.
    #[test]
    fn prerouting_dnat_scope_uses_logical_vlan_unit_zone_5802() {
        let forwarding = build_forwarding_state(&two_vlan_scoped_nat_snapshot());

        // Fixture sanity: parent 11 / VID 80 -> logical 12 (zone wan);
        // parent 11 / VID 50 -> logical 13 (zone lan). The physical parent
        // 11 inherits ONLY unit-A's (first sub-interface) zone -> wan.
        assert_eq!(resolve_ingress_logical_ifindex(&forwarding, 11, 80), Some(12));
        assert_eq!(resolve_ingress_logical_ifindex(&forwarding, 11, 50), Some(13));
        assert_eq!(
            forwarding.ifindex_to_zone_id.get(&12).copied(),
            Some(TEST_WAN_ZONE_ID)
        );
        assert_eq!(
            forwarding.ifindex_to_zone_id.get(&13).copied(),
            Some(TEST_LAN_ZONE_ID)
        );
        // #7509 RETARGET, re-expressed and STRICTLY STRONGER. This asserted the
        // parent inherited unit-A's first-unit `wan` zone -- the arbitrary
        // walk-order pick that makes a VID-50 frame wrongly match unit-A's
        // `from zone wan` DNAT, which is the hazard this cell guards.
        //
        // A contested parent now carries no zone, so the hazard is expressed as
        // "the parent names no zone" instead of "the parent names the WRONG
        // zone". Both make a physical-keyed scope decision wrong for the VID-50
        // unit; the new form also distinguishes it from "scoped to some other
        // real zone", which the old form could not.
        //
        // The two assertions above are the control: units 12 and 13 must still
        // resolve to `wan` and `lan`, so this 0 is specific to the contested
        // parent rather than a state with no zones at all.
        assert_eq!(
            forwarding.ifindex_to_zone_id.get(&11).copied().unwrap_or(0),
            0,
            "the physical parent carries units in DIFFERENT zones (wan on \
             unit-A, lan on unit-B), so it resolves to NO zone (#7509)"
        );

        let src: IpAddr = "203.0.113.9".parse().unwrap();
        let dst: IpAddr = "172.16.80.200".parse().unwrap();

        // Unit-A frame (VID 80): scope resolves to wan -> the wan-scoped
        // DNAT MATCHES its OWN zone's traffic.
        let scope_a = prerouting_ingress_scope(&forwarding, 11, 80, None, None);
        assert_eq!(scope_a.zone_name, "wan");
        assert_eq!(scope_a.logical_ifindex, 12);
        let dnat_a = forwarding.dnat_table.lookup_with_counter_scoped(
            crate::ip_proto::PROTO_TCP,
            src,
            dst,
            51000,
            443,
            scope_a.zone_name,
            scope_a.ifname,
            scope_a.routing_instance,
            None,
        );
        assert!(
            dnat_a.is_some(),
            "unit-A (logical zone wan) must match its own wan-scoped DNAT"
        );

        // Unit-B frame (VID 50): scope resolves to lan -> the wan-scoped
        // DNAT is SCOPED OUT. Reverting to the physical parent makes this
        // resolve to wan and the DNAT WRONGLY matches -> RED (#5802).
        let scope_b = prerouting_ingress_scope(&forwarding, 11, 50, None, None);
        assert_eq!(
            scope_b.zone_name, "lan",
            "the VID-50 unit must scope on its OWN logical zone (lan), \
             not the parent's inherited wan"
        );
        assert_eq!(scope_b.logical_ifindex, 13);
        let dnat_b = forwarding.dnat_table.lookup_with_counter_scoped(
            crate::ip_proto::PROTO_TCP,
            src,
            dst,
            51000,
            443,
            scope_b.zone_name,
            scope_b.ifname,
            scope_b.routing_instance,
            None,
        );
        assert!(
            dnat_b.is_none(),
            "unit-B (logical zone lan) must NOT match unit-A's wan-scoped \
             DNAT — a cross-VLAN-unit NAT scope-escape (#5802)"
        );
    }

    /// #5802 fail-on-revert (wrong-SKIP escape). A static DNAT scoped
    /// `from interface reth0.50` must translate the VID-50 unit's OWN
    /// traffic. The fix derives the logical ifname `reth0.50`, so the
    /// rule matches. Reverting to the physical parent 11 (which has NO
    /// config-name -> ifname "") makes the interface-scoped rule WRONGLY
    /// MISS, so unit-B's own traffic skips its configured translation ->
    /// the unit-B assertion goes RED.
    #[test]
    fn prerouting_static_dnat_scope_uses_logical_vlan_unit_interface_5802() {
        let forwarding = build_forwarding_state(&two_vlan_scoped_nat_snapshot());
        let src: IpAddr = "203.0.113.9".parse().unwrap();
        let ext: IpAddr = "172.16.50.200".parse().unwrap();

        // Unit-B frame (VID 50): ifname resolves to reth0.50 -> its OWN
        // reth0.50-scoped static DNAT MATCHES.
        let scope_b = prerouting_ingress_scope(&forwarding, 11, 50, None, None);
        assert_eq!(scope_b.ifname, "reth0.50");
        let static_b = forwarding.static_nat.match_dnat_with_counter_scoped(
            ext,
            0,
            Some(src),
            scope_b.zone_name,
            scope_b.ifname,
            scope_b.routing_instance,
        );
        assert!(
            static_b.is_some(),
            "unit-B must match its OWN reth0.50-scoped static DNAT (the fix \
             derives the logical ifname); reverting to the physical parent \
             yields ifname \"\" and WRONGLY skips the translation (#5802)"
        );

        // Unit-A frame (VID 80): ifname resolves to reth0.80 -> the
        // reth0.50-scoped rule is correctly scoped OUT.
        let scope_a = prerouting_ingress_scope(&forwarding, 11, 80, None, None);
        assert_eq!(scope_a.ifname, "reth0.80");
        let static_a = forwarding.static_nat.match_dnat_with_counter_scoped(
            ext,
            0,
            Some(src),
            scope_a.zone_name,
            scope_a.ifname,
            scope_a.routing_instance,
        );
        assert!(
            static_a.is_none(),
            "unit-A must NOT match unit-B's reth0.50-scoped static DNAT"
        );
    }

    /// #5802 non-VLAN regression: an untagged port (reth1.0, ifindex 24)
    /// has no `(parent, vlan)` mapping, so `resolve_ingress_logical_-
    /// ifindex` returns None and `prerouting_ingress_scope` falls back to
    /// the physical ifindex — the scope identity is byte-identical to
    /// pre-#5802 (logical == physical).
    #[test]
    fn prerouting_scope_non_vlan_unchanged_5802() {
        let forwarding = build_forwarding_state(&two_vlan_scoped_nat_snapshot());
        assert_eq!(
            resolve_ingress_logical_ifindex(&forwarding, 24, 0),
            Some(24),
            "an untagged port resolves logical == physical"
        );
        let scope = prerouting_ingress_scope(&forwarding, 24, 0, None, None);
        assert_eq!(
            scope.logical_ifindex, 24,
            "an untagged port scopes on itself (logical == physical)"
        );
        assert_eq!(scope.zone_name, "lan");
        assert_eq!(scope.ifname, "reth1.0");
        // The derived scope equals the direct physical-keyed lookups (the
        // pre-#5802 behavior) — non-trunk ingress is unchanged.
        assert_eq!(
            forwarding
                .ifindex_to_config_name
                .get(&24)
                .map(|s| s.as_str()),
            Some(scope.ifname),
        );
        assert_eq!(
            forwarding
                .ifindex_to_zone_id
                .get(&24)
                .and_then(|id| forwarding.zone_id_to_name.get(id))
                .map(|s| s.as_str()),
            Some(scope.zone_name),
        );
    }
/// #10313 RED-on-master: an unknown tagged VID on an agreed-zone trunk must
/// not inherit the parent's sibling zone. The same physical parent identity
/// remains available for `from interface` / `from routing-instance` scope:
/// only the zone/policy identity is unzoned.
///
/// The physical parent row is absent, so master has no
/// `ifindex_to_config_name[11]` entry. The tagged unit `reth0.50` is the
/// structurally-known owner from which the fix derives the parent name.
/// VID 99 has no `(11, 99)` map entry. Before the fix,
/// `prerouting_ingress_scope` falls back to physical ifindex 11 and reads the
/// propagated `lan` zone while leaving `ifname` empty.

#[test]
fn unknown_vid_on_agreed_zone_trunk_is_unzoned_but_keeps_parent_ifname_10313() {
    let forwarding =
        build_forwarding_state(&crate::afxdp::test_fixtures::agreed_zone_trunk_snapshot_10313());

    // Known VID control: the configured unit keeps its own logical identity
    // and its `lan` zone.
    let known = prerouting_ingress_scope(&forwarding, 11, 50, None, None);
    assert_eq!(known.zone_name, "lan");
    assert_eq!(known.ifname, "reth0.50");
    assert_eq!(known.routing_instance, "tenant-b");
    let (known_from, _) =
        crate::afxdp::forwarding::zone_pair_ids_for_flow(&forwarding, known.logical_ifindex, 24);
    assert_eq!(
        known_from,
        TEST_LAN_ZONE_ID,
        "known VID traffic must remain in its configured sibling zone"
    );
    // XDP may be attached to the VLAN child itself. Its ingress ifindex is
    // already logical, so only the child's configured VID is known.
    let child_match = prerouting_ingress_scope(&forwarding, 13, 50, None, None);
    assert_eq!(child_match.logical_ifindex, 13);
    assert_eq!(child_match.zone_name, "lan");
    assert_eq!(child_match.ifname, "reth0.50");
    assert!(
        !crate::afxdp::forwarding::unknown_ingress_vlan(&forwarding, 13, 50),
        "a VLAN child must admit its configured VID"
    );
    let child_wrong_vid = prerouting_ingress_scope(&forwarding, 13, 99, None, None);
    assert_eq!(
        child_wrong_vid.zone_name, "",
        "a different VID on the child must not inherit its configured zone"
    );
    assert!(
        crate::afxdp::forwarding::unknown_ingress_vlan(&forwarding, 13, 99),
        "a VLAN child must still reject a VID other than its configured VID"
    );

    // Unknown VID regression: the scope keeps the physical parent identity
    // for interface matching, but no configured unit owns VID 99, so the
    // ingress zone must be the unzoned sentinel and the packet is rejected
    // at the common ingress boundary.
    let unknown = prerouting_ingress_scope(&forwarding, 11, 99, None, None);
    assert_eq!(
        unknown.zone_name, "",
        "unknown VID must not inherit the agreed sibling zone"
    );
    let fabric_override = prerouting_ingress_scope(
        &forwarding,
        11,
        99,
        Some(TEST_WAN_ZONE_ID),
        None,
    );
    assert_eq!(
        fabric_override.zone_name, "wan",
        "a valid fabric ingress override remains authoritative for an unknown local VID"
    );
    assert_eq!(
        unknown.ifname, "reth0",
        "unknown VID must derive the parent config identity for from-interface scope"
    );
    assert!(
        crate::afxdp::forwarding::unknown_ingress_vlan(&forwarding, 11, 99),
        "unknown VID must be recognized at the common ingress boundary"
    );
    assert!(
        !crate::afxdp::forwarding::unknown_ingress_vlan(&forwarding, 11, 50),
        "known VID must remain admitted to the normal logical-unit path"
    );
    assert!(
        crate::afxdp::forwarding::unknown_ingress_vlan(&forwarding, 11, 0),
        "VID 0 must be unknown on a tagged-only trunk, even when its sibling zone is unanimous"
    );
}

#[test]
fn vid_zero_is_unknown_on_unanimous_and_contested_tagged_trunks_11297() {
    let unanimous =
        build_forwarding_state(&crate::afxdp::test_fixtures::agreed_zone_trunk_snapshot_10313());
    assert_eq!(
        unanimous.ifindex_to_zone_id.get(&11).copied(),
        Some(TEST_LAN_ZONE_ID),
        "the unanimous unit zone must reach the parent in this regression shape"
    );
    assert!(
        crate::afxdp::forwarding::host_inbound_admits_iface(
            &unanimous,
            11,
            0,
            crate::ip_proto::PROTO_TCP,
            22,
            false,
            0,
        ),
        "the inherited unit zone would admit SSH absent the VID-0 ingress gate"
    );
    let (from_zone, to_zone) =
        crate::afxdp::forwarding::zone_pair_ids_for_flow(&unanimous, 11, 24);
    assert_eq!((from_zone, to_zone), (TEST_LAN_ZONE_ID, TEST_WAN_ZONE_ID));
    assert_eq!(
        crate::policy::evaluate_policy(
            &unanimous.policy,
            from_zone,
            to_zone,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20)),
            crate::ip_proto::PROTO_TCP,
            40_000,
            443,
        ),
        crate::policy::PolicyAction::Permit,
        "the inherited unit zone would permit transit absent the VID-0 ingress gate"
    );
    assert!(
        crate::afxdp::forwarding::unknown_ingress_vlan(&unanimous, 11, 0),
        "untagged frames must not inherit the unanimous sibling zone"
    );
    assert!(
        !crate::afxdp::forwarding::unknown_ingress_vlan(&unanimous, 13, 0),
        "#13928 (cf1ac3f9bf): VID 0 reported on the tagged VLAN child is the \
         child's configured VLAN (Linux strips the tag before generic XDP), \
         so only the bind parent is tagged-only and the child is not unknown"
    );

    let mut contested_snapshot =
        crate::afxdp::test_fixtures::agreed_zone_trunk_snapshot_10313();
    contested_snapshot.interfaces.push(crate::InterfaceSnapshot {
        name: "reth0.80".to_string(),
        zone: "wan".to_string(),
        linux_name: "ge-0-0-0.80".to_string(),
        ifindex: 14,
        parent_ifindex: 11,
        vlan_id: 80,
        is_unit: Some(true),
        ..Default::default()
    });
    let contested = build_forwarding_state(&contested_snapshot);
    assert!(
        !contested.ifindex_to_zone_id.contains_key(&11),
        "contested sibling zones must leave the parent unzoned"
    );
    assert!(
        crate::afxdp::forwarding::unknown_ingress_vlan(&contested, 11, 0),
        "VID 0 must still be rejected when siblings contest the parent zone"
    );
}

#[test]
fn explicit_untagged_unit0_keeps_vid_zero_fallback_11297() {
    let mut snapshot = crate::afxdp::test_fixtures::agreed_zone_trunk_snapshot_10313();
    snapshot.interfaces.push(crate::InterfaceSnapshot {
        name: "reth0.0".to_string(),
        zone: "lan".to_string(),
        linux_name: "ge-0-0-0".to_string(),
        ifindex: 11,
        vlan_id: 0,
        hardware_addr: "02:bf:72:00:00:08".to_string(),
        is_unit: Some(true),
        ..Default::default()
    });
    let forwarding = build_forwarding_state(&snapshot);
    assert!(
        !crate::afxdp::forwarding::unknown_ingress_vlan(&forwarding, 11, 0),
        "an explicit untagged unit 0 owns the parent's VID-0 fallback"
    );
    assert!(
        !crate::afxdp::forwarding::unknown_ingress_vlan(&forwarding, 13, 0),
        "#13928 (cf1ac3f9bf): VID 0 reported on the tagged VLAN child is the \
         child's configured VLAN (Linux strips the tag before generic XDP), \
         so only the bind parent is tagged-only and the child is not unknown"
    );
}

#[test]
fn vid_zero_host_bound_frame_cannot_use_unanimous_unit_zone_11297() {
    let forwarding =
        build_forwarding_state(&crate::afxdp::test_fixtures::agreed_zone_trunk_snapshot_10313());
    assert!(
        crate::afxdp::forwarding::host_inbound_admits_iface(
            &forwarding,
            11,
            0,
            crate::ip_proto::PROTO_TCP,
            22,
            false,
            0,
        ),
        "the inherited zone would admit host-bound SSH absent the ingress gate"
    );

    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(10, 0, 50, 1),
        40_000,
        22,
        TCP_FLAG_SYN,
        TEST_VLAN50_MAC,
    );
    let mut meta = txn_meta_v4(11, TCP_FLAG_SYN, frame.len() as u16);
    meta.ingress_vlan_id = 0;
    meta.ingress_vlan_present = 0;
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    let mut sessions = SessionTable::new();

    let (batch, dbg) = txn_run_descriptor(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
    );
    assert_eq!(batch.unknown_vlan_dropped, 1);
    assert_eq!(batch.local_delivery_packets, 0);
    assert_eq!(dbg.local, 0);
    assert_eq!(sessions.len(), 0);
}


fn broadcast_arp_reply_10313(sender_ip: Ipv4Addr, sender_mac: [u8; 6]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(42);
    frame.extend_from_slice(&[0xff; 6]);
    frame.extend_from_slice(&sender_mac);
    frame.extend_from_slice(&[0x08, 0x06]);
    // Ethernet/IPv4 ARP reply: htype, ptype, hlen, plen, opcode.
    frame.extend_from_slice(&[0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x02]);
    frame.extend_from_slice(&sender_mac);
    frame.extend_from_slice(&sender_ip.octets());
    frame.extend_from_slice(&[0x00; 6]);
    frame.extend_from_slice(&[10, 0, 0, 1]);
    frame
}

fn priority_tagged_arp_reply_11297(sender_ip: Ipv4Addr, sender_mac: [u8; 6]) -> Vec<u8> {
    let untagged = broadcast_arp_reply_10313(sender_ip, sender_mac);
    let mut tagged = Vec::with_capacity(untagged.len() + 4);
    tagged.extend_from_slice(&untagged[..12]);
    tagged.extend_from_slice(&0x8100u16.to_be_bytes());
    tagged.extend_from_slice(&0xA000u16.to_be_bytes()); // PCP 5, VID 0.
    tagged.extend_from_slice(&untagged[12..]);
    tagged
}

/// #10313 packet-path guard: the unknown tagged VID and VID-0 frames must be
/// recycled before ARP learning. The exact known VID remains admitted.
#[test]
fn unknown_vid_and_vid_zero_on_tagged_trunk_are_recycled_before_arp_learning_11297() {
    let forwarding =
        build_forwarding_state(&crate::afxdp::test_fixtures::agreed_zone_trunk_snapshot_10313());
    let ha_state = txn_ha_state();
    let mut sessions = SessionTable::new();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    let neighbors = std::sync::Arc::new(crate::afxdp::sharded_neighbor::ShardedNeighborMap::default());

    let unknown_ip = Ipv4Addr::new(192, 0, 2, 99);
    let unknown_meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 11,
        ingress_vlan_id: 99,
        ingress_vlan_present: 1,
        l3_offset: 14,
        pkt_len: 42,
        addr_family: libc::AF_INET as u8,
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    };
    txn_run_descriptor_with_neighbors(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &broadcast_arp_reply_10313(unknown_ip, [0x02, 0x99, 0, 0, 0, 1]),
        unknown_meta,
        &neighbors,
    );
    assert!(
        neighbors.get(&(11, IpAddr::V4(unknown_ip))).is_none(),
        "unknown VID must recycle before the physical-parent ARP learn"
    );
    assert!(
        neighbors.get(&(13, IpAddr::V4(unknown_ip))).is_none(),
        "unknown VID must not reach the logical-unit ARP learn either"
    );

    // #15247 (50e1a767fd): sender must be on-link on unit 13 (10.0.50.1/24) or the on-link learn gate rejects it.
    let known_ip = Ipv4Addr::new(10, 0, 50, 50);
    let known_meta = UserspaceDpMeta {
        ingress_vlan_id: 50,
        ingress_vlan_present: 1,
        ..unknown_meta
    };
    txn_run_descriptor_with_neighbors(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &broadcast_arp_reply_10313(known_ip, [0x02, 0x50, 0, 0, 0, 1]),
        known_meta,
        &neighbors,
    );
    assert!(
        neighbors.get(&(13, IpAddr::V4(known_ip))).is_some(),
        "known VID must reach ARP learning under logical ifindex 13"
    );

    let untagged_ip = Ipv4Addr::new(192, 0, 2, 1);
    let untagged_meta = UserspaceDpMeta {
        ingress_vlan_id: 0,
        ingress_vlan_present: 0,
        ..unknown_meta
    };
    let (untagged_batch, _) = txn_run_descriptor_with_neighbors(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &broadcast_arp_reply_10313(untagged_ip, [0x02, 0x01, 0, 0, 0, 1]),
        untagged_meta,
        &neighbors,
    );
    assert_eq!(untagged_batch.unknown_vlan_dropped, 1);
    assert!(
        neighbors.get(&(11, IpAddr::V4(untagged_ip))).is_none(),
        "untagged VID-0 frame on a tagged-only trunk must not inherit its unit zone or learn"
    );

    let priority_ip = Ipv4Addr::new(192, 0, 2, 5);
    let priority_frame = priority_tagged_arp_reply_11297(priority_ip, [0x02, 0x05, 0, 0, 0, 1]);
    let priority_meta = UserspaceDpMeta {
        ingress_vlan_id: 0,
        ingress_vlan_present: 1,
        l3_offset: 18,
        pkt_len: priority_frame.len() as u16,
        ..unknown_meta
    };
    let (priority_batch, _) = txn_run_descriptor_with_neighbors(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &priority_frame,
        priority_meta,
        &neighbors,
    );
    assert_eq!(priority_batch.unknown_vlan_dropped, 1);
    assert!(
        neighbors.get(&(11, IpAddr::V4(priority_ip))).is_none(),
        "priority-tagged VID-0 frame on a tagged-only trunk must also be rejected"
    );
}
/// The parent-name half of #10313 is independent of zone adjudication: when
/// only a tagged unit row survives, the fallback scope must still expose the
/// parent interface name for `from interface` matching.
#[test]
fn unknown_vid_scope_populates_parent_ifname_10313() {
    let forwarding =
        build_forwarding_state(&crate::afxdp::test_fixtures::agreed_zone_trunk_snapshot_10313());
    let scope = prerouting_ingress_scope(&forwarding, 11, 99, None, None);
    assert_eq!(
        scope.ifname, "reth0",
        "unknown VID must not leave the parent interface scope empty"
    );
}
/// #10656 (residual of #10313): an unknown tagged VID on a unit-less zoned
/// port must not inherit the port's own zone. `reth2` (31, `lan`) carries
/// no unit rows, so `(31, 99)` is an identity the snapshot does not own:
/// the scope keeps the port config name for `from interface` matching, but
/// the zone/policy identity is the unzoned sentinel. Untagged traffic on
/// the port keeps its `lan` zone via the normal physical fallback.
#[test]
fn unknown_vid_on_unitless_zoned_port_is_unzoned_but_keeps_port_ifname_10656() {
    let forwarding =
        build_forwarding_state(&crate::afxdp::test_fixtures::unitless_zoned_port_snapshot_10656());

    // Untagged control: the plain port keeps its own identity and `lan` zone.
    let untagged = prerouting_ingress_scope(&forwarding, 31, 0, None, None);
    assert_eq!(untagged.zone_name, "lan");
    assert_eq!(untagged.ifname, "reth2");
    let (untagged_from, _) = crate::afxdp::forwarding::zone_pair_ids_for_flow(
        &forwarding,
        untagged.logical_ifindex,
        24,
    );
    assert_eq!(
        untagged_from, TEST_LAN_ZONE_ID,
        "untagged port traffic must remain in its configured zone"
    );

    // Unknown VID regression: no unit owns VID 99 on this bind, so the
    // ingress zone must be the unzoned sentinel even though the port itself
    // is zoned `lan`.
    let unknown = prerouting_ingress_scope(&forwarding, 31, 99, None, None);
    assert_eq!(
        unknown.zone_name, "",
        "unknown VID must not inherit the unit-less port's own zone"
    );
    let fabric_override = prerouting_ingress_scope(
        &forwarding,
        31,
        99,
        Some(TEST_WAN_ZONE_ID),
        None,
    );
    assert_eq!(
        fabric_override.zone_name, "wan",
        "a valid fabric ingress override remains authoritative for an unknown local VID"
    );
    assert_eq!(
        unknown.ifname, "reth2",
        "unknown VID must keep the port config identity for from-interface scope"
    );
    assert!(
        crate::afxdp::forwarding::unknown_ingress_vlan(&forwarding, 31, 99),
        "unknown VID must be recognized at the common ingress boundary"
    );
    assert!(
        !crate::afxdp::forwarding::unknown_ingress_vlan(&forwarding, 31, 0),
        "untagged traffic must remain on the normal physical fallback"
    );
}

/// #10656 packet-path guard: the unknown tagged VID on a unit-less port
/// must be recycled before ARP learning, while untagged traffic on the
/// same port still learns under its physical ifindex.
#[test]
fn unknown_vid_on_unitless_port_is_recycled_before_arp_learning_10656() {
    let forwarding =
        build_forwarding_state(&crate::afxdp::test_fixtures::unitless_zoned_port_snapshot_10656());
    let ha_state = txn_ha_state();
    let mut sessions = SessionTable::new();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 31, 0);
    let neighbors =
        std::sync::Arc::new(crate::afxdp::sharded_neighbor::ShardedNeighborMap::default());

    let unknown_ip = Ipv4Addr::new(192, 0, 2, 99);
    let unknown_meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 31,
        ingress_vlan_id: 99,
        ingress_vlan_present: 1,
        l3_offset: 14,
        pkt_len: 42,
        addr_family: libc::AF_INET as u8,
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    };
    txn_run_descriptor_with_neighbors(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &broadcast_arp_reply_10313(unknown_ip, [0x02, 0x99, 0, 0, 0, 1]),
        unknown_meta,
        &neighbors,
    );
    assert!(
        neighbors.get(&(31, IpAddr::V4(unknown_ip))).is_none(),
        "unknown VID must recycle before the physical-port ARP learn"
    );

    // #15247 (50e1a767fd): on-link on ifindex 31 (10.0.60.1/24); .1 itself is the interface's own address.
    let untagged_ip = Ipv4Addr::new(10, 0, 60, 10);
    let untagged_meta = UserspaceDpMeta {
        ingress_vlan_id: 0,
        ingress_vlan_present: 0,
        ..unknown_meta
    };
    txn_run_descriptor_with_neighbors(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &broadcast_arp_reply_10313(untagged_ip, [0x02, 0x01, 0, 0, 0, 1]),
        untagged_meta,
        &neighbors,
    );
    assert!(
        neighbors.get(&(31, IpAddr::V4(untagged_ip))).is_some(),
        "untagged port traffic must retain its physical fallback"
    );
}
/// Fabric punts must preserve the peer's interface and routing-instance
/// identity, not just its zone. The local fabric link has neither NAT scope,
/// so the zone stamp alone cannot make these scoped DNAT rules match.
#[test]
fn fabric_punt_prerouting_scope_keeps_peer_nat_identity_11337() {
    let mut snapshot = crate::afxdp::test_fixtures::nat_snapshot_with_fabric();
    let wan = snapshot
        .interfaces
        .iter_mut()
        .find(|iface| iface.name == "reth0.80")
        .expect("WAN ingress fixture");
    wan.routing_instance = "tenant-a".into();
    wan.routing_domain = 100_001;
    snapshot
        .destination_nat_rules
        .push(crate::DestinationNATRuleSnapshot {
            name: "ri-scoped-dnat".into(),
            from_routing_instance: "tenant-a".into(),
            destination_address: "172.16.80.200".into(),
            destination_port: 443,
            protocol: "tcp".into(),
            pool_address: "10.0.61.200".into(),
            pool_port: 8443,
            ..Default::default()
        });
    snapshot.static_nat_rules.push(crate::StaticNATRuleSnapshot {
        name: "interface-scoped-vip".into(),
        from_interface: "reth0.80".into(),
        external_ip: "172.16.80.201".into(),
        internal_ip: "10.0.61.201".into(),
        ..Default::default()
    });
    let forwarding = build_forwarding_state(&snapshot);
    let peer_ingress_ifindex = forwarding
        .ifindex_to_config_name
        .iter()
        .find_map(|(ifindex, name)| (name == "reth0.80").then_some(*ifindex))
        .expect("WAN ingress logical interface");
    let redirect = crate::afxdp::forwarding::resolve_fabric_redirect_for_ingress_identity(
        &forwarding,
        Some(TEST_WAN_ZONE_ID),
        Some(peer_ingress_ifindex),
    )
    .expect("fabric punt with peer NAT scope");
    let mut frame = vec![0u8; 64];
    frame[..6].copy_from_slice(&forwarding.fabrics[0].local_mac);
    frame[6..12].copy_from_slice(&redirect.src_mac.expect("V2 source stamp"));
    let mut meta = UserspaceDpMeta::default();
    meta.ingress_ifindex = 101;
    let (zone_override, scope_ifindex) =
        match parse_zone_encoded_fabric_ingress_from_frame(
            &frame,
            meta,
            &forwarding,
            &std::collections::BTreeMap::new(),
            0,
        ) {
            ZoneEncodedFabricStamp::ValidScoped { zone_id, ifindex } => {
                (Some(zone_id), Some(ifindex))
            }
            stamp => panic!("expected validated V2 fabric scope, got {stamp:?}"),
        };

    let mut unknown_scope_frame = frame.clone();
    unknown_scope_frame[9..12].fill(0);
    let mut invalid_meta = UserspaceDpMeta::default();
    invalid_meta.ingress_ifindex = 101;
    assert!(
        matches!(
            parse_zone_encoded_fabric_ingress_from_frame(
                &unknown_scope_frame,
                invalid_meta,
                &forwarding,
                &std::collections::BTreeMap::new(),
                0,
            ),
            ZoneEncodedFabricStamp::Invalid
        ),
        "#11337: an unknown V2 NAT-scope identity must fail closed"
    );

    let scope =
        prerouting_ingress_scope(&forwarding, 101, 0, zone_override, scope_ifindex);
    assert_eq!(scope.zone_name, "wan");
    assert_eq!(
        scope.ifname, "reth0.80",
        "#11337: fabric arrival must recover the peer's ingress interface"
    );
    assert_eq!(
        scope.routing_instance, "tenant-a",
        "#11337: fabric arrival must recover the peer's ingress routing instance"
    );
    assert!(
        forwarding
            .dnat_table
            .lookup_with_counter_scoped(
                crate::ip_proto::PROTO_TCP,
                "203.0.113.9".parse().unwrap(),
                "172.16.80.200".parse().unwrap(),
                51000,
                443,
                scope.zone_name,
                scope.ifname,
                scope.routing_instance,
                None,
            )
            .is_some(),
        "#11337: the peer's RI-scoped DNAT must match"
    );
    assert!(
        forwarding
            .static_nat
            .match_dnat_with_counter_scoped(
                "172.16.80.201".parse().unwrap(),
                0,
                Some("203.0.113.9".parse().unwrap()),
                scope.zone_name,
                scope.ifname,
                scope.routing_instance,
            )
            .is_some(),
        "#11337: the peer's interface-scoped static VIP must match"
    );
}

/// #16045 (RN-01) decisive regression — the co-moved owner fixture.
///
/// Shape: an ambiguous fabric arrival (claimed zone `lan`, RG2, withheld
/// pending the owner-RG gate) arrives on the fabric parent (ge-0/0/0,
/// named zone `fabric`). Pre-routing NAT resolves the LOCAL fabric
/// identity (`fabric` / `ge-0/0/0`), and a `from zone fabric` DNAT —
/// plus an interface-scoped static sibling and zone-scoped NPTv6 /
/// NAT64 legs — selects a translation under that identity. The later
/// session-miss policy PROMOTES `lan` (the packet resolves via the
/// locally-active WAN RG1) and adjudicates `lan -> wan`, a zone pair
/// that never selected the translation: pre-fix the flow installed
/// with `fabric`-zone DNAT applied (zone-keyed escape). Post-fix every
/// scope-constrained pre-routing matcher fails closed under ambiguous
/// provenance, so no session installs and nothing forwards.
///
/// Controls pin the fix direction (suppress the fabric fallback
/// identity only; never grant the claimed zone early):
///  * native (non-fabric) ingress in the named `fabric` zone still
///    translates and forwards — the owner scope still works;
///  * a claimed-zone (`lan`) scoped DNAT under the same ambiguous
///    arrival still does NOT fire (withholding intact: #16045 must not
///    become a claimed-zone grant);
///  * an UNSCOPED DNAT under the ambiguous arrival still translates
///    (identity-independent), and the promoted `lan -> wan` policy
///    admits it — ambiguous arrivals are not blanket-dropped.
fn ambiguous_fabric_snapshot_16045(dnat_from_zone: &str) -> crate::ConfigSnapshot {
    let mut snap = crate::afxdp::test_fixtures::nat_snapshot_with_fabric();
    // Name the fabric parent's zone `fabric` (a real, matchable scope
    // distinct from both `lan` and `wan`).
    snap.zones.push(crate::ZoneSnapshot {
        name: "fabric".to_string(),
        id: crate::test_zone_ids::TEST_FABRIC_ZONE_ID,
        host_inbound_configured: true,
        host_inbound_system_services: vec!["any-service".to_string()],
        ..Default::default()
    });
    for iface in &mut snap.interfaces {
        if iface.ifindex == 21 {
            iface.zone = "fabric".to_string();
        }
        if iface.name == "reth0.80" {
            iface.redundancy_group = 1;
        }
    }
    // The pool target lives on the connected LAN subnet (reth1.0);
    // give it a reachable neighbor so a translated flow can resolve
    // ForwardCandidate and install (the unscoped/native controls).
    snap.neighbors.push(crate::NeighborSnapshot {
        interface: "reth1.0".to_string(),
        ifindex: 24,
        family: "inet".to_string(),
        ip: "10.0.61.200".to_string(),
        mac: "02:aa:bb:cc:dd:60".to_string(),
        state: "reachable".to_string(),
        router: false,
        link_local: false,
        ..Default::default()
    });
    snap.destination_nat_rules
        .push(crate::DestinationNATRuleSnapshot {
            name: "scoped-dnat-16045".to_string(),
            from_zone: dnat_from_zone.to_string(),
            destination_address: "8.8.8.8".to_string(),
            destination_port: 443,
            protocol: "tcp".to_string(),
            pool_address: "10.0.61.200".to_string(),
            pool_port: 8443,
            ..Default::default()
        });
    snap
}

fn ambiguous_lan_stamp_frame_16045() -> Vec<u8> {
    let mut frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_FABRIC_MAC,
    );
    let [_, _, hi, lo] = TEST_LAN_ZONE_ID.to_be_bytes();
    frame[0..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0xff, 0x00, 0x01]);
    frame[6..12].copy_from_slice(&[0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, hi, lo]);
    frame
}

fn both_rgs_active_16045() -> std::collections::BTreeMap<i32, HAGroupRuntime> {
    let now_secs = crate::afxdp::monotonic_nanos() / 1_000_000_000;
    let active = |rg: i32| {
        (
            rg,
            HAGroupRuntime {
                active: true,
                watchdog_timestamp: now_secs,
                lease: HAGroupRuntime::active_lease_until(now_secs, now_secs),
            },
        )
    };
    std::collections::BTreeMap::from([active(1), active(2)])
}

fn has_translated_session_16045(sessions: &SessionTable, target: Ipv4Addr) -> bool {
    let mut found = false;
    sessions.iter_with_origin(|_key, decision, _metadata, _origin| {
        if decision.nat.rewrite_dst == Some(std::net::IpAddr::V4(target)) {
            found = true;
        }
    });
    found
}

#[test]
fn ambiguous_fabric_scoped_dnat_cannot_fire_prematurely_16045() {
    // RED (pre-fix) / GREEN (post-fix): fabric-scoped DNAT must not
    // translate the ambiguous arrival; no session, no forward.
    let forwarding = build_forwarding_state(&ambiguous_fabric_snapshot_16045("fabric"));
    // Preconditions: stage 9 classifies Ambiguous, and the production
    // (unpromoted) scope matcher WOULD select the fabric DNAT — the
    // escape is real, not a fixture miss.
    let frame = ambiguous_lan_stamp_frame_16045();
    let meta = txn_meta_v4(21, TCP_FLAG_SYN, frame.len() as u16);
    let ha_state = both_rgs_active_16045();
    assert!(
        matches!(
            parse_zone_encoded_fabric_ingress_from_frame(&frame, meta, &forwarding, &ha_state, ha_state[&1].watchdog_timestamp),
            ZoneEncodedFabricStamp::Ambiguous { zone_id: TEST_LAN_ZONE_ID, .. }
        ),
        "fixture: the co-moved lan stamp must classify Ambiguous"
    );
    let scope = prerouting_ingress_scope(&forwarding, 21, 0, None, None);
    assert_eq!(scope.zone_name, "fabric", "fixture: local fallback identity is the fabric zone");
    assert!(
        forwarding.dnat_table.lookup_with_counter_scoped(
            crate::ip_proto::PROTO_TCP,
            "10.0.61.102".parse().unwrap(),
            "8.8.8.8".parse().unwrap(),
            12345,
            443,
            scope.zone_name,
            scope.ifname,
            scope.routing_instance,
            None,
        ).is_some(),
        "fixture: the ordinary matcher WOULD select the fabric-scoped DNAT (the RN-01 escape)"
    );

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 21, 0);
    binding.interface = std::sync::Arc::<str>::from("ge-0/0/0");
    let mut sessions = SessionTable::new();
    let (batch, dbg) = txn_run_descriptor_checked(
        &mut binding, &mut sessions, &forwarding, &ha_state, &frame, meta, true,
    );
    assert_eq!(dbg.rx, 1, "the ambiguous frame must reach the poll body");
    assert_eq!(batch.invalid_fabric_stamp_drops, 0, "ambiguous is not invalid");
    assert!(
        !has_translated_session_16045(&sessions, Ipv4Addr::new(10, 0, 61, 200)),
        "#16045: no session may carry the fabric-scoped translation"
    );
    assert_eq!(
        sessions.len(), 0,
        "#16045: a fabric-scoped DNAT selected under the withheld identity must not install a session"
    );
    assert!(
        binding.scratch.scratch_forwards.is_empty(),
        "#16045: the prematurely-translated flow must not forward"
    );
}

#[test]
fn ambiguous_claimed_zone_dnat_still_withheld_16045() {
    // Fix-direction pin: a `lan`-scoped DNAT must NOT fire for the
    // ambiguous arrival either — the claimed zone is granted only after
    // owner proof, and pre-routing NAT runs before that proof exists.
    // (This cell is green pre- and post-fix by design; it fails only if
    // a fix grants the claimed zone to the pre-routing scope.)
    let forwarding = build_forwarding_state(&ambiguous_fabric_snapshot_16045("lan"));
    let frame = ambiguous_lan_stamp_frame_16045();
    let meta = txn_meta_v4(21, TCP_FLAG_SYN, frame.len() as u16);
    let ha_state = both_rgs_active_16045();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 21, 0);
    binding.interface = std::sync::Arc::<str>::from("ge-0/0/0");
    let mut sessions = SessionTable::new();
    txn_run_descriptor_checked(&mut binding, &mut sessions, &forwarding, &ha_state, &frame, meta, true);
    // The promoted `lan -> wan` permit may still admit the UNTRANSLATED
    // flow; the withholding invariant is that no `lan`-scoped
    // translation was applied. A session whose forward key carries the
    // pool target (10.0.61.200:8443) would prove a premature grant.
    assert!(
        !has_translated_session_16045(&sessions, Ipv4Addr::new(10, 0, 61, 200)),
        "#16045: claimed-zone DNAT must stay withheld pre-promotion (translated session installed)"
    );
}

#[test]
fn ambiguous_unscoped_dnat_still_translates_16045() {
    // Control: an UNSCOPED DNAT fires under every ingress identity, so
    // ambiguous provenance must not suppress it. The destination
    // 172.16.80.200 is on the connected WAN subnet, so the translated
    // flow (dst 10.0.61.200 via the LAN gateway... see fixture routes)
    // resolves and installs under the promoted `lan -> wan` permit.
    // The decisive observable is the installed session's translated
    // destination, which only exists if the unscoped DNAT fired.
    let mut snap = ambiguous_fabric_snapshot_16045("");
    // Pool target on the connected LAN subnet so resolution succeeds.
    for rule in &mut snap.destination_nat_rules {
        rule.pool_address = "10.0.61.200".to_string();
    }
    // Policy matches the POST-translation tuple: dst 10.0.61.200 is in
    // `lan`, and the promoted from-zone is `lan` -> permit lan->lan.
    snap.policies.push(crate::PolicyRuleSnapshot {
        name: "allow-lan-lan-16045".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "lan".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        action: "permit".to_string(),
        ..Default::default()
    });
    let forwarding = build_forwarding_state(&snap);
    let frame = ambiguous_lan_stamp_frame_16045();
    let meta = txn_meta_v4(21, TCP_FLAG_SYN, frame.len() as u16);
    let ha_state = both_rgs_active_16045();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 21, 0);
    binding.interface = std::sync::Arc::<str>::from("ge-0/0/0");
    let mut sessions = SessionTable::new();
    txn_run_descriptor_checked(&mut binding, &mut sessions, &forwarding, &ha_state, &frame, meta, true);
    assert!(
        has_translated_session_16045(&sessions, Ipv4Addr::new(10, 0, 61, 200)),
        "#16045: unscoped DNAT must still translate under ambiguous provenance (no translated session; sessions={})",
        sessions.len()
    );
}

#[test]
fn native_fabric_zone_owner_scope_still_works_16045() {
    // Control ("native owner scope still works"): the SAME fabric-scoped
    // DNAT, but the frame ingresses NATIVELY on an interface whose zone
    // IS `fabric` (a directly-connected owner-scope ingress, no stamp):
    // ordinary local identity, ordinary translation. The decisive
    // observable is the installed session's translated destination.
    let mut snap = ambiguous_fabric_snapshot_16045("fabric");
    // Give the fabric parent a connected address so native ingress on
    // ifindex 21 is an ordinary local unit, and permit fabric -> wan.
    snap.policies.push(crate::PolicyRuleSnapshot {
        name: "allow-fabric-lan".to_string(),
        from_zone: "fabric".to_string(),
        to_zone: "lan".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        action: "permit".to_string(),
        ..Default::default()
    });
    let forwarding = build_forwarding_state(&snap);
    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        TCP_FLAG_SYN,
        [0x02, 0xbf, 0x72, 0xff, 0x00, 0x01],
    );
    let meta = txn_meta_v4(21, TCP_FLAG_SYN, frame.len() as u16);
    let ha_state = both_rgs_active_16045();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 21, 0);
    binding.interface = std::sync::Arc::<str>::from("ge-0/0/0");
    let mut sessions = SessionTable::new();
    txn_run_descriptor_checked(&mut binding, &mut sessions, &forwarding, &ha_state, &frame, meta, true);
    assert!(
        has_translated_session_16045(&sessions, Ipv4Addr::new(10, 0, 61, 200)),
        "#16045 control: native fabric-zone ingress must still match its scoped DNAT (no translated session; sessions={})",
        sessions.len()
    );
}

/// #16045 interface-scoped static sibling: the withheld identity is
/// the fabric parent's config name (`ge-0/0/0`); a static DNAT scoped
/// `from interface ge-0/0/0` must not fire for the ambiguous arrival.
#[test]
fn ambiguous_interface_scoped_static_dnat_cannot_fire_16045() {
    let mut snap = ambiguous_fabric_snapshot_16045("fabric");
    // Remove the pool DNAT so only the static rule can translate.
    snap.destination_nat_rules.clear();
    snap.static_nat_rules.push(crate::StaticNATRuleSnapshot {
        name: "iface-static-16045".to_string(),
        from_interface: "ge-0/0/0".to_string(),
        external_ip: "8.8.8.8".to_string(),
        internal_ip: "10.0.61.200".to_string(),
        ..Default::default()
    });
    let forwarding = build_forwarding_state(&snap);
    let frame = ambiguous_lan_stamp_frame_16045();
    let meta = txn_meta_v4(21, TCP_FLAG_SYN, frame.len() as u16);
    let ha_state = both_rgs_active_16045();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 21, 0);
    binding.interface = std::sync::Arc::<str>::from("ge-0/0/0");
    let mut sessions = SessionTable::new();
    txn_run_descriptor_checked(&mut binding, &mut sessions, &forwarding, &ha_state, &frame, meta, true);
    assert!(
        !has_translated_session_16045(&sessions, Ipv4Addr::new(10, 0, 61, 200)),
        "#16045: interface-scoped static DNAT must not fire under ambiguous provenance (translated session installed)"
    );
}

/// #16045 NAT64 leg: a Pref64 rule scoped `from zone fabric` must not
/// translate the ambiguous arrival; the drop is the existing
/// MatchUnavailable fail-closed counter, no session.
#[test]
fn ambiguous_nat64_scoped_match_fails_closed_16045() {
    let mut snap = ambiguous_fabric_snapshot_16045("fabric");
    snap.destination_nat_rules.clear();
    snap.nat64_rules = vec![crate::protocol::NAT64RuleSnapshot {
        name: "nat64-16045".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        from_zone: "fabric".to_string(),
        pool_addresses: vec!["172.16.80.50".to_string()],
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snap);
    let src6: std::net::Ipv6Addr = "2001:559:8585:ef00::102".parse().unwrap();
    let dst6: std::net::Ipv6Addr = "64:ff9b::808:808".parse().unwrap(); // embeds 8.8.8.8
    let mut frame = build_txn_tcp_syn_frame_v6(
        src6,
        dst6,
        12345,
        443,
        crate::afxdp::tests_support::TEST_FABRIC_MAC,
    );
    let [_, _, hi, lo] = TEST_LAN_ZONE_ID.to_be_bytes();
    frame[0..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0xff, 0x00, 0x01]);
    frame[6..12].copy_from_slice(&[0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, hi, lo]);
    let meta = txn_meta_v6(21, frame.len());
    let ha_state = both_rgs_active_16045();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 21, 0);
    binding.interface = std::sync::Arc::<str>::from("ge-0/0/0");
    let mut sessions = SessionTable::new();
    let (batch, _dbg) = txn_run_descriptor_checked(
        &mut binding, &mut sessions, &forwarding, &ha_state, &frame, meta, true,
    );
    assert_eq!(sessions.len(), 0, "#16045: NAT64 scoped to the fabric fallback zone must not translate the ambiguous arrival");
    assert!(binding.scratch.scratch_forwards.is_empty());
    assert!(
        batch.nat64_no_source_pool >= 1,
        "#16045: the suppressed NAT64 match must surface as the fail-closed MatchUnavailable drop (nat64_no_source_pool={})",
        batch.nat64_no_source_pool
    );
}

/// #16045 NPTv6 leg: an inbound rule scoped `from zone fabric` must not
/// translate the ambiguous arrival (Untranslatable fail-closed drop).
#[test]
fn ambiguous_nptv6_scoped_match_fails_closed_16045() {
    let mut snap = ambiguous_fabric_snapshot_16045("fabric");
    snap.destination_nat_rules.clear();
    snap.nptv6_rules = vec![crate::Nptv6RuleSnapshot {
        name: "nptv6-16045".to_string(),
        from_zone: "fabric".to_string(),
        internal_prefix: "fd35:1940:0027::/48".to_string(),
        external_prefix: "2602:fd41:0070::/48".to_string(),
    }];
    let forwarding = build_forwarding_state(&snap);
    let src6: std::net::Ipv6Addr = "2001:559:8585:ef00::102".parse().unwrap();
    let dst6: std::net::Ipv6Addr = "2602:fd41:0070::8".parse().unwrap();
    let mut frame = build_txn_tcp_syn_frame_v6(
        src6,
        dst6,
        12345,
        443,
        crate::afxdp::tests_support::TEST_FABRIC_MAC,
    );
    let [_, _, hi, lo] = TEST_LAN_ZONE_ID.to_be_bytes();
    frame[0..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0xff, 0x00, 0x01]);
    frame[6..12].copy_from_slice(&[0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, hi, lo]);
    let meta = txn_meta_v6(21, frame.len());
    let ha_state = both_rgs_active_16045();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 21, 0);
    binding.interface = std::sync::Arc::<str>::from("ge-0/0/0");
    let mut sessions = SessionTable::new();
    txn_run_descriptor_checked(&mut binding, &mut sessions, &forwarding, &ha_state, &frame, meta, true);
    assert_eq!(sessions.len(), 0, "#16045: NPTv6 scoped to the fabric fallback zone must not translate the ambiguous arrival");
    assert!(binding.scratch.scratch_forwards.is_empty());
}

/// #19306 end-to-end poll path: a TCP SYN arriving on a disabled tagged unit
/// (`reth0.50`, VID 50) must be dropped at the poll head (`unknown_vlan_dropped == 1`,
/// zero sessions, zero forwards) even though `lan -> wan` is permitted, while an
/// enabled sibling tagged unit (`reth0.60`, VID 60) on the same trunk forwards.
#[test]
fn disabled_tagged_unit_drops_poll_transit_while_sibling_forwards_19306() {
    let mut snap = crate::afxdp::test_fixtures::agreed_zone_trunk_snapshot_10313();
    // Clear routing_instance/routing_domain so default inet.0 routes serve both units.
    snap.interfaces[0].routing_instance.clear();
    snap.interfaces[0].routing_domain = 0;
    snap.interfaces[0].redundancy_group = 1;
    snap.interfaces[0].admin_disabled = true;
    snap.interfaces[0].is_unit = Some(true);
    snap.interfaces.push(crate::InterfaceSnapshot {
        name: "reth0.60".to_string(),
        zone: "lan".to_string(),
        egress_zone: "lan".to_string(),
        linux_name: "ge-0-0-0.60".to_string(),
        parent_linux_name: "ge-0-0-0".to_string(),
        ifindex: 14,
        parent_ifindex: 11,
        redundancy_group: 1,
        vlan_id: 60,
        hardware_addr: "02:bf:72:00:50:08".to_string(),
        is_unit: Some(true),
        addresses: vec![crate::InterfaceAddressSnapshot {
            family: "inet".to_string(),
            address: "10.0.60.1/24".to_string(),
            scope: 0,
            ..Default::default()
        }],
        ..Default::default()
    });
    // Egress WAN unit on the same bound parent ifindex 11 and active RG 1
    // (mirroring `nat_snapshot`'s `reth0.80` + `txn_ha_state()`), so
    // `txn_run_descriptor` resolves the active RG + egress TX binding and
    // forwards the permitted sibling flow.
    snap.interfaces[1] = crate::InterfaceSnapshot {
        name: "reth0.80".to_string(),
        zone: "wan".to_string(),
        egress_zone: "wan".to_string(),
        linux_name: "ge-0-0-0.80".to_string(),
        parent_linux_name: "ge-0-0-0".to_string(),
        ifindex: 24,
        parent_ifindex: 11,
        redundancy_group: 1,
        vlan_id: 80,
        hardware_addr: "02:bf:72:01:00:01".to_string(),
        is_unit: Some(true),
        addresses: vec![crate::InterfaceAddressSnapshot {
            family: "inet".to_string(),
            address: "172.16.80.8/24".to_string(),
            scope: 0,
            ..Default::default()
        }],
        ..Default::default()
    };
    snap.routes.push(crate::RouteSnapshot {
        table: "inet.0".to_string(),
        family: "inet".to_string(),
        destination: "0.0.0.0/0".to_string(),
        next_hops: vec!["172.16.80.1@reth0.80".to_string()],
        ..Default::default()
    });
    snap.neighbors.push(crate::NeighborSnapshot {
        interface: "ge-0-0-0.80".to_string(),
        ifindex: 24,
        family: "inet".to_string(),
        ip: "172.16.80.1".to_string(),
        mac: "02:aa:bb:cc:dd:ee".to_string(),
        state: "reachable".to_string(),
        ..Default::default()
    });

    let forwarding = build_forwarding_state(&snap);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    binding.interface = std::sync::Arc::<str>::from("ge-0-0-0");
    let mut sessions = SessionTable::new();

    // Disabled VLAN 50: dropped at poll head, no session, no TX forward.
    // Shim strips the 802.1Q tag and passes the VID out of band in
    // `meta.ingress_vlan_id` (same shape as `tests_session_ingress_identity.rs`).
    let disabled_pkt = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 50, 10),
        Ipv4Addr::new(203, 0, 113, 20),
        40_000,
        443,
        TCP_FLAG_SYN,
        TEST_VLAN50_MAC,
    );
    let mut disabled_meta = txn_meta_v4(11, TCP_FLAG_SYN, disabled_pkt.len() as u16);
    disabled_meta.ingress_vlan_id = 50;

    let (disabled_batch, _) = txn_run_descriptor(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &disabled_pkt,
        disabled_meta,
    );
    assert_eq!(
        disabled_batch.unknown_vlan_dropped, 1,
        "#19306: traffic on disabled tagged unit VID 50 must drop as unknown VLAN"
    );
    assert_eq!(
        sessions.len(),
        0,
        "#19306: disabled tagged unit must not install a transit session"
    );
    assert!(
        binding.scratch.scratch_forwards.is_empty(),
        "#19306: disabled tagged unit must not forward transit packets"
    );

    // Enabled sibling VLAN 60 on the same trunk parent: forwards and installs
    // both forward + reverse session entries.
    let enabled_pkt = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 60, 10),
        Ipv4Addr::new(203, 0, 113, 20),
        40_001,
        443,
        TCP_FLAG_SYN,
        TEST_VLAN50_MAC,
    );
    let mut enabled_meta = txn_meta_v4(11, TCP_FLAG_SYN, enabled_pkt.len() as u16);
    enabled_meta.ingress_vlan_id = 60;

    let (enabled_batch, _) = txn_run_descriptor(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &enabled_pkt,
        enabled_meta,
    );
    assert_eq!(
        enabled_batch.unknown_vlan_dropped, 0,
        "enabled sibling VID 60 must not be dropped"
    );
    assert_eq!(
        sessions.len(),
        2,
        "enabled sibling VID 60 must admit and create forward+reverse session entries normally"
    );
    assert_eq!(
        binding.scratch.scratch_forwards.len(),
        1,
        "enabled sibling VID 60 must forward normally"
    );
}
}
