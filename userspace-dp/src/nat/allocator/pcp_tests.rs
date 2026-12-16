use super::*;
use crate::nat::allocator::{NatHolder, PersistentInbound, PoolAddressFamily};
use crate::nat::source::{PersistentNatPermit, SourceNatFlowKey};
use rustc_hash::FxHashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn v6(s: &str) -> IpAddr {
    IpAddr::V6(s.parse::<Ipv6Addr>().unwrap())
}

#[test]
fn pcp_pin_prefer_failure_atomic_quarantine_and_unpin() {
    let alloc = PortAllocator::new(1, 40000, 40010);
    let pool_ips = vec![v4(203, 0, 113, 1)];
    let nonce1 = [1u8; 12];
    let nonce2 = [2u8; 12];
    let t0 = 1_000_000_000u64;

    let grant = alloc
        .pin_pcp_mapping(
            &pool_ips,
            &PcpPinRequest {
                protocol: 17,
                internal_ip: v4(100, 64, 0, 10),
                internal_port: 5060,
                routing_scope: 0,
                remote: None,
                suggested_ip: Some(v4(203, 0, 113, 1)),
                suggested_port: 40005,
                prefer_failure: true,
                lifetime_ns: 300 * 1_000_000_000,
                nonce: nonce1,
                opcode: 1,
                filters: vec![],
            },
            t0,
        )
        .expect("pin should succeed");
    assert_eq!(grant.translated_port, 40005);
    assert!(grant.created);
    assert!(alloc.has_pcp_pins());
    assert_eq!(alloc.pcp_pinned_count(), 1);

    // Cross-AF suggestion must fail closed.
    let cross_af = alloc
        .pin_pcp_mapping(
            &pool_ips,
            &PcpPinRequest {
                protocol: 17,
                internal_ip: v6("2001:db8::1"),
                internal_port: 5060,
                routing_scope: 0,
                remote: None,
                suggested_ip: Some(v4(203, 0, 113, 1)),
                suggested_port: 40006,
                prefer_failure: true,
                lifetime_ns: 300 * 1_000_000_000,
                nonce: nonce2,
                opcode: 1,
                filters: vec![],
            },
            t0,
        )
        .unwrap_err();
    assert_eq!(cross_af, PcpPinError::CannotProvideExternal);

    // Second subscriber requesting the same port with PREFER_FAILURE fails
    // atomically without occupying any port or adding any lease.
    let err = alloc
        .pin_pcp_mapping(
            &pool_ips,
            &PcpPinRequest {
                protocol: 17,
                internal_ip: v4(100, 64, 0, 11),
                internal_port: 5060,
                routing_scope: 0,
                remote: None,
                suggested_ip: Some(v4(203, 0, 113, 1)),
                suggested_port: 40005,
                prefer_failure: true,
                lifetime_ns: 300 * 1_000_000_000,
                nonce: nonce2,
                opcode: 1,
                filters: vec![],
            },
            t0,
        )
        .unwrap_err();
    assert_eq!(err, PcpPinError::CannotProvideExternal);
    assert_eq!(alloc.pcp_pinned_count(), 1);
    assert_eq!(alloc.debug_occupied_count(), 1);

    // Unpin frees port and stamps small-pool UDP quarantine (#18713).
    let key = PersistentSourceKey {
        protocol: 17,
        src_ip: v4(100, 64, 0, 10),
        src_port: 5060,
        routing_scope: 0,
        remote: None,
    };
    assert!(!alloc.unpin_pcp_mapping(key, Some(nonce2), None, t0 + 1));
    assert!(alloc.unpin_pcp_mapping(key, Some(nonce1), None, t0 + 1));
    assert!(!alloc.has_pcp_pins());
    assert_eq!(alloc.debug_occupied_count(), 0);

    // Immediate PREFER_FAILURE reuse of the just-freed small-pool UDP port
    // is rejected while quarantined, and succeeds once quarantine expires.
    let quarantined = alloc
        .pin_pcp_mapping(
            &pool_ips,
            &PcpPinRequest {
                protocol: 17,
                internal_ip: v4(100, 64, 0, 12),
                internal_port: 5061,
                routing_scope: 0,
                remote: None,
                suggested_ip: Some(v4(203, 0, 113, 1)),
                suggested_port: 40005,
                prefer_failure: true,
                lifetime_ns: 300 * 1_000_000_000,
                nonce: nonce2,
                opcode: 1,
                filters: vec![],
            },
            t0 + 2,
        )
        .unwrap_err();
    assert_eq!(quarantined, PcpPinError::CannotProvideExternal);

    let after_hold = alloc
        .pin_pcp_mapping(
            &pool_ips,
            &PcpPinRequest {
                protocol: 17,
                internal_ip: v4(100, 64, 0, 12),
                internal_port: 5061,
                routing_scope: 0,
                remote: None,
                suggested_ip: Some(v4(203, 0, 113, 1)),
                suggested_port: 40005,
                prefer_failure: true,
                lifetime_ns: 300 * 1_000_000_000,
                nonce: nonce2,
                opcode: 1,
                filters: vec![],
            },
            t0 + 61 * 1_000_000_000,
        )
        .expect("pin after quarantine window");
    assert_eq!(after_hold.translated_port, 40005);
}

#[test]
fn pcp_outbound_reuse_on_dynamic_pool_and_expiry_blocks_new_inbound() {
    let alloc = PortAllocator::new(1, 40000, 40010);
    let pool_v4 = [Ipv4Addr::new(203, 0, 113, 7)];
    let pool_ips = vec![IpAddr::V4(pool_v4[0])];
    let nonce = [0x55; 12];
    let t0 = 5_000_000_000u64;
    let lt_ns = 120 * 1_000_000_000u64;

    let grant = alloc
        .pin_pcp_mapping(
            &pool_ips,
            &PcpPinRequest {
                protocol: 17,
                internal_ip: v4(100, 64, 0, 50),
                internal_port: 5000,
                routing_scope: 0,
                remote: None,
                suggested_ip: Some(v4(203, 0, 113, 7)),
                suggested_port: 40009,
                prefer_failure: true,
                lifetime_ns: lt_ns,
                nonce,
                opcode: 1,
                filters: vec![],
            },
            t0,
        )
        .expect("pin");
    assert_eq!(grant.translated_port, 40009);

    // Outbound SNAT on a NON-persistent-nat pool (`persistent_nat = false`)
    // MUST reuse the PCP-pinned external IP:port!
    let flow = SourceNatFlowKey {
        protocol: 17,
        src_ip: v4(100, 64, 0, 50),
        src_port: 5000,
        dst_ip: v4(198, 51, 100, 9),
        dst_port: 53,
        routing_scope: 0,
    };
    let out = alloc
        .allocate_translation(
            flow,
            PoolAddressFamily::V4(&pool_v4),
            0,
            false,
            false, // NOT persistent_nat!
            PersistentNatPermit::AnyRemoteHost,
            0,
            0,
            t0 + 1_000,
            NatHolder::Worker(0),
            0,
        )
        .expect("outbound dynamic SNAT should reuse PCP pin");
    assert_eq!(out.ip, v4(203, 0, 113, 7));
    assert_eq!(out.port, 40009);

    // Even while that outbound flow is still live (`active_flows == 1`),
    // NEW inbound admissions MUST be rejected once `meta.expires_at_ns <= now_ns`!
    assert_eq!(
        alloc.persistent_inbound_lookup(
            17,
            v4(203, 0, 113, 7),
            40009,
            v4(198, 51, 100, 88),
            4444,
            t0 + lt_ns + 1,
            "trust",
            "untrust",
        ),
        PersistentInbound::Miss
    );
}

#[test]
fn pcp_filter_ha_no_echo_8121_isolation_and_reseed_carry() {
    let active = PortAllocator::new(1, 40000, 40010);
    let standby = PortAllocator::new(1, 40000, 40010);
    let pool_ips = vec![v4(203, 0, 113, 5)];
    let nonce = [0xab; 12];
    let t0 = 10_000_000_000u64;

    let filter = PcpFilter {
        remote_ip: v4(198, 51, 100, 0),
        prefix_len: 24,
        remote_port: 443,
    };

    let grant = active
        .pin_pcp_mapping_scoped(
            &pool_ips,
            &PcpPinRequest {
                protocol: 6,
                internal_ip: v4(100, 64, 1, 20),
                internal_port: 8443,
                routing_scope: 0,
                remote: None,
                suggested_ip: Some(v4(203, 0, 113, 5)),
                suggested_port: 40008,
                prefer_failure: true,
                lifetime_ns: 600 * 1_000_000_000,
                nonce,
                opcode: 1,
                filters: vec![filter],
            },
            t0,
            None,
            Some("untrust".to_string()),
            None,
            None,
        )
        .expect("pin with filter");
    assert_eq!(grant.translated_port, 40008);

    // #8121 idle-lease export MUST exclude PCP-pinned leases.
    assert!(active.export_idle_leases(t0 + 1_000).is_empty());

    // Matching zone & filter -> Permitted; wrong external zone -> Miss.
    assert!(matches!(
        active.persistent_inbound_lookup(
            6,
            v4(203, 0, 113, 5),
            40008,
            v4(198, 51, 100, 42),
            443,
            t0 + 1_000,
            "trust",
            "untrust",
        ),
        PersistentInbound::Permitted {
            internal_ip,
            internal_port: 8443,
            ..
        } if internal_ip == v4(100, 64, 1, 20)
    ));
    assert_eq!(
        active.persistent_inbound_lookup(
            6,
            v4(203, 0, 113, 5),
            40008,
            v4(198, 51, 100, 42),
            443,
            t0 + 1_000,
            "trust",
            "dmz",
        ),
        PersistentInbound::Miss
    );

    // HA export -> standby import marks imported=true (#10789-F4 no-echo!).
    let exported = active.export_pcp_leases(t0 + 10_000_000_000);
    assert_eq!(exported.len(), 1);
    let standby_t = 999_000_000_000u64;
    standby
        .import_pcp_lease(&pool_ips, &exported[0], standby_t)
        .expect("standby import");
    // Standby MUST NOT echo imported PCP lease back until promoted!
    assert!(standby.export_pcp_leases(standby_t + 1_000).is_empty());
    standby.promote_imported_persistent_leases();
    assert_eq!(standby.export_pcp_leases(standby_t + 1_000).len(), 1);

    // Pool reload (`reseed_retained_from`) carries idle PCP pins & FILTERs!
    let next_gen = PortAllocator::new(1, 40000, 40020);
    let mut index_map = FxHashMap::default();
    index_map.insert(0usize, 0usize);
    let outcome = next_gen.reseed_retained_from(&active, &index_map, t0 + 2_000);
    assert_eq!(outcome.dropped_persistent_on_retained, 0);
    assert!(next_gen.has_pcp_pins());
    assert_eq!(next_gen.pcp_pinned_count(), 1);
    assert!(matches!(
        next_gen.persistent_inbound_lookup(
            6,
            v4(203, 0, 113, 5),
            40008,
            v4(198, 51, 100, 55),
            443,
            t0 + 3_000,
            "trust",
            "untrust",
        ),
        PersistentInbound::Permitted {
            internal_port: 8443,
            ..
        }
    ));
    assert_eq!(
        next_gen.persistent_inbound_lookup(
            6,
            v4(203, 0, 113, 5),
            40008,
            v4(198, 51, 101, 55),
            443,
            t0 + 3_000,
            "trust",
            "untrust",
        ),
        PersistentInbound::Denied
    );
}

#[test]
fn pcp_first_flow_rollback_preserves_pin_and_clear_syncs_count() {
    let alloc = PortAllocator::new(1, 40000, 40020);
    let pool_ips = [v4(203, 0, 113, 9)];
    let pool_v4 = [Ipv4Addr::new(203, 0, 113, 9)];
    let t0 = 1_000_000_000u64;

    let grant = alloc
        .pin_pcp_mapping(
            &pool_ips,
            &PcpPinRequest {
                protocol: 17,
                internal_ip: v4(100, 64, 0, 77),
                internal_port: 6000,
                routing_scope: 0,
                remote: None,
                suggested_ip: Some(v4(203, 0, 113, 9)),
                suggested_port: 40011,
                prefer_failure: true,
                lifetime_ns: 120 * 1_000_000_000u64,
                nonce: [0x5a; 12],
                opcode: 1,
                filters: Vec::new(),
            },
            t0,
        )
        .expect("pin should succeed");
    assert_eq!(grant.translated_port, 40011);
    assert_eq!(alloc.pcp_pinned_count(), 1);

    // First outbound flow joins the PCP pin without ever completing,
    // then rolls back via release_flow. The PCP pin MUST remain alive!
    let flow = SourceNatFlowKey {
        protocol: 17,
        src_ip: v4(100, 64, 0, 77),
        src_port: 6000,
        dst_ip: v4(198, 51, 100, 1),
        dst_port: 53,
        routing_scope: 0,
    };
    let out = alloc
        .allocate_translation(
            flow,
            PoolAddressFamily::V4(&pool_v4),
            0,
            false,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            0,
            t0 + 1_000,
            NatHolder::Worker(0),
            0,
        )
        .expect("outbound reuse of PCP pin");
    assert_eq!(out.port, 40011);
    assert!(alloc.release_flow(flow, out, t0 + 2_000, NatHolder::Worker(0)));

    // Pin must survive first-flow rollback and remain inbound-reachable.
    assert!(alloc.has_pcp_pins());
    assert_eq!(alloc.pcp_pinned_count(), 1);
    assert!(matches!(
        alloc.persistent_inbound_lookup(
            17,
            v4(203, 0, 113, 9),
            40011,
            v4(198, 51, 100, 2),
            12345,
            t0 + 3_000,
            "trust",
            "untrust",
        ),
        PersistentInbound::Permitted {
            internal_port: 6000,
            ..
        }
    ));

    // Explicit pool clear must drop the pin and sync pcp_pinned_count to 0.
    assert_eq!(alloc.clear_persistent_leases(t0 + 4_000), 1);
    assert!(!alloc.has_pcp_pins());
    assert_eq!(alloc.pcp_pinned_count(), 0);
}

#[test]
fn pcp_peer_distinct_remotes_and_map_coexist_with_independent_lifecycle_19733() {
    let alloc = PortAllocator::new(1, 40000, 40020);
    let pool_v4 = [Ipv4Addr::new(203, 0, 113, 10)];
    let pool_ips = vec![IpAddr::V4(pool_v4[0])];
    let sub_ip = v4(100, 64, 2, 10);
    let remote1 = (v4(198, 51, 100, 11), 443);
    let remote2 = (v4(198, 51, 100, 22), 8443);
    let nonce1 = [0x11; 12];
    let nonce2 = [0x22; 12];
    let nonce_map = [0x33; 12];
    let t0 = 10_000_000_000u64;

    let g1 = alloc
        .pin_pcp_mapping(
            &pool_ips,
            &PcpPinRequest {
                protocol: 17,
                internal_ip: sub_ip,
                internal_port: 5060,
                routing_scope: 0,
                remote: Some(remote1),
                suggested_ip: None,
                suggested_port: 0,
                prefer_failure: false,
                lifetime_ns: 300 * 1_000_000_000,
                nonce: nonce1,
                opcode: 2,
                filters: vec![PcpFilter {
                    remote_ip: remote1.0,
                    prefix_len: 32,
                    remote_port: remote1.1,
                }],
            },
            t0,
        )
        .expect("first PEER pin");

    // Second PEER from the SAME internal socket to a DIFFERENT remote with a
    // DIFFERENT nonce MUST succeed and get an independent external port (#19733).
    let g2 = alloc
        .pin_pcp_mapping(
            &pool_ips,
            &PcpPinRequest {
                protocol: 17,
                internal_ip: sub_ip,
                internal_port: 5060,
                routing_scope: 0,
                remote: Some(remote2),
                suggested_ip: None,
                suggested_port: 0,
                prefer_failure: false,
                lifetime_ns: 300 * 1_000_000_000,
                nonce: nonce2,
                opcode: 2,
                filters: vec![PcpFilter {
                    remote_ip: remote2.0,
                    prefix_len: 32,
                    remote_port: remote2.1,
                }],
            },
            t0 + 1,
        )
        .expect("second PEER pin to distinct remote must succeed");
    assert_ne!(g1.translated_port, g2.translated_port);

    // A MAP pin on the same internal socket also coexists independently.
    let g_map = alloc
        .pin_pcp_mapping(
            &pool_ips,
            &PcpPinRequest {
                protocol: 17,
                internal_ip: sub_ip,
                internal_port: 5060,
                routing_scope: 0,
                remote: None,
                suggested_ip: None,
                suggested_port: 0,
                prefer_failure: false,
                lifetime_ns: 300 * 1_000_000_000,
                nonce: nonce_map,
                opcode: 1,
                filters: vec![],
            },
            t0 + 2,
        )
        .expect("MAP pin must coexist with PEER pins");
    assert_ne!(g_map.translated_port, g1.translated_port);
    assert_ne!(g_map.translated_port, g2.translated_port);
    assert_eq!(alloc.pcp_pinned_count(), 3);

    // Same-remote renewal is idempotent; wrong nonce for same remote fails AlreadyPinned.
    let g1_renew = alloc
        .pin_pcp_mapping(
            &pool_ips,
            &PcpPinRequest {
                protocol: 17,
                internal_ip: sub_ip,
                internal_port: 5060,
                routing_scope: 0,
                remote: Some(remote1),
                suggested_ip: Some(g1.translated_ip),
                suggested_port: g1.translated_port,
                prefer_failure: true,
                lifetime_ns: 600 * 1_000_000_000,
                nonce: nonce1,
                opcode: 2,
                filters: vec![PcpFilter {
                    remote_ip: remote1.0,
                    prefix_len: 32,
                    remote_port: remote1.1,
                }],
            },
            t0 + 3,
        )
        .expect("same-remote renewal");
    assert!(!g1_renew.created);
    assert_eq!(g1_renew.translated_port, g1.translated_port);

    let wrong_nonce = alloc
        .pin_pcp_mapping(
            &pool_ips,
            &PcpPinRequest {
                protocol: 17,
                internal_ip: sub_ip,
                internal_port: 5060,
                routing_scope: 0,
                remote: Some(remote1),
                suggested_ip: None,
                suggested_port: 0,
                prefer_failure: false,
                lifetime_ns: 300 * 1_000_000_000,
                nonce: nonce2,
                opcode: 2,
                filters: vec![],
            },
            t0 + 4,
        )
        .unwrap_err();
    assert_eq!(wrong_nonce, PcpPinError::AlreadyPinned);

    // Outbound reuse picks exact PEER grant for remote1/remote2 and MAP for remote3.
    let out1 = alloc
        .allocate_translation(
            SourceNatFlowKey {
                protocol: 17,
                src_ip: sub_ip,
                src_port: 5060,
                dst_ip: remote1.0,
                dst_port: remote1.1,
                routing_scope: 0,
            },
            PoolAddressFamily::V4(&pool_v4),
            0,
            false,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            0,
            t0 + 5,
            NatHolder::Worker(0),
            0,
        )
        .expect("outbound to remote1");
    assert_eq!(out1.port, g1.translated_port);

    let out2 = alloc
        .allocate_translation(
            SourceNatFlowKey {
                protocol: 17,
                src_ip: sub_ip,
                src_port: 5060,
                dst_ip: remote2.0,
                dst_port: remote2.1,
                routing_scope: 0,
            },
            PoolAddressFamily::V4(&pool_v4),
            0,
            false,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            0,
            t0 + 6,
            NatHolder::Worker(0),
            0,
        )
        .expect("outbound to remote2");
    assert_eq!(out2.port, g2.translated_port);

    let out_other = alloc
        .allocate_translation(
            SourceNatFlowKey {
                protocol: 17,
                src_ip: sub_ip,
                src_port: 5060,
                dst_ip: v4(198, 51, 100, 99),
                dst_port: 9999,
                routing_scope: 0,
            },
            PoolAddressFamily::V4(&pool_v4),
            0,
            false,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            0,
            t0 + 7,
            NatHolder::Worker(0),
            0,
        )
        .expect("outbound to other remote uses MAP");
    assert_eq!(out_other.port, g_map.translated_port);

    // Inbound lookup admits each peer on its own external port and denies cross-remote.
    assert!(matches!(
        alloc.persistent_inbound_lookup(
            17,
            g1.translated_ip,
            g1.translated_port,
            remote1.0,
            remote1.1,
            t0 + 8,
            "trust",
            "untrust",
        ),
        PersistentInbound::Permitted {
            internal_port: 5060,
            ..
        }
    ));
    assert_eq!(
        alloc.persistent_inbound_lookup(
            17,
            g1.translated_ip,
            g1.translated_port,
            remote2.0,
            remote2.1,
            t0 + 8,
            "trust",
            "untrust",
        ),
        PersistentInbound::Denied
    );

    // HA export + standby import preserves all 3 distinct leases including remotes.
    let exported = alloc.export_pcp_leases(t0 + 10);
    assert_eq!(exported.len(), 3);
    let standby = PortAllocator::new(1, 40000, 40020);
    for rec in &exported {
        standby
            .import_pcp_lease(&pool_ips, rec, t0 + 10)
            .expect("standby import of PEER/MAP lease");
    }
    assert_eq!(standby.pcp_pinned_count(), 3);

    // Independent unpin of remote1 on standby leaves remote2 and MAP intact.
    let key1 = PersistentSourceKey {
        protocol: 17,
        src_ip: sub_ip,
        src_port: 5060,
        routing_scope: 0,
        remote: Some(remote1),
    };
    assert!(standby.unpin_pcp_mapping(key1, Some(nonce1), None, t0 + 11));
    assert_eq!(standby.pcp_pinned_count(), 2);
    assert!(matches!(
        standby.persistent_inbound_lookup(
            17,
            g2.translated_ip,
            g2.translated_port,
            remote2.0,
            remote2.1,
            t0 + 12,
            "trust",
            "untrust",
        ),
        PersistentInbound::Permitted {
            internal_port: 5060,
            ..
        }
    ));
}

#[test]
fn pcp_unpin_incarnation_fences_same_nonce_recreation_and_hairpin_remote_19735() {
    let alloc = PortAllocator::new(1, 30000, 30015);
    let pool_ips = [v4(203, 0, 113, 20)];
    let t0 = 500_000_000_000u64;
    let nonce = [0x99u8; 12];
    let remote_a = (v4(198, 51, 100, 10), 443);
    let remote_b = (v4(198, 51, 100, 11), 443);

    // Pin PEER mapping scoped to rs-a/r-a -> wan-a.
    let g1 = alloc
        .pin_pcp_mapping_scoped(
            &pool_ips,
            &PcpPinRequest {
                protocol: 17,
                internal_ip: v4(100, 64, 1, 5),
                internal_port: 5000,
                routing_scope: 0,
                remote: Some(remote_a),
                suggested_ip: None,
                suggested_port: 0,
                prefer_failure: false,
                lifetime_ns: 600 * 1_000_000_000,
                nonce,
                opcode: 2,
                filters: vec![],
            },
            t0,
            None,
            Some("wan-a".into()),
            Some("rs-a/r-a".into()),
            None,
        )
        .expect("initial PEER pin succeeds");
    assert_ne!(g1.incarnation, 0);

    // Hairpin lookup must enforce exact PEER remote identity (#19733).
    assert_eq!(
        alloc.lookup_hairpin_target(
            17,
            g1.translated_ip,
            g1.translated_port,
            remote_a.0,
            remote_a.1,
            0,
            t0 + 1,
        ),
        Some((v4(100, 64, 1, 5), 5000))
    );
    assert_eq!(
        alloc.lookup_hairpin_target(
            17,
            g1.translated_ip,
            g1.translated_port,
            remote_b.0,
            remote_b.1,
            0,
            t0 + 1,
        ),
        None
    );

    // Outbound reuse must enforce originating rule/zone scope (#19734).
    let flow = SourceNatFlowKey {
        protocol: 17,
        src_ip: v4(100, 64, 1, 5),
        src_port: 5000,
        dst_ip: remote_a.0,
        dst_port: remote_a.1,
        routing_scope: 0,
    };
    assert!(alloc.has_active_pcp_pin_for_flow(
        &flow,
        Some(PcpOutboundScope {
            to_zone: "wan-a",
            rule_set: "rs-a",
            rule_name: "r-a",
        }),
        t0 + 1,
    ));
    assert!(!alloc.has_active_pcp_pin_for_flow(
        &flow,
        Some(PcpOutboundScope {
            to_zone: "wan-b",
            rule_set: "rs-b",
            rule_name: "r-b",
        }),
        t0 + 1,
    ));

    // Client recreates/renews with the EXACT same 96-bit nonce while a delayed
    // unpin for g1 is still in flight -> incarnation bumps strictly.
    let g2 = alloc
        .pin_pcp_mapping_scoped(
            &pool_ips,
            &PcpPinRequest {
                protocol: 17,
                internal_ip: v4(100, 64, 1, 5),
                internal_port: 5000,
                routing_scope: 0,
                remote: Some(remote_a),
                suggested_ip: Some(g1.translated_ip),
                suggested_port: g1.translated_port,
                prefer_failure: true,
                lifetime_ns: 600 * 1_000_000_000,
                nonce,
                opcode: 2,
                filters: vec![],
            },
            t0 + 2,
            None,
            Some("wan-a".into()),
            Some("rs-a/r-a".into()),
            None,
        )
        .expect("same-nonce recreation succeeds");
    assert_ne!(g2.incarnation, g1.incarnation);

    let key = PersistentSourceKey {
        protocol: 17,
        src_ip: v4(100, 64, 1, 5),
        src_port: 5000,
        routing_scope: 0,
        remote: Some(remote_a),
    };
    // Stale unpin carrying g1's incarnation MUST be refused despite matching nonce!
    assert!(!alloc.unpin_pcp_mapping(key, Some(nonce), Some(g1.incarnation), t0 + 3));
    assert_eq!(alloc.pcp_pinned_count(), 1);
    // Current incarnation succeeds.
    assert!(alloc.unpin_pcp_mapping(key, Some(nonce), Some(g2.incarnation), t0 + 4));
    assert_eq!(alloc.pcp_pinned_count(), 0);
}

#[test]
fn pcp_peer_adopts_existing_dynamic_flow_and_extends_lifetime_20013() {
    use super::super::pba::PbaConfig;
    use super::super::{AllocRequest, PoolAddressFamily};
    use std::sync::Arc;
    let v4_ips = [Ipv4Addr::new(198, 51, 100, 10)];
    let pool_ips: Vec<IpAddr> = vec![IpAddr::V4(v4_ips[0])];
    let alloc = PortAllocator::new_with_pba_ips(
        Arc::from(pool_ips.as_slice()),
        10000,
        10063,
        PbaConfig::default(),
    );
    let t0 = 10_000_000_000u64;
    let flow = SourceNatFlowKey {
        protocol: 17,
        src_ip: v4(100, 64, 1, 20),
        src_port: 51234,
        dst_ip: v4(203, 0, 113, 9),
        dst_port: 3478,
        routing_scope: 7,
    };

    // 1. Allocate an ordinary dynamic UDP flow.
    let dyn_tup = alloc
        .allocate(&AllocRequest {
            flow,
            family_addresses: PoolAddressFamily::V4(&v4_ips),
            family_offset: 0,
            address_persistent: false,
            persistent: None,
            now_ns: t0,
            holder: NatHolder::Worker(0),
            egress_scope: 0,
            mint_from_zone: Some("trust"),
            pcp_scope: None,
            excluded: None,
        })
        .expect("dynamic UDP flow alloc");
    assert_eq!(alloc.shared.occupancy[0].occupied_count(), 1);

    // 2. Client issues PCP PEER for that exact 5-tuple and routing_scope:
    //    MUST return the existing external endpoint and claim ZERO extra ports!
    let nonce = [0x42u8; 12];
    let grant = alloc
        .pin_pcp_mapping_scoped(
            &pool_ips,
            &PcpPinRequest {
                protocol: 17,
                internal_ip: flow.src_ip,
                internal_port: flow.src_port,
                routing_scope: flow.routing_scope,
                remote: Some((flow.dst_ip, flow.dst_port)),
                suggested_ip: None,
                suggested_port: 0,
                prefer_failure: false,
                lifetime_ns: 600 * 1_000_000_000,
                nonce,
                opcode: 2,
                filters: vec![],
            },
            t0 + 1_000_000_000,
            None,
            Some("untrust".into()),
            Some("rs/r".into()),
            None,
        )
        .expect("PEER must adopt existing dynamic flow");
    assert_eq!(grant.translated_ip, dyn_tup.ip);
    assert_eq!(grant.translated_port, dyn_tup.port);
    assert!(!grant.created);
    assert_eq!(
        alloc.shared.occupancy[0].occupied_count(),
        1,
        "PEER adoption must not burn a second pool port"
    );
    assert_eq!(alloc.pcp_pinned_count(), 1);

    // 3. Releasing the live flow leaves the PCP PEER lease pinned until expiry,
    //    then expiry frees the port bit cleanly.
    assert!(alloc.release_flow(flow, dyn_tup, t0 + 2_000_000_000, NatHolder::Worker(0)));
    assert_eq!(
        alloc.shared.occupancy[0].occupied_count(),
        1,
        "PCP PEER lifetime must keep port reserved after dynamic flow closes"
    );
    alloc.gc_expired_chunked(t0 + 700 * 1_000_000_000, 64);
    assert_eq!(
        alloc.shared.occupancy[0].occupied_count(),
        0,
        "expired adopted PCP PEER lease must release its port cleanly"
    );
    assert_eq!(alloc.pcp_pinned_count(), 0);
}
