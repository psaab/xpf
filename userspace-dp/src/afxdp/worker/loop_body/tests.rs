// #13075 (D4-12) — inline `#[cfg(test)]` modules extracted verbatim from
// loop_body/mod.rs. Declared as `#[cfg(test)] #[path = "tests.rs"] mod tests;`
// in mod.rs, so every module here keeps its original name, visibility, and
// `use super::*` resolution (which now chains tests.rs -> loop_body ->
// worker). Pure code motion: no test body, assertion, or fixture changed.

#[allow(unused_imports)]
use super::*;

mod flow_cache_invalidation_tests {
    //! #3776: the GC reap path must invalidate the per-worker flow-cache
    //! slot(s) backing every session it reaps, so a packet that resumes on the
    //! same 5-tuple after the idle timeout MISSES the cache and re-runs full
    //! session lookup/creation + policy — instead of being forwarded via a
    //! stale `RewriteDescriptor` with no live session (stateful-firewall
    //! bypass) and a SNAT port that may now belong to a different flow
    //! (NAT-port reuse). These tests drive the production `reap_expired_sessions`
    //! helper the expiry loop calls; deleting its `invalidate_slot` loop turns
    //! `reaped_session_flow_cache_slot_is_invalidated` and
    //! `reaped_snat_descriptor_is_not_reused` RED.
    //!
    //! #6457: the control-plane delete path (operator `clear security flow
    //! session`, cluster-stale sweep, HA DeleteSynced — all funnelled through
    //! `WorkerCommand::DeleteSynced`) must invalidate the same slot(s) for the
    //! revoked key. Those tests drive the production
    //! `invalidate_flow_cache_slots_for_deleted_sessions` helper the worker
    //! loop calls with `WorkerCommandResults.deleted_synced_keys`; deleting
    //! its `invalidate_slot` loop turns `delete_synced_flow_cache_slot_is_
    //! invalidated` and `delete_synced_snat_descriptor_is_not_reused` RED.
    //! (The `handle_delete_synced` half — recording the key unconditionally —
    //! is pinned in `afxdp/session_glue/tests.rs`.)
    use super::*;
    use crate::nat::NatDecision;
    use crate::session::{
        ExpiredSession, SessionDecision, SessionKey, SessionMetadata, SessionOrigin,
    };
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::AtomicU32;

    const REAP_INGRESS_IF: i32 = 24;

    fn reap_rg_epochs() -> [AtomicU32; MAX_RG_EPOCHS] {
        std::array::from_fn(|_| AtomicU32::new(0))
    }

    fn reap_key(src_port: u16) -> SessionKey {
        SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            src_port,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        }
    }

    fn reap_metadata() -> SessionMetadata {
        SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: 1,
        egress_zone: 2,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: 0,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id: 1,
        fabric_ingress: false,
        is_reverse: false,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 0,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        nat_scope_ifindex: None, }
    }

    fn reap_resolution() -> ForwardingResolution {
        ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 50, 1))),
            neighbor_mac: Some([0, 1, 2, 3, 4, 5]),
            src_mac: Some([6, 7, 8, 9, 10, 11]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        }
    }

    fn reap_decision(snat_port: Option<u16>) -> SessionDecision {
        SessionDecision {
            resolution: reap_resolution(),
            nat: NatDecision {
                rewrite_src: snat_port.map(|_| IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8))),
                rewrite_src_port: snat_port,
                ..NatDecision::default()
            },
            install_table_domain: 0,
            install_table_check: 0,
        }
    }

    fn insert_cache_entry(binding: &mut BindingWorker, key: &SessionKey, snat_port: Option<u16>) {
        insert_cache_entry_on_if(binding, key, snat_port, REAP_INGRESS_IF);
    }

    fn insert_cache_entry_on_if(
        binding: &mut BindingWorker,
        key: &SessionKey,
        snat_port: Option<u16>,
        ingress_ifindex: i32,
    ) {
        let decision = reap_decision(snat_port);
        binding.flow.flow_cache.insert(FlowCacheEntry {
            key: key.clone(),
            ingress_ifindex,
            logical_ingress_ifindex: ingress_ifindex,
            descriptor: RewriteDescriptor {
                last_queue_id: None,
                dst_mac: [0; 6],
                src_mac: [0; 6],
                fabric_redirect: false,
                tx_vlan_id: 0,
                ether_type: 0x0800,
                eth_header: [0; 18],
                eth_len: 0,
                rewrite_src_ip: decision.nat.rewrite_src,
                rewrite_dst_ip: None,
                rewrite_src_port: decision.nat.rewrite_src_port,
                rewrite_dst_port: None,
                ip_csum_delta: 0,
                l4_csum_delta: 0,
                egress_ifindex: 12,
                tx_ifindex: 12,
                target_binding_index: None,
                input_filter_log: None,
                input_filter_counters: crate::filter::CachedFilterCounters::default(),
                tx_selection: CachedTxSelectionDescriptor::default(),
                nat64: false,
                nptv6: false,
                apply_nat_on_fabric: false,
            },
            decision,
            metadata: reap_metadata(),
            stamp: FlowCacheStamp {
                config_generation: 1,
                fib_generation: 1,
                owner_rg_id: 1,
                owner_rg_epoch: 0,
                owner_rg_lease_until: 0,
            },
            policy_deny: None,
            deny_expires_at_secs: 0,
            cluster_terminal_source_ifindex: 0,
            cluster_terminal_stamp_owner_rg: 0,
            observed_bytes: 0,
            last_used_epoch: 0,
            fwd_group_decision: 0,
            neighbor_mac_epoch: 0,
            // #5147: no dynamic-neighbor dependency in this test entry.
            neighbor_shard: crate::afxdp::flow_cache::NEIGHBOR_SHARD_NONE,
            fabric_established: false,
            dest_owner_memo: Default::default(),
            backing_install_epoch: crate::session::PROBE_ANY_INCARNATION,
            backing_handle_hint: std::cell::Cell::new(u32::MAX),
            backing_fwd_handle_hint: std::cell::Cell::new(u32::MAX),
        });
    }

    fn cache_hits(
        binding: &mut BindingWorker,
        key: &SessionKey,
        rg_epochs: &[AtomicU32; MAX_RG_EPOCHS],
    ) -> bool {
        cache_hits_on_if(binding, key, rg_epochs, REAP_INGRESS_IF)
    }

    fn cache_hits_on_if(
        binding: &mut BindingWorker,
        key: &SessionKey,
        rg_epochs: &[AtomicU32; MAX_RG_EPOCHS],
        ingress_ifindex: i32,
    ) -> bool {
        binding
            .flow
            .flow_cache
            .lookup(
                key,
                FlowCacheLookup {
                    ingress_ifindex,
                    logical_ingress_ifindex: ingress_ifindex,
                    config_generation: 1,
                    fib_generation: 1,
                },
                0,
                rg_epochs,
            )
            .is_some()
    }

    fn expired(key: SessionKey, snat_port: Option<u16>) -> ExpiredSession {
        ExpiredSession {
            key,
            decision: reap_decision(snat_port),
            metadata: reap_metadata(),
        persistent_lease_hold: None,
            origin: SessionOrigin::ForwardFlow,
            session_id: 0,
            close_class: 0,
            install_epoch: 0,
            overflow_close: None,
        }
    }

    fn expired_replica(key: SessionKey, session_id: u64) -> ExpiredSession {
        ExpiredSession {
            origin: SessionOrigin::WorkerLocalImport,
            session_id,
            ..expired(key, None)
        }
    }

    fn serving_shared_entry(key: &SessionKey, session_id: u64) -> SyncedSessionEntry {
        SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,  sibling_last_seen_ns: 0, last_served_ns: 0, key: key.clone(),
        decision: reap_decision(None),
        metadata: reap_metadata(),
        persistent_lease_hold: None,
        source_nat_static: None,
        leak_incarnation: 0,
        origin: SessionOrigin::ForwardFlow,
        protocol: PROTO_TCP,
        tcp_flags: 0,
        generation: 0,
        session_id,
        tcp_close_class: 0, tcp_handshake_state: crate::session::TcpHandshakeState::Established.to_wire(), rev_packets: 0u64, fwd_packets: 0, pptp_call_ids: 0, }
    }

    // #18742 F1 (seat L): a LIVE flow's established SyncImport replica on a
    // worker that serves neither direction must never reach the replica
    // teardown, which (unfenced for SyncImport) deletes the conntrack mirror
    // row (`delete_session_map_entry_for_removed_session_with_origin_and_id`)
    // and evicts the flow-cache descriptor under the live flow. Asserted
    // DIRECTLY on the mirror row through the hermetic conntrack test map
    // (`CONNTRACK_TEST_MAP_FD`: publish inserts, the teardown's delete
    // removes), and on the descriptor as a second observable. The serving
    // worker's ct-slice restamps the shared row (production
    // `restamp_shared_packet_counts_batch`) and the expiry pass reads it
    // through the production closure (`shared_node_served_evidence`).
    // Control in the same cell: once the restamps stop, the dead replica
    // expires and the teardown DOES delete the mirror row and evict the
    // descriptor, so both observables can see a teardown. RED at 1981f3299e
    // (the replica reaps at window 1 while live).
    #[test]
    fn live_flow_replica_never_reaches_teardown_18722() {
        const SEC: u64 = 1_000_000_000;
        let rg_epochs = reap_rg_epochs();
        let forwarding = ForwardingState::default();
        let key = reap_key(40100);
        let reverse = crate::session::reverse_session_key(&key, NatDecision::default());
        let t0 = 1_000 * SEC;
        let mut table = crate::session::SessionTable::new();
        for (k, is_reverse, id) in [(&key, false, 0x4_8722u64), (&reverse, true, 0x5_8722u64)] {
            let mut metadata = reap_metadata();
            metadata.is_reverse = is_reverse;
            assert!(table.upsert_synced_with_origin(
                crate::session::SessionInstall {
                    key: k.clone(),
                    decision: reap_decision(None),
                    metadata,
                    source_nat_static: None,
                    origin: SessionOrigin::SyncImport,
                    now_ns: t0,
                    protocol: PROTO_TCP,
                    tcp_flags: 0,
                    generation: 0,
                    session_id: id,
                    tcp_close_class: 0,
                    tcp_handshake_state: crate::session::TcpHandshakeState::Established.to_wire(),
                    persistent_lease_hold: None,
                    fwd_packets: 0,
                    rev_packets: 0,
                },
                false,
            ));
        }
        let window = 1_800 * SEC;
        assert_eq!(table.timeout_secs_for(&key), 1_800, "premise: established replica");
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, REAP_INGRESS_IF, 0);
        insert_cache_entry(&mut binding, &key, None);
        assert!(cache_hits(&mut binding, &key, &rg_epochs), "premise: descriptor cached");
        // The replica's conntrack mirror row, as its import publishes it.
        let ct = crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD;
        crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
        assert_eq!(
            crate::afxdp::bpf_map::publish_bpf_conntrack_entry_with_source_nat(
                ct,
                ct,
                &key,
                reap_decision(None),
                &reap_metadata(),
                0,
                0,
                0x4_8722,
                1_800,
                SessionOrigin::SyncImport,
                None,
                crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED,
            ),
            crate::afxdp::bpf_map::ConntrackPublishResult::Written,
            "premise: the replica's mirror row is published"
        );
        let mirror_row = || crate::afxdp::bpf_map::conntrack_row_for_test(&key).is_some();
        assert!(mirror_row(), "premise: the mirror row exists");
        let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
        let nat_aliases = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
        let wires = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
        let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
        crate::afxdp::shared_ops::publish_shared_session(
            &shared,
            &nat_aliases,
            &wires,
            &shared_owner_rg_indexes,
            &serving_shared_entry(&key, 0x4_8722),
        );
        let node_served = |k: &SessionKey| {
            crate::afxdp::shared_ops::shared_node_served_evidence(
                &shared,
                &shared_owner_rg_indexes,
                k,
            )
        };
        let forwards = |_: i32| true;
        let epoch = |_: i32| 0u32;
        let ha = crate::session::ExpireHaContext {
            node_active: true,
            forwards_rg: &forwards,
            epoch_of: &epoch,
            ceiling_mult: crate::session::STALE_SYNCED_CEILING_MULT,
            ceiling_abs_ns: crate::session::STALE_SYNCED_CEILING_ABS_NS,
            node_served: &node_served,
            shared_row: &|_| None,
            fence_evidence_cadence_ns: 0,
        };
        let gc = |table: &mut crate::session::SessionTable,
                      binding: &mut BindingWorker,
                      now: u64|
         -> bool {
            let expired = table.expire_stale_entries_ha(now, Some(&ha));
            let hit = expired.iter().any(|e| e.key == key || e.key == reverse);
            reap_expired_sessions(
                std::slice::from_mut(binding),
                &expired,
                &forwarding,
                SteeringMap::unshared_for_test(-1),
                ct,
                ct,
                now,
                0,
                &shared,
                &shared_owner_rg_indexes,
            );
            hit
        };
        // Live: the serving worker forwards; its ct-slice restamps every 10 s.
        let live_until = t0 + 3 * window;
        let mut now = t0;
        while now < live_until {
            now += SEC;
            if (now - t0) % (10 * SEC) == 0 {
                let n = (now - t0) / SEC;
                crate::afxdp::shared_ops::restamp_shared_packet_counts_batch(
                    &shared,
                    &wires,
                    table.session_id_namespace(),
                    &[(
                        key.clone(),
                        NatDecision::default(),
                        10 * n,
                        10 * n,
                        now,
                        table.session_id_for(&key),
                    )],
                );
            }
            assert!(
                !gc(&mut table, &mut binding, now),
                "#18742 F1: the live flow's replica reached teardown at +{} s",
                (now - t0) / SEC
            );
        }
        assert!(
            mirror_row(),
            "#18742 F1: the live flow's conntrack mirror row must survive (show security flow session)"
        );
        assert!(
            cache_hits(&mut binding, &key, &rg_epochs),
            "#18742 F1: the live flow's flow-cache descriptor must survive"
        );
        // Control: the flow dies (no more restamps); the replica now expires
        // and the teardown evicts the descriptor.
        let mut reaped = false;
        while now < live_until + 3 * window && !reaped {
            now += SEC;
            reaped = gc(&mut table, &mut binding, now);
        }
        assert!(reaped, "control: the dead replica must expire");
        assert!(
            !mirror_row(),
            "control: the replica teardown deletes the mirror row, so the live half above can see one"
        );
        assert!(
            !cache_hits(&mut binding, &key, &rg_epochs),
            "control: the replica teardown evicts the descriptor"
        );
    }

    /// #18742 Cycle 3: A's local pair has a 5 s window and a high counter
    /// baseline; RSS moves service to B, whose shared counters stay max-only
    /// below A's baseline. B's packet timestamp must retain A through multiple
    /// crossed checks, then a frozen timestamp must age out and reap A.
    /// RED without sibling packet-timestamp evidence: check 1 reaped A.
    #[test]
    fn rss_moved_completed_local_row_preserves_sibling_mirror_18722() {
        const SEC: u64 = 1_000_000_000;
        let rg_epochs = reap_rg_epochs();
        let forwarding = ForwardingState::default();
        let key = reap_key(40101);
        let reverse = crate::session::reverse_session_key(&key, NatDecision::default());
        let t0 = 1_000 * SEC;

        // Worker A owns a high local baseline. Worker B can serve packets
        // without catching that cumulative max, so liveness must follow the
        // serving worker's source timestamp rather than the shared total.
        let mut table_a = crate::session::SessionTable::new();
        table_a.set_session_id_namespace(0, 0);
        let mut short_timeouts = crate::session::SessionTimeouts::default();
        short_timeouts.tcp_established_ns = 5 * SEC;
        table_a.set_timeouts(short_timeouts);
        assert!(table_a.install_with_protocol_with_origin(
            key.clone(),
            reap_decision(None),
            reap_metadata(),
            SessionOrigin::ForwardFlow,
            t0,
            PROTO_TCP,
            crate::tcp_flags::TCP_ACK,
        ));
        let mut reverse_metadata = reap_metadata();
        reverse_metadata.is_reverse = true;
        assert!(table_a.install_with_protocol_with_origin(
            reverse.clone(),
            reap_decision(None),
            reverse_metadata.clone(),
            SessionOrigin::ReverseFlow,
            t0,
            PROTO_TCP,
            crate::tcp_flags::TCP_ACK,
        ));
        for _ in 0..100 {
            table_a.account_packet(&key, 64, crate::tcp_flags::TCP_ACK, 0);
            table_a.account_packet(&reverse, 64, crate::tcp_flags::TCP_ACK, 0);
        }
        let session_id = table_a.session_id_for(&key);
        let reverse_id = table_a.session_id_for(&reverse);
        assert_ne!(session_id, 0, "premise: A owns a stable session id");

        // Worker B adopts the same forward incarnation and serves packets.
        let mut table_b = crate::session::SessionTable::new();
        table_b.set_session_id_namespace(0, 1);
        for (k, metadata, id) in [
            (&key, reap_metadata(), session_id),
            (&reverse, reverse_metadata, reverse_id),
        ] {
            assert!(table_b.upsert_synced_with_origin(
                crate::session::SessionInstall {
                    key: k.clone(),
                    decision: reap_decision(None),
                    metadata,
                    source_nat_static: None,
                    origin: SessionOrigin::SyncImport,
                    now_ns: t0,
                    protocol: PROTO_TCP,
                    tcp_flags: crate::tcp_flags::TCP_ACK,
                    generation: 0,
                    session_id: id,
                    tcp_close_class: 0,
                    tcp_handshake_state: crate::session::TcpHandshakeState::Established
                        .to_wire(),
                    persistent_lease_hold: None,
                    fwd_packets: 0,
                    rev_packets: 0,
                },
                false,
            ));
        }
        assert!(
            table_b
                .lookup(&key, t0 + SEC, crate::tcp_flags::TCP_ACK)
                .is_some(),
            "premise: B serves the active row"
        );
        table_b.account_packet(&key, 64, crate::tcp_flags::TCP_ACK, 0);
        assert!(
            table_b
                .lookup(&reverse, t0 + 2 * SEC, crate::tcp_flags::TCP_ACK)
                .is_some(),
            "premise: B serves the reverse direction too"
        );
        table_b.account_packet(&reverse, 64, crate::tcp_flags::TCP_ACK, 0);
        let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
        let nat_aliases = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
        let wires = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
        let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
        crate::afxdp::shared_ops::publish_shared_session(
            &shared,
            &nat_aliases,
            &wires,
            &shared_owner_rg_indexes,
            &serving_shared_entry(&key, session_id),
        );
        crate::afxdp::shared_ops::restamp_shared_packet_counts_batch(
            &shared,
            &wires,
            table_a.session_id_namespace(),
            &[(
                key.clone(),
                NatDecision::default(),
                table_a.fwd_packets_for(&key),
                table_a.rev_packets_for(&key),
                table_a.packet_counts_and_last_packet_seen_for(&key).2,
                table_a.session_id_for(&key),
            )],
        );
        crate::afxdp::shared_ops::restamp_shared_packet_counts_batch(
            &shared,
            &wires,
            table_b.session_id_namespace(),
            &[(
                key.clone(),
                NatDecision::default(),
                table_b.fwd_packets_for(&key),
                table_b.rev_packets_for(&key),
                table_b.packet_counts_and_last_packet_seen_for(&key).2,
                table_b.session_id_for(&key),
            )],
        );
        assert!(
            crate::afxdp::shared_ops::shared_node_served_evidence(
                &shared,
                &shared_owner_rg_indexes,
                &key,
            )
                .shared_served
                .is_some_and(|count| count > 0),
            "premise: B's serving counters are visible in shared evidence"
        );
        let served = crate::afxdp::shared_ops::shared_node_served_evidence(
            &shared,
            &shared_owner_rg_indexes,
            &key,
        );
        assert_eq!(
            served.shared_incarnation,
            Some((session_id, 0)),
            "premise: shared row names A's exact incarnation"
        );
        assert_eq!(
            served.shared_sibling_last_seen_ns,
            Some(t0 + 2 * SEC),
            "premise: the latest packet timestamp from either half is exposed in shared evidence"
        );
        let shared_total = {
            let sessions = shared.lock().unwrap();
            let entry = sessions.get(&key).expect("premise: shared forward row");
            entry.fwd_packets.saturating_add(entry.rev_packets)
        };
        let b_total = table_b
            .fwd_packets_for(&key)
            .saturating_add(table_b.rev_packets_for(&key));
        assert!(
            shared_total > b_total,
            "premise: shared high-water count {shared_total} exceeds B's {b_total}"
        );

        let node_served = |k: &SessionKey| {
            let mut evidence = crate::afxdp::shared_ops::shared_node_served_evidence(
                &shared,
                &shared_owner_rg_indexes,
                k,
            );
            evidence.shared_evidence_max_cadence_ns = Some(30 * SEC);
            evidence
        };
        let forwards = |_: i32| true;
        let epoch = |_: i32| 0u32;
        let ha = crate::session::ExpireHaContext {
            node_active: true,
            forwards_rg: &forwards,
            epoch_of: &epoch,
            ceiling_mult: crate::session::STALE_SYNCED_CEILING_MULT,
            ceiling_abs_ns: crate::session::STALE_SYNCED_CEILING_ABS_NS,
            node_served: &node_served,
            shared_row: &|_| None,
            fence_evidence_cadence_ns: 0,
        };

        let mut binding = BindingWorker::new_for_mirror_test(0, 0, REAP_INGRESS_IF, 0);
        insert_cache_entry(&mut binding, &key, None);
        assert!(cache_hits(&mut binding, &key, &rg_epochs), "premise: A has a cached descriptor");
        let ct = crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD;
        crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
        assert_eq!(
            crate::afxdp::bpf_map::publish_bpf_conntrack_entry_with_source_nat(
                ct,
                ct,
                &key,
                reap_decision(None),
                &reap_metadata(),
                0,
                0,
                session_id,
                1_800,
                SessionOrigin::ForwardFlow,
                None,
                crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED,
            ),
            crate::afxdp::bpf_map::ConntrackPublishResult::Written,
            "premise: the sibling's live mirror row is published"
        );
        let mirror_row = || crate::afxdp::bpf_map::conntrack_row_for_test(&key).is_some();
        assert!(mirror_row(), "premise: B's mirror row exists");

        let window = table_a.timeout_secs_for(&key) as u64 * SEC;
        assert_eq!(window, 5 * SEC, "premise: A uses the short configured window");
        let check_step = window + SEC;
        let mut now = t0 + check_step;
        for check in 1..=4 {
            // Shared evidence remains at B's first restamp for four crossed
            // checks while B continues to serve locally.
            let expired = table_a.expire_stale_entries_ha(now, Some(&ha));
            let reaped_flow = expired.iter().any(|entry| entry.key == key || entry.key == reverse);
            reap_expired_sessions(
                std::slice::from_mut(&mut binding),
                &expired,
                &forwarding,
                SteeringMap::unshared_for_test(-1),
                ct,
                ct,
                now,
                0,
                &shared,
                &shared_owner_rg_indexes,
            );
            let descriptor_live = cache_hits(&mut binding, &key, &rg_epochs);
            assert!(
                !reaped_flow
                    && table_a.session_id_for(&key) == session_id
                    && table_a.session_id_for(&reverse) == reverse_id
                    && mirror_row()
                    && descriptor_live
                    && table_b.session_id_for(&key) == session_id,
                "#18742: check={check} reaped={reaped_flow}, mirror={}, descriptor={descriptor_live}, \
                 B-live={}; matching shared activity must cover crossed checks within its cadence",
                mirror_row(),
                table_b.session_id_for(&key) == session_id
            );
            assert!(
                table_b
                    .lookup(&key, now, crate::tcp_flags::TCP_ACK)
                    .is_some(),
                "premise: B continues serving"
            );
            table_b.account_packet(&key, 64, crate::tcp_flags::TCP_ACK, 0);
            now += check_step;
        }

        // B's next production-style restamp advances the shared count after
        // the intervening expiry checks; A must observe and retain on it.
        crate::afxdp::shared_ops::restamp_shared_packet_counts_batch(
            &shared,
            &wires,
            table_b.session_id_namespace(),
            &[(
                key.clone(),
                NatDecision::default(),
                table_b.fwd_packets_for(&key),
                table_b.rev_packets_for(&key),
                table_b.packet_counts_and_last_packet_seen_for(&key).2,
                table_b.session_id_for(&key),
            )],
        );
        let expired = table_a.expire_stale_entries_ha(now, Some(&ha));
        let reaped_flow = expired.iter().any(|entry| entry.key == key || entry.key == reverse);
        reap_expired_sessions(
            std::slice::from_mut(&mut binding),
            &expired,
            &forwarding,
            SteeringMap::unshared_for_test(-1),
            ct,
            ct,
            now,
            0,
            &shared,
            &shared_owner_rg_indexes,
        );
        let descriptor_live = cache_hits(&mut binding, &key, &rg_epochs);
        assert!(
            !reaped_flow
                && table_a.session_id_for(&key) == session_id
                && table_a.session_id_for(&reverse) == reverse_id
                && mirror_row()
                && descriptor_live
                && table_b.session_id_for(&key) == session_id,
            "#18742: restamped sibling count reaped={reaped_flow}, mirror={}, \
             descriptor={descriptor_live}, B-live={}; the next shared advance must retain A's row",
            mirror_row(),
            table_b.session_id_for(&key) == session_id
        );

        // Once B stops restamping, the frozen matching evidence is bounded by
        // its cadence. A eventually reaps and its GC removes the stale mirror.
        let cadence = 30 * SEC;
        let idle_checks = (cadence / check_step + 2) as usize;
        let mut reaped_when_idle = false;
        for _ in 0..idle_checks {
            now += check_step;
            let expired = table_a.expire_stale_entries_ha(now, Some(&ha));
            let reaped_flow = expired.iter().any(|entry| entry.key == key || entry.key == reverse);
            reap_expired_sessions(
                std::slice::from_mut(&mut binding),
                &expired,
                &forwarding,
                SteeringMap::unshared_for_test(-1),
                ct,
                ct,
                now,
                0,
                &shared,
                &shared_owner_rg_indexes,
            );
            if reaped_flow {
                reaped_when_idle = true;
                break;
            }
        }
        assert!(
            reaped_when_idle
                && table_a.session_id_for(&key) == 0
                && table_a.session_id_for(&reverse) == 0
                && !mirror_row()
                && !cache_hits(&mut binding, &key, &rg_epochs),
            "#18742: frozen sibling evidence must eventually reap A's rows and mirror"
        );


    }
    // #16223/#17683: a WorkerLocalImport replica's expiry must NOT evict
    // the serving pair's cache or release its NAT state. Its own exact
    // persistent lease reference is still released while the serving entry's
    // reference remains counted. Control: with no serving entry, full teardown
    // is preserved.
    #[test]
    fn replica_expiry_does_not_evict_serving_cache_16223() {
        let rg_epochs = reap_rg_epochs();
        let mut forwarding = ForwardingState::default();
        let nat_now_ns = 1_000_000_000;
        let internal_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102));
        let remote_ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        forwarding.source_nat_rules =
            crate::nat::parse_source_nat_rules(&[crate::SourceNATRuleSnapshot {
                name: "reap-persistent-lease-16223".into(),
                from_zone: "lan".into(),
                to_zone: "wan".into(),
                source_addresses: vec!["0.0.0.0/0".into()],
                pool_name: "reap-persistent-lease-16223".into(),
                pool_addresses: vec!["203.0.113.10/32".into()],
                port_low: 40_000,
                port_high: 40_000,
                persistent_nat: true,
                persistent_nat_permit_any_remote_host: true,
                persistent_nat_inactivity_timeout: 1,
                ..crate::SourceNATRuleSnapshot::default()
            }]);
        let mut counter = None;
        let outbound_nat = match crate::nat::match_source_nat_result_for_tuple(
            &forwarding.iface_nat_allocators,
            &forwarding.source_nat_rules,
            &crate::nat::NatScopeCtx::default(),
            "lan",
            "wan",
            internal_ip,
            remote_ip,
            Some(crate::ip_proto::PROTO_TCP),
            41_001,
            443,
            None,
            None,
            nat_now_ns,
            false,
            false,
            crate::nat::NatHolder::Untracked,
            &mut counter,
        ) {
            crate::nat::SourceNatLookup::Matched(nat) => nat,
            other => panic!("persistent source NAT allocation failed: {other:?}"),
        };
        let translated_ip = outbound_nat.rewrite_src.expect("translated pool address");
        let translated_port = outbound_nat.rewrite_src_port.expect("translated pool port");
        let outbound_key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: crate::ip_proto::PROTO_TCP,
            src_ip: internal_ip,
            dst_ip: remote_ip,
            src_port: 41_001,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        crate::nat::release_source_nat_allocation(
            &forwarding.iface_nat_allocators,
            &forwarding.source_nat_rules,
            &outbound_key,
            outbound_nat,
            false,
            nat_now_ns + 1,
        );
        let source_key = crate::nat::PersistentSourceKey {
            protocol: crate::ip_proto::PROTO_TCP,
            src_ip: internal_ip,
            src_port: 41_001,
            routing_scope: 0,
            remote: None,
        };
        let flow = crate::nat::SourceNatFlowKey {
            protocol: crate::ip_proto::PROTO_TCP,
            src_ip: internal_ip,
            dst_ip: remote_ip,
            src_port: 41_001,
            dst_port: 443,
            routing_scope: 0,
        };
        let allocator = &forwarding.source_nat_rules[0].pool_allocator;
        let serving_hold = allocator
            .acquire_persistent_inbound_with_hold(source_key, nat_now_ns + 2)
            .expect("serving session owns one lease reference");
        let replica_hold = allocator
            .acquire_persistent_inbound_with_hold(source_key, nat_now_ns + 2)
            .expect("local replica owns a separate lease reference");
        let inbound_flows = || {
            allocator
                .debug_persistent_lease_for_flow(
                    &flow,
                    crate::nat::PersistentNatPermit::AnyRemoteHost,
                )
                .map(|lease| lease.inbound_flows)
        };
        assert_eq!(inbound_flows(), Some(2), "owner and replica holds start counted");

        // This inbound tuple targets the persistent lease's translated endpoint.
        let key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: crate::ip_proto::PROTO_TCP,
            src_ip: remote_ip,
            dst_ip: translated_ip,
            src_port: 443,
            dst_port: translated_port,
            discriminator: Default::default(),
            routing_domain: 0,
        };

        // Fenced case: serving entry present in the shared map.
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, REAP_INGRESS_IF, 0);
        insert_cache_entry(&mut binding, &key, None);
        assert!(cache_hits(&mut binding, &key, &rg_epochs));
        let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
        let nat_map = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
        let wire_map = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
        let indexes = SharedSessionOwnerRgIndexes::default();
        let mut serving = serving_shared_entry(&key, 4242);
        serving.persistent_lease_hold = Some(serving_hold);
        crate::afxdp::shared_ops::publish_shared_session(
            &shared, &nat_map, &wire_map, &indexes, &serving,
        );
        let mut expired = expired_replica(key.clone(), 4242);
        expired.persistent_lease_hold = Some(replica_hold);
        reap_expired_sessions(
            std::slice::from_mut(&mut binding),
            &[expired],
            &forwarding,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            nat_now_ns + 3,
            0,
            &shared,
            &indexes,
        );
        assert!(
            cache_hits(&mut binding, &key, &rg_epochs),
            "#16223 B4: replica expiry must not evict the serving descriptor"
        );
        assert_eq!(
            inbound_flows(),
            Some(1),
            "#17683: fenced expiry releases only the local replica's exact reference"
        );

        // Control: no serving entry -> replica expiry tears down fully.
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, REAP_INGRESS_IF, 0);
        insert_cache_entry(&mut binding, &key, None);
        assert!(cache_hits(&mut binding, &key, &rg_epochs));
        reap_expired_sessions(
            std::slice::from_mut(&mut binding),
            &[expired_replica(key.clone(), 4242)],
            &forwarding,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            nat_now_ns + 3,
            0,
            &std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new()),
            &SharedSessionOwnerRgIndexes::default(),
        );
        assert!(
            !cache_hits(&mut binding, &key, &rg_epochs),
            "#16223 B4 control: unserved replica expiry must still evict"
        );
    }

    // #3776 H1: a packet that resumes on a reaped flow's 5-tuple must MISS the
    // cache. Without the GC-path `invalidate_slot` the descriptor survives the
    // reap and the resumed packet is forwarded with no live session — the
    // stateful-firewall bypass. RED on revert (the entry survives, `cache_hits`
    // stays true after the reap).
    #[test]
    fn reaped_session_flow_cache_slot_is_invalidated() {
        let rg_epochs = reap_rg_epochs();
        let forwarding = ForwardingState::default();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, REAP_INGRESS_IF, 0);
        let key = reap_key(12345);
        insert_cache_entry(&mut binding, &key, None);
        assert!(
            cache_hits(&mut binding, &key, &rg_epochs),
            "precondition: an active flow's descriptor is cached and hits"
        );

        reap_expired_sessions(
            std::slice::from_mut(&mut binding),
            &[expired(key.clone(), None)],
            &forwarding,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            1_000_000_000,
            0,
            &std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new()),
            &SharedSessionOwnerRgIndexes::default(),
        );

        assert!(
            !cache_hits(&mut binding, &key, &rg_epochs),
            "#3776: a packet on a reaped flow's tuple must MISS the cache so it \
             re-runs full session lookup + policy (no sessionless forward)"
        );
        assert_eq!(
            binding.flow.flow_cache.entries.iter().flatten().count(),
            0,
            "#3776: the reaped flow's cache slot must be evicted"
        );
    }

    // #3776 H2: the SNAT-bearing descriptor of a reaped flow must not survive to
    // re-drive a translation whose port `release_source_nat_allocation` just
    // returned to the pool. RED on revert (the SNAT descriptor keeps hitting).
    #[test]
    fn reaped_snat_descriptor_is_not_reused() {
        let rg_epochs = reap_rg_epochs();
        let forwarding = ForwardingState::default();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, REAP_INGRESS_IF, 0);
        let key = reap_key(23456);
        insert_cache_entry(&mut binding, &key, Some(20001));
        assert!(cache_hits(&mut binding, &key, &rg_epochs));

        reap_expired_sessions(
            std::slice::from_mut(&mut binding),
            &[expired(key.clone(), Some(20001))],
            &forwarding,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            1_000_000_000,
            0,
            &std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new()),
            &SharedSessionOwnerRgIndexes::default(),
        );

        assert!(
            !cache_hits(&mut binding, &key, &rg_epochs),
            "#3776: a released-SNAT descriptor must not survive the reap and \
             re-SNAT to a port now owned by a different flow"
        );
    }

    // A flow that is NOT reaped this sweep must keep hitting the cache — the
    // #2220 keepalive fast path is preserved, the reap targets only the reaped
    // key, and there is no collateral invalidation.
    #[test]
    fn live_flow_survives_reap_of_a_different_flow() {
        let rg_epochs = reap_rg_epochs();
        let forwarding = ForwardingState::default();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, REAP_INGRESS_IF, 0);
        let reaped = reap_key(30001);
        let live = reap_key(30002);
        insert_cache_entry(&mut binding, &reaped, None);
        insert_cache_entry(&mut binding, &live, None);
        assert!(cache_hits(&mut binding, &reaped, &rg_epochs));
        assert!(cache_hits(&mut binding, &live, &rg_epochs));

        reap_expired_sessions(
            std::slice::from_mut(&mut binding),
            &[expired(reaped.clone(), None)],
            &forwarding,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            1_000_000_000,
            0,
            &std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new()),
            &SharedSessionOwnerRgIndexes::default(),
        );

        assert!(
            !cache_hits(&mut binding, &reaped, &rg_epochs),
            "the reaped flow's slot is evicted"
        );
        assert!(
            cache_hits(&mut binding, &live, &rg_epochs),
            "a still-live flow's slot must survive the reap of a different flow \
             (no keepalive/hot-path regression, no collateral invalidation)"
        );
    }

    // #18656 (review): the reap of a forward session with a translating
    // decision also evicts the slot keyed by its forward-WIRE tuple (the slot a
    // moved session's post-NAT fabric data seeds on the new owner). RED on
    // revert: the wire-keyed slot survives the reap.
    #[test]
    fn reap_also_evicts_the_forward_wire_slot_18656() {
        let rg_epochs = reap_rg_epochs();
        let forwarding = ForwardingState::default();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, REAP_INGRESS_IF, 0);
        let key = reap_key(34601);
        let wire = crate::session::forward_wire_key(&key, reap_decision(Some(41001)).nat);
        assert_ne!(wire, key, "fixture: SNAT moves the forward wire tuple");
        insert_cache_entry(&mut binding, &wire, Some(41001));
        assert!(cache_hits(&mut binding, &wire, &rg_epochs), "precondition: the wire-keyed slot hits");
        reap_expired_sessions(
            std::slice::from_mut(&mut binding),
            &[expired(key.clone(), Some(41001))],
            &forwarding,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            1_000_000_000,
            0,
            &std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new()),
            &SharedSessionOwnerRgIndexes::default(),
        );
        assert!(
            !cache_hits(&mut binding, &wire, &rg_epochs),
            "the reaped session's forward-wire slot is evicted"
        );
    }

    // #6457 H1: a control-plane session delete (operator `clear security flow
    // session`, cluster-stale sweep `BatchDeleteSessions`, HA DeleteSynced
    // propagation — all funnelled through `WorkerCommand::DeleteSynced`) must
    // evict the flow-cache slot backing the revoked session. None of those
    // paths bumps config/fib generation, RG epoch, or RG lease, so without
    // the explicit eviction the revoked-but-still-active 5-tuple keeps
    // HITTING its cached RewriteDescriptor and forwards with no live
    // session — the operator's revocation primitive silently defeated
    // (fail-open). Drives the production
    // `invalidate_flow_cache_slots_for_deleted_sessions` the worker loop
    // calls with `WorkerCommandResults.deleted_synced_keys`. RED on revert
    // (the entry survives, `cache_hits` stays true after the delete).
    #[test]
    fn delete_synced_flow_cache_slot_is_invalidated() {
        let rg_epochs = reap_rg_epochs();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, REAP_INGRESS_IF, 0);
        let key = reap_key(34567);
        insert_cache_entry(&mut binding, &key, None);
        assert!(
            cache_hits(&mut binding, &key, &rg_epochs),
            "precondition: an active flow's descriptor is cached and hits"
        );

        invalidate_flow_cache_slots_for_deleted_sessions(
            std::slice::from_mut(&mut binding),
            &[key.clone()],
        );

        assert!(
            !cache_hits(&mut binding, &key, &rg_epochs),
            "#6457: a packet on a revoked flow's tuple must MISS the cache so \
             it re-runs full session lookup + policy (no sessionless forward \
             under a stale cached permit)"
        );
        assert_eq!(
            binding.flow.flow_cache.entries.iter().flatten().count(),
            0,
            "#6457: the revoked flow's cache slot must be evicted"
        );
    }

    // #6457 H2: the SNAT-bearing descriptor of a revoked flow must not
    // survive the delete to re-drive a translation whose pool port
    // `handle_delete_synced` just returned to the allocator (the port may
    // already belong to a different flow). RED on revert (the SNAT
    // descriptor keeps hitting).
    #[test]
    fn delete_synced_snat_descriptor_is_not_reused() {
        let rg_epochs = reap_rg_epochs();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, REAP_INGRESS_IF, 0);
        let key = reap_key(45678);
        insert_cache_entry(&mut binding, &key, Some(21000));
        assert!(cache_hits(&mut binding, &key, &rg_epochs));

        invalidate_flow_cache_slots_for_deleted_sessions(
            std::slice::from_mut(&mut binding),
            &[key.clone()],
        );

        assert!(
            !cache_hits(&mut binding, &key, &rg_epochs),
            "#6457: a revoked SNAT descriptor must not survive the delete and \
             re-SNAT to a port now owned by a different flow"
        );
    }

    // #6457: a deleted session carries no ingress ifindex, so the eviction
    // must walk EVERY binding of the worker — the flow may have been pinned
    // to any queue. Seed the revoked flow's descriptor in the SECOND
    // binding's cache (keyed on that binding's ingress ifindex) and assert
    // the walk reaches it; the first binding's still-live flow must survive
    // (no collateral invalidation of an unrelated key).
    #[test]
    fn delete_synced_invalidation_walks_every_binding() {
        let rg_epochs = reap_rg_epochs();
        let other_if = REAP_INGRESS_IF + 1;
        let mut binding_a = BindingWorker::new_for_mirror_test(0, 0, REAP_INGRESS_IF, 0);
        let mut binding_b = BindingWorker::new_for_mirror_test(1, 0, other_if, 0);
        let revoked = reap_key(56789);
        let live = reap_key(56790);
        insert_cache_entry_on_if(&mut binding_b, &revoked, None, other_if);
        insert_cache_entry(&mut binding_a, &live, None);
        assert!(cache_hits_on_if(
            &mut binding_b,
            &revoked,
            &rg_epochs,
            other_if
        ));
        assert!(cache_hits(&mut binding_a, &live, &rg_epochs));

        let mut bindings = [binding_a, binding_b];
        invalidate_flow_cache_slots_for_deleted_sessions(&mut bindings, &[revoked.clone()]);
        let [binding_a, binding_b] = &mut bindings;

        assert!(
            !cache_hits_on_if(binding_b, &revoked, &rg_epochs, other_if),
            "#6457: the revoked flow's slot must be evicted even when it \
             lives on a non-first binding (the delete carries no ifindex)"
        );
        assert!(
            cache_hits(binding_a, &live, &rg_epochs),
            "#6457: an unrelated live flow must survive the delete of a \
             different flow (no collateral invalidation)"
        );
    }
    // #12042 RED-before: the decap path replaces `meta.ingress_ifindex` with
    // the tunnel LOGICAL ifindex, while removal paths pass the PHYSICAL
    // `binding.ifindex`. Before the fix, insert and lookup used the logical
    // value for set placement, so invalidation by the physical binding could
    // not reach the tunnel entry; it survived reap and the reopened flow's
    // first ACK HIT the stale descriptor.
    const TUNNEL_LOGICAL_IF: i32 = 400;

    #[test]
    fn reaped_tunnel_flow_cache_slot_is_invalidated_12042() {
        let rg_epochs = reap_rg_epochs();
        let forwarding = ForwardingState::default();
        // The physical underlay binding that received the outer packet: its
        // `binding.ifindex` is what every removal path passes to
        // `invalidate_slot` today.
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, REAP_INGRESS_IF, 0);
        let key = reap_key(61001);
        insert_cache_entry_on_if(&mut binding, &key, None, TUNNEL_LOGICAL_IF);
        let cached = binding
            .flow
            .flow_cache
            .entries
            .iter()
            .flatten()
            .next()
            .expect("precondition: tunnel flow's descriptor is cached");
        assert_eq!(cached.ingress_ifindex, REAP_INGRESS_IF);
        assert_eq!(cached.logical_ingress_ifindex, TUNNEL_LOGICAL_IF);
        // `FlowCache::insert` receives the tunnel logical identity from the
        // decap-rebound packet metadata, but must retain the owning binding's
        // physical identity for set placement and removal-path invalidation.
        assert!(
            cache_hits_on_if(&mut binding, &key, &rg_epochs, TUNNEL_LOGICAL_IF),
            "precondition: the tunnel flow's descriptor is cached and hits"
        );

        reap_expired_sessions(
            std::slice::from_mut(&mut binding),
            &[expired(key.clone(), None)],
            &forwarding,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            1_000_000_000,
            0,
            &std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new()),
            &SharedSessionOwnerRgIndexes::default(),
        );

        assert!(
            !cache_hits_on_if(&mut binding, &key, &rg_epochs, TUNNEL_LOGICAL_IF),
            "#12042: a re-opened tunnel flow's first ACK must MISS the cache so \
             it re-runs full session lookup + policy (no stale-descriptor HIT)"
        );
        assert_eq!(
            binding.flow.flow_cache.entries.iter().flatten().count(),
            0,
            "#12042: the reaped tunnel flow's cache slot must be evicted \
             (entries_after_reap == 0)"
        );
    }

    #[test]
    fn delete_synced_tunnel_flow_cache_slot_is_invalidated_12042() {
        let rg_epochs = reap_rg_epochs();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, REAP_INGRESS_IF, 0);
        let key = reap_key(61002);
        insert_cache_entry_on_if(&mut binding, &key, None, TUNNEL_LOGICAL_IF);
        assert!(
            cache_hits_on_if(&mut binding, &key, &rg_epochs, TUNNEL_LOGICAL_IF),
            "precondition: the tunnel flow's descriptor is cached and hits"
        );

        invalidate_flow_cache_slots_for_deleted_sessions(
            std::slice::from_mut(&mut binding),
            &[key.clone()],
        );

        assert!(
            !cache_hits_on_if(&mut binding, &key, &rg_epochs, TUNNEL_LOGICAL_IF),
            "#12042: a revoked tunnel flow's next ACK must MISS the cache so \
             it re-runs full session lookup + policy (no stale-descriptor HIT)"
        );
        assert_eq!(
            binding.flow.flow_cache.entries.iter().flatten().count(),
            0,
            "#12042: the revoked tunnel flow's cache slot must be evicted"
        );
    }
    #[test]
    fn conntrack_delete_refusal_is_retained_and_revalidated_13671() {
        use crate::afxdp::bpf_map::global_tuple_gate;
        use crate::afxdp::bpf_map::{
            CONNTRACK_TEST_MAP_FD, conntrack_row_for_test,
            publish_bpf_conntrack_entry_with_source_nat,
        };
        use crate::afxdp::worker::SyncedSessionEntry;
        use crate::session::SessionTable;

        for (port, old_id, replacement_id) in [(62001, 71001, None), (62002, 71002, Some(71003))] {
            crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
            let key = reap_key(port);
            assert_eq!(
                publish_bpf_conntrack_entry_with_source_nat(
                    CONNTRACK_TEST_MAP_FD,
                    CONNTRACK_TEST_MAP_FD,
                    &key,
                    reap_decision(None),
                    &reap_metadata(),
                    0,
                    0,
                    old_id,
                    300,
                    SessionOrigin::ForwardFlow,
                    None,
                    crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED,
                ),
                crate::afxdp::bpf_map::ConntrackPublishResult::Written
            );
            let held = global_tuple_gate()
                .try_acquire_install(&key)
                .expect("test holds exclusive same-bare-tuple admission");
            let mut expired = expired(key.clone(), None);
            expired.key.routing_domain = 77;
            expired.session_id = old_id;
            let mut binding = BindingWorker::new_for_mirror_test(0, 0, REAP_INGRESS_IF, 0);
            let mut deferred = reap_expired_sessions(
                std::slice::from_mut(&mut binding),
                &[expired],
                &ForwardingState::default(),
                SteeringMap::unshared_for_test(-1),
                CONNTRACK_TEST_MAP_FD,
                CONNTRACK_TEST_MAP_FD,
                1_000_000_000,
                0,
                &std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new()),
                &SharedSessionOwnerRgIndexes::default(),
            );
            assert_eq!(deferred.len(), 1, "GateBusy must retain the delete");
            assert_eq!(
                conntrack_row_for_test(&key).unwrap().session_id,
                old_id,
                "the held row must remain untouched"
            );
            let mut sessions = SessionTable::new();
            sessions.defer_conntrack_deletes(std::mem::take(&mut deferred));
            let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
            shared_sessions.insert(
                key.clone(),
                SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,  sibling_last_seen_ns: 0, last_served_ns: 0, key: key.clone(),
                decision: reap_decision(None),
                metadata: reap_metadata(),
                persistent_lease_hold: None,
                source_nat_static: None,
                leak_incarnation: 0,
                origin: SessionOrigin::ForwardFlow,
                protocol: PROTO_TCP,
                tcp_flags: crate::tcp_flags::TCP_ACK,
                generation: 0,
                session_id: 0,
                tcp_close_class: 0, tcp_handshake_state: 0, rev_packets: 0u64, fwd_packets: 0, pptp_call_ids: 0, },
            );
            let unrelated_key = if replacement_id.is_none() {
                let unrelated_key = reap_key(port + 100);
                assert_eq!(
                    publish_bpf_conntrack_entry_with_source_nat(
                        CONNTRACK_TEST_MAP_FD,
                        CONNTRACK_TEST_MAP_FD,
                        &unrelated_key,
                        reap_decision(None),
                        &reap_metadata(),
                        0,
                        0,
                        old_id + 100,
                        300,
                        SessionOrigin::ForwardFlow,
                        None,
                        crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED,
                    ),
                    crate::afxdp::bpf_map::ConntrackPublishResult::Written
                );
                sessions.defer_conntrack_delete(crate::session::DeferredConntrackDelete {
                    key: unrelated_key.clone(),
                    session_id: old_id + 100,
                });
                Some(unrelated_key)
            } else {
                None
            };
            let shared_owner_rg_indexes =
                crate::afxdp::types::SharedSessionOwnerRgIndexes::default();
            crate::afxdp::worker::retry_deferred_conntrack_deletes(
                &mut sessions,
                CONNTRACK_TEST_MAP_FD,
                CONNTRACK_TEST_MAP_FD,
                &shared_sessions,
                &shared_owner_rg_indexes,
            );
            assert_eq!(
                conntrack_row_for_test(&key).unwrap().session_id,
                old_id,
                "a busy tuple remains deferred"
            );
            if let Some(unrelated_key) = unrelated_key {
                assert!(
                    conntrack_row_for_test(&unrelated_key).is_none(),
                    "one busy tuple must not block unrelated deferred deletes"
                );
            }
            let pending = sessions.take_deferred_conntrack_deletes();
            assert_eq!(pending.len(), 1, "only the busy tuple remains queued");
            assert_eq!(pending[0].key.bare_tuple(), key.bare_tuple());
            sessions.defer_conntrack_deletes(pending);
            drop(held);
            if let Some(replacement_id) = replacement_id {
                let mut replacement_key = key.clone();
                replacement_key.routing_domain = 99;
                assert_eq!(
                    publish_bpf_conntrack_entry_with_source_nat(
                        CONNTRACK_TEST_MAP_FD,
                        CONNTRACK_TEST_MAP_FD,
                        &replacement_key,
                        reap_decision(None),
                        &reap_metadata(),
                        0,
                        0,
                        replacement_id,
                        300,
                        SessionOrigin::ForwardFlow,
                        None,
                        crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED,
                    ),
                    crate::afxdp::bpf_map::ConntrackPublishResult::Written
                );
            }
            crate::afxdp::worker::retry_deferred_conntrack_deletes(
                &mut sessions,
                CONNTRACK_TEST_MAP_FD,
                CONNTRACK_TEST_MAP_FD,
                &shared_sessions,
                &shared_owner_rg_indexes,
            );
            assert!(
                sessions.take_deferred_conntrack_deletes().is_empty(),
                "completed or superseded deletes clear their retained work"
            );
            match replacement_id {
                Some(replacement_id) => assert_eq!(
                    conntrack_row_for_test(&key).unwrap().session_id,
                    replacement_id,
                    "retry must not delete a replacement incarnation"
                ),
                None => assert!(
                    conntrack_row_for_test(&key).is_none(),
                    "retry removes the original conntrack row after admission"
                ),
            }
        }
        crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
    }

    // #16491: a poisoned shared_sessions mutex must be recovered, not
    // re-panicked, and a shared row in a different scope sharing the
    // bare tuple must still fence the delete (the kernel conntrack row
    // is keyed by bare tuple alone, and close_delta_is_stale_incarnation
    // treats has_other_scope as stale for the same reason).
    #[test]
    fn conntrack_retry_recovers_poison_and_other_scope_fences_16491() {
        use crate::afxdp::bpf_map::{
            CONNTRACK_TEST_MAP_FD, conntrack_row_for_test,
            publish_bpf_conntrack_entry_with_source_nat,
        };
        use crate::afxdp::types::SharedSessionOwnerRgIndexes;
        use crate::afxdp::worker::SyncedSessionEntry;
        use crate::session::SessionTable;

        crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
        let key = reap_key(63001);
        assert_eq!(
            publish_bpf_conntrack_entry_with_source_nat(
                CONNTRACK_TEST_MAP_FD,
                CONNTRACK_TEST_MAP_FD,
                &key,
                reap_decision(None),
                &reap_metadata(),
                0,
                0,
                72001,
                300,
                SessionOrigin::ForwardFlow,
                None,
                crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED,
            ),
            crate::afxdp::bpf_map::ConntrackPublishResult::Written
        );
        // Shared replacement lives in a DIFFERENT scope (routing_domain
        // 99) with a different session_id, sharing the bare tuple. The
        // kernel conntrack row is keyed by bare tuple alone, so this
        // fences the delete exactly as the pre-fix scan did (and as
        // close_delta_is_stale_incarnation's has_other_scope arm does).
        let mut other_scope_key = key.clone();
        other_scope_key.routing_domain = 99;
        let indexes = SharedSessionOwnerRgIndexes::default();
        {
            let mut idx = crate::afxdp::shared_ops::lock_shared_recover(
                &indexes.bare_tuple_sessions,
            );
            idx.insert(&other_scope_key);
        }
        let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
        shared_sessions.insert(
            other_scope_key.clone(),
            SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,  sibling_last_seen_ns: 0, last_served_ns: 0, key: other_scope_key.clone(),
            decision: reap_decision(None),
            metadata: reap_metadata(),
            persistent_lease_hold: None,
            source_nat_static: None,
            leak_incarnation: 0,
            origin: SessionOrigin::ForwardFlow,
            protocol: PROTO_TCP,
            tcp_flags: crate::tcp_flags::TCP_ACK,
            generation: 0,
            session_id: 72002,
            tcp_close_class: 0, tcp_handshake_state: 0, rev_packets: 0u64, fwd_packets: 0, pptp_call_ids: 0, },
        );
        // Poison the shared shard mutex the way a prior worker panic would.
        shared_sessions.poison_all_shards_for_test();
        assert!(shared_sessions.lock().is_err(), "precondition: poisoned");
        let before = crate::afxdp::shared_ops::SHARED_SESSION_POISON_RECOVERIES
            .load(std::sync::atomic::Ordering::Relaxed);
        let mut sessions = SessionTable::new();
        sessions.defer_conntrack_delete(crate::session::DeferredConntrackDelete {
            key: key.clone(),
            session_id: 72001,
        });
        // Pre-fix this panics with "shared sessions poisoned".
        crate::afxdp::worker::retry_deferred_conntrack_deletes(
            &mut sessions,
            CONNTRACK_TEST_MAP_FD,
            CONNTRACK_TEST_MAP_FD,
            &shared_sessions,
            &indexes,
        );
        let after = crate::afxdp::shared_ops::SHARED_SESSION_POISON_RECOVERIES
            .load(std::sync::atomic::Ordering::Relaxed);
        assert!(after > before, "#16491: poison must be recovered and counted");
        assert_eq!(
            conntrack_row_for_test(&key).unwrap().session_id,
            72001,
            "#16491: other-scope shared row sharing the bare tuple must fence \
             the delete (kernel row is bare-tuple keyed)"
        );
        crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
    }

    // #16491: an exact-scope shared replacement with a different
    // session_id must still fence the delete (no fail-open weakening),
    // and the check must stay O(1) as the shared map grows.
    #[test]
    fn conntrack_retry_exact_scope_replacement_still_fences_16491() {
        use crate::afxdp::bpf_map::{
            CONNTRACK_TEST_MAP_FD, conntrack_row_for_test,
            publish_bpf_conntrack_entry_with_source_nat,
        };
        use crate::afxdp::types::SharedSessionOwnerRgIndexes;
        use crate::afxdp::worker::SyncedSessionEntry;
        use crate::session::SessionTable;

        crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
        let key = reap_key(63002);
        assert_eq!(
            publish_bpf_conntrack_entry_with_source_nat(
                CONNTRACK_TEST_MAP_FD,
                CONNTRACK_TEST_MAP_FD,
                &key,
                reap_decision(None),
                &reap_metadata(),
                0,
                0,
                72011,
                300,
                SessionOrigin::ForwardFlow,
                None,
                crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED,
            ),
            crate::afxdp::bpf_map::ConntrackPublishResult::Written
        );
        let indexes = SharedSessionOwnerRgIndexes::default();
        {
            let mut idx = crate::afxdp::shared_ops::lock_shared_recover(
                &indexes.bare_tuple_sessions,
            );
            idx.insert(&key);
            // Grow the shared population: the fence verdict must not
            // depend on scanning these unrelated rows.
            for i in 0..2000u16 {
                idx.insert(&reap_key(40000u16.wrapping_add(i)));
            }
        }
        let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
        for i in 0..2000u16 {
            let filler = reap_key(40000u16.wrapping_add(i));
            shared_sessions.insert(
                filler.clone(),
                SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,  sibling_last_seen_ns: 0, last_served_ns: 0, key: filler.clone(),
                decision: reap_decision(None),
                metadata: reap_metadata(),
                persistent_lease_hold: None,
                source_nat_static: None,
                leak_incarnation: 0,
                origin: SessionOrigin::ForwardFlow,
                protocol: PROTO_TCP,
                tcp_flags: crate::tcp_flags::TCP_ACK,
                generation: 0,
                session_id: 90000 + u64::from(i),
                tcp_close_class: 0, tcp_handshake_state: 0, rev_packets: 0u64, fwd_packets: 0, pptp_call_ids: 0, },
            );
        }
        shared_sessions.insert(
            key.clone(),
            SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,  sibling_last_seen_ns: 0, last_served_ns: 0, key: key.clone(),
            decision: reap_decision(None),
            metadata: reap_metadata(),
            persistent_lease_hold: None,
            source_nat_static: None,
            leak_incarnation: 0,
            origin: SessionOrigin::ForwardFlow,
            protocol: PROTO_TCP,
            tcp_flags: crate::tcp_flags::TCP_ACK,
            generation: 0,
            session_id: 72012,
            tcp_close_class: 0, tcp_handshake_state: 0, rev_packets: 0u64, fwd_packets: 0, pptp_call_ids: 0, },
        );
        let mut sessions = SessionTable::new();
        sessions.defer_conntrack_delete(crate::session::DeferredConntrackDelete {
            key: key.clone(),
            session_id: 72011,
        });
        crate::afxdp::worker::retry_deferred_conntrack_deletes(
            &mut sessions,
            CONNTRACK_TEST_MAP_FD,
            CONNTRACK_TEST_MAP_FD,
            &shared_sessions,
            &indexes,
        );
        assert_eq!(
            conntrack_row_for_test(&key).unwrap().session_id,
            72011,
            "#16491: exact-scope replacement must fence the delete (row survives)"
        );
        crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
    }

    // ---- #18780: the #16223 replica fence as ONE shared-map pass per call ----

    fn udp_replica_key(i: u32) -> SessionKey {
        SessionKey {
            protocol: crate::ip_proto::PROTO_UDP,
            src_ip: IpAddr::V4(Ipv4Addr::from(0x0a3d_0000u32 + i)),
            src_port: 40_000,
            dst_port: 9,
            ..reap_key(0)
        }
    }

    fn shared_row(key: &SessionKey, session_id: u64, handshake_wire: u8) -> SyncedSessionEntry {
        SyncedSessionEntry {
            protocol: key.protocol,
            tcp_handshake_state: handshake_wire,
            ..serving_shared_entry(key, session_id)
        }
    }

    fn fence_rows_visited() -> u64 {
        super::super::gc_teardown::REPLICA_FENCE_ROWS_VISITED_18780.with(|c| c.get())
    }

    /// #18780: the reap of C WorkerLocalImport replicas against a shared map of
    /// N rows must read each shared row once per call (O(N + C)), not once per
    /// replica (O(N x C)). That per-replica scan under the node-global lock
    /// was the quadratic left on master after #18663: at T0+120 the authoring
    /// node's 5/6 WorkerLocalImport rows each scanned the whole map. UDP rows
    /// are never Established here, so `any()` never short-circuited.
    /// Decisions unchanged: none of these replicas has a serving Established
    /// row, so every one is torn down (its descriptor evicted).
    /// RED on master (with the test-only visit counter): C x N visits.
    #[test]
    fn replica_fence_reads_shared_map_once_per_reap_call_18780() {
        let rg_epochs = reap_rg_epochs();
        let forwarding = ForwardingState::default();
        let shared_rows = 512u32;
        let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
        let nat_map = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
        let wire_map = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
        let indexes = SharedSessionOwnerRgIndexes::default();
        for i in 0..shared_rows {
            let key = udp_replica_key(10_000 + i);
            crate::afxdp::shared_ops::publish_shared_session(
                &shared,
                &nat_map,
                &wire_map,
                &indexes,
                &shared_row(&key, 90_000 + u64::from(i), 0),
            );
        }
        for replicas in [64u32, 256] {
            let mut binding = BindingWorker::new_for_mirror_test(0, 0, REAP_INGRESS_IF, 0);
            let mut expired = Vec::new();
            for i in 0..replicas {
                let key = udp_replica_key(i);
                insert_cache_entry(&mut binding, &key, None);
                expired.push(expired_replica(key, 70_000 + u64::from(i)));
            }
            let before = fence_rows_visited();
            reap_expired_sessions(
                std::slice::from_mut(&mut binding),
                &expired,
                &forwarding,
                SteeringMap::unshared_for_test(-1),
                -1,
                -1,
                1_000_000_000,
                0,
                &shared,
                &indexes,
            );
            let visited = fence_rows_visited() - before;
            assert!(
                visited <= u64::from(shared_rows),
                "#18780: {replicas} replica reaps read {visited} shared rows (map holds {shared_rows}); \
                 the fence must be one pass per call, not one per replica"
            );
            for e in &expired {
                assert!(
                    !cache_hits(&mut binding, &e.key, &rg_epochs),
                    "#18780: an unserved replica is still torn down"
                );
            }
        }
    }

    /// #18780 pin: a UDP shared row CAN carry the Established wire on master,
    /// through production code. The ct-slice collector
    /// (`SessionTable::established_forward_slice`) is protocol-blind: any
    /// forward row that is established, not pending, not closing and has
    /// `rev_packets > 0` (an answered UDP flow qualifies), and its keys feed
    /// `restamp_shared_handshakes_established`. Today's fence then matches a
    /// UDP WorkerLocalImport replica with the same session id and skips its
    /// teardown. The batched fence keeps that decision exactly, so a "skip the
    /// fence for non-TCP" shortcut reds here. Control: a different tuple is
    /// torn down.
    #[test]
    fn udp_shared_row_in_established_keeps_todays_fence_decision_18780() {
        let rg_epochs = reap_rg_epochs();
        let forwarding = ForwardingState::default();
        let key = udp_replica_key(7);
        let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
        let nat_map = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
        let wire_map = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
        let indexes = SharedSessionOwnerRgIndexes::default();
        crate::afxdp::shared_ops::publish_shared_session(
            &shared,
            &nat_map,
            &wire_map,
            &indexes,
            &shared_row(&key, 8_780, 0),
        );
        // The production chain, on a serving worker's table: an answered UDP
        // flow -> ct-slice collector -> shared Established restamp.
        let mut table = crate::session::SessionTable::new();
        let reverse = crate::session::reverse_session_key(&key, NatDecision::default());
        assert!(table.install_with_protocol(
            key.clone(),
            reap_decision(None),
            reap_metadata(),
            1_000_000_000,
            crate::ip_proto::PROTO_UDP,
            0,
        ));
        let mut reverse_md = reap_metadata();
        reverse_md.is_reverse = true;
        assert!(table.install_with_protocol(
            reverse.clone(),
            reap_decision(None),
            reverse_md,
            1_000_000_000,
            crate::ip_proto::PROTO_UDP,
            0,
        ));
        assert!(table.lookup(&reverse, 2_000_000_000, 0).is_some(), "premise: the reply hits");
        table.account_packet(&reverse, 100, 0, 0);
        let mut established = Vec::new();
        let _ = table.established_forward_slice(0, 64, &mut established);
        assert!(
            established.iter().any(|(k, _)| *k == key),
            "premise: the ct-slice collector takes an answered UDP forward row"
        );
        let _ = crate::afxdp::shared_ops::restamp_shared_handshakes_established(
            &shared,
            &established,
        );
        assert_eq!(
            shared.lock().unwrap().get(&key).map(|e| e.tcp_handshake_state),
            Some(crate::session::TcpHandshakeState::Established.to_wire()),
            "premise: the ct-slice restamp stamps the UDP shared row Established"
        );
        let other = udp_replica_key(8);
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, REAP_INGRESS_IF, 0);
        insert_cache_entry(&mut binding, &key, None);
        insert_cache_entry(&mut binding, &other, None);
        // `other` has the same session id but its own tuple: no row matches.
        reap_expired_sessions(
            std::slice::from_mut(&mut binding),
            &[expired_replica(key.clone(), 8_780), expired_replica(other.clone(), 8_780)],
            &forwarding,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            1_000_000_000,
            0,
            &shared,
            &indexes,
        );
        assert!(
            cache_hits(&mut binding, &key, &rg_epochs),
            "#18780: a UDP replica whose shared row is Established stays fenced (today's decision)"
        );
        assert!(
            !cache_hits(&mut binding, &other, &rg_epochs),
            "#18780 control: a replica with no matching row is torn down"
        );
    }

    /// #18780: the batched fence is the per-replica predicate, arm by arm, in
    /// ONE call: fenced iff origin is WorkerLocalImport, session id is nonzero
    /// and equal, the shared row is Established, and its stored key or its
    /// derived reverse key has the replica's bare tuple. Each negative row
    /// differs from a fenced one in exactly one arm.
    #[test]
    fn batched_fence_matches_the_per_replica_predicate_18780() {
        let rg_epochs = reap_rg_epochs();
        let forwarding = ForwardingState::default();
        let established = crate::session::TcpHandshakeState::Established.to_wire();
        let opening = crate::session::TcpHandshakeState::Opening.to_wire();
        let direct = reap_key(41_001);
        let alias_forward = reap_key(41_002);
        let alias = crate::session::reverse_session_key(&alias_forward, NatDecision::default());
        let opening_row = reap_key(41_003);
        let zero_id = reap_key(41_004);
        let not_replica = reap_key(41_005);
        let other_id = reap_key(41_006);
        // A shared row in another routing domain still matches: the fence
        // compares bare tuples (today's predicate, kept exactly).
        let other_domain_row = SessionKey {
            routing_domain: 9,
            ..reap_key(41_007)
        };
        let other_domain = reap_key(41_007);
        let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
        let nat_map = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
        let wire_map = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
        let indexes = SharedSessionOwnerRgIndexes::default();
        for entry in [
            shared_row(&direct, 1, established),
            shared_row(&alias_forward, 2, established),
            shared_row(&opening_row, 3, opening),
            shared_row(&zero_id, 0, established),
            shared_row(&not_replica, 5, established),
            shared_row(&other_id, 6, established),
            shared_row(&other_domain_row, 7, established),
        ] {
            crate::afxdp::shared_ops::publish_shared_session(
                &shared, &nat_map, &wire_map, &indexes, &entry,
            );
        }
        let cases: [(&SessionKey, ExpiredSession, bool, &str); 7] = [
            (&direct, expired_replica(direct.clone(), 1), true, "direct key"),
            (&alias, expired_replica(alias.clone(), 2), true, "derived reverse key"),
            (&opening_row, expired_replica(opening_row.clone(), 3), false, "row not Established"),
            (&zero_id, expired_replica(zero_id.clone(), 0), false, "session id 0"),
            (
                &not_replica,
                ExpiredSession {
                    session_id: 5,
                    ..expired(not_replica.clone(), None)
                },
                false,
                "not a WorkerLocalImport replica",
            ),
            (&other_id, expired_replica(other_id.clone(), 66), false, "different session id"),
            (&other_domain, expired_replica(other_domain.clone(), 7), true, "bare tuple across domains"),
        ];
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, REAP_INGRESS_IF, 0);
        for (key, _, _, _) in &cases {
            insert_cache_entry(&mut binding, key, None);
        }
        let batch: Vec<ExpiredSession> = cases.iter().map(|(_, e, _, _)| e.clone()).collect();
        reap_expired_sessions(
            std::slice::from_mut(&mut binding),
            &batch,
            &forwarding,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            1_000_000_000,
            0,
            &shared,
            &indexes,
        );
        for (key, _, fenced, arm) in &cases {
            assert_eq!(
                cache_hits(&mut binding, key, &rg_epochs),
                *fenced,
                "#18780: fence decision for `{arm}` must equal the per-replica predicate"
            );
        }
    }

    /// #18780 (R8 F1): the batched fence's MULTI-ROW accounting. In
    /// production both halves of a WorkerLocalImport replica carry the
    /// serving session's id and expire in the same tick, and
    /// `restamp_shared_handshakes_established` stamps BOTH shared rows
    /// Established. So one session id has two candidates, and each candidate
    /// is matched by two shared rows (directly, and through the other row's
    /// derived reverse key). Every replica must stay fenced:
    /// - both rows Established: the `fenced[idx]` skip keeps a candidate's
    ///   second match from decrementing `unresolved` again. Without it the
    ///   pass breaks once half the rows are visited and leaves the remaining
    ///   sessions' replicas to the full teardown (#16223). The candidate count
    ///   is EVEN on purpose: with an odd count the double decrement wraps
    ///   past zero (release has no overflow checks) and hides the defect.
    /// - forward row only: the reverse replica is matched only through the
    ///   forward row's derived reverse key, so every same-id candidate must
    ///   be considered, not only the first.
    /// Sessions are many (32) so FxHash visit order cannot happen to cover
    /// every session before an early break. A replica with no serving row is
    /// torn down in a separate call (its candidate would make the count odd).
    #[test]
    fn batched_fence_keeps_every_replica_of_paired_sessions_18780() {
        let rg_epochs = reap_rg_epochs();
        let forwarding = ForwardingState::default();
        let established = crate::session::TcpHandshakeState::Established.to_wire();
        const SESSIONS: u32 = 32;
        for both_rows_established in [true, false] {
            let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
            let nat_map = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
            let wire_map = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
            let indexes = SharedSessionOwnerRgIndexes::default();
            let mut batch = Vec::new();
            let mut binding = BindingWorker::new_for_mirror_test(0, 0, REAP_INGRESS_IF, 0);
            for s in 0..SESSIONS {
                let id = 50_000 + u64::from(s);
                let forward = udp_replica_key(20_000 + s);
                let reverse = crate::session::reverse_session_key(&forward, NatDecision::default());
                crate::afxdp::shared_ops::publish_shared_session(
                    &shared,
                    &nat_map,
                    &wire_map,
                    &indexes,
                    &shared_row(&forward, id, established),
                );
                let mut reverse_row = shared_row(
                    &reverse,
                    id,
                    if both_rows_established { established } else { 0 },
                );
                reverse_row.metadata.is_reverse = true;
                crate::afxdp::shared_ops::publish_shared_session(
                    &shared,
                    &nat_map,
                    &wire_map,
                    &indexes,
                    &reverse_row,
                );
                for key in [&forward, &reverse] {
                    insert_cache_entry(&mut binding, key, None);
                    batch.push(expired_replica(key.clone(), id));
                }
            }
            assert_eq!(batch.len() % 2, 0, "premise: an even candidate count");
            reap_expired_sessions(
                std::slice::from_mut(&mut binding),
                &batch,
                &forwarding,
                SteeringMap::unshared_for_test(-1),
                -1,
                -1,
                1_000_000_000,
                0,
                &shared,
                &indexes,
            );
            let unfenced: Vec<String> = batch
                .iter()
                .filter(|e| !cache_hits(&mut binding, &e.key, &rg_epochs))
                .map(|e| format!("id {} {}", e.session_id, if e.key.src_port == 9 { "rev" } else { "fwd" }))
                .collect();
            assert!(
                unfenced.is_empty(),
                "#18780 (R8 F1, both rows Established = {both_rows_established}): {} of {} served \
                 replicas lost the #16223 fence and were torn down: {unfenced:?}",
                unfenced.len(),
                batch.len()
            );
            // Control, same shared map: a replica with no serving row is torn down.
            let orphan = udp_replica_key(29_999);
            insert_cache_entry(&mut binding, &orphan, None);
            reap_expired_sessions(
                std::slice::from_mut(&mut binding),
                &[expired_replica(orphan.clone(), 49_999)],
                &forwarding,
                SteeringMap::unshared_for_test(-1),
                -1,
                -1,
                1_000_000_000,
                0,
                &shared,
                &indexes,
            );
            assert!(
                !cache_hits(&mut binding, &orphan, &rg_epochs),
                "#18780 control: an unserved replica is still torn down"
            );
        }
    }

    /// #19045 (Item 3): the #16223 replica fence must be O(1) in total shared
    /// table size N via `SharedSessionOwnerRgIndexes::session_id_keys`, maintain
    /// exact index consistency across publish/replace/remove/clear, and match
    /// the full-table predicate across every arm (including multi-key sessions
    /// and NAT reverse keys).
    #[test]
    fn replica_fence_keyed_lookup_is_o1_in_table_size_and_maintains_index_19045() {
        let rg_epochs = reap_rg_epochs();
        let forwarding = ForwardingState::default();
        let established = crate::session::TcpHandshakeState::Established.to_wire();
        let opening = crate::session::TcpHandshakeState::Opening.to_wire();

        // Part 1: index maintenance across publish, same-id republish, cross-id
        // replacement (id -> new_id, id -> 0, 0 -> id), multi-key sessions
        // (forward + reverse + forward-wire alias in shared_sessions),
        // remove_shared_session_if (Declined vs Removed), and clear.
        {
            let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
            let nat_map = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
            let wire_map = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
            let indexes = SharedSessionOwnerRgIndexes::default();

            let k1 = reap_key(45_001);
            let k1_nat = NatDecision {
                rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))),
                rewrite_src_port: Some(50_001),
                ..NatDecision::default()
            };
            let k1_rev = crate::session::reverse_session_key(&k1, k1_nat);
            let k1_wire = crate::session::forward_wire_key(&k1, k1_nat);
            assert_ne!(
                k1_wire, k1,
                "premise: SNAT produces distinct forward-wire key"
            );

            let mut fwd = shared_row(&k1, 1001, established);
            fwd.decision.nat = k1_nat;
            let mut rev = shared_row(&k1_rev, 1001, established);
            rev.metadata.is_reverse = true;
            let wire = shared_row(&k1_wire, 1001, established);

            for e in [&fwd, &rev, &wire] {
                crate::afxdp::shared_ops::publish_shared_session(
                    &shared, &nat_map, &wire_map, &indexes, e,
                );
            }
            {
                let idx = indexes.session_id_keys.lock().unwrap();
                assert_eq!(idx.id_count(), 1);
                assert_eq!(
                    idx.total_key_count(),
                    3,
                    "fwd + rev + wire alias all indexed under id 1001"
                );
            }

            // Same-id republish must not duplicate keys in the index.
            crate::afxdp::shared_ops::publish_shared_session(
                &shared, &nat_map, &wire_map, &indexes, &fwd,
            );
            assert_eq!(
                indexes.session_id_keys.lock().unwrap().total_key_count(),
                3,
                "same-id republish must be idempotent"
            );

            // Replace k1 with a new incarnation id 1002: old id 1001 loses k1,
            // new id 1002 gains k1.
            let mut fwd_new = fwd.clone();
            fwd_new.session_id = 1002;
            crate::afxdp::shared_ops::publish_shared_session(
                &shared, &nat_map, &wire_map, &indexes, &fwd_new,
            );
            {
                let idx = indexes.session_id_keys.lock().unwrap();
                assert_eq!(idx.id_count(), 2);
                assert_eq!(idx.keys(1001).map(|s| s.len()), Some(2));
                assert_eq!(idx.keys(1002).map(|s| s.len()), Some(1));
            }

            // Replace k1 with id 0: removes k1 from 1002 and never indexes id 0.
            let mut fwd_zero = fwd.clone();
            fwd_zero.session_id = 0;
            crate::afxdp::shared_ops::publish_shared_session(
                &shared, &nat_map, &wire_map, &indexes, &fwd_zero,
            );
            {
                let idx = indexes.session_id_keys.lock().unwrap();
                assert_eq!(idx.id_count(), 1);
                assert!(idx.keys(1002).is_none());
                assert!(idx.keys(0).is_none());
            }

            // Replace k1 from 0 -> 1003: re-indexes under 1003.
            let mut fwd_re = fwd.clone();
            fwd_re.session_id = 1003;
            crate::afxdp::shared_ops::publish_shared_session(
                &shared, &nat_map, &wire_map, &indexes, &fwd_re,
            );
            assert_eq!(
                indexes
                    .session_id_keys
                    .lock()
                    .unwrap()
                    .keys(1003)
                    .map(|s| s.len()),
                Some(1)
            );

            // Declined conditional removal leaves index untouched.
            let declined = crate::afxdp::shared_ops::remove_shared_session_if(
                &shared,
                &nat_map,
                &wire_map,
                &indexes,
                &k1,
                |_| false,
            );
            assert!(matches!(
                declined,
                crate::afxdp::shared_ops::SharedRemoval::Declined
            ));
            assert_eq!(
                indexes
                    .session_id_keys
                    .lock()
                    .unwrap()
                    .keys(1003)
                    .map(|s| s.len()),
                Some(1)
            );

            // Accepted removal cleans up 1003 completely.
            crate::afxdp::shared_ops::remove_shared_session(
                &shared, &nat_map, &wire_map, &indexes, &k1,
            );
            assert!(indexes.session_id_keys.lock().unwrap().keys(1003).is_none());

            // Verify NAT derived-reverse fencing works for id 1001 while k1_fwd
            // was replaced/removed (only rev + wire remain under 1001), AND
            // verify old id 1002 (no longer in shared) is NOT fenced!
            let mut binding = BindingWorker::new_for_mirror_test(0, 0, REAP_INGRESS_IF, 0);
            insert_cache_entry(&mut binding, &k1_rev, None);
            insert_cache_entry(&mut binding, &k1, None);
            reap_expired_sessions(
                std::slice::from_mut(&mut binding),
                &[
                    expired_replica(k1_rev.clone(), 1001),
                    expired_replica(k1.clone(), 1002),
                ],
                &forwarding,
                SteeringMap::unshared_for_test(-1),
                -1,
                -1,
                1_000_000_000,
                0,
                &shared,
                &indexes,
            );
            assert!(
                cache_hits(&mut binding, &k1_rev, &rg_epochs),
                "#19045: surviving rev row under id 1001 must fence its replica"
            );
            assert!(
                !cache_hits(&mut binding, &k1, &rg_epochs),
                "#19045: replaced/removed incarnation id 1002 must NOT fence its replica"
            );

            // Wholesale clear empties the index completely.
            indexes.clear(&shared, &wire_map);
            {
                let idx = indexes.session_id_keys.lock().unwrap();
                assert_eq!(idx.id_count(), 0);
                assert_eq!(idx.total_key_count(), 0);
            }
        }

        // Part 2: scaling invariance in total shared table size N.
        // At both N=512 and N=8192 background rows:
        // - 256 unserved replicas visit ZERO shared rows (pure O(1) index misses);
        // - 256 served replicas (128 pairs) visit <= 256 shared rows regardless of N;
        // - every fence decision matches the exact reference full-scan oracle.
        for background_rows in [512u32, 8_192u32] {
            let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
            let nat_map = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
            let wire_map = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
            let indexes = SharedSessionOwnerRgIndexes::default();
            for i in 0..background_rows {
                let k = udp_replica_key(100_000 + i);
                let stage = if i % 2 == 0 { established } else { opening };
                crate::afxdp::shared_ops::publish_shared_session(
                    &shared,
                    &nat_map,
                    &wire_map,
                    &indexes,
                    &shared_row(&k, 900_000 + u64::from(i), stage),
                );
            }

            // 256 unserved replicas -> 0 shared rows visited!
            let mut binding = BindingWorker::new_for_mirror_test(0, 0, REAP_INGRESS_IF, 0);
            let mut unserved = Vec::with_capacity(256);
            for i in 0..256u32 {
                let k = udp_replica_key(i);
                insert_cache_entry(&mut binding, &k, None);
                unserved.push(expired_replica(k, 700_000 + u64::from(i)));
            }
            let before = fence_rows_visited();
            reap_expired_sessions(
                std::slice::from_mut(&mut binding),
                &unserved,
                &forwarding,
                SteeringMap::unshared_for_test(-1),
                -1,
                -1,
                1_000_000_000,
                0,
                &shared,
                &indexes,
            );
            let visited_unserved = fence_rows_visited() - before;
            assert_eq!(
                visited_unserved, 0,
                "#19045: at N={background_rows} shared rows, 256 unserved replicas visited \
                 {visited_unserved} rows instead of 0 (must be O(1) in table size)"
            );
            for e in &unserved {
                assert!(!cache_hits(&mut binding, &e.key, &rg_epochs));
            }

            // Publish 128 served NAT pairs (256 replicas) into the SAME large map.
            let mut served_batch = Vec::with_capacity(256);
            let mut served_binding = BindingWorker::new_for_mirror_test(0, 0, REAP_INGRESS_IF, 0);
            for s in 0..128u32 {
                let id = 800_000 + u64::from(s);
                let fwd = udp_replica_key(50_000 + s);
                let nat = NatDecision {
                    rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20))),
                    rewrite_src_port: Some(30_000 + s as u16),
                    ..NatDecision::default()
                };
                let rev = crate::session::reverse_session_key(&fwd, nat);
                let mut f_row = shared_row(&fwd, id, established);
                f_row.decision.nat = nat;
                crate::afxdp::shared_ops::publish_shared_session(
                    &shared, &nat_map, &wire_map, &indexes, &f_row,
                );
                for k in [&fwd, &rev] {
                    insert_cache_entry(&mut served_binding, k, None);
                    served_batch.push(expired_replica(k.clone(), id));
                }
            }
            let before = fence_rows_visited();
            reap_expired_sessions(
                std::slice::from_mut(&mut served_binding),
                &served_batch,
                &forwarding,
                SteeringMap::unshared_for_test(-1),
                -1,
                -1,
                1_000_000_000,
                0,
                &shared,
                &indexes,
            );
            let visited_served = fence_rows_visited() - before;
            assert!(
                visited_served <= 128,
                "#19045: at N={background_rows} shared rows, 128 served pairs (256 replicas) \
                 visited {visited_served} shared rows (expected <= 128, O(1) in table size)"
            );
            for e in &served_batch {
                assert!(
                    cache_hits(&mut served_binding, &e.key, &rg_epochs),
                    "#19045: served NAT pair replica must stay fenced at N={background_rows}"
                );
            }
        }
    }

    /// #18780 (R7 F1): a budget cut must never split a forward/reverse pair
    /// whose halves are both due in the pass. A reverse row owes no Close: its
    /// shared copy and steering rows are retired by the FORWARD's Close
    /// (`session_delta.rs`). Were the cut to fall between the halves, the
    /// reaped reverse would miss locally as `Absent` (not `IdleCrossed`) and
    /// `lookup_session_across_scopes_with_shared_and_payload` would resolve a
    /// reply through its still-published shared copy for the inter-call window,
    /// against #10419 (`housekeeping.rs`). Two hint orders, both legal
    /// (bucket order follows handle/touch order):
    /// - R7's: one lone row, then pairs with the reverse hint first, so the
    ///   256th reap lands on a reverse;
    /// - every reverse first, then every forward: a cut there strands 144
    ///   pairs at once.
    /// After EVERY call: no pair is left reverse-reaped / forward-present, every
    /// reaped reverse's forward was reaped and Closed in the SAME call, and one
    /// call reaps at most `2 * EXPIRY_PASS_MAX_REAPS` rows. The control: a
    /// split pair (the RED shape) resolves the reaped reverse through shared.
    /// RED at 956417850a (R7: exactly one split pair in the first order).
    #[test]
    fn budget_cut_never_splits_a_due_pair_18780() {
        use crate::session::SessionExpiryProbe as P;
        const SEC: u64 = 1_000_000_000;
        const PAIRS: u32 = 200;
        let t0 = 1_000 * SEC;
        let udp = crate::ip_proto::PROTO_UDP;
        for reverses_first in [false, true] {
            let mut table = crate::session::SessionTable::new();
            let mut reverse_md = reap_metadata();
            reverse_md.is_reverse = true;
            let pairs: Vec<(SessionKey, SessionKey)> = (0..PAIRS)
                .map(|i| {
                    let forward = udp_replica_key(i);
                    let reverse =
                        crate::session::reverse_session_key(&forward, NatDecision::default());
                    (forward, reverse)
                })
                .collect();
            let install = |table: &mut crate::session::SessionTable, key: &SessionKey, md| {
                assert!(table.install_with_protocol(key.clone(), reap_decision(None), md, t0, udp, 0));
            };
            if reverses_first {
                for (_, reverse) in &pairs {
                    install(&mut table, reverse, reverse_md.clone());
                }
                for (forward, _) in &pairs {
                    install(&mut table, forward, reap_metadata());
                }
            } else {
                install(&mut table, &udp_replica_key(900_000), reap_metadata());
                for (forward, reverse) in &pairs {
                    install(&mut table, reverse, reverse_md.clone());
                    install(&mut table, forward, reap_metadata());
                }
            }
            let _ = table.drain_deltas(usize::MAX);
            let _ = table.expire_stale_entries(t0);
            let now = t0 + 61 * SEC;
            let state = |t: &crate::session::SessionTable, k: &SessionKey| match t
                .probe_with_origin_expiry(k, now)
            {
                P::Live(_) => 'L',
                P::IdleCrossed => 'X',
                P::Absent => 'A',
            };
            let mut calls = 0u64;
            let mut cut_calls = 0usize;
            let mut completions = 0usize;
            loop {
                calls += 1;
                assert!(calls <= 16, "drain bound (order reverses_first={reverses_first})");
                let reaped = table.expire_stale_entries(now + calls * 1_000);
                let stats = table.last_pop_stats();
                cut_calls += stats.budget_cuts;
                completions += stats.pair_completions;
                assert!(
                    reaped.len() <= 2 * crate::session::EXPIRY_PASS_MAX_REAPS,
                    "#18780: call {calls} reaped {} rows (bound 2 x cap)",
                    reaped.len()
                );
                let closed: Vec<SessionKey> = table
                    .drain_deltas(usize::MAX)
                    .into_iter()
                    .filter(|d| d.kind == crate::session::SessionDeltaKind::Close)
                    .map(|d| d.key)
                    .collect();
                for (forward, reverse) in &pairs {
                    let pair_state = (state(&table, reverse), state(&table, forward));
                    assert_ne!(
                        pair_state,
                        ('A', 'X'),
                        "#18780 (R7 F1, reverses_first={reverses_first}): after call {calls} the \
                         reverse half is reaped while its forward is still crossed and un-Closed"
                    );
                    if reaped.iter().any(|e| e.key == *reverse) {
                        assert!(
                            closed.contains(forward),
                            "#18780 (R7 F1): a reverse reaped in call {calls} must have its \
                             forward Closed in the SAME call (that Close retires its shared copy)"
                        );
                    }
                }
                if !table.expiry_backlog() {
                    break;
                }
            }
            assert_eq!(table.len(), 0, "premise: the whole cohort drained");
            assert_eq!(cut_calls, 1, "premise: exactly one call was cut by the budget");
            assert!(
                completions > 0,
                "premise: the cut fell mid-pair, so pair completion ran (order reverses_first={reverses_first})"
            );
        }
        // Control, the RED shape: a reverse reaped while its forward is only
        // crossed resolves through the still-published shared copy, which is
        // exactly what pair completion prevents.
        let mut table = crate::session::SessionTable::new();
        let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
        let shared_nat = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
        let shared_wire = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
        let indexes = SharedSessionOwnerRgIndexes::default();
        let forward = udp_replica_key(7);
        let reverse = crate::session::reverse_session_key(&forward, NatDecision::default());
        let mut reverse_md = reap_metadata();
        reverse_md.is_reverse = true;
        // The forward half is local and crossed; the reverse half is gone
        // locally (as a reap leaves it) and still published in shared.
        assert!(table.install_with_protocol(forward.clone(), reap_decision(None), reap_metadata(), t0, udp, 0));
        let mut reverse_row = shared_row(&reverse, 0, 0);
        reverse_row.metadata = reverse_md;
        shared.lock().unwrap().insert(reverse.clone(), reverse_row);
        let now = t0 + 61 * SEC;
        assert!(
            matches!(table.probe_with_origin_expiry(&reverse, now), P::Absent)
                && matches!(table.probe_with_origin_expiry(&forward, now), P::IdleCrossed),
            "control premise: the split shape (reverse Absent, forward crossed)"
        );
        let resolves = crate::afxdp::shared_ops::lookup_session_across_scopes_with_shared_and_payload(
            &mut table,
            &shared,
            &shared_nat,
            &shared_wire,
            &indexes,
            &reverse,
            now,
            0,
            0,
        )
        .is_some();
        assert!(
            resolves,
            "#18780 control: a split pair's reaped reverse resolves through its shared copy"
        );
    }

    /// #19037: a locally authored pair whose expiry deadlines straddle a GC
    /// tick (reverse due in tick `k - 1`, forward deadline inside tick `k ==
    /// now_tick` and already passed) must reap BOTH halves and emit the
    /// forward's Close in ONE uncut pass so Close teardown retires the
    /// reverse's shared copy before the worker polls another packet (#10419).
    ///
    /// RED on pre-fix code (`da10ba348f`): one pass at `t0 + 61.3 s` gives
    /// `reaped=1 cuts=0 closes=0 reverse=A forward=X` and
    /// `reverse_lookup_hits_shared=true`.
    #[test]
    fn straddling_pair_reaped_reverse_never_resolves_via_shared_19037() {
        use crate::session::SessionExpiryProbe as P;
        const SEC: u64 = 1_000_000_000;
        const MS: u64 = 1_000_000;
        let t0 = 1_000 * SEC;
        let udp = crate::ip_proto::PROTO_UDP;

        let mut table = crate::session::SessionTable::new();
        let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
        let shared_nat = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
        let shared_wire = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
        let indexes = SharedSessionOwnerRgIndexes::default();

        let forward = udp_replica_key(19_037);
        let reverse = crate::session::reverse_session_key(&forward, NatDecision::default());
        let mut reverse_md = reap_metadata();
        reverse_md.is_reverse = true;

        assert!(table.install_with_protocol(
            reverse.clone(),
            reap_decision(None),
            reverse_md.clone(),
            t0,
            udp,
            0,
        ));
        assert!(table.install_with_protocol(
            forward.clone(),
            reap_decision(None),
            reap_metadata(),
            t0 + 1_100 * MS,
            udp,
            0,
        ));
        let _ = table.drain_deltas(usize::MAX);
        let _ = table.expire_stale_entries(t0);

        // Publish both halves in shared_sessions, mirroring live session install.
        {
            let mut guard = shared.lock().unwrap();
            let fwd_row = shared_row(&forward, 19_037, 0);
            let mut rev_row = shared_row(&reverse, 19_037, 0);
            rev_row.metadata = reverse_md;
            guard.insert(forward.clone(), fwd_row);
            guard.insert(reverse.clone(), rev_row);
        }

        let now = t0 + 61_300 * MS;
        let reaped = table.expire_stale_entries(now);
        let stats = table.last_pop_stats();
        let closes: Vec<_> = table
            .drain_deltas(usize::MAX)
            .into_iter()
            .filter(|d| d.kind == crate::session::SessionDeltaKind::Close)
            .collect();

        // Mirror `session_delta.rs` Close teardown: each emitted forward Close
        // retires both the forward key and its derived reverse key from shared.
        for delta in &closes {
            let rev_key = crate::session::reverse_session_key(&delta.key, delta.decision.nat);
            crate::afxdp::shared_ops::remove_shared_session(
                &shared,
                &shared_nat,
                &shared_wire,
                &indexes,
                &delta.key,
            );
            crate::afxdp::shared_ops::remove_shared_session(
                &shared,
                &shared_nat,
                &shared_wire,
                &indexes,
                &rev_key,
            );
        }

        let reverse_lookup_hits_shared =
            crate::afxdp::shared_ops::lookup_session_across_scopes_with_shared_and_payload(
                &mut table,
                &shared,
                &shared_nat,
                &shared_wire,
                &indexes,
                &reverse,
                now,
                0,
                0,
            )
            .is_some();

        assert_eq!(stats.budget_cuts, 0, "premise: uncut pass");
        assert_eq!(
            reaped.len(),
            2,
            "#19037: straddling pair must reap both halves in one pass (closes={}, reverse_lookup_hits_shared={reverse_lookup_hits_shared})",
            closes.len()
        );
        assert_eq!(
            closes.len(),
            1,
            "#19037: forward Close must fire in the same pass (reverse_lookup_hits_shared={reverse_lookup_hits_shared})"
        );
        assert_eq!(stats.pair_completions, 1);
        assert!(
            matches!(table.probe_with_origin_expiry(&reverse, now), P::Absent)
                && matches!(table.probe_with_origin_expiry(&forward, now), P::Absent),
            "#19037: neither half may remain behind after the pass"
        );
        assert!(
            !reverse_lookup_hits_shared,
            "#19037: reaped reverse must NOT resolve via shared after Close teardown"
        );
    }
}

mod expiry_count_tests {
    use super::super::count_local_session_expiries;
    use crate::session::SessionOrigin;

    #[test]
    fn local_origin_expiries_are_counted() {
        let origins = [
            SessionOrigin::ForwardFlow,
            SessionOrigin::ReverseFlow,
            SessionOrigin::LocalMiss,
            SessionOrigin::MissingNeighborSeed,
        ];
        assert_eq!(count_local_session_expiries(origins.into_iter()), 4);
    }

    #[test]
    fn synced_derived_expiries_are_not_counted() {
        // #2428: the standby (and any node) reaps synced-derived sessions it
        // never create-counted. None of these may bump session_expires, or
        // the Go-derived `session_creates - session_expires` underflows to a
        // wrapped u64. ALL FIVE uncounted origins must be excluded —
        // including SharedPromote, whose is_peer_synced() returns false,
        // and TunOrigin (#10038 item 5: publish bumps nothing).
        let origins = [
            SessionOrigin::SyncImport,
            SessionOrigin::SharedMaterialize,
            SessionOrigin::WorkerLocalImport,
            SessionOrigin::SharedPromote,
            SessionOrigin::TunOrigin,
        ];
        assert_eq!(
            count_local_session_expiries(origins.into_iter()),
            0,
            "synced-derived expiries must not bump session_expires (would \
             underflow the Current-sessions gauge)"
        );
    }

    #[test]
    fn shared_promote_expiry_is_not_counted() {
        // #2428 review fold: SharedPromote is a re-tag of an already-synced
        // (uncounted) entry — promote_synced_with_origin does NOT bump
        // session_creates. is_peer_synced() returns FALSE for it, so the
        // earlier `!is_peer_synced()` filter wrongly COUNTED a promote
        // expiry, re-introducing the underflow on a promoting node.
        // fail-on-revert: restoring `!o.is_peer_synced()` makes this case
        // return 1 instead of 0.
        assert_eq!(
            count_local_session_expiries([SessionOrigin::SharedPromote].into_iter()),
            0,
            "a SharedPromote expiry must NOT bump session_expires (never \
             create-counted)"
        );
    }

    #[test]
    fn mixed_batch_counts_only_create_counted_locals() {
        let origins = [
            SessionOrigin::ForwardFlow,       // local: +1
            SessionOrigin::SyncImport,        // synced: 0
            SessionOrigin::ReverseFlow,       // local: +1
            SessionOrigin::SharedMaterialize, // synced: 0
            SessionOrigin::WorkerLocalImport, // synced: 0
            SessionOrigin::SharedPromote,     // synced: 0
            SessionOrigin::TunOrigin,         // tun-local: 0
        ];
        assert_eq!(count_local_session_expiries(origins.into_iter()), 2);
    }

    #[test]
    fn taxonomy_is_nine_variants() {
        // #2428: pin the SessionOrigin taxonomy at 9 (#10038 item 5 adds
        // TunOrigin). The exhaustive match in count_local_session_expiries
        // (no wildcard) already forces a compile-time decision on a new
        // variant; this enumerates every variant and asserts it classifies
        // exactly once into local (4) or uncounted (5). A 10th variant
        // breaks BOTH the match (compile error) and this count (9 -> 10)
        // — a loud double signal.
        let all = [
            SessionOrigin::ForwardFlow,
            SessionOrigin::ReverseFlow,
            SessionOrigin::LocalMiss,
            SessionOrigin::MissingNeighborSeed,
            SessionOrigin::SyncImport,
            SessionOrigin::SharedMaterialize,
            SessionOrigin::SharedPromote,
            SessionOrigin::WorkerLocalImport,
            SessionOrigin::TunOrigin,
        ];
        assert_eq!(all.len(), 9, "SessionOrigin taxonomy is 9 variants");
        // Exactly the four create-counted locals are counted.
        assert_eq!(count_local_session_expiries(all.into_iter()), 4);
    }
}

mod snapshot_refresh_ordering_tests {
    use super::*;

    /// A published `(generation, forwarding)` fixture. Holding every `Arc`
    /// alive for the whole test is load-bearing: `Arc::ptr_eq` is the only way
    /// to map an observed forwarding allocation back to the generation it was
    /// published with, and a dropped allocation could be recycled by the next
    /// `Arc::new` and fool it.
    struct PublishedGenerations {
        views: Vec<(u64, Arc<ForwardingState>)>,
    }

    impl PublishedGenerations {
        fn new() -> Self {
            Self { views: Vec::new() }
        }

        /// Mint a fresh forwarding allocation stamped with `generation`, and
        /// return the `RuntimeView` the coordinator would publish for it.
        fn mint(&mut self, generation: u64) -> Arc<RuntimeView> {
            let forwarding = Arc::new(ForwardingState::default());
            self.views.push((generation, forwarding.clone()));
            Arc::new(RuntimeView::new(
                // runtime-view-canary: test-local
                ValidationState {
                    snapshot_installed: true,
                    config_generation: generation,
                    fib_generation: generation as u32,
                    neighbor_generation: 0,
                },
                forwarding,
            ))
        }

        /// The generation `forwarding` was published with.
        fn generation_of(&self, forwarding: &Arc<ForwardingState>) -> u64 {
            self.views
                .iter()
                .find(|(_, published)| Arc::ptr_eq(published, forwarding))
                .map(|(generation, _)| *generation)
                .expect("every forwarding allocation under test is minted here")
        }
    }

    /// #6592 pairing regression (deterministic fail-on-revert), CONSUMER half.
    ///
    /// A worker's per-tick refresh must take validation AND forwarding from ONE
    /// `ArcSwap` load, so the pair it ends up holding is always the pair the
    /// coordinator published. Two separate loads — in EITHER order — let a
    /// coordinator publish land between them and tear the pair:
    /// - validation loaded first → `(old validation, new forwarding)`. A packet
    ///   stamped at the OLD generation passes `classify_metadata` and is then
    ///   forwarded under the NEW tables. (#6291.)
    /// - forwarding loaded first → `(new validation, old forwarding)`. Once Go
    ///   writes the new generation to `userspace_ctrl` the shim stamps NEW;
    ///   those packets pass `classify_metadata` against the new validation and
    ///   are forwarded under the STALE tables — a withdrawn route still
    ///   resolves, a new deny is not applied. (#6592.) This is the orientation
    ///   #6291's reorder left behind, and it is the COMMON one.
    ///
    /// The test drives `refresh_runtime_view` with a coordinator publish
    /// injected through the `between` seam — deterministically reproducing the
    /// ≤1-tick interleaving with NO thread race — and asserts the returned pair
    /// is COHERENT: the observed validation is the generation the observed
    /// forwarding was published with. That single assertion catches BOTH
    /// orientations, because both produce a mismatch. Splitting
    /// `refresh_runtime_view` back into two `ArcSwap` loads in either order
    /// turns it RED.
    ///
    /// Note what is deliberately NOT asserted: that the worker observes the
    /// NEW generation. Observing the OLD view is a legitimate, SAFE outcome —
    /// a worker that has not refreshed drops new-stamped packets, the intended
    /// fail-closed behaviour. #6592 closes INCOHERENT pairs, not stale coherent
    /// ones. Case 3 covers convergence separately.
    #[test]
    fn snapshot_refresh_runtime_view_pair_is_atomic_6592() {
        let mut published = PublishedGenerations::new();

        // Drive the REAL publish/read split: a coordinator-side channel and a
        // worker-side read-only handle. The worker literally cannot publish
        // here — `RuntimeViewReader` has no store — so the test exercises the
        // same capability boundary production does.
        let channel = RuntimeViewChannel::default();
        channel.publish(published.mint(1));
        let shared_runtime = channel.reader();

        // Assert the returned pair is internally coherent, and report which
        // torn orientation a failure represents so a revert names its own bug.
        let assert_coherent = |published: &PublishedGenerations,
                               cached: &Arc<ForwardingState>,
                               new_forwarding_opt: &Option<Arc<ForwardingState>>,
                               observed: ValidationState,
                               case: &str| {
            // The pair the worker actually ends the tick holding: the adopted
            // Arc if forwarding rotated, otherwise its unchanged cached one.
            let effective = new_forwarding_opt.as_ref().unwrap_or(cached);
            let forwarding_generation = published.generation_of(effective);
            let orientation = if observed.config_generation > forwarding_generation {
                "(new validation, old forwarding) — the #6592 mirror: \
                 new-stamped packets classify Valid and forward under STALE tables"
            } else {
                "(old validation, new forwarding) — the #6291 orientation: \
                 old-stamped packets classify Valid and forward under NEW tables"
            };
            assert_eq!(
                observed.config_generation, forwarding_generation,
                "#6592 [{case}]: worker holds a TORN pair {orientation}. \
                 Both halves must come from ONE view load",
            );
        };

        // --- Case 1: the worker is UP TO DATE and a publish lands mid-refresh.
        // Its cached forwarding is the currently-published one, so with a
        // single load nothing rotates (#1188 short-circuit) and it keeps the
        // whole old pair — coherent, and safe.
        let cached = shared_runtime.load().forwarding().clone();
        let view2 = published.mint(2);
        let (new_forwarding_opt, observed) = refresh_runtime_view(&cached, &shared_runtime, |_| {
            channel.publish(view2);
        });
        assert_coherent(
            &published,
            &cached,
            &new_forwarding_opt,
            observed,
            "publish during refresh, worker up to date",
        );

        // --- Case 2: the worker is BEHIND (a publish already landed before its
        // load) and ANOTHER publish lands mid-refresh. Now the refresh really
        // does adopt a new forwarding Arc, so the coherence assert above is not
        // satisfiable by simply never adopting anything.
        let view3 = published.mint(3);
        let (new_forwarding_opt, observed) = refresh_runtime_view(&cached, &shared_runtime, |_| {
            channel.publish(view3);
        });
        assert!(
            new_forwarding_opt.is_some(),
            "a worker behind by a generation must adopt the published \
             forwarding — otherwise the coherence assert is vacuous",
        );
        assert_coherent(
            &published,
            &cached,
            &new_forwarding_opt,
            observed,
            "publish during refresh, worker behind",
        );

        // --- Case 3: with no concurrent publish the worker CONVERGES on the
        // latest published pair. This is what makes cases 1 and 2 non-vacuous:
        // the injected publishes were real and reachable, they just were not
        // observable by a load that had already happened.
        let (new_forwarding_opt, observed) = refresh_runtime_view(&cached, &shared_runtime, |_| {});
        let adopted = new_forwarding_opt
            .clone()
            .expect("the worker must adopt the latest published forwarding");
        assert_coherent(
            &published,
            &cached,
            &new_forwarding_opt,
            observed,
            "quiescent refresh",
        );
        assert_eq!(
            observed.config_generation, 3,
            "a quiescent refresh must converge on the newest published pair",
        );
        assert!(
            Arc::ptr_eq(&adopted, shared_runtime.load().forwarding()),
            "the adopted forwarding must be the published allocation",
        );

        // --- Case 4 (#1188): a VALIDATION-ONLY publish — what
        // `Coordinator::republish_runtime_validation` does for a FIB bump —
        // advances the stamps while REUSING the forwarding Arc, so the worker
        // sees the new validation with no rotation and skips its expensive
        // forwarding-rotation branch. The pair stays coherent because it is
        // still one view.
        let unrotated = shared_runtime.load().forwarding().clone();
        channel.publish(Arc::new(RuntimeView::new(
            // runtime-view-canary: test-local
            ValidationState {
                snapshot_installed: true,
                config_generation: 3,
                fib_generation: 99,
                neighbor_generation: 0,
            },
            unrotated.clone(),
        )));
        let (new_forwarding_opt, observed) =
            refresh_runtime_view(&adopted, &shared_runtime, |_| {});
        assert!(
            new_forwarding_opt.is_none(),
            "#1188: a validation-only publish must NOT rotate the worker's \
             forwarding Arc — rotating it drags every worker through the \
             expensive rotation branch for a change that touched no table",
        );
        assert_eq!(
            observed.fib_generation, 99,
            "the validation-only publish must still be observed",
        );
        assert_coherent(
            &published,
            &adopted,
            &new_forwarding_opt,
            observed,
            "validation-only publish",
        );
    }

    /// #19034 (R4 review of b5a55949e3): the tick's neighbor-epoch snapshot
    /// predates the tick's view load, deterministically. A publish-then-bump
    /// writer (Go's neighbor push, `refresh_fabric_links`) is injected through
    /// `snapshot_epochs_then_refresh_view`'s `after_snapshot` seam, BETWEEN
    /// the two steps:
    /// - with the snapshot first, the tick's stamp predates the bump, so a
    ///   flow seeded under either view is evicted on its next hit;
    /// - with the view loaded first, the tick holds the view published BEFORE
    ///   the writer and an epoch that already includes its bump. A seed would
    ///   pair the old resolution with a current epoch, and the entry would
    ///   never be evicted (the defect R4 reproduced).
    #[test]
    fn tick_epoch_snapshot_predates_a_straddling_publish_19034() {
        use crate::afxdp::types::NeighborEntry;
        let mut published = PublishedGenerations::new();
        let channel = RuntimeViewChannel::default();
        channel.publish(published.mint(1));
        let shared_runtime = channel.reader();
        let cached = shared_runtime.load().forwarding().clone();
        let dynamic = crate::afxdp::ShardedNeighborMap::new();
        let gateway = (12, IpAddr::V4(Ipv4Addr::new(172, 16, 80, 1)));
        assert!(dynamic.insert_if_changed(gateway, NeighborEntry { mac: [0x02, 0, 0, 0, 0, 0x0a] }));
        let v1 = published.mint(2);

        let (epochs, new_forwarding_opt, observed) = snapshot_epochs_then_refresh_view(
            &dynamic,
            &cached,
            &shared_runtime,
            || {
                // The writer: publish the new view, THEN bump the shard.
                channel.publish(v1);
                assert!(dynamic.insert_if_changed(gateway, NeighborEntry { mac: [0x02, 0, 0, 0, 0, 0x0b] }));
            },
            |_| {},
        );

        let bumped = dynamic.mac_change_epoch_for(&gateway);
        let effective = new_forwarding_opt.as_ref().unwrap_or(&cached);
        let tick_view_generation = published.generation_of(effective);
        assert!(
            epochs.epoch_for(&gateway) != bumped || tick_view_generation == 2,
            "the tick holds view generation {tick_view_generation} with a stamp that already includes \
             a bump made AFTER generation 2 was published: a seed would keep the old resolution \
             under a current epoch"
        );
        assert_ne!(
            epochs.epoch_for(&gateway),
            bumped,
            "the tick's snapshot is taken before the writer ran"
        );
        assert_eq!(
            (tick_view_generation, observed.config_generation),
            (2, 2),
            "the tick's view load comes after the writer's publish"
        );
    }
}

mod gc_reap_source_nat_release_tests_6901 {
    //! #6901: the GC reap's `release_source_nat_allocation_for_worker` call was
    //! UNBOUND — deleting it left the whole crate green (measured: 4670
    //! collected, 0 failed, both with and without the call).
    //!
    //! `reap_expired_sessions` is the ordinary inactivity-timeout teardown, the
    //! path that frees a source-NAT pool port for the overwhelming majority of
    //! sessions — they age out rather than being explicitly deleted. Without the
    //! call, every reaped translated session leaks a pool port until
    //! `AllocatorExhausted`, and nothing in the suite noticed.
    //!
    //! TWO cells, because "the reap calls release" and "the reap releases the
    //! port THIS session holds" are different claims and only the first is
    //! bound by a count going to zero. A release that freed the wrong pool
    //! would satisfy a single-pool fixture.
    use super::*;
    use crate::nat::NatDecision;
    use crate::session::{
        ExpiredSession, SessionDecision, SessionKey, SessionMetadata, SessionOrigin,
    };
    use std::net::{IpAddr, Ipv4Addr};

    const POOL_A: Ipv4Addr = Ipv4Addr::new(172, 16, 80, 8);
    const POOL_B: Ipv4Addr = Ipv4Addr::new(172, 16, 90, 9);

    fn rule_snapshot(name: &str, from: &str, pool_addr: Ipv4Addr) -> crate::SourceNATRuleSnapshot {
        crate::SourceNATRuleSnapshot {
            name: name.to_string(),
            from_zone: from.to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            pool_name: name.to_string(),
            pool_addresses: vec![format!("{pool_addr}/32")],
            port_low: 1024,
            port_high: 65535,
            ..crate::SourceNATRuleSnapshot::default()
        }
    }

    fn key_for(src_port: u16) -> SessionKey {
        SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            src_port,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        }
    }

    fn nat_for(pool_addr: Ipv4Addr, port: u16) -> NatDecision {
        NatDecision {
            rewrite_src: Some(IpAddr::V4(pool_addr)),
            rewrite_src_port: Some(port),
            ..NatDecision::default()
        }
    }

    fn metadata() -> SessionMetadata {
        SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: 1,
        egress_zone: 2,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: 0,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id: 1,
        fabric_ingress: false,
        is_reverse: false,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 0,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        nat_scope_ifindex: None, }
    }

    fn expired_for(src_port: u16, pool_addr: Ipv4Addr, snat_port: u16) -> ExpiredSession {
        ExpiredSession {
            key: key_for(src_port),
            decision: SessionDecision {
                resolution: ForwardingResolution {
                    disposition: ForwardingDisposition::ForwardCandidate,
                    local_ifindex: 0,
                    egress_ifindex: 12,
                    tx_ifindex: 12,
                    tunnel_endpoint_id: 0,
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 50, 1))),
                    neighbor_mac: Some([0, 1, 2, 3, 4, 5]),
                    src_mac: Some([6, 7, 8, 9, 10, 11]),
                    tx_vlan_id: 0,
                    source_ifindex: 0,
                    route_mtu: 0,
                    transport_route_mtu: 0,
                    outer_egress_ifindex: 0,
                },
                nat: nat_for(pool_addr, snat_port),
                install_table_domain: 0,
                install_table_check: 0,
            },
            origin: SessionOrigin::ForwardFlow,
            session_id: 0,
            close_class: 0,
            install_epoch: 0,
            metadata: metadata(),
            persistent_lease_hold: None,
            overflow_close: None,
        }
    }

    fn used(forwarding: &ForwardingState, pool: &str) -> u64 {
        crate::nat::source_nat_pool_statuses(&forwarding.source_nat_rules)
            .into_iter()
            .find(|s| s.pool_name == pool)
            .unwrap_or_else(|| panic!("no pool status for {pool}"))
            .used_ports
    }

    /// The reap returns the pool port. Fail-on-revert: delete the
    /// `release_source_nat_allocation_for_worker` call in `reap_expired_sessions`
    /// and this goes RED — before #6901 that deletion left the crate green.
    #[test]
    fn gc_reap_releases_the_source_nat_pool_port_6901() {
        let mut forwarding = ForwardingState::default();
        forwarding.source_nat_rules =
            crate::nat::parse_source_nat_rules(&[rule_snapshot("pool-a", "lan", POOL_A)]);

        crate::nat::reserve_synced_source_nat_allocation(
            &forwarding.iface_nat_allocators,
            &forwarding.source_nat_rules,
            &key_for(1111),
            nat_for(POOL_A, 40000),
            false,
            None,
            0,
        crate::nat::SyncedSourceNatDomains::default(),
    );
        assert_eq!(
            used(&forwarding, "pool-a"),
            1,
            "precondition: the translated flow must hold one pool port, or the \
             assertion below passes against a pool that was never allocated from",
        );

        reap_expired_sessions(
            &mut [],
            &[expired_for(1111, POOL_A, 40000)],
            &forwarding,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            1_000_000_000,
            0,
            &std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new()),
            &SharedSessionOwnerRgIndexes::default(),
        );

        assert_eq!(
            used(&forwarding, "pool-a"),
            0,
            "the GC reap must return the pool port. Without this the ordinary \
             inactivity teardown leaks one port per reaped translated session \
             until AllocatorExhausted (#6901)",
        );
    }

    /// It releases the port THIS session holds, not merely some port. A single
    /// pool cannot tell those apart: a release that freed the wrong allocator
    /// would still drive one count to zero.
    #[test]
    fn gc_reap_releases_only_the_reaped_flows_pool_6901() {
        let mut forwarding = ForwardingState::default();
        forwarding.source_nat_rules = crate::nat::parse_source_nat_rules(&[
            rule_snapshot("pool-a", "lan", POOL_A),
            rule_snapshot("pool-b", "dmz", POOL_B),
        ]);

        for (key_port, pool, snat_port) in [(1111u16, POOL_A, 40000u16), (2222, POOL_B, 40001)] {
            crate::nat::reserve_synced_source_nat_allocation(
                &forwarding.iface_nat_allocators,
                &forwarding.source_nat_rules,
                &key_for(key_port),
                nat_for(pool, snat_port),
                false,
                None,
                0,
        crate::nat::SyncedSourceNatDomains::default(),
    );
        }
        assert_eq!(
            (used(&forwarding, "pool-a"), used(&forwarding, "pool-b")),
            (1, 1),
            "precondition: both pools hold one port",
        );

        // Reap ONLY the pool-a flow.
        reap_expired_sessions(
            &mut [],
            &[expired_for(1111, POOL_A, 40000)],
            &forwarding,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            1_000_000_000,
            0,
            &std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new()),
            &SharedSessionOwnerRgIndexes::default(),
        );

        assert_eq!(
            used(&forwarding, "pool-a"),
            0,
            "the reaped flow's own pool must be released",
        );
        assert_eq!(
            used(&forwarding, "pool-b"),
            1,
            "the OTHER pool must be untouched — a release that freed by count \
             rather than by the reaped flow's own (pool, port) would free a \
             port another live session is still forwarding through",
        );
    }
}

mod gc_reap_nat64_release_tests_7740 {
    //! #7740: the GC reap's `release_nat64_allocation_for_worker` call is
    //! UNBOUND — the sibling of the source-NAT release #6901 bound, two lines
    //! below it in the same loop. Measured: neutering it leaves the crate green
    //! at the full collection.
    //!
    //! There ARE NAT64 release tests (`nat64_tests.rs`), but they call
    //! `release_nat64_allocation` DIRECTLY. The function is bound; its reap
    //! call site is not — which is the same shape as #6901 in a different
    //! allocator, and the reason "the function has tests" is not an answer to
    //! "the call site is unbound".
    //!
    //! TWO cells, mirroring #6901: that the reap releases at all, and that it
    //! releases the allocation THIS session holds. The second is what a
    //! single-flow fixture cannot see.
    use super::*;
    use crate::nat64::Nat64State;
    use crate::session::{ExpiredSession, SessionDecision, SessionKey, SessionOrigin};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    const DST_V4: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);

    fn prefix() -> crate::NAT64RuleSnapshot {
        crate::NAT64RuleSnapshot {
            name: "nat64-single".to_string(),
            prefix: "64:ff9b::/96".to_string(),
            // One address, so only the translated PORT can disambiguate two
            // flows — which is what makes the second cell meaningful.
            pool_addresses: vec!["198.51.100.1".to_string()],
            no_v6_frag_header: false,
            ..Default::default()
        }
    }

    fn client(n: u16) -> Ipv6Addr {
        format!("2001:db8::{n}").parse().unwrap()
    }

    fn key_for(c: Ipv6Addr, src_port: u16) -> SessionKey {
        SessionKey {
            addr_family: libc::AF_INET6 as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V6(c),
            dst_ip: IpAddr::V6("64:ff9b::0808:0808".parse().unwrap()),
            src_port,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        }
    }

    fn metadata() -> crate::session::SessionMetadata {
        crate::session::SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false,
            ingress_zone: 1,
            egress_zone: 2,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: 0,
            ingress_vlan_id: 0,
            forward_ingress_vlan_id: None,
            owner_rg_id: 1,
            fabric_ingress: false,
            is_reverse: false,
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

    fn expired(key: SessionKey, nat: crate::nat::NatDecision) -> ExpiredSession {
        ExpiredSession {
            key,
            decision: SessionDecision {
                resolution: ForwardingResolution {
                    disposition: ForwardingDisposition::ForwardCandidate,
                    local_ifindex: 0,
                    egress_ifindex: 12,
                    tx_ifindex: 12,
                    tunnel_endpoint_id: 0,
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 50, 1))),
                    neighbor_mac: Some([0, 1, 2, 3, 4, 5]),
                    src_mac: Some([6, 7, 8, 9, 10, 11]),
                    tx_vlan_id: 0,
                    source_ifindex: 0,
                    route_mtu: 0,
                    transport_route_mtu: 0,
                    outer_egress_ifindex: 0,
                },
                nat,
                install_table_domain: 0,
                install_table_check: 0,
            },
            metadata: metadata(),
            persistent_lease_hold: None,
            session_id: 0,
            close_class: 0,
            install_epoch: 0,
            origin: SessionOrigin::ForwardFlow,
            overflow_close: None,
        }
    }

    fn reap(forwarding: &ForwardingState, entries: &[ExpiredSession]) {
        reap_expired_sessions(
            &mut [],
            entries,
            forwarding,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            1_000_000_000,
            0,
            &std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new()),
            &SharedSessionOwnerRgIndexes::default(),
        );
    }

    /// The reap returns the NAT64 translated port. The observable is the one
    /// `nat64_4381_release_untracks_flow` already uses: while the flow is live
    /// a re-allocation is IDEMPOTENT, and after release a fresh port is issued.
    ///
    /// Fail-on-revert: neuter `release_nat64_allocation_for_worker` in
    /// `reap_expired_sessions` and this goes RED — before #7740 that left the
    /// crate green.
    #[test]
    fn gc_reap_releases_the_nat64_allocation_7740() {
        let mut forwarding = ForwardingState::default();
        forwarding.nat64 = Nat64State::from_snapshots(&[prefix()]);
        let c = client(1);

        let (snat, port) = forwarding
            .nat64
            .allocate_source(0, PROTO_TCP, c, DST_V4, 5000, 443, 1)
            .expect("allocate");
        assert_eq!(
            forwarding
                .nat64
                .allocate_source(0, PROTO_TCP, c, DST_V4, 5000, 443, 1)
                .expect("re-allocate"),
            (snat, port),
            "precondition: a live NAT64 flow reuses its endpoint-independent mapping",
        );

        reap(
            &forwarding,
            &[expired(
                key_for(c, 5000),
                Nat64State::forward_decision(snat, DST_V4, port),
            )],
        );
        let flow = crate::nat::SourceNatFlowKey {
            protocol: PROTO_TCP,
            src_ip: IpAddr::V6(c),
            dst_ip: IpAddr::V4(DST_V4),
            src_port: 5000,
            dst_port: 443,
            routing_scope: 0,
        };
        assert_eq!(
            forwarding.nat64.prefixes[0]
                .port_allocator
                .debug_persistent_lease_for_flow(
                    &flow,
                    crate::nat::PersistentNatPermit::AnyRemoteHost
                )
                .unwrap()
                .active_flows,
            0,
            "reap must drop the active flow reference"
        );

        let (snat2, port2) = forwarding
            .nat64
            .allocate_source(0, PROTO_TCP, c, DST_V4, 5000, 443, 3)
            .expect("post-reap allocate");
        assert_eq!(snat2, snat, "same one-address pool");
        assert_eq!(
            (snat2, port2),
            (snat, port),
            "reap releases the active session but preserves its idle BIB mapping"
        );
    }

    /// It releases the allocation THIS session holds. With a one-address pool
    /// only the port disambiguates, so a release that freed by count — or freed
    /// the wrong flow — would still let the first cell pass.
    #[test]
    fn gc_reap_releases_only_the_reaped_nat64_flow_7740() {
        let mut forwarding = ForwardingState::default();
        forwarding.nat64 = Nat64State::from_snapshots(&[prefix()]);
        let (c1, c2) = (client(1), client(2));

        let (snat1, port1) = forwarding
            .nat64
            .allocate_source(0, PROTO_TCP, c1, DST_V4, 5000, 443, 1)
            .expect("allocate c1");
        let (snat2, port2) = forwarding
            .nat64
            .allocate_source(0, PROTO_TCP, c2, DST_V4, 5001, 443, 1)
            .expect("allocate c2");
        assert_ne!(
            port1, port2,
            "precondition: two live flows hold two distinct translated ports",
        );

        // Reap ONLY the first flow.
        reap(
            &forwarding,
            &[expired(
                key_for(c1, 5000),
                Nat64State::forward_decision(snat1, DST_V4, port1),
            )],
        );
        let flow1 = crate::nat::SourceNatFlowKey {
            protocol: PROTO_TCP,
            src_ip: IpAddr::V6(c1),
            dst_ip: IpAddr::V4(DST_V4),
            src_port: 5000,
            dst_port: 443,
            routing_scope: 0,
        };
        assert_eq!(
            forwarding.nat64.prefixes[0]
                .port_allocator
                .debug_persistent_lease_for_flow(
                    &flow1,
                    crate::nat::PersistentNatPermit::AnyRemoteHost
                )
                .unwrap()
                .active_flows,
            0,
            "reap must retire only the first flow's active BIB reference"
        );
        assert_eq!(
            forwarding.nat64.prefixes[0]
                .port_allocator
                .snapshot()
                .live_flows,
            1,
            "the second flow remains active"
        );

        let fresh1 = forwarding
            .nat64
            .allocate_source(0, PROTO_TCP, c1, DST_V4, 5000, 443, 3)
            .expect("post-reap allocate c1");
        assert_eq!(
            fresh1,
            (snat1, port1),
            "reap releases the active session but retains its idle BIB mapping"
        );

        let still2 = forwarding
            .nat64
            .allocate_source(0, PROTO_TCP, c2, DST_V4, 5001, 443, 3)
            .expect("allocate c2 again");
        assert_eq!(
            still2,
            (snat2, port2),
            "the OTHER flow must still be live and idempotent — a release keyed \
             on anything but the reaped flow's own (client, port) would free a \
             translation another live session is still forwarding through",
        );
    }

    mod loop_body_modularity_13075_tests {
        //! #13075 (D4-12) regression guard: `loop_body/mod.rs` must stay below
        //! the 2,000-LOC `[REFACTOR]` ceiling in docs/refactoring-audit.md.
        //! This test reads the production file (not this test file) from disk,
        //! so reverting the reconcile/gc_teardown/tests extraction — pasting
        //! the ~2,200 moved lines back into mod.rs — turns it RED, while the
        //! split tree stays GREEN. Source-reading is the only seam for a
        //! file-size invariant (the #7201/#9720 pattern in worker_queue_tests).

        #[test]
        fn loop_body_mod_stays_below_refactor_ceiling() {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("src/afxdp/worker/loop_body/mod.rs");
            let src = std::fs::read_to_string(&path).expect("read loop_body/mod.rs");
            let loc = src.lines().count();
            assert!(
                loc < 2000,
                "loop_body/mod.rs is {loc} LOC, at/above the 2,000-LOC [REFACTOR] \
             ceiling (docs/refactoring-audit.md); move cold code into \
             loop_body/reconcile.rs or loop_body/gc_teardown.rs and tests \
             into loop_body/tests.rs instead of growing mod.rs (#13075)"
            );
            // The extraction targets must exist and actually hold the moved
            // code — an empty sibling that silences the count by deleting the
            // reconciliation/GC helpers would fail here (and fail to compile).
            for sibling in ["reconcile.rs", "gc_teardown.rs"] {
                let sibling_path = path.with_file_name(sibling);
                let body = std::fs::read_to_string(&sibling_path)
                    .unwrap_or_else(|e| panic!("read {sibling}: {e}"));
                assert!(
                    body.lines().count() > 100,
                    "{sibling} is suspiciously small ({} LOC); the #13075 split \
                 must move the cold helpers there, not delete them",
                    body.lines().count()
                );
            }
            assert!(
                src.contains("mod reconcile;") && src.contains("mod gc_teardown;"),
                "loop_body/mod.rs no longer declares the #13075 reconcile / \
             gc_teardown split; worker_loop would lose its cold helpers"
            );
        }

        #[test]
        fn slice_pacing_constants_are_shared_after_extraction_17015() {
            const CONSTANTS: [&str; 6] = [
                "EXPORT_SLICE_BUDGET",
                "EXPORT_SLICE_EMITS",
                "EXPORT_SLICE_DEADLINE_NS",
                "CT_REFRESH_WINDOW_NS",
                "CT_SLICE_INTERVAL_NS",
                "CT_REFRESH_SLICE_BUDGET",
            ];
            let source_dir =
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/afxdp/worker/loop_body");
            let slice_pacing = std::fs::read_to_string(source_dir.join("slice_pacing.rs"))
                .expect("read shared slice_pacing.rs");
            let loop_body =
                std::fs::read_to_string(source_dir.join("mod.rs")).expect("read loop_body/mod.rs");
            let export_slice = std::fs::read_to_string(source_dir.join("export_slice.rs"))
                .expect("read export_slice.rs");
            let ct_slice =
                std::fs::read_to_string(source_dir.join("ct_slice.rs")).expect("read ct_slice.rs");
            assert!(
                slice_pacing.contains(
                    "const _: () = assert!(EXPORT_SLICE_EMITS <= EXPORT_SLICE_BUDGET);"
                ),
                "slice pacing must keep the emit cap within the scanned-slot budget"
            );
            for name in CONSTANTS {
                let declaration = format!("const {name}:");
                assert_eq!(
                    slice_pacing.matches(&declaration).count(),
                    1,
                    "{name} must have one definition in loop_body/slice_pacing.rs"
                );
                assert_eq!(
                    loop_body.matches(&declaration).count()
                        + export_slice.matches(&declaration).count()
                        + ct_slice.matches(&declaration).count(),
                    0,
                    "{name} must not be copied into worker_loop or its slices"
                );
            }
        }
    }
}

mod expiry_resync_lossless_wait_18780_tests {
    //! #18780 (R9 P1): an expiry continuation, a connected-but-unread event
    //! stream and the #2442 loss-of-sync resync, in ONE worker-loop iteration,
    //! driven through the production pieces in production order:
    //! `run_session_housekeeping` (expire, reap, Close flush) then
    //! `run_delta_recovery` (resync), both flushing through
    //! `flush_session_deltas_loop` with the per-iteration latches
    //! `worker_loop` resets.
    //!
    //! The Close flush times out once (one `WORKER_LOSSLESS_QUEUE_BUDGET`),
    //! latches loss-of-sync, and the same iteration's resync re-exports every
    //! owned forward row in 256-delta batches. #14646 gated the bulk kind per
    //! CALL, so each batch paid its own budget. With a budget cut the
    //! not-yet-reaped tail of an expiring cohort is still in the table and is
    //! re-exported too (on the base an expiry-only cohort was gone first), so
    //! the branch made the shape reachable from expiry alone; the per-call
    //! gate itself predates it and stalls a resync of LIVE rows the same way
    //! (second cell).
    //!
    //! The observable is the number of failed lossless pushes per kind
    //! (`LOSSLESS_FAILURES_18780`): against a connected-but-full stream each
    //! is exactly one budget wait, so the count is the stall in budgets
    //! without timing it (#8218). The elapsed time is reported, not asserted.
    use super::*;
    use crate::nat::NatDecision;
    use crate::session::{SessionDecision, SessionKey, SessionMetadata, SessionTable};
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::AtomicU32;

    const SEC: u64 = 1_000_000_000;
    // Out of range of every per-worker global (delete-drop epoch, purge flag),
    // so no other cell's state can reach this one.
    const WORKER: u32 = 18_780;

    fn key(i: u32) -> SessionKey {
        SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: crate::ip_proto::PROTO_UDP,
            src_ip: IpAddr::V4(Ipv4Addr::from(0x0a46_0000u32 + i)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 211)),
            src_port: 40_000,
            dst_port: 9,
            discriminator: Default::default(),
            routing_domain: 0,
        }
    }

    fn metadata(is_reverse: bool) -> SessionMetadata {
        metadata_in_rg(is_reverse, 1)
    }

    fn metadata_in_rg(is_reverse: bool, owner_rg_id: i32) -> SessionMetadata {
        SessionMetadata {
            peer_egress_ifindex: None,
            forward_wire_alias_origin: false,
            ingress_zone: 1,
            egress_zone: 2,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: 0,
            ingress_vlan_id: 0,
            forward_ingress_vlan_id: None,
            owner_rg_id,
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

    fn decision() -> SessionDecision {
        SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex: 12,
                tx_ifindex: 12,
                tunnel_endpoint_id: 0,
                next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 1))),
                neighbor_mac: Some([0, 1, 2, 3, 4, 5]),
                src_mac: Some([6, 7, 8, 9, 10, 11]),
                tx_vlan_id: 0,
                source_ifindex: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        }
    }

    /// A locally authored UDP pair (ForwardFlow), forward hint first.
    fn install_pair(table: &mut SessionTable, i: u32, now_ns: u64) {
        install_pair_in_rg(table, i, 1, now_ns);
    }

    fn install_pair_in_rg(table: &mut SessionTable, i: u32, owner_rg_id: i32, now_ns: u64) {
        let forward = key(i);
        let reverse = crate::session::reverse_session_key(&forward, NatDecision::default());
        let udp = crate::ip_proto::PROTO_UDP;
        assert!(table.install_with_protocol(
            forward,
            decision(),
            metadata_in_rg(false, owner_rg_id),
            now_ns,
            udp,
            0
        ));
        assert!(table.install_with_protocol(
            reverse,
            decision(),
            metadata_in_rg(true, owner_rg_id),
            now_ns,
            udp,
            0
        ));
    }

    /// A connected event stream whose reader never reads, already full.
    fn unread_full_stream() -> (
        Option<crate::event_stream::EventStreamWorkerHandle>,
        std::sync::mpsc::Receiver<crate::event_stream::EventFrame>,
    ) {
        unread_full_stream_with(4)
    }

    /// A connected event stream of `capacity` frames, already full, with the
    /// receiver handed back so a cell can start reading it later.
    fn unread_full_stream_with(
        capacity: usize,
    ) -> (
        Option<crate::event_stream::EventStreamWorkerHandle>,
        std::sync::mpsc::Receiver<crate::event_stream::EventFrame>,
    ) {
        let (handle, rx) = crate::event_stream::test_worker_handle_connected(
            capacity,
            crate::event_stream::DataplaneEventRateLimitConfig::default(),
        );
        let mut scratch = SessionTable::new();
        install_pair(&mut scratch, 999_999, SEC);
        let filler = scratch
            .drain_deltas(1)
            .into_iter()
            .next()
            .expect("an install emits an Open delta");
        let zones = ForwardingState::default().zone_name_to_id;
        for _ in 0..capacity {
            handle.push_delta(&filler, &zones);
        }
        (Some(handle), rx)
    }

    struct Iteration {
        incremental_waits: u64,
        bulk_waits: u64,
        probe_attempts: u64,
        probe_refused: u64,
        inc_probe_attempts: u64,
        inc_probe_refused: u64,
        inc_skips: u64,
        warns_emitted: u64,
        reaped: usize,
        elapsed: std::time::Duration,
    }

    /// One worker-loop iteration's housekeeping + delta recovery.
    fn run_iteration(
        sessions: &mut SessionTable,
        now_ns: u64,
        event_stream: &Option<crate::event_stream::EventStreamWorkerHandle>,
    ) -> Iteration {
        let forwarding = ForwardingState::default();
        let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
        let shared_nat = Arc::new(Mutex::new(FastMap::default()));
        let shared_wire = Arc::new(Mutex::new(FastMap::default()));
        let indexes = SharedSessionOwnerRgIndexes::default();
        let recent = Arc::new(Mutex::new(VecDeque::new()));
        let channel = crate::afxdp::types::RuntimeViewChannel::default();
        let reader = channel.reader();
        let rg_epochs: [AtomicU32; MAX_RG_EPOCHS] = std::array::from_fn(|_| AtomicU32::new(0));
        let lookup = WorkerBindingLookup::default();
        let commands = crate::afxdp::empty_worker_commands_by_id();
        let pptp_control = crate::session::pptp_control::PptpControlInbox::default();
        // The per-iteration latches `worker_loop` resets at the loop top.
        let mut worker_lossless_wedged = false;
        let mut worker_bulk_lossless_wedged = false;
        let mut worker_lossless_wait_deadline: Option<std::time::Instant> = None;
        let mut flush_deltas = |sessions: &mut SessionTable,
                                bindings: &mut [BindingWorker],
                                wedged: &mut bool,
                                deltas: &[SessionDelta]| {
            flush_session_deltas_loop(
                sessions,
                bindings,
                SteeringMap::unshared_for_test(-1),
                -1,
                -1,
                &shared,
                &shared_nat,
                &shared_wire,
                &indexes,
                &recent,
                &[],
                commands,
                event_stream,
                &forwarding,
                &reader,
                wedged,
                &mut worker_bulk_lossless_wedged,
                &mut worker_lossless_wait_deadline,
                now_ns,
                WORKER,
                deltas,
            );
        };
        let before = crate::afxdp::session_delta::LOSSLESS_FAILURES_18780.with(|c| c.get());
        let probes_before = crate::afxdp::session_delta::LOSS_RESYNC_PROBES_18780.with(|c| c.get());
        let inc_probes_before =
            crate::afxdp::session_delta::INCREMENTAL_LOSSLESS_PROBES_19225.with(|c| c.get());
        let inc_skips_before =
            crate::afxdp::session_delta::INCREMENTAL_LOSSLESS_SKIPS_19225.with(|c| c.get());
        let warns_before =
            crate::afxdp::session_delta::LOSSLESS_WARNS_EMITTED_19225.with(|c| c.get());
        let rows_before = sessions.len();
        let start = std::time::Instant::now();
        let skipped = run_session_housekeeping(
            sessions,
            &mut [],
            &lookup,
            &forwarding,
            &BTreeMap::new(),
            now_ns,
            now_ns / SEC,
            &rg_epochs,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            WORKER,
            commands,
            &pptp_control,
            None,
            &[],
            &shared,
            &shared_nat,
            &shared_wire,
            &indexes,
            &reader,
            &mut worker_lossless_wedged,
            &mut Vec::new(),
            &mut Vec::new(),
            // #19026: the worker loop's close-permit barrier.
            &mut Default::default(),
            &mut flush_deltas,
        );
        assert!(!skipped, "premise: no deferred cleanup (no bindings, no gate contention)");
        let reaped = rows_before - sessions.len();
        let skipped = run_delta_recovery(
            sessions,
            &mut [],
            &lookup,
            &forwarding,
            0,
            WORKER,
            now_ns,
            -1,
            -1,
            &[],
            true,
            SteeringMap::unshared_for_test(-1),
            &shared,
            &shared_nat,
            &shared_wire,
            &indexes,
            &mut 0,
            &mut crate::afxdp::session_glue::DeleteDropSweep::default(),
            &mut crate::afxdp::session_glue::InstallTablePurge::default(),
            &mut Vec::new(),
            &reader,
            &mut worker_lossless_wedged,
            &mut flush_deltas,
        );
        assert!(!skipped, "premise: the resync ran to completion");
        let elapsed = start.elapsed();
        let after = crate::afxdp::session_delta::LOSSLESS_FAILURES_18780.with(|c| c.get());
        let probes_after = crate::afxdp::session_delta::LOSS_RESYNC_PROBES_18780.with(|c| c.get());
        let inc_probes_after =
            crate::afxdp::session_delta::INCREMENTAL_LOSSLESS_PROBES_19225.with(|c| c.get());
        let inc_skips_after =
            crate::afxdp::session_delta::INCREMENTAL_LOSSLESS_SKIPS_19225.with(|c| c.get());
        let warns_after =
            crate::afxdp::session_delta::LOSSLESS_WARNS_EMITTED_19225.with(|c| c.get());
        Iteration {
            incremental_waits: after.0 - before.0,
            bulk_waits: after.1 - before.1,
            probe_attempts: probes_after.0 - probes_before.0,
            probe_refused: probes_after.1 - probes_before.1,
            inc_probe_attempts: inc_probes_after.0 - inc_probes_before.0,
            inc_probe_refused: inc_probes_after.1 - inc_probes_before.1,
            inc_skips: inc_skips_after - inc_skips_before,
            warns_emitted: warns_after - warns_before,
            reaped,
            elapsed,
        }
    }

    /// THE R9 SHAPE. 1,280 idle locally authored UDP pairs cross in one tick
    /// while the event stream is connected but unread. Each iteration reaps
    /// one budget slice, its Close flush times out once and latches
    /// loss-of-sync, and the same iteration's resync re-exports the overdue
    /// forward tail (1,152 rows after the first slice, 5 batches).
    /// - Iteration 0 pays ONE incremental budget wait, arming the stream-scoped
    ///   probe horizon (#19048/#19225), so even its same-iteration bulk resync
    ///   probes at zero wait.
    /// - Iteration 1 (2 s later, inside `LOSS_RESYNC_PROBE_HORIZON_NS`) pays
    ///   ZERO full-budget waits and ZERO retry sleeps: both its incremental
    ///   Close flush and its bulk resync run one refused zero-wait probe.
    /// RED at 956417850a: 5 then 4 bulk waits (~6 s, then ~5 s, of worker loop
    /// in one iteration; `HEARTBEAT_STALE_AFTER` is 5 s).
    /// RED at ce9afa1e5f (#19225): iteration 1 re-armed the 1 s incremental wait.
    #[test]
    fn expiry_continuation_resync_waits_one_budget_per_kind_18780() {
        let sleeps = || crate::event_stream::LOSSLESS_RETRY_SLEEPS_18780.with(|c| c.get());
        let t0 = 1_000 * SEC;
        let pairs = 1_280u32;
        let mut sessions = SessionTable::new();
        for i in 0..pairs {
            install_pair(&mut sessions, i, t0);
        }
        let _ = sessions.drain_deltas(usize::MAX);
        let _ = sessions.expire_stale_entries(t0);
        let (event_stream, _unread) = unread_full_stream();
        let now = t0 + 61 * SEC;
        let mut reports = Vec::new();
        for iteration in 0..2u64 {
            // Two seconds apart: past `LOSS_RESYNC_RETRY_INTERVAL_NS` (10 ms)
            // and inside `LOSS_RESYNC_PROBE_HORIZON_NS` (5 s, #19048/#19225).
            let sleeps_before = sleeps();
            let it = run_iteration(&mut sessions, now + iteration * 2 * SEC, &event_stream);
            let retry_sleeps = sleeps() - sleeps_before;
            assert_eq!(
                it.reaped,
                crate::session::EXPIRY_PASS_MAX_REAPS,
                "premise: one budget slice per iteration"
            );
            assert!(sessions.expiry_backlog(), "premise: an expiry continuation is pending");
            reports.push(format!(
                "iteration {iteration}: {} incremental + {} bulk waits, inc_probes=({}, {}), \
                 bulk_probes=({}, {}), skips={}, sleeps={}, warns={}, {:?}",
                it.incremental_waits,
                it.bulk_waits,
                it.inc_probe_attempts,
                it.inc_probe_refused,
                it.probe_attempts,
                it.probe_refused,
                it.inc_skips,
                retry_sleeps,
                it.warns_emitted,
                it.elapsed
            ));
            if iteration == 0 {
                assert_eq!(
                    it.incremental_waits, 1,
                    "premise: iteration 0's Close flush waited one budget ({reports:?})"
                );
                assert!(
                    retry_sleeps > 0,
                    "premise (positive control): iteration 0 slept ({reports:?})"
                );
                assert_eq!(
                    (it.bulk_waits, it.probe_attempts, it.probe_refused),
                    (0, 1, 1),
                    "#18780/#19225: after iteration 0's incremental timeout armed the stream stall \
                     horizon, the same iteration's bulk resync probes at zero wait ({reports:?})"
                );
            } else {
                assert_eq!(
                    retry_sleeps, 0,
                    "#19225: iteration {iteration} within the stall horizon must not re-arm a \
                     blocking incremental wait ({reports:?})"
                );
                assert_eq!(
                    (it.incremental_waits, it.inc_probe_attempts, it.inc_probe_refused),
                    (0, 1, 1),
                    "#19225: iteration {iteration} must probe the stalled stream at zero wait for \
                     incremental Closes instead of re-arming a 1 s budget ({reports:?})"
                );
                assert_eq!(
                    (it.bulk_waits, it.probe_attempts, it.probe_refused),
                    (0, 1, 1),
                    "#18780/#19048: iteration {iteration} still attempts the bulk export once per \
                     cycle, via a zero-wait probe within LOSS_RESYNC_PROBE_HORIZON_NS: {reports:?}"
                );
            }
        }
    }

    struct Resync {
        incremental_waits: u64,
        bulk_waits: u64,
        probe_attempts: u64,
        probe_refused: u64,
    }

    /// One iteration's `run_delta_recovery` alone (the resync), flushing
    /// through `flush_session_deltas_loop` with fresh per-iteration latches and
    /// a REAL binding, so stream-refused deltas land in its bounded RPC
    /// fallback (`MAX_PENDING_SESSION_DELTAS`) exactly as in production.
    fn run_resync(
        sessions: &mut SessionTable,
        bindings: &mut [BindingWorker],
        now_ns: u64,
        event_stream: &Option<crate::event_stream::EventStreamWorkerHandle>,
    ) -> Resync {
        let (skipped, resync) = run_resync_raw(sessions, bindings, now_ns, event_stream);
        assert!(!skipped, "premise: no deferred cleanup");
        resync
    }

    /// `run_resync` without its premise: also returns whether the slice asked
    /// the loop to skip the rest of the tick (#19063).
    fn run_resync_raw(
        sessions: &mut SessionTable,
        bindings: &mut [BindingWorker],
        now_ns: u64,
        event_stream: &Option<crate::event_stream::EventStreamWorkerHandle>,
    ) -> (bool, Resync) {
        let forwarding = ForwardingState::default();
        let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
        let shared_nat = Arc::new(Mutex::new(FastMap::default()));
        let shared_wire = Arc::new(Mutex::new(FastMap::default()));
        let indexes = SharedSessionOwnerRgIndexes::default();
        let recent = Arc::new(Mutex::new(VecDeque::new()));
        let channel = crate::afxdp::types::RuntimeViewChannel::default();
        let reader = channel.reader();
        let lookup = WorkerBindingLookup::default();
        let commands = crate::afxdp::empty_worker_commands_by_id();
        let mut worker_lossless_wedged = false;
        let mut worker_bulk_lossless_wedged = false;
        let mut worker_lossless_wait_deadline: Option<std::time::Instant> = None;
        let mut flush_deltas = |sessions: &mut SessionTable,
                                bindings: &mut [BindingWorker],
                                wedged: &mut bool,
                                deltas: &[SessionDelta]| {
            flush_session_deltas_loop(
                sessions,
                bindings,
                SteeringMap::unshared_for_test(-1),
                -1,
                -1,
                &shared,
                &shared_nat,
                &shared_wire,
                &indexes,
                &recent,
                &[],
                commands,
                event_stream,
                &forwarding,
                &reader,
                wedged,
                &mut worker_bulk_lossless_wedged,
                &mut worker_lossless_wait_deadline,
                now_ns,
                WORKER,
                deltas,
            );
        };
        let before = crate::afxdp::session_delta::LOSSLESS_FAILURES_18780.with(|c| c.get());
        let probes_before = crate::afxdp::session_delta::LOSS_RESYNC_PROBES_18780.with(|c| c.get());
        let skipped = run_delta_recovery(
            sessions,
            bindings,
            &lookup,
            &forwarding,
            0,
            WORKER,
            now_ns,
            -1,
            -1,
            &[],
            true,
            SteeringMap::unshared_for_test(-1),
            &shared,
            &shared_nat,
            &shared_wire,
            &indexes,
            &mut 0,
            &mut crate::afxdp::session_glue::DeleteDropSweep::default(),
            &mut crate::afxdp::session_glue::InstallTablePurge::default(),
            &mut Vec::new(),
            &reader,
            &mut worker_lossless_wedged,
            &mut flush_deltas,
        );
        let after = crate::afxdp::session_delta::LOSSLESS_FAILURES_18780.with(|c| c.get());
        let probes_after = crate::afxdp::session_delta::LOSS_RESYNC_PROBES_18780.with(|c| c.get());
        (
            skipped,
            Resync {
                incremental_waits: after.0 - before.0,
                bulk_waits: after.1 - before.1,
                probe_attempts: probes_after.0 - probes_before.0,
                probe_refused: probes_after.1 - probes_before.1,
            },
        )
    }

    /// One iteration's `run_session_housekeeping` alone, flushing through
    /// `flush_session_deltas_loop` as `run_iteration` does. Returns whether it
    /// asked the loop to skip RX (#19063).
    fn run_housekeeping_only(
        sessions: &mut SessionTable,
        now_ns: u64,
        event_stream: &Option<crate::event_stream::EventStreamWorkerHandle>,
    ) -> bool {
        let forwarding = ForwardingState::default();
        let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
        let shared_nat = Arc::new(Mutex::new(FastMap::default()));
        let shared_wire = Arc::new(Mutex::new(FastMap::default()));
        let indexes = SharedSessionOwnerRgIndexes::default();
        let recent = Arc::new(Mutex::new(VecDeque::new()));
        let channel = crate::afxdp::types::RuntimeViewChannel::default();
        let reader = channel.reader();
        let rg_epochs: [AtomicU32; MAX_RG_EPOCHS] = std::array::from_fn(|_| AtomicU32::new(0));
        let lookup = WorkerBindingLookup::default();
        let commands = crate::afxdp::empty_worker_commands_by_id();
        let pptp_control = crate::session::pptp_control::PptpControlInbox::default();
        let mut worker_lossless_wedged = false;
        let mut worker_bulk_lossless_wedged = false;
        let mut worker_lossless_wait_deadline: Option<std::time::Instant> = None;
        let mut flush_deltas = |sessions: &mut SessionTable,
                                bindings: &mut [BindingWorker],
                                wedged: &mut bool,
                                deltas: &[SessionDelta]| {
            flush_session_deltas_loop(
                sessions,
                bindings,
                SteeringMap::unshared_for_test(-1),
                -1,
                -1,
                &shared,
                &shared_nat,
                &shared_wire,
                &indexes,
                &recent,
                &[],
                commands,
                event_stream,
                &forwarding,
                &reader,
                wedged,
                &mut worker_bulk_lossless_wedged,
                &mut worker_lossless_wait_deadline,
                now_ns,
                WORKER,
                deltas,
            );
        };
        run_session_housekeeping(
            sessions,
            &mut [],
            &lookup,
            &forwarding,
            &BTreeMap::new(),
            now_ns,
            now_ns / SEC,
            &rg_epochs,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            WORKER,
            commands,
            &pptp_control,
            None,
            &[],
            &shared,
            &shared_nat,
            &shared_wire,
            &indexes,
            &reader,
            &mut worker_lossless_wedged,
            &mut Vec::new(),
            &mut Vec::new(),
            &mut Default::default(),
            &mut flush_deltas,
        )
    }

    /// The EXACT session-open payload (wire bytes after the per-send header)
    /// the LossResync export sends for every owned forward row the table holds
    /// now, built with the production emit and encoder. Comparing payloads, not
    /// counting frames, makes a duplicate unable to stand in for an omission
    /// and a stale copy unable to stand in for the row (#18780 cycle 3, Codex F4).
    fn expected_open_payloads(sessions: &mut SessionTable) -> std::collections::HashSet<Vec<u8>> {
        assert!(!sessions.has_pending_deltas(), "premise: an empty ring to borrow");
        let owner_rgs = sessions.all_owner_rg_ids();
        let candidates =
            crate::afxdp::forward_export_candidates_for_owner_rgs(sessions, &owner_rgs, u64::MAX);
        let mut payloads = std::collections::HashSet::new();
        // In ring-sized chunks, as the export itself does (the ring holds 4096).
        for chunk in candidates.chunks(2048) {
            for (key, decision, metadata, origin) in chunk.iter().cloned() {
                sessions.emit_open_delta_with_origin(key, decision, metadata, origin, true);
            }
            payloads.extend(sessions.drain_deltas(usize::MAX).iter().map(open_payload));
        }
        assert!(!sessions.delta_loss_pending(), "premise: the helper did not overflow the ring");
        payloads
    }

    fn open_payload(delta: &SessionDelta) -> Vec<u8> {
        let zones = ForwardingState::default().zone_name_to_id;
        let frame = crate::event_stream::EventFrame::encode_session_open_with_handshake_state(
            0,
            &delta.key,
            &delta.decision,
            &delta.metadata,
            &zones,
            delta.fabric_redirect_sync,
            delta.session_id,
            delta.tcp_close_class,
            delta.tcp_handshake_state,
            delta.source_nat_static,
            delta.pptp_call_ids,
            delta.counters.fwd_packets,
            delta.counters.rev_packets,
        );
        frame.as_bytes()[crate::event_stream::codec::FRAME_HEADER_SIZE..].to_vec()
    }

    /// Session-open payloads among `frames`, with how often each arrived.
    fn received_open_payloads(
        frames: &[crate::event_stream::EventFrame],
    ) -> std::collections::HashMap<Vec<u8>, usize> {
        let mut seen = std::collections::HashMap::new();
        for frame in frames {
            let bytes = frame.as_bytes();
            if bytes.len() > crate::event_stream::codec::FRAME_HEADER_SIZE
                && bytes[4] == crate::event_stream::codec::MSG_SESSION_OPEN
            {
                *seen
                    .entry(bytes[crate::event_stream::codec::FRAME_HEADER_SIZE..].to_vec())
                    .or_insert(0) += 1;
            }
        }
        seen
    }

    fn take_frames(
        rx: &std::sync::mpsc::Receiver<crate::event_stream::EventFrame>,
        into: &mut Vec<crate::event_stream::EventFrame>,
    ) {
        while let Ok(frame) = rx.try_recv() {
            into.push(frame);
        }
    }

    /// A reader thread that keeps reading `rx` until told to stop, returning
    /// every frame it read.
    fn spawn_reader(
        rx: std::sync::mpsc::Receiver<crate::event_stream::EventFrame>,
        stop: Arc<std::sync::atomic::AtomicBool>,
    ) -> std::thread::JoinHandle<Vec<crate::event_stream::EventFrame>> {
        std::thread::spawn(move || {
            let mut frames = Vec::new();
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                match rx.recv_timeout(std::time::Duration::from_millis(20)) {
                    Ok(frame) => frames.push(frame),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    Err(_) => break,
                }
            }
            take_frames(&rx, &mut frames);
            frames
        })
    }

    /// Drive owed-resync iterations (simulated time 20 ms apart, past the retry
    /// deferral) until the resync is no longer owed.
    fn run_until_delivered(
        sessions: &mut SessionTable,
        bindings: &mut [BindingWorker],
        mut now_ns: u64,
        event_stream: &Option<crate::event_stream::EventStreamWorkerHandle>,
    ) {
        let mut rounds = 0u32;
        while sessions.delta_loss_pending() {
            rounds += 1;
            assert!(rounds <= 500, "#18780: the owed resync was never delivered");
            now_ns += 20 * 1_000_000;
            let _ = run_resync(sessions, bindings, now_ns, event_stream);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    fn owned_forward_tuples(sessions: &SessionTable) -> std::collections::HashSet<(String, u16, String, u16)> {
        let owner_rgs = sessions.all_owner_rg_ids();
        crate::afxdp::forward_export_candidates_for_owner_rgs(sessions, &owner_rgs, u64::MAX)
            .into_iter()
            .map(|(key, ..)| (key.src_ip.to_string(), key.src_port, key.dst_ip.to_string(), key.dst_port))
            .collect()
    }

    /// #18780 cycle 2 (R9 P1, R7 N1), strengthened in cycle 3 (Codex F4): a
    /// TRANSIENT consumer stall must not lose the resync. 6,000 owned rows,
    /// loss armed without any incremental failure this cycle (the ring- or
    /// fallback-overflow trigger), a connected stream that is full at the first
    /// bulk push.
    /// - Stalled iteration: one bulk budget, then the resync stays OWED and the
    ///   export stops, so the bounded fallback takes at most one page and drops
    ///   nothing.
    /// - The consumer resumes WITHOUT a reconnect (so no FullResync), and the
    ///   owed retries run until delivered.
    /// - EXACT identity: every owned row's export payload, as the table holds
    ///   it, arrives on the stream (decoded, not counted). The fallback, drained
    ///   as the RPC poll would, holds only copies of owned rows and dropped none.
    /// RED at 40c98be80e: the per-cycle latch routed the rest of the export to
    /// the fallback (R7 measured 0 rows streamed, 1,904 dropped) and nothing
    /// re-armed it.
    #[test]
    fn transient_consumer_stall_keeps_the_resync_owed_and_delivers_it_18780() {
        let t0 = 1_000 * SEC;
        let owned = 6_000u32;
        let fillers = 64usize;
        let mut sessions = SessionTable::new();
        for i in 0..owned {
            install_pair(&mut sessions, i, t0);
        }
        let _ = sessions.drain_deltas(usize::MAX);
        sessions.set_delta_loss();
        let (event_stream, rx) = unread_full_stream_with(fillers);
        let mut bindings = vec![BindingWorker::new_for_mirror_test(0, WORKER, 24, 0)];
        let stalled = run_resync(&mut sessions, &mut bindings, t0 + 10 * SEC, &event_stream);
        assert_eq!(stalled.incremental_waits, 0, "premise: no incremental send this cycle");
        assert_eq!(stalled.bulk_waits, 1, "premise: the stalled export waited one bulk budget");
        assert!(
            sessions.delta_loss_pending(),
            "#18780 (R9 P1 cycle 2): a bulk push the CONNECTED stream refused must keep the \
             resync owed; no reconnect FullResync follows a stall that just ends"
        );
        let after_stall = bindings[0].live.snapshot();
        assert_eq!(
            after_stall.session_delta_dropped, 0,
            "#18780 (R7 N1): the refused export must stop, not overflow the 4,096-slot fallback \
             ({} pending)",
            after_stall.session_delta_pending
        );
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reader = spawn_reader(rx, stop.clone());
        run_until_delivered(&mut sessions, &mut bindings, t0 + 10 * SEC, &event_stream);
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let frames = reader.join().expect("reader thread");
        let received = received_open_payloads(&frames);
        let expected = expected_open_payloads(&mut sessions);
        assert_eq!(expected.len(), owned as usize, "premise: one export payload per owned row");
        let missing = expected.iter().filter(|p| !received.contains_key(*p)).count();
        assert_eq!(
            missing, 0,
            "#18780 (Codex F4): {missing} of {owned} owned rows never reached the stream as the \
             table holds them ({} frames read)",
            frames.len()
        );
        let owned_tuples = owned_forward_tuples(&sessions);
        let fallback = bindings[0].live.drain_session_deltas(usize::MAX);
        for info in &fallback {
            assert!(
                owned_tuples.contains(&(info.src_ip.clone(), info.src_port, info.dst_ip.clone(), info.dst_port)),
                "#18780: the fallback held a delta for a row the table does not own: {}:{} -> {}:{}",
                info.src_ip,
                info.src_port,
                info.dst_ip,
                info.dst_port
            );
        }
        let after = bindings[0].live.snapshot();
        assert_eq!(after.session_delta_dropped, 0, "#18780: no resync delta was dropped");
        assert_eq!(after.session_delta_pending, 0, "the fallback was drained");
    }

    /// #18780 review cycle 3 (Codex F1, R7 R2): export progress is DURABLE.
    /// A consumer that keeps stalling for more than a budget within one export
    /// window (here: a 64-frame channel the test empties between rounds, with
    /// nothing reading in between) must not keep the resync's suffix away from
    /// the stream: each owed retry resumes at the first row that was refused,
    /// not at slot 0. Rows are re-read live: a row deleted before it was
    /// delivered is never exported, and a row replaced before it was delivered
    /// is exported as the table now holds it, never from a stale copy.
    /// Asserts EVERY owned row's exact payload arrives. RED at f5f0fd40d8: each
    /// retry restarted at slot 0 and re-sent the same 64-row prefix.
    #[test]
    fn recurring_stalls_cannot_starve_the_resync_suffix_18780() {
        let t0 = 1_000 * SEC;
        let owned = 300u32;
        let mut sessions = SessionTable::new();
        for i in 0..owned {
            install_pair(&mut sessions, i, t0);
        }
        let _ = sessions.drain_deltas(usize::MAX);
        sessions.set_delta_loss();
        let (handle, rx) = crate::event_stream::test_worker_handle_connected(
            64,
            crate::event_stream::DataplaneEventRateLimitConfig::default(),
        );
        let event_stream = Some(handle);
        let mut bindings = vec![BindingWorker::new_for_mirror_test(0, WORKER, 24, 0)];
        let mut frames = Vec::new();
        let mut now = t0 + 10 * SEC;
        // Round 0: the channel fills after 64 rows and the 65th push times out.
        let first = run_resync(&mut sessions, &mut bindings, now, &event_stream);
        assert_eq!(first.bulk_waits, 1, "premise: the first round stalls");
        assert!(sessions.delta_loss_pending(), "premise: the refused export stays owed");
        take_frames(&rx, &mut frames);
        // Between rounds, before they are delivered: delete one row and replace
        // another with a different decision (a new incarnation of the same key).
        let deleted = key(owned - 1);
        let replaced = key(owned - 2);
        let stale_payloads: Vec<Vec<u8>> = [&deleted, &replaced]
            .into_iter()
            .map(|k| {
                let md = metadata(false);
                sessions.emit_open_delta_with_origin(
                    (*k).clone(),
                    decision(),
                    md,
                    crate::session::SessionOrigin::ForwardFlow,
                    true,
                );
                open_payload(&sessions.drain_deltas(1)[0])
            })
            .collect();
        sessions.delete(&deleted);
        sessions.delete(&replaced);
        let mut new_decision = decision();
        new_decision.resolution.egress_ifindex = 13;
        new_decision.resolution.tx_ifindex = 13;
        assert!(sessions.install_with_protocol(
            replaced.clone(),
            new_decision,
            metadata(false),
            t0 + SEC,
            crate::ip_proto::PROTO_UDP,
            0,
        ));
        let mut rounds = 1u32;
        while sessions.delta_loss_pending() {
            rounds += 1;
            assert!(
                rounds <= owned.div_ceil(63) + 2,
                "#18780 (Codex F1): the owed resync made no progress across {rounds} stalls \
                 ({} frames read) — every retry restarts at the same prefix",
                frames.len()
            );
            now += 2 * SEC;
            let _ = run_resync(&mut sessions, &mut bindings, now, &event_stream);
            take_frames(&rx, &mut frames);
        }
        let received = received_open_payloads(&frames);
        let expected = expected_open_payloads(&mut sessions);
        assert_eq!(expected.len(), owned as usize - 1, "premise: one row deleted");
        let missing = expected.iter().filter(|p| !received.contains_key(*p)).count();
        assert_eq!(
            missing, 0,
            "#18780 (Codex F1): {missing} owned rows never reached the stream as the table holds them"
        );
        for (stale, what) in stale_payloads.iter().zip(["deleted", "replaced"]) {
            assert!(
                !received.contains_key(stale),
                "#18780: the {what} row was exported from a stale copy after it changed"
            );
        }
    }

    /// #18780 review cycle 3: a FRESH loss episode discards the resume point.
    /// After a refused export has delivered a prefix and recorded where to
    /// resume, a new loss (here `set_delta_loss`, standing for a failed
    /// incremental delta or a ring overflow) means the peer may now be wrong
    /// about rows in that prefix too, so the next export starts again at slot 0
    /// and re-sends the first row, rather than resuming after it.
    #[test]
    fn fresh_loss_restarts_the_resync_from_the_beginning_18780() {
        let t0 = 1_000 * SEC;
        let owned = 300u32;
        let mut sessions = SessionTable::new();
        for i in 0..owned {
            install_pair(&mut sessions, i, t0);
        }
        let _ = sessions.drain_deltas(usize::MAX);
        let first_row = {
            let owner_rgs = sessions.all_owner_rg_ids();
            let (key, decision, metadata, origin) =
                crate::afxdp::forward_export_candidates_for_owner_rgs(
                    &sessions,
                    &owner_rgs,
                    u64::MAX,
                )
                .into_iter()
                .next()
                .expect("an owned row");
            sessions.emit_open_delta_with_origin(key, decision, metadata, origin, true);
            open_payload(&sessions.drain_deltas(1)[0])
        };
        sessions.set_delta_loss();
        let (handle, rx) = crate::event_stream::test_worker_handle_connected(
            64,
            crate::event_stream::DataplaneEventRateLimitConfig::default(),
        );
        let event_stream = Some(handle);
        let mut bindings = vec![BindingWorker::new_for_mirror_test(0, WORKER, 24, 0)];
        let now = t0 + 10 * SEC;
        let first = run_resync(&mut sessions, &mut bindings, now, &event_stream);
        assert_eq!(first.bulk_waits, 1, "premise: the first export stalls after a prefix");
        let mut frames = Vec::new();
        take_frames(&rx, &mut frames);
        assert!(
            received_open_payloads(&frames).contains_key(&first_row),
            "premise: the first row was in the delivered prefix"
        );
        // A fresh loss episode, then the consumer reads again.
        sessions.set_delta_loss();
        let _ = run_resync(&mut sessions, &mut bindings, now + 2 * SEC, &event_stream);
        let mut again = Vec::new();
        take_frames(&rx, &mut again);
        assert!(
            received_open_payloads(&again).contains_key(&first_row),
            "#18780: after a fresh loss the resync must restart at slot 0, not resume after the \
             previously delivered prefix"
        );
    }

    /// #19063 (R21 F1 on 28b7bf2ebf): an owed resync whose drain-first meets
    /// a Close blocked on its tuple permit keeps its #18780 resume slot.
    ///
    /// PRODUCTION loop order: housekeeping (it polls RX, so it leaves the
    /// close-head bit clear), then RX (which queues a Close for a tuple whose
    /// install permit another worker holds), then `run_delta_recovery`. The
    /// recovery's blocked-head gate never sees the bit, so the owed retry
    /// takes the latch and its drain-first fails on the Close. That failure
    /// loses no delta. RED at 28b7bf2ebf: `set_delta_loss` treated it as a
    /// fresh loss episode and dropped the resume slot (R21's probe cell read
    /// `resume=None`), so the retry after the block re-exported from slot 0,
    /// re-sending the prefix the consumer already had, without its zero-wait
    /// probe. The #19026 cell `delta_recovery_leaves_a_blocked_head_to_
    /// housekeeping_19026` reaches the gate only by running delta recovery
    /// after a held tick, which the loop never does.
    #[test]
    fn blocked_drain_first_keeps_the_owed_resume_slot_19063() {
        let t0 = 1_000 * SEC;
        let owned = 300u32;
        let mut sessions = SessionTable::new();
        for i in 0..owned {
            install_pair(&mut sessions, i, t0);
        }
        let _ = sessions.drain_deltas(usize::MAX);
        let first_row = {
            let owner_rgs = sessions.all_owner_rg_ids();
            let (key, decision, metadata, origin) =
                crate::afxdp::forward_export_candidates_for_owner_rgs(
                    &sessions,
                    &owner_rgs,
                    u64::MAX,
                )
                .into_iter()
                .next()
                .expect("an owned row");
            sessions.emit_open_delta_with_origin(key, decision, metadata, origin, true);
            open_payload(&sessions.drain_deltas(1)[0])
        };
        sessions.set_delta_loss();
        let (handle, rx) = crate::event_stream::test_worker_handle_connected(
            64,
            crate::event_stream::DataplaneEventRateLimitConfig::default(),
        );
        let event_stream = Some(handle);
        let mut bindings = vec![BindingWorker::new_for_mirror_test(0, WORKER, 24, 0)];
        let mut now = t0 + 10 * SEC;
        let first = run_resync(&mut sessions, &mut bindings, now, &event_stream);
        assert_eq!(first.bulk_waits, 1, "premise: the first export stalls after a prefix");
        let mut frames = Vec::new();
        take_frames(&rx, &mut frames);
        assert!(
            received_open_payloads(&frames).contains_key(&first_row),
            "premise: the first row was in the delivered prefix"
        );
        assert!(sessions.delta_loss_pending(), "premise: refused and owed");
        let resume = sessions.loss_resync_resume_slot_for_test();
        assert!(resume.is_some(), "premise: the refused export recorded where to resume");

        // Past the retry deferral. Housekeeping runs first and polls RX.
        now += 20 * 1_000_000;
        assert!(
            !run_housekeeping_only(&mut sessions, now, &event_stream),
            "premise: housekeeping polls RX"
        );
        // During RX, a Close is queued for a tuple whose permit is held.
        let stuck = key(owned + 19_063);
        let held = crate::afxdp::bpf_map::global_tuple_gate()
            .try_acquire_installs([stuck.clone()])
            .expect("hold the stuck tuple");
        sessions.emit_close_delta_with_origin(
            stuck,
            decision(),
            metadata(false),
            crate::session::SessionOrigin::ForwardFlow,
            false,
            0x1906_3001,
        );
        assert!(
            !sessions.close_head_blocked(),
            "premise: in production order nothing marked the head before delta recovery"
        );
        let (skipped, blocked) = run_resync_raw(&mut sessions, &mut bindings, now, &event_stream);
        assert!(skipped, "premise: the drain-first met the blocked Close");
        assert_eq!(blocked.bulk_waits, 0, "premise: no export ran");
        assert!(sessions.delta_loss_pending(), "the resync stays owed");
        assert_eq!(
            sessions.loss_resync_resume_slot_for_test(),
            resume,
            "#19063 (R21 F1): a blocked drain-first dropped the #18780 resume slot, so the next \
             owed retry restarts at slot 0 without its zero-wait probe"
        );

        // The permit frees and the consumer reads again.
        drop(held);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reader = spawn_reader(rx, stop.clone());
        run_until_delivered(&mut sessions, &mut bindings, now, &event_stream);
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let again = received_open_payloads(&reader.join().expect("reader thread"));
        assert!(!again.is_empty(), "premise: the owed suffix was delivered");
        assert!(
            !again.contains_key(&first_row),
            "#19063 (R21 F1): after the block cleared, the owed retry re-sent the prefix the \
             consumer already had (a full re-export from slot 0)"
        );
    }

    /// #18780 review cycle 3 (R8 H1, R7 R1): an OWED retry must not cost a
    /// quiet worker a full budget per iteration while the consumer stays
    /// stalled. 600 owned rows, no churn, a connected stream that is never read.
    /// The first (fresh) export waits one budget and is refused; every owed
    /// retry after that is a single zero-wait PROBE: no budget wait, no fallback
    /// copy, still owed. Once the consumer reads again the next retry delivers
    /// every row exactly. RED at f5f0fd40d8: every retry waited a full budget.
    ///
    /// The WAIT is observed where it happens (#18780 minor fold, R8 J1 / Codex
    /// N1 / R7): `LOSSLESS_RETRY_SLEEPS_18780` counts the retry sleeps
    /// `send_lossless_encoded` actually took, and the probe/wait counters are
    /// classified by the budget the push was given, not by the probe flag. The
    /// fresh export is the positive control (it does sleep). A probe that keeps
    /// its flag but is handed the full `WORKER_LOSSLESS_QUEUE_BUDGET` is RED.
    #[test]
    fn owed_retry_probes_a_stalled_consumer_without_waiting_18780() {
        let sleeps = || crate::event_stream::LOSSLESS_RETRY_SLEEPS_18780.with(|c| c.get());
        let t0 = 1_000 * SEC;
        let owned = 600u32;
        let mut sessions = SessionTable::new();
        for i in 0..owned {
            install_pair(&mut sessions, i, t0);
        }
        let _ = sessions.drain_deltas(usize::MAX);
        sessions.set_delta_loss();
        let (event_stream, rx) = unread_full_stream_with(4);
        let mut bindings = vec![BindingWorker::new_for_mirror_test(0, WORKER, 24, 0)];
        let mut now = t0 + 10 * SEC;
        let sleeps_before = sleeps();
        let fresh = run_resync(&mut sessions, &mut bindings, now, &event_stream);
        assert_eq!(fresh.bulk_waits, 1, "premise: the fresh export waited one budget");
        assert!(
            sleeps() > sleeps_before,
            "premise (positive control): the send-boundary counter sees the fresh export's wait"
        );
        assert!(sessions.delta_loss_pending(), "premise: refused and owed");
        let after_fresh = bindings[0].live.snapshot();
        // Inside the retry deferral nothing is attempted at all.
        let probes_before = crate::afxdp::session_delta::LOSS_RESYNC_PROBES_18780.with(|c| c.get());
        let early = run_resync(&mut sessions, &mut bindings, now + 1_000_000, &event_stream);
        let probes_after = crate::afxdp::session_delta::LOSS_RESYNC_PROBES_18780.with(|c| c.get());
        assert_eq!(
            (early.bulk_waits, probes_after.0 - probes_before.0),
            (0, 0),
            "#18780: an owed retry inside LOSS_RESYNC_RETRY_INTERVAL_NS must not probe yet"
        );
        assert!(sessions.delta_loss_pending(), "the deferred resync stays owed");
        for retry in 1..=5u32 {
            now += 20 * 1_000_000;
            let probes_before =
                crate::afxdp::session_delta::LOSS_RESYNC_PROBES_18780.with(|c| c.get());
            let sleeps_before = sleeps();
            let it = run_resync(&mut sessions, &mut bindings, now, &event_stream);
            let retry_sleeps = sleeps() - sleeps_before;
            let probes_after =
                crate::afxdp::session_delta::LOSS_RESYNC_PROBES_18780.with(|c| c.get());
            assert_eq!(
                retry_sleeps, 0,
                "#18780 (R8 H1/J1): owed retry {retry} against a stalled consumer WAITED \
                 ({retry_sleeps} retry sleeps at the send boundary)"
            );
            assert_eq!(
                it.bulk_waits, 0,
                "#18780 (R8 H1): owed retry {retry} against a stalled consumer waited a full budget"
            );
            assert_eq!(
                (probes_after.0 - probes_before.0, probes_after.1 - probes_before.1),
                (1, 1),
                "#18780: owed retry {retry} must be exactly one refused zero-wait probe"
            );
            assert!(sessions.delta_loss_pending(), "retry {retry}: still owed");
        }
        let after_probes = bindings[0].live.snapshot();
        assert_eq!(
            (after_probes.session_delta_pending, after_probes.session_delta_dropped),
            (after_fresh.session_delta_pending, after_fresh.session_delta_dropped),
            "#18780: a refused probe must not copy into the fallback (it would repeat per retry)"
        );
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reader = spawn_reader(rx, stop.clone());
        run_until_delivered(&mut sessions, &mut bindings, now, &event_stream);
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let frames = reader.join().expect("reader thread");
        let received = received_open_payloads(&frames);
        let expected = expected_open_payloads(&mut sessions);
        let missing = expected.iter().filter(|p| !received.contains_key(*p)).count();
        assert_eq!(missing, 0, "#18780: {missing} of {owned} rows not delivered after recovery");
    }

    /// #14646 kept (the other half of the cycle-2 fix): a bulk push refused by
    /// a DISCONNECTED stream does not re-arm and does not stop the export —
    /// the reconnect FullResync covers it, and re-arming per pass would be the
    /// outage-long re-export storm #14646 removed. The export runs to the end
    /// into the fallback (600 rows, under its capacity).
    #[test]
    fn bulk_refusal_on_a_disconnected_stream_does_not_owe_the_resync_18780() {
        let t0 = 1_000 * SEC;
        let owned = 600u32;
        let mut sessions = SessionTable::new();
        for i in 0..owned {
            install_pair(&mut sessions, i, t0);
        }
        let _ = sessions.drain_deltas(usize::MAX);
        sessions.set_delta_loss();
        let (handle, _rx) = crate::event_stream::test_worker_handle(
            4,
            crate::event_stream::DataplaneEventRateLimitConfig::default(),
        );
        let event_stream = Some(handle);
        let mut bindings = vec![BindingWorker::new_for_mirror_test(0, WORKER, 24, 0)];
        let it = run_resync(&mut sessions, &mut bindings, t0 + 10 * SEC, &event_stream);
        assert_eq!(it.bulk_waits, 1, "premise: the first bulk push failed (instantly)");
        assert!(
            !sessions.delta_loss_pending(),
            "#14646: a disconnected stream's bulk refusal must not re-arm the resync"
        );
        let snap = bindings[0].live.snapshot();
        assert_eq!(
            snap.session_delta_pending,
            u64::from(owned),
            "#14646: the export is not stopped on a disconnected stream; every row reaches the fallback"
        );
        assert_eq!(snap.session_delta_dropped, 0);
    }

    /// SOURCE PIN for the cycle scope of the bulk latch. `worker_loop` is
    /// spawned only against real AF_XDP sockets, so no cell drives it (the
    /// #6971 precedent); the cells above construct the latch per iteration
    /// themselves. What makes it per CYCLE in production is that it is
    /// declared INSIDE the `while !stop` body, next to the #5468
    /// `worker_lossless_wedged = false` reset, and captured only by that
    /// iteration's `flush_deltas` closure. Hoisted above the loop it would
    /// close the bulk gate for the worker's lifetime after one failure.
    #[test]
    fn worker_loop_resets_the_bulk_lossless_latch_per_iteration_18780() {
        let src = include_str!("mod.rs");
        let find_once = |needle: &str| {
            let at = src.find(needle).unwrap_or_else(|| panic!("#18780: `{needle}` is gone"));
            assert_eq!(src.matches(needle).count(), 1, "#18780: `{needle}` must appear once");
            at
        };
        let loop_top = find_once("while !stop.load(Ordering::Relaxed) {");
        let incremental_reset = find_once("        worker_lossless_wedged = false;\n");
        let bulk_decl = find_once("let mut worker_bulk_lossless_wedged = false;");
        let closure = find_once("let mut flush_deltas = |");
        let capture = find_once("&mut worker_bulk_lossless_wedged,");
        assert!(
            loop_top < incremental_reset && incremental_reset < bulk_decl,
            "#18780: the bulk latch must be declared inside the worker loop, after the \
             #5468 per-iteration reset"
        );
        assert!(
            bulk_decl - incremental_reset < 1_000,
            "#18780: the bulk latch drifted away from the #5468 reset it mirrors"
        );
        assert!(
            bulk_decl < closure && closure < capture,
            "#18780: the per-iteration flush closure must be what captures the bulk latch"
        );
    }

    /// The same per-cycle bound for a resync of LIVE rows: one idle pair
    /// produces the Close that times out, and the resync re-exports 1,280
    /// live forward rows (5 batches). This predates #18780 (#14646's per-call
    /// bulk gate) and is RED on b57a950e21 as well; it pins that the fix is
    /// the cycle-scoped bulk latch, not anything about expiry.
    #[test]
    fn loss_resync_of_live_rows_waits_one_bulk_budget_per_cycle_18780() {
        let t0 = 1_000 * SEC;
        let mut sessions = SessionTable::new();
        install_pair(&mut sessions, 0, t0);
        for i in 1..=1_280u32 {
            install_pair(&mut sessions, i, t0 + 30 * SEC);
        }
        let _ = sessions.drain_deltas(usize::MAX);
        let _ = sessions.expire_stale_entries(t0);
        let (event_stream, _unread) = unread_full_stream();
        let it = run_iteration(&mut sessions, t0 + 61 * SEC, &event_stream);
        assert_eq!(it.reaped, 2, "premise: only the idle pair reaps");
        assert!(!sessions.expiry_backlog(), "premise: no expiry continuation here");
        assert_eq!(it.incremental_waits, 1, "premise: its Close hit the unread stream once");
        assert_eq!(
            (it.bulk_waits, it.probe_attempts, it.probe_refused),
            (0, 1, 1),
            "#18780/#19225: after the Close flush timed out on the unread stream, the same \
             iteration's resync of 1,280 live rows probes at zero wait ({:?}) instead of waiting \
             {} bulk budgets",
            it.elapsed,
            it.bulk_waits
        );
    }

    /// #19048 (Residual 1): a fresh delta loss (`set_delta_loss` / ring
    /// overflow / requeue drop) resets the episode-scoped resume slot to 0,
    /// while KEEPING stream-scoped probe-first armed across the retry horizon
    /// (`LOSS_RESYNC_PROBE_HORIZON_NS`).
    ///
    /// Covers four properties in one scenario:
    /// 1. Churn under a sustained stall (3 consecutive retries spaced 2 s apart
    ///    — past the initial 5 s horizon, proving each refused probe refreshes
    ///    the horizon — each preceded by a fresh `set_delta_loss`): every retry
    ///    pays 0 bulk waits, 0 send-boundary retry sleeps, 1 refused zero-wait
    ///    probe, and 0 new fallback copies.
    /// 2. Recovery after a fresh loss restarts from slot 0 (re-emitting
    ///    `first_row` even though round 0 already delivered it) and delivers
    ///    all 300 owned payloads.
    /// 3. Clean export completion clears probe-first immediately: a subsequent
    ///    fresh loss against a newly full stream (even 20 ms later) runs
    ///    unprobed (0 probes, 1 bulk wait).
    /// 4. Expiry past `LOSS_RESYNC_PROBE_HORIZON_NS` clears probe-first cleanly
    ///    so a stale refusal never causes indefinite probing.
    #[test]
    fn fresh_loss_within_probe_horizon_probes_first_and_restarts_from_slot_0_19048() {
        let sleeps = || crate::event_stream::LOSSLESS_RETRY_SLEEPS_18780.with(|c| c.get());
        let t0 = 1_000 * SEC;
        let owned = 300u32;
        let capacity = 64usize;
        let mut sessions = SessionTable::new();
        for i in 0..owned {
            install_pair(&mut sessions, i, t0);
        }
        let _ = sessions.drain_deltas(usize::MAX);
        let first_row = {
            let owner_rgs = sessions.all_owner_rg_ids();
            let (key, decision, metadata, origin) =
                crate::afxdp::forward_export_candidates_for_owner_rgs(
                    &sessions,
                    &owner_rgs,
                    u64::MAX,
                )
                .into_iter()
                .next()
                .expect("an owned row");
            sessions.emit_open_delta_with_origin(key, decision, metadata, origin, true);
            open_payload(&sessions.drain_deltas(1)[0])
        };

        let (handle, rx) = crate::event_stream::test_worker_handle_connected(
            capacity,
            crate::event_stream::DataplaneEventRateLimitConfig::default(),
        );
        let event_stream = Some(handle);
        let mut bindings = vec![BindingWorker::new_for_mirror_test(0, WORKER, 24, 0)];
        let mut now = t0 + 10 * SEC;

        // Round 0: fresh export fills the 64-slot channel and stalls on row 64.
        sessions.set_delta_loss();
        let sleeps_before = sleeps();
        let first = run_resync(&mut sessions, &mut bindings, now, &event_stream);
        assert_eq!(
            (first.bulk_waits, first.probe_attempts),
            (1, 0),
            "premise: first export against an unrefused stream waits one bulk budget"
        );
        assert!(
            sleeps() > sleeps_before,
            "premise (positive control): fresh export slept"
        );
        assert!(
            sessions.delta_loss_pending(),
            "premise: refused export stays owed"
        );
        assert!(
            sessions.loss_resync_resume_slot_for_test().is_some(),
            "premise: refused export recorded a resume slot"
        );
        let after_first = bindings[0].live.snapshot();

        // 1. Sustained stall with ongoing churn: 3 fresh-loss retries spaced
        // 2 s apart (total 6 s > 5 s horizon -> also pins horizon refresh).
        for retry in 1..=3u32 {
            sessions.set_delta_loss();
            assert!(
                sessions.loss_resync_resume_slot_for_test().is_none(),
                "premise: fresh delta loss clears episode resume slot before retry {retry}"
            );
            now += 2 * SEC;
            let sleeps_before = sleeps();
            let it = run_resync(&mut sessions, &mut bindings, now, &event_stream);
            let retry_sleeps = sleeps() - sleeps_before;
            assert_eq!(
                retry_sleeps, 0,
                "#19048: fresh-episode retry {retry} within probe horizon waited at send boundary \
                 ({retry_sleeps} sleeps)"
            );
            assert_eq!(
                (it.bulk_waits, it.probe_attempts, it.probe_refused),
                (0, 1, 1),
                "#19048: fresh-episode retry {retry} within probe horizon must probe first with \
                 0 bulk waits"
            );
            assert!(
                sessions.delta_loss_pending(),
                "retry {retry}: resync stays owed"
            );
        }
        let after_churn = bindings[0].live.snapshot();
        assert_eq!(
            (
                after_churn.session_delta_pending,
                after_churn.session_delta_dropped
            ),
            (
                after_first.session_delta_pending,
                after_first.session_delta_dropped
            ),
            "#19048: refused fresh-episode probes must not mirror into the fallback"
        );

        // 2. Drain round 0's prefix, trigger one more fresh loss, then let the
        // consumer read continuously: the retry must restart from slot 0
        // (re-sending `first_row`) and deliver every owned row.
        let mut round0_frames = Vec::new();
        take_frames(&rx, &mut round0_frames);
        assert!(
            received_open_payloads(&round0_frames).contains_key(&first_row),
            "premise: round 0 delivered first_row before stalling"
        );
        sessions.set_delta_loss();
        assert!(
            sessions.loss_resync_resume_slot_for_test().is_none(),
            "premise: fresh loss cleared resume slot before recovery"
        );
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reader = spawn_reader(rx, stop.clone());
        run_until_delivered(&mut sessions, &mut bindings, now, &event_stream);
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let recovered_frames = reader.join().expect("reader thread");
        let recovered = received_open_payloads(&recovered_frames);
        assert!(
            recovered.contains_key(&first_row),
            "#19048: fresh loss before recovery must restart from slot 0 and re-export first_row"
        );
        let expected = expected_open_payloads(&mut sessions);
        let missing = expected
            .iter()
            .filter(|p| !recovered.contains_key(*p))
            .count();
        assert_eq!(
            missing, 0,
            "#19048: {missing} of {owned} owned rows missing after fresh-loss recovery"
        );

        // 3. Clean export completion cleared probe-first: refill a connected
        // unread stream and trigger a fresh loss only 20 ms later — it must NOT
        // probe, proving normal recovery never probes forever.
        let (full_stream, _unread) = unread_full_stream_with(capacity);
        now += 20 * 1_000_000;
        sessions.set_delta_loss();
        let post_recovery = run_resync(&mut sessions, &mut bindings, now, &full_stream);
        assert_eq!(
            (post_recovery.bulk_waits, post_recovery.probe_attempts),
            (1, 0),
            "#19048: a clean export completion must clear probe-first so subsequent exports run \
             unprobed"
        );
        assert!(
            sessions.delta_loss_pending(),
            "premise: post-recovery refusal re-armed horizon"
        );

        // 4. Expiry past LOSS_RESYNC_PROBE_HORIZON_NS clears probe-first cleanly.
        sessions.set_delta_loss();
        let after_horizon = now + super::delta_recovery::LOSS_RESYNC_PROBE_HORIZON_NS + 1_000_000;
        let expired = run_resync(&mut sessions, &mut bindings, after_horizon, &full_stream);
        assert_eq!(
            (expired.bulk_waits, expired.probe_attempts),
            (1, 0),
            "#19048: past LOSS_RESYNC_PROBE_HORIZON_NS, probe-first must expire so stale refusals \
             do not probe forever"
        );
    }

    /// #19048 (Residual 2, activate leg): activating a demoted RG during an
    /// owed LossResync window clears `loss_resync_resume_slot` so newly
    /// eligible rows residing below the previous resume slot S are exported on
    /// the owed retry (while stream-scoped probe-first stays armed).
    /// Kills reverting `self.loss_resync_resume_slot = None` in
    /// `SessionTable::activate_owner_rgs`.
    #[test]
    fn rg_activate_clears_owed_resume_slot_and_exports_rows_below_it_19048() {
        let t0 = 1_000 * SEC;
        let rg1_rows = 32u32;
        let rg2_rows = 300u32;
        let capacity = 64usize;
        let mut sessions = SessionTable::new();
        // Install RG1 rows FIRST so they occupy the lowest slab slots (0..64),
        // strictly below where RG2's export will stall.
        for i in 0..rg1_rows {
            install_pair_in_rg(&mut sessions, i, 1, t0);
        }
        for i in rg1_rows..(rg1_rows + rg2_rows) {
            install_pair_in_rg(&mut sessions, i, 2, t0);
        }
        let _ = sessions.demote_owner_rg(1);
        let _ = sessions.drain_deltas(usize::MAX);
        assert_eq!(
            owned_forward_tuples(&sessions).len(),
            rg2_rows as usize,
            "premise: only RG2 rows are export candidates while RG1 is demoted"
        );

        let (handle, rx) = crate::event_stream::test_worker_handle_connected(
            capacity,
            crate::event_stream::DataplaneEventRateLimitConfig::default(),
        );
        let event_stream = Some(handle);
        let mut bindings = vec![BindingWorker::new_for_mirror_test(0, WORKER, 24, 0)];
        let mut now = t0 + 10 * SEC;

        // Round 0 stalls inside RG2, at a slab slot S strictly above all RG1 rows.
        sessions.set_delta_loss();
        let first = run_resync(&mut sessions, &mut bindings, now, &event_stream);
        assert_eq!(
            first.bulk_waits, 1,
            "premise: round 0 stalls after filling the 64-slot channel"
        );
        assert!(sessions.delta_loss_pending(), "premise: resync stays owed");
        let resume = sessions
            .loss_resync_resume_slot_for_test()
            .expect("premise: refused export recorded resume slot S");
        assert!(
            resume >= (rg1_rows as usize) * 2,
            "premise: resume slot S ({resume}) must lie strictly above all RG1 rows"
        );

        // Activate RG1 before the owed retry: resume slot must clear, while
        // stream-scoped probe-first stays armed while the stream is still full.
        sessions.activate_owner_rgs(&[1]);
        assert!(
            sessions.loss_resync_resume_slot_for_test().is_none(),
            "#19048: activate_owner_rgs must clear loss_resync_resume_slot"
        );
        now += 20 * 1_000_000;
        let still_stalled = run_resync(&mut sessions, &mut bindings, now, &event_stream);
        assert_eq!(
            (
                still_stalled.bulk_waits,
                still_stalled.probe_attempts,
                still_stalled.probe_refused
            ),
            (0, 1, 1),
            "#19048: RG activate resets the resume slot without disarming stream-scoped probe-first"
        );

        // Discard round 0's RG2-only prefix, then let the consumer read the
        // post-activation owed retry to completion.
        let mut round0_frames = Vec::new();
        take_frames(&rx, &mut round0_frames);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reader = spawn_reader(rx, stop.clone());
        run_until_delivered(&mut sessions, &mut bindings, now, &event_stream);
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let post_activate = received_open_payloads(&reader.join().expect("reader thread"));

        // Every RG1 row (all below S) and every RG2 row must be delivered.
        let expected_all = expected_open_payloads(&mut sessions);
        assert_eq!(
            expected_all.len(),
            (rg1_rows + rg2_rows) as usize,
            "premise: both RG1 and RG2 are now export candidates"
        );
        let missing = expected_all
            .iter()
            .filter(|p| !post_activate.contains_key(*p))
            .count();
        assert_eq!(
            missing, 0,
            "#19048: {missing} rows (including newly activated RG1 rows below previous resume \
             slot {resume}) were omitted by the owed retry"
        );
    }

    /// #19048 (Residual 2, demote leg): demoting an RG during an owed
    /// LossResync window clears `loss_resync_resume_slot` so the owed retry
    /// restarts from slot 0 (re-exporting surviving active-RG rows below the
    /// previous resume slot S, omitting demoted-RG rows, and keeping
    /// stream-scoped probe-first armed).
    /// Kills reverting `self.loss_resync_resume_slot = None` in
    /// `SessionTable::demote_owner_rg`.
    #[test]
    fn rg_demote_clears_owed_resume_slot_and_restarts_from_slot_0_19048() {
        let t0 = 1_000 * SEC;
        let rg2_rows = 32u32;
        let rg1_rows = 300u32;
        let capacity = 64usize;
        let mut sessions = SessionTable::new();
        // Install RG2 rows FIRST (slab slots 0..64), then RG1 rows (slab slots
        // >= 64). Round 0 exports all 32 RG2 rows plus 32 RG1 rows, then stalls
        // at a slab slot S strictly above every RG2 row.
        for i in 0..rg2_rows {
            install_pair_in_rg(&mut sessions, i, 2, t0);
        }
        for i in rg2_rows..(rg2_rows + rg1_rows) {
            install_pair_in_rg(&mut sessions, i, 1, t0);
        }
        let _ = sessions.drain_deltas(usize::MAX);

        let (handle, rx) = crate::event_stream::test_worker_handle_connected(
            capacity,
            crate::event_stream::DataplaneEventRateLimitConfig::default(),
        );
        let event_stream = Some(handle);
        let mut bindings = vec![BindingWorker::new_for_mirror_test(0, WORKER, 24, 0)];
        let mut now = t0 + 10 * SEC;

        sessions.set_delta_loss();
        let first = run_resync(&mut sessions, &mut bindings, now, &event_stream);
        assert_eq!(
            first.bulk_waits, 1,
            "premise: round 0 stalls after filling the 64-slot channel"
        );
        assert!(sessions.delta_loss_pending(), "premise: resync stays owed");
        let resume = sessions
            .loss_resync_resume_slot_for_test()
            .expect("premise: refused export recorded resume slot S");
        assert!(
            resume >= (rg2_rows as usize) * 2,
            "premise: resume slot S ({resume}) must lie strictly above all RG2 rows"
        );

        // Demote RG1 before the owed retry: resume slot must clear, while
        // stream-scoped probe-first stays armed while the stream is still full.
        let demoted = sessions.demote_owner_rg(1);
        assert!(!demoted.is_empty(), "premise: RG1 had live rows to demote");
        assert!(
            sessions.loss_resync_resume_slot_for_test().is_none(),
            "#19048: demote_owner_rg must clear loss_resync_resume_slot"
        );
        now += 20 * 1_000_000;
        let still_stalled = run_resync(&mut sessions, &mut bindings, now, &event_stream);
        assert_eq!(
            (
                still_stalled.bulk_waits,
                still_stalled.probe_attempts,
                still_stalled.probe_refused
            ),
            (0, 1, 1),
            "#19048: RG demote resets the resume slot without disarming stream-scoped probe-first"
        );

        // Discard round 0's frames, then let the consumer read the post-demote
        // owed retry to completion.
        let mut round0_frames = Vec::new();
        take_frames(&rx, &mut round0_frames);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reader = spawn_reader(rx, stop.clone());
        run_until_delivered(&mut sessions, &mut bindings, now, &event_stream);
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let post_demote = received_open_payloads(&reader.join().expect("reader thread"));

        // Only RG2 rows (all residing strictly below the previous resume slot S)
        // remain export candidates; restarting from slot 0 must emit all of
        // them and zero demoted RG1 rows.
        let expected_rg2 = expected_open_payloads(&mut sessions);
        assert_eq!(
            expected_rg2.len(),
            rg2_rows as usize,
            "premise: only RG2 rows remain export candidates after RG1 demote"
        );
        assert_eq!(
            post_demote.len(),
            expected_rg2.len(),
            "#19048: post-demote owed retry must export exactly the {} surviving RG2 rows below \
             previous resume slot {resume} (got {})",
            expected_rg2.len(),
            post_demote.len()
        );
        let missing = expected_rg2
            .iter()
            .filter(|p| !post_demote.contains_key(*p))
            .count();
        assert_eq!(
            missing, 0,
            "#19048: {missing} surviving RG2 rows below previous resume slot {resume} were skipped \
             after demote_owner_rg"
        );
    }

    /// #19048 (Round-1 F1): an owed continuation (`resume = Some(S)`) that is
    /// delayed past `LOSS_RESYNC_PROBE_HORIZON_NS` (e.g. by a long
    /// `CommandExport` window or a held close-permit barrier, #19063) must
    /// STILL probe at zero wait first (`(0 bulk waits, 1 refused probe)`),
    /// preserving #18780 cycle 3 while fresh episodes (`resume == None`) still
    /// expire past the horizon.
    #[test]
    fn owed_continuation_delayed_past_probe_horizon_still_probes_first_19048() {
        let sleeps = || crate::event_stream::LOSSLESS_RETRY_SLEEPS_18780.with(|c| c.get());
        let t0 = 1_000 * SEC;
        let owned = 300u32;
        let capacity = 64usize;
        let mut sessions = SessionTable::new();
        for i in 0..owned {
            install_pair(&mut sessions, i, t0);
        }
        let _ = sessions.drain_deltas(usize::MAX);
        let (event_stream, _unread) = unread_full_stream_with(capacity);
        let mut bindings = vec![BindingWorker::new_for_mirror_test(0, WORKER, 24, 0)];
        let now = t0 + 10 * SEC;

        sessions.set_delta_loss();
        let first = run_resync(&mut sessions, &mut bindings, now, &event_stream);
        assert_eq!(
            (first.bulk_waits, first.probe_attempts),
            (1, 0),
            "premise: first export against an unrefused stream waits one bulk budget"
        );
        assert!(
            sessions.delta_loss_pending(),
            "premise: refused export stays owed"
        );
        let resume = sessions
            .loss_resync_resume_slot_for_test()
            .expect("premise: refused export recorded resume slot S");

        // Delay past LOSS_RESYNC_PROBE_HORIZON_NS WITHOUT a fresh loss:
        // owed continuation still probes at zero wait and keeps its slot.
        let delayed = now + super::delta_recovery::LOSS_RESYNC_PROBE_HORIZON_NS + 1_000_000;
        let sleeps_before = sleeps();
        let retry = run_resync(&mut sessions, &mut bindings, delayed, &event_stream);
        let retry_sleeps = sleeps() - sleeps_before;
        assert_eq!(
            retry_sleeps, 0,
            "#19048 (R1 F1): owed continuation delayed past probe horizon waited at send boundary \
             ({retry_sleeps} sleeps)"
        );
        assert_eq!(
            (retry.bulk_waits, retry.probe_attempts, retry.probe_refused),
            (0, 1, 1),
            "#19048 (R1 F1): owed continuation delayed past probe horizon must still probe first \
             at zero wait"
        );
        assert!(
            sessions.delta_loss_pending(),
            "owed continuation stays owed after refused probe"
        );
        assert_eq!(
            sessions.loss_resync_resume_slot_for_test(),
            Some(resume),
            "#19048 (R1 F1): owed continuation keeps its resume slot across the delayed probe"
        );

        // #19048 (R1 F2): if all owned rows disappear before the next retry,
        // the empty-owner-RGs resync still consumes the stale resume slot.
        for i in 0..owned {
            let fwd = key(i);
            let rev = crate::session::reverse_session_key(&fwd, NatDecision::default());
            sessions.delete(&fwd);
            sessions.delete(&rev);
        }
        let _ = sessions.drain_deltas(usize::MAX);
        assert!(
            sessions.all_owner_rg_ids().is_empty(),
            "premise: no owner RGs remain after deleting all rows"
        );
        let empty = run_resync(
            &mut sessions,
            &mut bindings,
            delayed + 20 * 1_000_000,
            &event_stream,
        );
        assert_eq!(
            (empty.bulk_waits, empty.probe_attempts),
            (0, 0),
            "premise: empty export sends nothing"
        );
        assert!(
            sessions.loss_resync_resume_slot_for_test().is_none(),
            "#19048 (R1 F2): empty-owner-RGs resync must consume stale loss_resync_resume_slot"
        );
    }

    /// #19045 (Item 1, Rust leg): when a connected event stream refuses a bulk
    /// LossResync page (`TimedOut` -> `owe_resync_after_refused_export`), neither
    /// the refused row nor the remainder of its export page may be mirrored into
    /// the binding's RPC fallback buffer as `stream_seq = 0` copies. Otherwise a
    /// later connected drain can apply those stale bulk Opens after a newer
    /// streamed Close and resurrect closed sessions on the peer.
    #[test]
    fn refused_bulk_resync_page_does_not_mirror_superseded_opens_to_fallback_19045() {
        let t0 = 1_000 * SEC;
        let owned = 600u32;
        let capacity = 64usize;
        let mut sessions = SessionTable::new();
        for i in 0..owned {
            install_pair(&mut sessions, i, t0);
        }
        let _ = sessions.drain_deltas(usize::MAX);
        sessions.set_delta_loss();

        // Connected 64-slot stream: the first 64 bulk Opens succeed on the
        // stream, row 64 times out and arms the owed resync, and rows 64..600
        // of the same page must NOT be mirrored into the binding's fallback.
        let (handle, rx) = crate::event_stream::test_worker_handle_connected(
            capacity,
            crate::event_stream::DataplaneEventRateLimitConfig::default(),
        );
        let event_stream = Some(handle);
        let mut bindings = vec![BindingWorker::new_for_mirror_test(0, WORKER, 24, 0)];
        let now = t0 + 10 * SEC;

        let stalled = run_resync(&mut sessions, &mut bindings, now, &event_stream);
        assert_eq!(
            stalled.bulk_waits, 1,
            "premise: first bulk refusal waited one budget"
        );
        assert!(
            sessions.delta_loss_pending(),
            "premise: owed resync is armed"
        );
        assert!(
            sessions.loss_resync_resume_slot_for_test().is_some(),
            "premise: owed resync recorded the refused row's resume slot"
        );

        let after_stall = bindings[0].live.snapshot();
        assert_eq!(
            after_stall.session_delta_pending, 0,
            "#19045 (Item 1): refused bulk LossResync page mirrored {} superseded Opens into \
             the seq-0 RPC fallback instead of 0",
            after_stall.session_delta_pending
        );
        assert_eq!(after_stall.session_delta_dropped, 0);

        // Delete a row from the refused suffix while stalled, then let the
        // consumer resume: the owed resync delivers every surviving row on the
        // stream and the fallback buffer stays completely empty (zero stale
        // seq-0 Opens to overtake the Close).
        let closed_key = key(owned - 1);
        sessions.delete(&closed_key);
        let _ = sessions.drain_deltas(usize::MAX);

        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reader = spawn_reader(rx, stop.clone());
        run_until_delivered(&mut sessions, &mut bindings, now, &event_stream);
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let frames = reader.join().expect("reader thread");

        let received = received_open_payloads(&frames);
        let expected = expected_open_payloads(&mut sessions);
        assert_eq!(expected.len(), (owned - 1) as usize);
        let missing = expected
            .iter()
            .filter(|p| !received.contains_key(*p))
            .count();
        assert_eq!(
            missing, 0,
            "#19045: owed resync must still deliver all surviving rows"
        );
        assert_eq!(
            bindings[0].live.snapshot().session_delta_pending,
            0,
            "#19045: fallback buffer must remain empty across the owed resync recovery"
        );
    }

    /// #19045 (Item 2): Codex F3's slow-consumer slot-trickle scenario in a
    /// production worker-loop iteration (`run_iteration`: incremental Close
    /// flush + bulk LossResync export). A consumer that frees 1 slot every
    /// ~450 ms would let 6+ sends each succeed after waiting ~450 ms (or
    /// ~900 ms -> 5.4 s) if the deadline reset per send or only closed on
    /// failed sends. With the single per-iteration `worker_lossless_wait_deadline`
    /// shared across BOTH incremental and bulk sends, the whole iteration stays
    /// strictly within ~1 × `WORKER_LOSSLESS_QUEUE_BUDGET` (well below
    /// `HEARTBEAT_STALE_AFTER`).
    #[test]
    fn slow_consumer_slot_trickle_stays_within_single_iteration_budget_19045() {
        let t0 = 1_000 * SEC;
        // 8 idle pairs expire in one housekeeping pass -> 8 incremental Close
        // deltas, followed by 64 live pairs exported by LossResync once the
        // slow trickle hits the single iteration deadline.
        let mut sessions = SessionTable::new();
        for i in 0..8u32 {
            install_pair(&mut sessions, i, t0);
        }
        for i in 8..72u32 {
            install_pair(&mut sessions, i, t0 + 30 * SEC);
        }
        let _ = sessions.drain_deltas(usize::MAX);
        let _ = sessions.expire_stale_entries(t0);

        let (handle, rx) = crate::event_stream::test_worker_handle_connected(
            2,
            crate::event_stream::DataplaneEventRateLimitConfig::default(),
        );
        // Fill the 2-slot channel so every subsequent send hits Full first.
        let filler_delta = SessionDelta {
            app_id: 0,
            provenance: crate::session::ExportProvenance::Incremental,
            kind: SessionDeltaKind::Open,
            key: key(99_999),
            decision: decision(),
            metadata: metadata(false),
            policy_generation: 0,
            origin: crate::session::SessionOrigin::ForwardFlow,
            fabric_redirect_sync: false,
            created_ns: t0,
            last_seen_ns: t0,
            counters: crate::session::SessionCounters::default(),
            observed_tos: 0,
            observed_tcp_flags: 0,
            session_id: 99_999,
            bulk_resync: false,
            is_admission: false,
            tcp_close_class: 0,
            tcp_handshake_state: 0,
            pptp_call_ids: 0,
            purge_retirement: false,
            source_nat_static: None,
        };
        let zones = ForwardingState::default().zone_name_to_id;
        for _ in 0..2 {
            assert!(
                handle
                    .push_delta_lossless_within_seq(
                        &filler_delta,
                        &zones,
                        std::time::Duration::from_millis(50)
                    )
                    .is_ok()
            );
        }

        // Slow consumer frees 1 slot every 450 ms (8 Closes + bulk = >4 s
        // without a shared per-iteration deadline).
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_reader = stop.clone();
        let reader = std::thread::spawn(move || {
            let mut drained = 0usize;
            for _ in 0..12 {
                std::thread::sleep(std::time::Duration::from_millis(450));
                if stop_reader.load(std::sync::atomic::Ordering::Relaxed) {
                    break;
                }
                if rx.try_recv().is_ok() {
                    drained += 1;
                }
            }
            (rx, drained)
        });

        let event_stream = Some(handle);
        let it = run_iteration(&mut sessions, t0 + 61 * SEC, &event_stream);
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let (_rx, drained) = reader.join().expect("reader thread");

        assert!(
            drained >= 1,
            "premise: slow consumer freed at least one slot before the deadline (drained={drained})"
        );
        assert_eq!(
            it.incremental_waits, 1,
            "#19045: once the single iteration deadline expires, incremental must fail and wedge once"
        );
        assert_eq!(
            it.bulk_waits + it.probe_refused,
            1,
            "#19045/#19225: bulk LossResync must fail once without waiting a second budget \
             (bulk_waits={}, probe_refused={})",
            it.bulk_waits,
            it.probe_refused
        );
        assert!(
            sessions.delta_loss_pending(),
            "#19045: losslessness preserved — hitting the iteration deadline keeps resync owed"
        );
        assert!(
            it.elapsed < crate::afxdp::WORKER_LOSSLESS_QUEUE_BUDGET * 2,
            "#19045: slow-consumer trickle iteration took {:?} (must stay within ~1 × \
             WORKER_LOSSLESS_QUEUE_BUDGET = {:?}, not stretch across multiple sends/kinds)",
            it.elapsed,
            crate::afxdp::WORKER_LOSSLESS_QUEUE_BUDGET
        );
    }

    /// #19045 (Item 2) SOURCE PIN: `worker_lossless_wait_deadline` must be
    /// declared and reset per iteration inside `worker_loop`'s `while !stop`
    /// loop and captured by that iteration's `flush_deltas` closure.
    #[test]
    fn worker_loop_resets_lossless_wait_deadline_per_iteration_19045() {
        let src = include_str!("mod.rs");
        let find_once = |needle: &str| {
            let at = src
                .find(needle)
                .unwrap_or_else(|| panic!("#19045: `{needle}` is gone"));
            assert_eq!(
                src.matches(needle).count(),
                1,
                "#19045: `{needle}` must appear once"
            );
            at
        };
        let loop_top = find_once("while !stop.load(Ordering::Relaxed) {");
        let deadline_decl =
            find_once("let mut worker_lossless_wait_deadline: Option<std::time::Instant> = None;");
        let closure = find_once("let mut flush_deltas = |");
        let capture = find_once("&mut worker_lossless_wait_deadline,");
        assert!(
            loop_top < deadline_decl && deadline_decl < closure && closure < capture,
            "#19045: worker_lossless_wait_deadline must be reset per worker_loop iteration \
             and captured by flush_deltas"
        );
    }

    /// #19225 helper: run one iteration's steady-state or active-CommandExport
    /// `run_export_slice` flush (with a real `BindingWorker` so fallback copies
    /// are observable), returning incremental lossless counters and sleeps.
    struct ExportFlush {
        incremental_waits: u64,
        inc_probe_attempts: u64,
        inc_probe_refused: u64,
        inc_skips: u64,
        warns_emitted: u64,
        retry_sleeps: u64,
    }

    fn run_export_slice_flush(
        sessions: &mut SessionTable,
        bindings: &mut [BindingWorker],
        now_ns: u64,
        event_stream: &Option<crate::event_stream::EventStreamWorkerHandle>,
        worker_export: &mut Option<WorkerExportState>,
    ) -> ExportFlush {
        let forwarding = ForwardingState::default();
        let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
        let shared_nat = Arc::new(Mutex::new(FastMap::default()));
        let shared_wire = Arc::new(Mutex::new(FastMap::default()));
        let indexes = SharedSessionOwnerRgIndexes::default();
        let recent = Arc::new(Mutex::new(VecDeque::new()));
        let channel = crate::afxdp::types::RuntimeViewChannel::default();
        let reader = channel.reader();
        let lookup = WorkerBindingLookup::default();
        let commands = crate::afxdp::empty_worker_commands_by_id();
        let export_buffer = crate::afxdp::binding_state::ExportBufferState::default();
        let ack = Arc::new(AtomicU64::new(0));
        let mut echo_scratch = Vec::new();
        let mut worker_lossless_wedged = false;
        let mut worker_bulk_lossless_wedged = false;
        let mut worker_lossless_wait_deadline: Option<std::time::Instant> = None;
        let mut flush_deltas = |sessions: &mut SessionTable,
                                bindings: &mut [BindingWorker],
                                wedged: &mut bool,
                                deltas: &[SessionDelta]| {
            flush_session_deltas_loop(
                sessions,
                bindings,
                SteeringMap::unshared_for_test(-1),
                -1,
                -1,
                &shared,
                &shared_nat,
                &shared_wire,
                &indexes,
                &recent,
                &[],
                commands,
                event_stream,
                &forwarding,
                &reader,
                wedged,
                &mut worker_bulk_lossless_wedged,
                &mut worker_lossless_wait_deadline,
                now_ns,
                WORKER,
                deltas,
            );
        };
        let fails_before = crate::afxdp::session_delta::LOSSLESS_FAILURES_18780.with(|c| c.get());
        let probes_before =
            crate::afxdp::session_delta::INCREMENTAL_LOSSLESS_PROBES_19225.with(|c| c.get());
        let skips_before =
            crate::afxdp::session_delta::INCREMENTAL_LOSSLESS_SKIPS_19225.with(|c| c.get());
        let warns_before =
            crate::afxdp::session_delta::LOSSLESS_WARNS_EMITTED_19225.with(|c| c.get());
        let sleeps_before =
            crate::event_stream::LOSSLESS_RETRY_SLEEPS_18780.with(|c| c.get());
        let (skip_tick, _) = run_export_slice(
            sessions,
            bindings,
            &lookup,
            &forwarding,
            worker_export,
            Vec::new(),
            Vec::new(),
            None,
            &export_buffer,
            &mut echo_scratch,
            &mut Vec::new(),
            &reader,
            &shared,
            &indexes,
            &ack,
            WORKER,
            &mut flush_deltas,
            &mut worker_lossless_wedged,
        );
        assert!(!skip_tick, "premise: no tuple-gate contention in export slice");
        let fails_after = crate::afxdp::session_delta::LOSSLESS_FAILURES_18780.with(|c| c.get());
        let probes_after =
            crate::afxdp::session_delta::INCREMENTAL_LOSSLESS_PROBES_19225.with(|c| c.get());
        let skips_after =
            crate::afxdp::session_delta::INCREMENTAL_LOSSLESS_SKIPS_19225.with(|c| c.get());
        let warns_after =
            crate::afxdp::session_delta::LOSSLESS_WARNS_EMITTED_19225.with(|c| c.get());
        let sleeps_after =
            crate::event_stream::LOSSLESS_RETRY_SLEEPS_18780.with(|c| c.get());
        ExportFlush {
            incremental_waits: fails_after.0 - fails_before.0,
            inc_probe_attempts: probes_after.0 - probes_before.0,
            inc_probe_refused: probes_after.1 - probes_before.1,
            inc_skips: skips_after - skips_before,
            warns_emitted: warns_after - warns_before,
            retry_sleeps: sleeps_after - sleeps_before,
        }
    }

    /// #19225: incremental session-delta lossless wait must NOT re-arm a fresh
    /// 1 s `WORKER_LOSSLESS_QUEUE_BUDGET` on every worker-loop iteration while
    /// the connected event stream stays full/unread — including during an
    /// active `CommandExport` where `run_delta_recovery` is deferred (the
    /// `repayOwedFullResyncIfDue` -> `userspaceDeltaSyncMu` Go trigger).
    ///
    /// Pins:
    /// 1. Iteration 0 pays 1 incremental budget wait (positive control), arms
    ///    the stream-scoped stall horizon, mirrors to RPC fallback, latches
    ///    `delta_loss_pending`, and logs 1 warning.
    /// 2. Subsequent iterations inside the 10 ms quiet window (`SkipDeferred`)
    ///    spend 0 waits, 0 probes, 0 retry sleeps, 0 stderr warnings, while
    ///    still mirroring to RPC fallback and keeping `LossResync` owed.
    /// 3. Iterations past 10 ms across the 5 s horizon (`+20 ms`, `+2 s`,
    ///    `+4 s`, `+6 s`) run 1 refused zero-wait probe with 0 retry sleeps
    ///    (and refresh the horizon past 5 s) while rate-limiting stderr warns.
    /// 4. Recovery delivers new incremental deltas immediately via zero-wait
    ///    probe without fallback mirroring, completes the owed `LossResync`
    ///    with every owned row intact, and clears the stall horizon so a later
    ///    stall regains its legitimate `NormalWait` budget.
    #[test]
    fn incremental_lossless_wait_not_rearmed_across_iterations_while_stalled_19225() {
        let t0 = 1_000 * SEC;
        let owned_initial = 3_000u32;
        let mut sessions = SessionTable::new();
        for i in 0..owned_initial {
            install_pair(&mut sessions, i, t0);
        }
        let _ = sessions.drain_deltas(usize::MAX);
        let (event_stream, rx) = unread_full_stream_with(4);
        let mut bindings = vec![BindingWorker::new_for_mirror_test(0, WORKER, 24, 0)];
        // Active multi-slice CommandExport (3,000 rows > 8 * 256 emit cap):
        // defers `run_delta_recovery` across every stalled tick while
        // `run_export_slice` still drains and flushes incremental deltas first.
        let mut active_export = Some(WorkerExportState {
            cursor: 0,
            kick_epoch: u64::MAX,
            owner_rgs: vec![1],
            sequences: vec![1],
            token: 1,
            adopted_at_ns: monotonic_nanos(),
        });
        let mut next_id = 10_000u32;
        let mut now = t0 + 10 * SEC;

        // Iteration 0: first incremental Open hits full stream -> waits 1 budget.
        install_pair(&mut sessions, next_id, now);
        next_id += 1;
        let first = run_export_slice_flush(
            &mut sessions,
            &mut bindings,
            now,
            &event_stream,
            &mut active_export,
        );
        assert!(active_export.is_some(), "premise: CommandExport stays active across slices");
        assert_eq!(first.incremental_waits, 1, "premise: first stall iteration waits 1 budget");
        assert!(first.retry_sleeps > 0, "premise (positive control): first stall slept");
        assert_eq!(first.warns_emitted, 1, "premise: initial stall emits 1 warning");
        assert!(sessions.delta_loss_pending(), "premise: incremental timeout owes LossResync");
        let fb_after_first = bindings[0].live.snapshot().session_delta_pending;
        assert!(fb_after_first >= 1, "premise: failed incremental delta mirrored to RPC fallback");

        // Iterations inside the 10 ms quiet window: zero waits, zero probes,
        // zero sleeps, zero warnings, fallback + delta_loss still maintained.
        for offset_ms in [1u64, 5, 9] {
            install_pair(&mut sessions, next_id, now + offset_ms * 1_000_000);
            next_id += 1;
            let fb_before = bindings[0].live.snapshot().session_delta_pending;
            let it = run_export_slice_flush(
                &mut sessions,
                &mut bindings,
                now + offset_ms * 1_000_000,
                &event_stream,
                &mut active_export,
            );
            assert!(active_export.is_some(), "premise: CommandExport still active at +{offset_ms}ms");
            assert_eq!(
                (it.incremental_waits, it.inc_probe_attempts, it.inc_skips, it.retry_sleeps),
                (0, 0, 1, 0),
                "#19225: iteration +{offset_ms}ms inside quiet window must skip without waiting \
                 or probing"
            );
            assert_eq!(it.warns_emitted, 0, "#19225: quiet-window skip must not spam stderr");
            assert!(
                bindings[0].live.snapshot().session_delta_pending > fb_before,
                "#19225: skipped incremental delta must still mirror to RPC fallback"
            );
            assert!(sessions.delta_loss_pending(), "LossResync remains owed");
        }

        // Iterations past 10 ms across > 5 s total (20 ms, +2 s, +4 s, +6 s):
        // each runs ONE refused zero-wait probe with 0 retry sleeps and
        // refreshes the stall horizon; stderr warnings stay rate-limited.
        let mut total_probe_warns = 0u64;
        for step_ns in [20 * 1_000_000, 2 * SEC, 2 * SEC, 2 * SEC] {
            now += step_ns;
            install_pair(&mut sessions, next_id, now);
            next_id += 1;
            let fb_before = bindings[0].live.snapshot().session_delta_pending;
            let it = run_export_slice_flush(
                &mut sessions,
                &mut bindings,
                now,
                &event_stream,
                &mut active_export,
            );
            assert!(active_export.is_some(), "premise: CommandExport still active at now={now}");
            assert_eq!(
                (
                    it.incremental_waits,
                    it.inc_probe_attempts,
                    it.inc_probe_refused,
                    it.inc_skips,
                    it.retry_sleeps
                ),
                (0, 1, 1, 0, 0),
                "#19225: stalled iteration past pacing window must run one zero-wait probe with \
                 0 waits and 0 retry sleeps (now={now})"
            );
            total_probe_warns += it.warns_emitted;
            assert!(
                bindings[0].live.snapshot().session_delta_pending > fb_before,
                "#19225: refused incremental probe must still mirror to RPC fallback"
            );
            assert!(sessions.delta_loss_pending(), "LossResync remains owed");
        }
        assert!(
            total_probe_warns <= 1,
            "#19225: 4 probes across 6 s must emit at most 1 rate-limited warning (got {total_probe_warns})"
        );

        // Recovery: CommandExport completes, reader drains the stream.
        active_export = None;
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reader = spawn_reader(rx, stop.clone());
        // Wait briefly for the reader thread to drain the 4 filler frames.
        std::thread::sleep(std::time::Duration::from_millis(50));
        now += 20 * 1_000_000;
        let fb_before_recovery = bindings[0].live.snapshot().session_delta_pending;
        install_pair(&mut sessions, next_id, now);
        next_id += 1;
        let recovered_inc = run_export_slice_flush(
            &mut sessions,
            &mut bindings,
            now,
            &event_stream,
            &mut active_export,
        );
        assert_eq!(
            (
                recovered_inc.incremental_waits,
                recovered_inc.inc_probe_refused,
                recovered_inc.inc_skips,
                recovered_inc.retry_sleeps
            ),
            (0, 0, 0, 0),
            "#19225: once consumer drains, incremental zero-wait probe succeeds with 0 sleeps"
        );
        assert!(
            recovered_inc.inc_probe_attempts >= 1,
            "premise: incremental probe delivered the delta"
        );
        assert_eq!(
            bindings[0].live.snapshot().session_delta_pending,
            fb_before_recovery,
            "#16627/#19225: stream-delivered incremental delta must not mirror to RPC fallback"
        );

        // Owed LossResync completes cleanly and clears the probe horizon.
        run_until_delivered(&mut sessions, &mut bindings, now, &event_stream);
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let frames = reader.join().expect("reader thread");
        let received = received_open_payloads(&frames);
        let expected = expected_open_payloads(&mut sessions);
        let missing = expected.iter().filter(|p| !received.contains_key(*p)).count();
        assert_eq!(
            missing, 0,
            "#19225: owed LossResync after stall recovery must deliver every owned session"
        );

        // Clean recovery cleared probe-first: a fresh stall 20 ms later runs NormalWait again.
        let (fresh_full, _unread2) = unread_full_stream_with(4);
        now += 20 * 1_000_000;
        install_pair(&mut sessions, next_id, now);
        let post_recovery = run_export_slice_flush(
            &mut sessions,
            &mut bindings,
            now,
            &fresh_full,
            &mut active_export,
        );
        assert_eq!(
            (post_recovery.incremental_waits, post_recovery.inc_probe_attempts),
            (1, 0),
            "#19225: clean LossResync completion must restore NormalWait for future stalls"
        );
        assert!(
            post_recovery.retry_sleeps > 0,
            "#19225: restored NormalWait must wait legitimately for transient pauses"
        );
    }

    /// #19225 companion: pins four boundary behaviors around incremental
    /// lossless probing:
    /// 1. Legitimate transient stall (40 ms) still waits and succeeds losslessly
    ///    without arming `delta_loss_pending` or the stall horizon.
    /// 2. Slow slot-trickler across iterations (1 free slot per tick with 2
    ///    deltas per tick) delivers the 1st delta at 0 sleep and fails the 2nd
    ///    at 0 sleep — never oscillating back to 1 s waits.
    /// 3. Quiet horizon expiry (even with 0 owned sessions) restores NormalWait
    ///    past `LOSS_RESYNC_PROBE_HORIZON_NS`.
    /// 4. Disconnected stream (`NotConnected`) clears the connected-stall
    ///    horizon so a fresh connection starts in `NormalWait`.
    #[test]
    fn incremental_lossless_transient_wait_trickle_expiry_and_disconnect_19225() {
        let t0 = 1_000 * SEC;
        let mut sessions = SessionTable::new();
        let mut bindings = vec![BindingWorker::new_for_mirror_test(0, WORKER, 24, 0)];
        let mut no_export: Option<WorkerExportState> = None;
        let mut now = t0 + 10 * SEC;

        // 1. Legitimate transient stall (40 ms): waits and succeeds losslessly.
        let (transient_stream, transient_rx) = unread_full_stream_with(2);
        let unblocker = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(40));
            let mut drained = Vec::new();
            while let Ok(f) = transient_rx.recv_timeout(std::time::Duration::from_millis(80)) {
                drained.push(f);
                if drained.len() >= 3 {
                    break;
                }
            }
            drained
        });
        install_pair(&mut sessions, 1, now);
        let transient = run_export_slice_flush(
            &mut sessions,
            &mut bindings,
            now,
            &transient_stream,
            &mut no_export,
        );
        let drained_frames = unblocker.join().expect("unblocker thread");
        assert_eq!(
            (transient.incremental_waits, transient.inc_probe_attempts, transient.inc_skips),
            (0, 0, 0),
            "#19225: transient 40 ms pause must succeed losslessly under NormalWait"
        );
        assert!(
            transient.retry_sleeps > 0,
            "premise: transient pause waited for a slot to free"
        );
        assert!(
            !sessions.delta_loss_pending(),
            "#19225: successful transient lossless wait must not latch delta_loss"
        );
        assert_eq!(
            bindings[0].live.snapshot().session_delta_pending,
            0,
            "#19225: stream-delivered delta must not mirror to fallback"
        );
        assert!(
            drained_frames.len() >= 3,
            "premise: 2 fillers + 1 streamed Open arrived on the stream"
        );

        // 2. Slow slot-trickler across iterations cannot oscillate back into 1 s waits.
        let (trickle_stream, trickle_rx) = unread_full_stream_with(2);
        now += SEC;
        install_pair(&mut sessions, 2, now);
        let initial_stall = run_export_slice_flush(
            &mut sessions,
            &mut bindings,
            now,
            &trickle_stream,
            &mut no_export,
        );
        assert_eq!(initial_stall.incremental_waits, 1, "premise: initial stall arms horizon");
        for round in 0..3u32 {
            // Consumer frees exactly 1 slot; worker flushes 2 incremental Opens.
            assert!(trickle_rx.try_recv().is_ok(), "premise: trickler freed 1 slot");
            now += 20 * 1_000_000;
            install_pair(&mut sessions, 10 + round * 2, now);
            install_pair(&mut sessions, 11 + round * 2, now);
            let it = run_export_slice_flush(
                &mut sessions,
                &mut bindings,
                now,
                &trickle_stream,
                &mut no_export,
            );
            assert_eq!(
                (it.incremental_waits, it.retry_sleeps),
                (0, 0),
                "#19225: slow-trickler round {round} must not re-enter 1 s wait after 1 slot frees"
            );
            assert_eq!(
                (it.inc_probe_attempts, it.inc_probe_refused),
                (2, 1),
                "#19225: slow-trickler round {round} must deliver 1st delta and refuse 2nd at zero wait"
            );
        }

        // 3. Quiet horizon expiry past LOSS_RESYNC_PROBE_HORIZON_NS restores NormalWait.
        now += super::delta_recovery::LOSS_RESYNC_PROBE_HORIZON_NS + 1_000_000;
        install_pair(&mut sessions, 100, now);
        let after_expiry = run_export_slice_flush(
            &mut sessions,
            &mut bindings,
            now,
            &trickle_stream,
            &mut no_export,
        );
        assert_eq!(
            (after_expiry.incremental_waits, after_expiry.inc_probe_attempts),
            (1, 0),
            "#19225: past LOSS_RESYNC_PROBE_HORIZON_NS, NormalWait must resume cleanly"
        );

        // 4. Disconnected stream clears the connected-stall horizon so a fresh
        // connected stream starts in NormalWait.
        let (disc_handle, _disc_rx) = crate::event_stream::test_worker_handle(
            2,
            crate::event_stream::DataplaneEventRateLimitConfig::default(),
        );
        let disc_stream = Some(disc_handle);
        now += 20 * 1_000_000;
        install_pair(&mut sessions, 101, now);
        let disc = run_export_slice_flush(
            &mut sessions,
            &mut bindings,
            now,
            &disc_stream,
            &mut no_export,
        );
        assert_eq!(disc.retry_sleeps, 0, "premise: disconnected send fails instantly");
        // Fresh connected full stream immediately after disconnect runs NormalWait.
        let (reconnected_full, _rx2) = unread_full_stream_with(2);
        now += 1_000_000;
        install_pair(&mut sessions, 102, now);
        let after_disc = run_export_slice_flush(
            &mut sessions,
            &mut bindings,
            now,
            &reconnected_full,
            &mut no_export,
        );
        assert_eq!(
            (after_disc.incremental_waits, after_disc.inc_probe_attempts, after_disc.inc_skips),
            (1, 0, 0),
            "#19225: disconnect must clear connected-stall horizon so reconnected stream starts \
             in NormalWait"
        );
    }

    /// #19225 (R1 Seat 3 MAJOR #2): a `SkipDeferred` incremental Close inside
    /// the 10 ms quiet window must still execute local + reverse teardown,
    /// shared-map removal, peer-worker `DeleteSynced` replication, best-effort
    /// RT_FLOW `SessionClose` emit, RPC fallback mirroring, and recent-delta
    /// recording — skipping ONLY the blocking lossless stream push.
    #[test]
    fn skip_deferred_close_runs_teardown_rt_flow_and_fallback_19225() {
        let t0 = 1_000 * SEC;
        let now = t0 + 10 * SEC;
        let mut sessions = SessionTable::new();
        install_pair(&mut sessions, 0, t0);
        let fwd = key(0);
        let rev = crate::session::reverse_session_key(&fwd, NatDecision::default());
        let session_id = sessions.session_id_for(&fwd);
        let rev_session_id = sessions.session_id_for(&rev);
        assert_ne!(session_id, 0, "premise: installed forward row carries a session_id");
        assert_ne!(rev_session_id, 0, "premise: installed reverse row carries a session_id");
        let _ = sessions.drain_deltas(usize::MAX);

        let forwarding = ForwardingState::default();
        let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
        let shared_nat = Arc::new(Mutex::new(FastMap::default()));
        let shared_wire = Arc::new(Mutex::new(FastMap::default()));
        let indexes = SharedSessionOwnerRgIndexes::default();
        let recent = Arc::new(Mutex::new(VecDeque::new()));
        let channel = crate::afxdp::types::RuntimeViewChannel::default();
        let reader = channel.reader();
        let peer_q = Arc::new(crate::afxdp::WorkerCommandQueue::new());
        let peer_queues = vec![peer_q.clone()];
        let commands_by_id: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> =
            [(WORKER + 1, peer_q.clone())].into_iter().collect();

        // Populate both forward and reverse entries in shared_sessions with
        // their exact local session_ids (matching production publish).
        for (k, is_rev, sid) in [(&fwd, false, session_id), (&rev, true, rev_session_id)] {
            crate::afxdp::shared_ops::publish_shared_session(
                &shared,
                &shared_nat,
                &shared_wire,
                &indexes,
                &SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
                    key: k.clone(),
                    decision: decision(),
                    metadata: metadata(is_rev),
                    origin: crate::session::SessionOrigin::ForwardFlow,
                    protocol: crate::ip_proto::PROTO_UDP,
                    tcp_flags: 0,
                    generation: 0,
                    session_id: sid,
                    tcp_close_class: 0,
                    source_nat_static: None,
                    persistent_lease_hold: None,
                    leak_incarnation: 0,
                    tcp_handshake_state: 0,
                    pptp_call_ids: 0,
                    fwd_packets: 1,
                    rev_packets: 1,
                    last_served_ns: now,
                    sibling_last_seen_ns: 0,
                },
            );
        }
        assert!(shared.lock().unwrap().contains_key(&fwd), "premise: fwd in shared_sessions");
        assert!(shared.lock().unwrap().contains_key(&rev), "premise: rev in shared_sessions");

        let (event_stream, _unread) = unread_full_stream_with(4);
        let mut bindings = vec![BindingWorker::new_for_mirror_test(0, WORKER, 24, 0)];

        // Iteration 0 at `now`: stall on an incremental Open so NormalWait
        // times out and arms the 5 s horizon + 10 ms SkipDeferred quiet window.
        install_pair(&mut sessions, 1, now);
        let open_deltas = sessions.drain_deltas(usize::MAX);
        assert!(!open_deltas.is_empty(), "premise: Open queued");
        let mut wedged = false;
        let mut bulk_wedged = false;
        let mut deadline = None;
        flush_session_deltas_loop(
            &mut sessions,
            &mut bindings,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &shared,
            &shared_nat,
            &shared_wire,
            &indexes,
            &recent,
            &peer_queues,
            &commands_by_id,
            &event_stream,
            &forwarding,
            &reader,
            &mut wedged,
            &mut bulk_wedged,
            &mut deadline,
            now,
            WORKER,
            &open_deltas,
        );
        assert!(wedged, "premise: initial stall wedged iteration 0");
        let _ = bindings[0].live.drain_session_deltas(usize::MAX);
        peer_q.lock().unwrap().clear();

        // Iteration 1 at `now + 2 ms` (strictly inside 10 ms SkipDeferred):
        // delete `fwd` and emit its incremental Close delta (leaving `rev`
        // locally installed to prove local companion retirement runs too).
        sessions.delete(&fwd);
        sessions.emit_close_delta_with_origin(
            fwd.clone(),
            decision(),
            metadata(false),
            crate::session::SessionOrigin::ForwardFlow,
            false,
            session_id,
        );
        let close_deltas = sessions.drain_deltas(usize::MAX);
        assert_eq!(close_deltas.len(), 1, "premise: one Close delta queued");
        assert_eq!(close_deltas[0].kind, SessionDeltaKind::Close);

        let rt_before = event_stream
            .as_ref()
            .expect("connected handle")
            .dataplane_event_stats()
            .session_close;
        let recent_before = recent.lock().unwrap().len();
        let fails_before = crate::afxdp::session_delta::LOSSLESS_FAILURES_18780.with(|c| c.get());
        let probes_before =
            crate::afxdp::session_delta::INCREMENTAL_LOSSLESS_PROBES_19225.with(|c| c.get());
        let skips_before =
            crate::afxdp::session_delta::INCREMENTAL_LOSSLESS_SKIPS_19225.with(|c| c.get());
        let warns_before =
            crate::afxdp::session_delta::LOSSLESS_WARNS_EMITTED_19225.with(|c| c.get());
        let sleeps_before = crate::event_stream::LOSSLESS_RETRY_SLEEPS_18780.with(|c| c.get());

        let mut wedged_1 = false;
        let mut bulk_wedged_1 = false;
        let mut deadline_1 = None;
        flush_session_deltas_loop(
            &mut sessions,
            &mut bindings,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &shared,
            &shared_nat,
            &shared_wire,
            &indexes,
            &recent,
            &peer_queues,
            &commands_by_id,
            &event_stream,
            &forwarding,
            &reader,
            &mut wedged_1,
            &mut bulk_wedged_1,
            &mut deadline_1,
            now + 2 * 1_000_000,
            WORKER,
            &close_deltas,
        );

        let fails_after = crate::afxdp::session_delta::LOSSLESS_FAILURES_18780.with(|c| c.get());
        let probes_after =
            crate::afxdp::session_delta::INCREMENTAL_LOSSLESS_PROBES_19225.with(|c| c.get());
        let skips_after =
            crate::afxdp::session_delta::INCREMENTAL_LOSSLESS_SKIPS_19225.with(|c| c.get());
        let warns_after =
            crate::afxdp::session_delta::LOSSLESS_WARNS_EMITTED_19225.with(|c| c.get());
        let sleeps_after = crate::event_stream::LOSSLESS_RETRY_SLEEPS_18780.with(|c| c.get());
        let rt_after = event_stream
            .as_ref()
            .expect("connected handle")
            .dataplane_event_stats()
            .session_close;

        assert_eq!(
            (
                skips_after - skips_before,
                fails_after.0 - fails_before.0,
                probes_after.0 - probes_before.0,
                sleeps_after - sleeps_before,
                warns_after - warns_before,
            ),
            (1, 0, 0, 0, 0),
            "#19225: Close inside quiet window must take SkipDeferred with 0 waits, 0 probes, \
             0 sleeps, and 0 stderr warnings"
        );
        assert!(wedged_1, "#19225: SkipDeferred must still set per-cycle worker_lossless_wedged");
        assert!(sessions.delta_loss_pending(), "#19225: SkipDeferred Close keeps LossResync owed");
        assert_eq!(
            sessions.session_id_for(&fwd),
            0,
            "#19225: local forward entry must stay retired"
        );
        assert_eq!(
            sessions.session_id_for(&rev),
            0,
            "#19225: SkipDeferred Close must still retire local reverse companion"
        );
        assert!(
            !shared.lock().unwrap().contains_key(&fwd)
                && !shared.lock().unwrap().contains_key(&rev),
            "#19225: SkipDeferred Close must still remove forward and reverse entries from \
             shared_sessions"
        );
        assert!(
            !peer_q.lock().unwrap().is_empty(),
            "#19225: SkipDeferred Close must still replicate DeleteSynced to peer workers"
        );
        assert_eq!(
            rt_after.queue_full,
            rt_before.queue_full + 1,
            "#19225: SkipDeferred Close must still invoke best-effort emit_session_close_rt_flow \
             (hitting queue_full on the saturated channel)"
        );
        let fallback = bindings[0].live.drain_session_deltas(usize::MAX);
        assert_eq!(
            fallback.len(),
            1,
            "#19225: SkipDeferred Close must still mirror into RPC fallback"
        );
        assert_eq!(fallback[0].event, "close");
        assert_eq!(fallback[0].stream_seq, 0);
        assert!(
            recent.lock().unwrap().len() > recent_before,
            "#19225: SkipDeferred Close must still record in recent_session_deltas"
        );
    }

    /// #19225 (R1 Seat 1 MINOR #1): sustained consecutive `ProbeZeroWait`
    /// incremental successes (`INCREMENTAL_PROBE_RECOVERY_STREAK` = 64) clear
    /// the stream-scoped stall horizon and restore `NormalWait` even when
    /// `LossResync` pushes 0 rows (`owner_rgs.is_empty()`) or is deferred by
    /// `CommandExport`, while preserving `loss_resync_resume_slot` so any owed
    /// `LossResync` continuation still probes first.
    #[test]
    fn incremental_probe_ok_streak_restores_normal_wait_without_loss_resync_19225() {
        let t0 = 1_000 * SEC;
        let mut now = t0 + 10 * SEC;
        let mut sessions = SessionTable::new();
        let mut bindings = vec![BindingWorker::new_for_mirror_test(0, WORKER, 24, 0)];
        let mut no_export: Option<WorkerExportState> = None;

        // Stall with a single session that is then deleted so `owner_rgs` is
        // empty (`LossResync` has `pushed_any == false` and cannot clear the
        // horizon).
        let (stalled_stream, _unread) = unread_full_stream_with(2);
        install_pair(&mut sessions, 1, now);
        let first = run_export_slice_flush(
            &mut sessions,
            &mut bindings,
            now,
            &stalled_stream,
            &mut no_export,
        );
        assert_eq!(first.incremental_waits, 1, "premise: initial timeout arms stall horizon");
        let fwd1 = key(1);
        let rev1 = crate::session::reverse_session_key(&fwd1, NatDecision::default());
        sessions.delete(&fwd1);
        sessions.delete(&rev1);
        let _ = sessions.drain_deltas(usize::MAX);
        assert!(
            sessions.all_owner_rg_ids().is_empty(),
            "premise: 0 owned rows so LossResync pushes nothing"
        );
        now += 20 * 1_000_000;
        let empty_resync = run_resync(&mut sessions, &mut bindings, now, &stalled_stream);
        assert_eq!(
            (empty_resync.bulk_waits, empty_resync.probe_attempts),
            (0, 0),
            "premise: empty LossResync sends nothing and leaves stall horizon armed"
        );
        assert_eq!(
            sessions.incremental_lossless_mode(now),
            crate::session::IncrementalLosslessMode::ProbeZeroWait,
            "premise: horizon still armed after empty LossResync"
        );

        // Consumer recovers (continuously draining stream). Flush
        // `INCREMENTAL_PROBE_RECOVERY_STREAK - 1` (63) incremental Opens:
        // horizon must STILL be active at 63, then clear on the 64th!
        let (healthy_handle, healthy_rx) = crate::event_stream::test_worker_handle_connected(
            256,
            crate::event_stream::DataplaneEventRateLimitConfig::default(),
        );
        let healthy_stream = Some(healthy_handle);
        let streak = crate::session::INCREMENTAL_PROBE_RECOVERY_STREAK as u32;
        for i in 0..(streak - 1) {
            install_pair(&mut sessions, 100 + i, now);
            let it = run_export_slice_flush(
                &mut sessions,
                &mut bindings,
                now,
                &healthy_stream,
                &mut no_export,
            );
            assert_eq!(
                (it.incremental_waits, it.inc_probe_attempts, it.inc_probe_refused, it.retry_sleeps),
                (0, 1, 0, 0),
                "premise: recovery probe {i} succeeds at zero wait"
            );
            let _ = healthy_rx.try_recv();
        }
        assert_eq!(
            sessions.incremental_lossless_mode(now),
            crate::session::IncrementalLosslessMode::ProbeZeroWait,
            "#19225 (R1 Seat 1): horizon must stay armed at streak={} (< {})",
            streak - 1,
            streak
        );

        // 64th consecutive ProbeZeroWait success clears the horizon immediately!
        install_pair(&mut sessions, 100 + streak, now);
        let threshold_it = run_export_slice_flush(
            &mut sessions,
            &mut bindings,
            now,
            &healthy_stream,
            &mut no_export,
        );
        assert_eq!(
            (
                threshold_it.incremental_waits,
                threshold_it.inc_probe_attempts,
                threshold_it.inc_probe_refused,
                threshold_it.retry_sleeps,
            ),
            (0, 1, 0, 0),
            "#19225: threshold probe succeeds at zero wait"
        );
        assert_eq!(
            sessions.incremental_lossless_mode(now),
            crate::session::IncrementalLosslessMode::NormalWait,
            "#19225 (R1 Seat 1): {streak} consecutive ProbeZeroWait successes must restore \
             NormalWait immediately without waiting for horizon expiry or LossResync"
        );

        // Positive control: a fresh full stream 1 ms later pays NormalWait.
        let (fresh_full, _unread2) = unread_full_stream_with(2);
        now += 1_000_000;
        install_pair(&mut sessions, 500, now);
        let post_streak = run_export_slice_flush(
            &mut sessions,
            &mut bindings,
            now,
            &fresh_full,
            &mut no_export,
        );
        assert_eq!(
            (post_streak.incremental_waits, post_streak.inc_probe_attempts, post_streak.inc_skips),
            (1, 0, 0),
            "#19225 (R1 Seat 1): after streak restoration, fresh stall must run NormalWait"
        );
        assert!(
            post_streak.retry_sleeps > 0,
            "#19225 (R1 Seat 1): restored NormalWait must wait legitimately"
        );
    }

    /// #19225 SOURCE PIN: `worker_loop`'s per-iteration `flush_deltas` closure
    /// must forward `loop_now_ns` into `flush_session_deltas_loop` so
    /// cross-iteration incremental probe-first / quiet-window pacing stays live
    /// in production.
    #[test]
    fn worker_loop_passes_loop_now_ns_to_flush_session_deltas_loop_19225() {
        let src = include_str!("mod.rs");
        let closure = src
            .find("let mut flush_deltas = |")
            .expect("#19225: flush_deltas closure is gone");
        let after_closure = &src[closure..];
        let call_end = after_closure
            .find("};")
            .expect("#19225: flush_deltas closure end not found");
        let body = &after_closure[..call_end];
        assert!(
            body.contains("flush_session_deltas_loop(") && body.contains("loop_now_ns,"),
            "#19225: worker_loop's flush_deltas closure must forward loop_now_ns into \
             flush_session_deltas_loop"
        );
    }

    #[test]
    fn should_yield_passive_tx_wait_only_when_no_real_control_queue_or_export_work() {
        // Pure passive TX wait: did_work is true only because outstanding_tx > 0.
        assert!(should_yield_passive_tx_wait(true, false, false, false, false));

        // Already idle: did_work is false -> already enters idle path.
        assert!(!should_yield_passive_tx_wait(false, false, false, false, false));

        // Each active-work signal independently prevents entering passive idle-poll.
        assert!(
            !should_yield_passive_tx_wait(true, true, false, false, false),
            "did_real_work must stay active"
        );
        assert!(
            !should_yield_passive_tx_wait(true, false, true, false, false),
            "control_work_pending (commands_backlogged / repairs / timer / sweep) must stay active"
        );
        assert!(
            !should_yield_passive_tx_wait(true, false, false, true, false),
            "has_active_tx_or_cos (CoS queues or queued TX) must never sleep in poll()"
        );
        assert!(
            !should_yield_passive_tx_wait(true, false, false, false, true),
            "export_did_work must stay active"
        );
    }

    #[test]
    fn has_active_tx_or_cos_queue_guards_cos_and_queued_tx_but_allows_pure_outstanding_tx() {
        // Pure outstanding_tx > 0 with empty queues -> NOT active queue work (may yield to poll).
        let mut b = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
        b.tx_pipeline.outstanding_tx = 64;
        assert!(
            !has_active_tx_or_cos_queue(std::slice::from_ref(&b)),
            "pure outstanding_tx > 0 with empty queues must allow passive idle-poll"
        );

        // Non-empty CoS interface -> MUST stay active so pacing never sleeps.
        b.cos.cos_nonempty_interfaces = 1;
        assert!(
            has_active_tx_or_cos_queue(std::slice::from_ref(&b)),
            "cos_nonempty_interfaces > 0 must prevent entering idle-poll"
        );
        b.cos.cos_nonempty_interfaces = 0;

        // Pending prepared TX -> MUST stay active.
        b.tx_pipeline.pending_tx_prepared.push_back(PreparedTxRequest {
            offset: 0,
            len: 64,
            recycle: PreparedTxRecycle::FreeTxFrame,
            expected_ports: None,
            expected_addr_family: 0,
            expected_protocol: 0,
            flow_key: None,
            overlap_admissions: None,
            egress_ifindex: 11,
            cos_queue_id: None,
            dscp_rewrite: None,
            mirror_clone: false,
            enqueue_ns: 0,
        });
        assert!(
            has_active_tx_or_cos_queue(std::slice::from_ref(&b)),
            "pending_tx_prepared must prevent entering idle-poll"
        );
        b.tx_pipeline.pending_tx_prepared.clear();

        // Pending local TX -> MUST stay active.
        let sample_tx_req = || TxRequest {
            bytes: vec![0u8; 64].into(),
            expected_ports: None,
            expected_addr_family: 0,
            expected_protocol: 0,
            flow_key: None,
            egress_ifindex: 11,
            cos_queue_id: None,
            dscp_rewrite: None,
            mirror_clone: false,
            overlap_admissions: None,
            enqueue_ns: 0,
        };
        b.tx_pipeline.pending_tx_local.push_back(sample_tx_req());
        assert!(
            has_active_tx_or_cos_queue(std::slice::from_ref(&b)),
            "pending_tx_local must prevent entering idle-poll"
        );
        b.tx_pipeline.pending_tx_local.clear();

        // Cross-worker MPSC pending TX -> MUST stay active.
        assert!(b.live.enqueue_tx_owned(sample_tx_req()).is_ok());
        assert!(
            has_active_tx_or_cos_queue(std::slice::from_ref(&b)),
            "MPSC live pending_tx must prevent entering idle-poll"
        );
        let mut drained = VecDeque::new();
        // SAFETY: single-consumer test harness owns `b`.
        unsafe { b.live.take_pending_tx_into(&mut drained) };
        assert_eq!(drained.len(), 1);
        assert!(
            !has_active_tx_or_cos_queue(std::slice::from_ref(&b)),
            "once all queues drain, pure outstanding_tx allows passive idle-poll again"
        );
    }
}
