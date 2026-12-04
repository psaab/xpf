//! #13081 structural regression for the per-batch PMech replay stage.

#[test]
fn pmech_replay_drain_is_a_sibling_stage_13081() {
    let source = include_str!("mod.rs");
    assert!(
        source.contains("pmech_replay::drain_pending_pmech_replays(")
            && source.contains("&mut binding.pending_pmech_reverse")
            && source.contains("&mut binding.pending_pmech_replay"),
        "the poll loop delegates pending PMech reverse replay to its sibling stage"
    );
    assert!(
        !source.contains("match pmech_directory.probe_token(held.token)")
            && !source.contains("for _ in 0..pmech_scan_len"),
        "the large poll function must not inline PMech replay-stage control flow"
    );
}

#[test]
fn syn_cookie_admission_uses_effective_tuple_and_finalized_zone_pair_17920() {
    let cookie = include_str!("cookie_reply.rs");
    let admission = include_str!("session_admission.rs");
    let poll = include_str!("mod.rs");
    let prescreen = cookie
        .split("pub(super) fn syn_cookie_challenge_is_session_miss(")
        .nth(1)
        .expect("challenge session-miss guard exists")
        .split("pub(super) fn syn_cookie_final_admission(")
        .next()
        .expect("challenge guard ends before final admission");
    assert!(
        prescreen.contains("has_session_hit_at")
            && !prescreen.contains("transit_admission_verdict("),
        "the early challenge gate must not judge an incomplete raw tuple"
    );
    let final_admission = cookie
        .split("pub(super) fn syn_cookie_final_admission_with_fence(")
        .nth(1)
        .expect("final admission helper exists")
        .split("/// Host-bound counterpart")
        .next()
        .expect("final helper ends before host helper");
    let final_wrapper = cookie
        .split("pub(super) fn syn_cookie_final_admission(")
        .nth(1)
        .expect("final admission wrapper exists")
        .split("pub(super) fn syn_cookie_final_admission_with_fence(")
        .next()
        .expect("final wrapper ends before fenced final");
    const REENCODED: [&str; 6] = [
        "evaluate_policy_result_without_counting_at(",
        "evaluate_policy_result_with_icmp_at(",
        "evaluate_policy_query",
        "transit_destination_class_drop(",
        "transit_source_class_drop(",
        "transit_dst_is_martian",
    ];
    assert!(final_admission.contains("cookie_reply_admission_verdict("));
    for banned in REENCODED {
        assert!(
            !final_admission.contains(banned),
            "final admission must not re-encode policy or martian admission ({banned})"
        );
        assert!(
            !final_wrapper.contains(banned),
            "final wrapper must not re-encode policy or martian admission ({banned})"
        );
    }
    assert!(
        final_admission.contains("class_dst: flow.dst_ip")
            && final_admission.contains("translated_dst,")
            && final_admission.contains("policy_dst: effective_dst"),
        "final admission keeps raw/class and translated policy tuples distinct"
    );
    assert!(
        final_admission.contains(
            "packet_fabric_ingress,\n        fabric_link_ingress,\n        meta.ingress_ifindex as i32,\n        from_zone_id,\n        ha_startup_grace_until_secs,"
        ),
        "cookie HA finalization receives the packet's fabric and startup-grace context"
    );
    assert!(
        final_admission.contains("session_miss_zone_pair_ids("),
        "cookie admission uses the same finalized zone-pair helper as session misses"
    );
    for field in [
        "class_dst",
        "translated_dst",
        "policy_dst",
        "from_zone_id",
        "to_zone_id",
    ] {
        assert!(
            admission.contains(&format!("pub(super) {field}:")),
            "the shared chain must carry {field} explicitly"
        );
    }
    assert!(admission.contains("pub(super) fn transit_admission_verdict("));
    assert!(admission.contains("pub(super) fn cookie_reply_admission_verdict("));
    assert!(
        admission.contains("let local_policy_disposition = matches!(")
            && admission.contains(
                "ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor"
            )
            && admission.contains(
                "authorize_fabric_redirect\n        && input.resolution.disposition == ForwardingDisposition::FabricRedirect"
            ),
        "ordinary punts delegate policy while locally consumed cookie replies evaluate finalized redirects"
    );
    assert!(
        poll.contains("let route_from_zone_id = from_zone_id;")
            && poll.contains("let route_to_zone_id = to_zone_id;")
            && poll.contains("route_from_zone_id,\n                                    seed_to_zone_id,")
            && poll.contains("route_from_zone_id,\n                                route_to_zone_id,"),
        "punt-seed authorization retains the real pre-redirect route zone pair"
    );
    let miss_class = poll
        .split("// #11413/#10689: share the pure destination/source")
        .nth(1)
        .expect("session-miss class gate exists")
        .split("// #10597 G5: apply the local-only fence")
        .next()
        .expect("session-miss class gate ends before the local-only fence");
    assert!(
        miss_class.contains("transit_class_verdict(")
            && miss_class.contains("record_martian_drop()")
            && miss_class.contains("record_transit_source_martian_drop()"),
        "the session-miss effects preserve both class-drop counters"
    );
    let finalized_zone_pair = poll
        .split("let final_resolution = finalize_new_flow_ha_resolution(")
        .nth(1)
        .expect("session-miss HA finalization exists")
        .split("if !tunnel_outer_filter_charged")
        .next()
        .expect("finalized zone pair is selected before downstream admission");
    assert!(
        finalized_zone_pair.contains("decision.resolution = final_resolution")
            && finalized_zone_pair.contains("session_miss_zone_pair_ids("),
        "the miss path recomputes its policy zone pair after HA finalization"
    );
    assert!(
        finalized_zone_pair
            .contains("admission_to_zone = if final_resolution.disposition")
            && finalized_zone_pair.contains("route_to_zone_id"),
        "FabricRedirect accounting retains the routed admission zone"
    );
    let cookie_challenge_call = poll
        .split("syn_cookie_final_admission_with_fence(")
        .nth(1)
        .expect("cookie challenge admission call exists")
        .split(");")
        .next()
        .expect("cookie challenge admission call is terminated");
    let cookie_ack_call = poll
        .split("syn_cookie_final_admission(")
        .nth(1)
        .expect("cookie ACK admission call exists")
        .split(");")
        .next()
        .expect("cookie ACK admission call is terminated");
    for call in [cookie_challenge_call, cookie_ack_call] {
        assert!(
            call.contains("packet_fabric_ingress")
                && call.contains("fabric_link_ingress")
                && call.contains("ha_startup_grace_until_secs"),
            "each production cookie finalizer receives the miss-path HA context"
        );
    }
    let miss_policy = poll
        .split("let admission_verdict = transit_admission_verdict(")
        .nth(1)
        .expect("session-miss shared policy site exists")
        .split("// #1620: cold-path latency histogram post-eval record")
        .next()
        .expect("session-miss policy verdict precedes histogram accounting");
    assert!(
        miss_policy.contains("policy_icmp: policy_packet_icmp(packet_frame, meta)"),
        "session-miss passes the packet ICMP tuple into the shared verdict"
    );
    assert!(
        miss_policy.contains("count_policy_evaluation_result("),
        "session-miss applies the effect to the shared pure policy verdict"
    );
    for banned in REENCODED {
        assert!(
            !miss_policy.contains(banned),
            "session-miss must not re-encode policy beside the shared verdict ({banned})"
        );
    }
}

// #13766: behavioral drain coverage for the #13636 TX-pool return.
//
// Drive the real `drain_pending_pmech_replays` with fresh directories (never
// `PMechSessionDirectory::global()`) and assert the actual destination deques.
// Test both terminal reasons: an expired token becomes Absent, and a held
// packet's owner generation can mismatch a newer token owner generation. Each
// reason is exercised for both injected TX-pool frames and native RX frames.
// Reverting, swapping, or removing the `is_injected` branch must fail these
// assertions even though no source-string check is involved.
mod pmech_drain_13766 {
    use super::super::pmech_replay::drain_pending_pmech_replays;
    use crate::afxdp::types::{PendingPMechReversePacket, UserspaceDpMeta};
    use crate::session::{
        PMechClaimKind, PMechClaimSpec, PMechDirection, PMechSessionDirectory, PMechWaiterRef,
        SessionKey, TunnelDiscriminator,
    };
    use crate::xsk_ffi::xdp::XdpDesc;
    use std::collections::VecDeque;
    use std::net::{IpAddr, Ipv4Addr};

    const GEN: u64 = 7;

    fn test_key() -> SessionKey {
        SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: crate::ip_proto::PROTO_UDP,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 137, 66, 1)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 137)),
            src_port: 13_766,
            dst_port: 443,
            discriminator: TunnelDiscriminator::Ipsec(137_066),
            routing_domain: 7,
        }
    }

    fn reserve_pending(directory: &PMechSessionDirectory, owner_generation: u64) -> u64 {
        directory
            .reserve_claims(
                owner_generation,
                u64::MAX,
                &[PMechClaimSpec::new(
                    test_key(),
                    PMechClaimKind::Pending,
                    PMechDirection::Reverse,
                )],
            )
            .expect("reserve test pmech claim")
    }

    fn held(
        is_injected: bool,
        token: u64,
        owner_generation: u64,
        addr: u64,
    ) -> PendingPMechReversePacket {
        PendingPMechReversePacket {
            desc: XdpDesc {
                addr,
                len: 64,
                options: 0,
            },
            meta: UserspaceDpMeta::default(),
            waiter: PMechWaiterRef {
                arrival_worker_id: 137,
                defer_id: addr,
            },
            token,
            owner_generation,
            is_injected,
            owned_frame: None,
        }
    }

    fn run_drain(
        directory: &PMechSessionDirectory,
        pending_reverse: &mut VecDeque<PendingPMechReversePacket>,
    ) -> (Vec<u64>, Vec<u64>) {
        let mut pending_replay = VecDeque::new();
        let mut scratch_recycle = Vec::new();
        let mut tx_recycle = VecDeque::new();
        drain_pending_pmech_replays(
            directory,
            pending_reverse,
            &mut pending_replay,
            &mut scratch_recycle,
            &mut tx_recycle,
        );
        assert!(
            pending_replay.is_empty(),
            "terminal probes must not enqueue packets for replay"
        );
        assert!(
            pending_reverse.is_empty(),
            "terminal probes must drain every held packet"
        );
        (scratch_recycle, tx_recycle.into_iter().collect())
    }

    fn assert_routing(is_injected: bool, addr: u64, scratch: &[u64], tx: &[u64]) {
        if is_injected {
            assert_eq!(
                tx,
                &[addr],
                "injected (WireGuard plaintext) frame descriptor addr {addr} came from the TX pool and MUST return to tx_recycle"
            );
            assert!(
                scratch.is_empty(),
                "injected frame addr {addr} must never land in scratch_recycle (RX fill ring): got {scratch:?}"
            );
        } else {
            assert_eq!(
                scratch,
                &[addr],
                "native RX frame descriptor addr {addr} MUST return to scratch_recycle"
            );
            assert!(
                tx.is_empty(),
                "native RX addr {addr} must never land in tx_recycle (TX pool): got {tx:?}"
            );
        }
    }

    #[test]
    fn expired_token_recycles_injected_to_tx_and_native_to_scratch_13766() {
        for is_injected in [true, false] {
            let directory = PMechSessionDirectory::new();
            let token = reserve_pending(&directory, GEN);
            assert!(
                directory.mark_uncertain(token, GEN, 100),
                "fixture: reserved token must become uncertain-denied"
            );
            assert_eq!(directory.expire_uncertain(100), 1);
            let addr = if is_injected { 0xA001 } else { 0xA002 };
            let mut pending: VecDeque<_> = [held(is_injected, token, GEN, addr)].into();
            let (scratch, tx) = run_drain(&directory, &mut pending);
            assert_routing(is_injected, addr, &scratch, &tx);
        }
    }

    #[test]
    fn changed_generation_recycles_injected_to_tx_and_native_to_scratch_13766() {
        // A Live token belonging to a newer owner generation is not replayable
        // by a packet held under the old generation, and must be recycled.
        for is_injected in [true, false] {
            let directory = PMechSessionDirectory::new();
            let live_gen = GEN + 1;
            let token = reserve_pending(&directory, live_gen);
            assert!(
                directory.mark_live(token, live_gen, 1, 2),
                "fixture: reserved token must become live"
            );
            let addr = if is_injected { 0xB001 } else { 0xB002 };
            let mut pending: VecDeque<_> = [held(is_injected, token, GEN, addr)].into();
            let (scratch, tx) = run_drain(&directory, &mut pending);
            assert_routing(is_injected, addr, &scratch, &tx);
        }
    }

    #[test]
    fn mixed_batch_routes_each_frame_to_its_own_pool_13766() {
        let directory = PMechSessionDirectory::new();
        let mut pending: VecDeque<_> = [
            held(true, 0xDEAD, GEN, 0xC001),
            held(false, 0xDEAD, GEN, 0xC002),
        ]
        .into();
        let (scratch, tx) = run_drain(&directory, &mut pending);
        assert_eq!(
            tx,
            vec![0xC001],
            "the single injected frame returns to tx_recycle exactly once"
        );
        assert_eq!(
            scratch,
            vec![0xC002],
            "the single native RX frame returns to scratch_recycle exactly once"
        );
    }
}

// #15243 (A60-01): hold-admission and replay-fidelity coverage.
//
// A native GRE/WG-decapsulated reverse packet carries the INNER packet's
// meta while its descriptor still references the OUTER UMEM frame. Holding
// it (as the pre-fix code did) strands it: replay slices the outer frame
// at inner offsets and re-runs decap against inner bytes, which returns
// NotGre/NotWg, so the packet is never delivered. The fix refuses such
// holds (`pmech_hold_admissible`), and replay sources `raw_frame` from a
// held packet's owned frame when one is present.
//
// These cells drive the real helpers: reverting the admissibility gate to
// `true`, or making the replay path ignore the owned frame, turns them
// RED (see the structural pin below for the replay half).
mod pmech_hold_15243 {
    use super::super::pmech_replay::pmech_hold_admissible;
    use crate::afxdp::poll_stages::{GreDecapStage, stage_native_gre_decap};
    use crate::afxdp::types::UserspaceDpMeta;

    #[test]
    fn native_decapped_reverse_packet_is_refused_at_hold_15243() {
        assert!(
            !pmech_hold_admissible(false, true),
            "native decapped (owned_frame.is_some()) reverse packet MUST be refused at hold: \
             its desc references the outer UMEM frame while meta describes the inner packet"
        );
    }

    #[test]
    fn native_plain_and_injected_packets_stay_admissible_15243() {
        assert!(
            pmech_hold_admissible(false, false),
            "control: a native non-decapped reverse packet (meta describes its desc frame) stays holdable"
        );
        assert!(
            pmech_hold_admissible(true, true),
            "control: an injected packet's desc already holds its owned frame bytes (TX-pool frame), so it stays holdable"
        );
        assert!(
            pmech_hold_admissible(true, false),
            "control: an injected packet without an owned frame stays holdable"
        );
    }

    // The second half of the mechanism: WHY a refused hold matters. The
    // inner bytes a decapsulated packet carries are not a GRE frame, so
    // feeding them back through the native GRE decap stage (what the
    // pre-fix replay did, by slicing the outer frame at inner offsets and
    // re-entering stage 6 with the inner meta) yields NotGre — the packet
    // falls through as an ordinary non-GRE packet described by the inner
    // meta, i.e. it is never delivered as the tunnel inner packet it is.
    #[test]
    fn inner_frame_fed_back_through_gre_decap_is_not_gre_15243() {
        // A minimal inner IPv4/UDP packet (the shape a decapsulated GRE
        // inner frame takes after `build_logical_ingress_ethernet_packet`:
        // Ethernet header + inner IP). Its IP protocol is UDP, not GRE.
        let mut inner = vec![0u8; 14 + 20 + 8];
        inner[12] = 0x08;
        inner[13] = 0x00;
        inner[14] = 0x45; // IPv4, IHL 5
        inner[14 + 9] = crate::ip_proto::PROTO_UDP;
        let inner_meta = UserspaceDpMeta {
            addr_family: libc::AF_INET as u8,
            protocol: crate::ip_proto::PROTO_UDP,
            l3_offset: 14,
            l4_offset: 14 + 20,
            ..UserspaceDpMeta::default()
        };
        let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(
            &crate::afxdp::test_fixtures::native_gre_snapshot(false),
        );
        let mut reassembler = crate::afxdp::gre_reassembly::GreReassembler::default();
        let mut allows = |_: &[u8], _: UserspaceDpMeta| true;
        let stage = stage_native_gre_decap(
            &inner,
            inner_meta,
            &forwarding,
            &mut reassembler,
            0,
            &mut allows,
        );
        assert!(
            matches!(stage, GreDecapStage::NotGre(_)),
            "inner (decapsulated) bytes re-entered into GRE decap MUST come back NotGre — \
             this is the drop the refused hold avoids"
        );
    }
}

// #15243 (A60-01): the replay half of the mechanism. The poll loop must
// source `raw_frame` for a replayed held packet from its owned frame when
// one is present — otherwise the fix's refused holds would be the only
// thing standing between a decapsulated packet and a mis-parsed replay,
// and any future admissible owned-frame hold would silently regress.
// This is a structural pin (like the 13081 sibling-stage pin above)
// because the full poll loop needs a UMEM area; the behavioral half is
// `pmech_hold_15243` above. Removing either the `replay_owned_frame`
// threading or the owned-frame slice turns this RED.
#[test]
fn pmech_replay_sources_owned_frame_for_held_packets_15243() {
    let source = include_str!("mod.rs");
    assert!(
        source.contains("replay_owned_frame = held.owned_frame"),
        "the replay pop must move the held packet's owned frame out for this pass"
    );
    assert!(
        source.contains("replay_scratch_frame.as_slice()"),
        "the replay pass must parse the owned frame bytes as raw_frame"
    );
    assert!(
        source.contains("pmech_hold_admissible("),
        "the hold site must consult the A60-01 admissibility gate"
    );
    assert!(
        source.contains("pmech_decap_hold_refused"),
        "a refused decapsulated hold must be counted"
    );
}

/// #18533: the zero-hop-limit gate runs for every valid packet, and its
/// locality verdict is a full FIB walk. That walk must stay inside the
/// closure handed to `zero_hop_limit_local_drop` (which evaluates it only
/// for a hop-limit-0 IPv6 packet), never be bound before the call — the
/// #16841 shape that charged it to every IPv4 packet. The helper's own
/// ordering is pinned by
/// `zero_hop_gate_resolves_locality_only_for_ipv6_hop_limit_zero_18533`.
#[test]
fn zero_hop_gate_fib_walk_stays_in_the_lazy_closure_18533() {
    let source = include_str!("mod.rs");
    let gate = source
        .split("#16841: Junos zero-hop-limit local rejection")
        .nth(1)
        .expect("zero-hop gate comment exists")
        .split("#7160 (#2387) stage 9b")
        .next()
        .expect("zero-hop gate ends before stage 9b");
    let call = gate
        .find("zero_hop_limit_local_drop(")
        .expect("the gate calls zero_hop_limit_local_drop");
    let walk = gate
        .find("lookup_forwarding_resolution(")
        .expect("the gate resolves locality through the FIB");
    assert!(
        call < walk,
        "the FIB walk must be inside the locality closure, not computed before the gate"
    );
    assert!(
        !gate.contains("let dst_is_local"),
        "no eager locality binding may precede the gate"
    );
}

/// #17303 (R4-Q10-05): `record_queued_embedded_icmp_refusal` must count
/// `PolicyDenied` as `policy_deny`, never `ForwardCandidate`. A malformed
/// `ForwardCandidate` prebuilt refused by `enforce_queued_embedded_icmp_policy_verdict`
/// must also yield `RefusedNonPolicy`, not `PolicyDenied`.
#[test]
fn record_queued_embedded_icmp_refusal_forward_candidate_not_policy_deny_17303() {
    use super::super::{
        BatchCounters, BindingIdentity, DebugPollCounters, EMPTY_FWD_ACTIVE_RGS_16217,
        ExceptionEventRing, FastMap, ForwardingDisposition, ForwardingResolution, ForwardingState,
        HAGroupRuntime, LocalTunnelDelivery, MAX_RG_EPOCHS, MirrorTargetMap, ResolutionEvent,
        ShardedNeighborMap, SharedSessionOwnerRgIndexes, TelemetryContext, UserspaceDpMeta,
        WorkerBindingLookup, WorkerCommand, WorkerContext, empty_worker_commands_by_id,
    };
    use super::{
        QueuedEmbeddedIcmpPolicyVerdict, enforce_queued_embedded_icmp_policy_verdict,
        record_queued_embedded_icmp_refusal,
    };
    use arc_swap::ArcSwap;
    use std::collections::{BTreeMap, VecDeque};
    use std::sync::atomic::AtomicU32;
    use std::sync::{Arc, Mutex};

    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::from("ge-0-0-0"),
        ifindex: 24,
    };
    let binding_lookup = WorkerBindingLookup::default();
    let mirror_targets = MirrorTargetMap::default();
    let forwarding = ForwardingState::default();
    let ha_state: BTreeMap<i32, HAGroupRuntime> = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let shared_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::IkeExchangeTable::new());
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(
        BTreeMap::<i32, LocalTunnelDelivery>::new(),
    ));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::default()));
    let last_resolution = Arc::new(Mutex::new(Option::<ResolutionEvent>::None));
    let peer_worker_commands: Vec<Arc<Mutex<VecDeque<WorkerCommand>>>> = Vec::new();
    let rg_epochs: [AtomicU32; MAX_RG_EPOCHS] = std::array::from_fn(|_| AtomicU32::new(0));
    let pptp_control = Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let worker_ctx = WorkerContext {
        pptp_control: &pptp_control,
        ident: &ident,
        binding_lookup: &binding_lookup,
        mirror_targets: &mirror_targets,
        forwarding: &forwarding,
        ha_state: &ha_state,
        forwarding_active_rgs: &*EMPTY_FWD_ACTIVE_RGS_16217,
        dynamic_neighbors: &dynamic_neighbors,
        neighbor_resolver: None,
        shared_sessions: &shared_sessions,
        shared_nat_sessions: &shared_nat_sessions,
        shared_forward_wire_sessions: &shared_forward_wire_sessions,
        shared_owner_rg_indexes: &shared_owner_rg_indexes,
        ike_exchanges: &ike_exchanges,
        slow_path: None,
        event_stream: None,
        local_tunnel_deliveries: &local_tunnel_deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };
    let meta = UserspaceDpMeta::default();
    let base_res = |disposition| ForwardingResolution {
        disposition,
        local_ifindex: 0,
        egress_ifindex: 25,
        tx_ifindex: 25,
        tunnel_endpoint_id: 0,
        next_hop: None,
        neighbor_mac: None,
        src_mac: None,
        tx_vlan_id: 0,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    };

    // ForwardCandidate MUST NOT increment policy_deny.
    let mut fc_batch = BatchCounters::default();
    let mut fc_dbg = DebugPollCounters::default();
    let mut fc_telemetry = TelemetryContext {
        dbg: &mut fc_dbg,
        counters: &mut fc_batch,
    };
    record_queued_embedded_icmp_refusal(
        Some(base_res(ForwardingDisposition::ForwardCandidate)),
        64,
        meta,
        &worker_ctx,
        &mut fc_telemetry,
    );
    assert_eq!(
        fc_dbg.policy_deny, 0,
        "#17303: ForwardCandidate must NOT increment dbg.policy_deny"
    );
    assert_eq!(fc_batch.policy_denied_packets, 0);

    // Malformed prebuilt ForwardCandidate is RefusedNonPolicy, not PolicyDenied.
    assert_eq!(
        enforce_queued_embedded_icmp_policy_verdict(
            &[],
            meta,
            None,
            None,
            base_res(ForwardingDisposition::ForwardCandidate),
            &worker_ctx,
            1_000,
            1,
            false,
            None,
            None,
        ),
        QueuedEmbeddedIcmpPolicyVerdict::RefusedNonPolicy,
        "#17303: malformed ForwardCandidate frame must not report PolicyDenied"
    );

    // PolicyDenied MUST increment policy_deny and policy_denied_packets.
    let mut pd_batch = BatchCounters::default();
    let mut pd_dbg = DebugPollCounters::default();
    let mut pd_telemetry = TelemetryContext {
        dbg: &mut pd_dbg,
        counters: &mut pd_batch,
    };
    record_queued_embedded_icmp_refusal(
        Some(base_res(ForwardingDisposition::PolicyDenied)),
        64,
        meta,
        &worker_ctx,
        &mut pd_telemetry,
    );
    assert_eq!(
        pd_dbg.policy_deny, 1,
        "#17303: PolicyDenied must increment dbg.policy_deny"
    );
    assert_eq!(pd_batch.policy_denied_packets, 1);
}

/// #17303 (R4-Q10-05): pin that `DebugPollCounters` carries the zero-size
/// release assertion and that hardcoded lab ifindex-5/6 direction counters
/// stay deleted from `poll_descriptor/mod.rs` and `debug_report.rs`.
#[test]
fn debug_poll_counters_release_zst_and_no_hardcoded_ifindex_17303() {
    let runtime = include_str!("../types/runtime.rs");
    assert!(
        runtime.contains("assert!(std::mem::size_of::<DebugPollCounters>() == 0)"),
        "release builds without debug-log must pin DebugPollCounters to 0 bytes"
    );
    let poll = include_str!("mod.rs");
    for n in 0..=9 {
        let needle = format!("ingress_if == {n}");
        assert!(
            !poll.contains(&needle),
            "hardcoded lab ifindex comparison `{needle}` must not return to poll_descriptor/mod.rs"
        );
    }
    for n in 1..=9 {
        let needle = format!("ingress_ifindex == {n}");
        assert!(
            !poll.contains(&needle),
            "hardcoded lab ifindex comparison `{needle}` must not return to poll_descriptor/mod.rs"
        );
    }
    for banned in [
        "rx_from_trust",
        "rx_from_wan",
        "fwd_trust_to_wan",
        "fwd_wan_to_trust",
        "wan_return_hits",
        "wan_return_misses",
    ] {
        assert!(
            !poll.contains(banned),
            "hardcoded lab ifindex counter `{banned}` must not return to poll_descriptor/mod.rs"
        );
    }
    for banned in ["wan_return_hits", "wan_return_misses"] {
        assert!(
            !runtime.contains(banned),
            "hardcoded lab ifindex field `{banned}` must not return to types/runtime.rs"
        );
    }
    let report = include_str!("../worker/loop_body/debug_report.rs");
    for banned in [
        "rx_from_trust",
        "rx_from_wan",
        "fwd_trust_to_wan",
        "fwd_wan_to_trust",
    ] {
        assert!(
            !report.contains(banned),
            "hardcoded lab ifindex counter `{banned}` must not return to debug_report.rs"
        );
    }
}
