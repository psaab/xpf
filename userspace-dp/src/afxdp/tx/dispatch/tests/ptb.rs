// #2301 / #2328 egress-MTU Packet-Too-Big (PTB) end-to-end tests through
// `enqueue_pending_forwards`: ICMP Frag-Needed generation + oversized-original
// drop, the in-MTU counter-factual, and generated-reply classification by the
// PTB's own egress tuple (output-filter discard / DSCP rewrite / fail-closed
// parse error). Local harness helpers `large_udp_v4_df_frame`,
// `forwarding_for_ptb[_with_output_term]`, `run_ptb_dispatch[_with_forwarding]`.

use super::*;

// #2301: end-to-end egress-MTU PTB through `enqueue_pending_forwards`.
//
// Build a large UDP IPv4 (DF) frame in the ingress UMEM, point the forward
// at egress ifindex 80 with a SMALL MTU, and add an egress entry for the
// INGRESS interface (ifindex 11) so the reflected reply can be sourced.
// The dispatcher must:
//   - enqueue an ICMP Frag-Needed (type 3 code 4, next-hop MTU) back out
//     the ingress binding,
//   - NOT forward the oversized original to the egress binding,
//   - recycle the ingress descriptor exactly once,
//   - record the `egress_mtu_exceeded` exception.
// The counter-factual (large MTU) proves the gate fires only on a real MTU
// violation: the frame forwards normally and no PTB lands on the ingress.

/// Build a large IPv4 UDP frame (Ethernet + IP + UDP + payload) with the
/// DF bit set. `l3_payload` is the total L3 length excluding the 14-byte
/// Ethernet header.
fn large_udp_v4_df_frame(l3_payload: usize) -> Vec<u8> {
    large_udp_v4_frame(l3_payload, true)
}

/// #9328: the same builder with the DF bit parameterised, so a cell can drive
/// the DF-CLEAR oversize case — the population that is forwarded at full length
/// and, before #9328, booked as a plain successful forward.
fn large_udp_v4_frame(l3_payload: usize, df: bool) -> Vec<u8> {
    assert!(l3_payload >= 28, "need room for IP+UDP headers");
    let mut frame = Vec::with_capacity(14 + l3_payload);
    // L2: dst = firewall NIC, src = sender. EtherType IPv4.
    frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    frame.extend_from_slice(&[0x00, 0x25, 0x90, 0x12, 0x34, 0x56]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    let l3 = frame.len();
    frame.push(0x45);
    frame.push(0x00);
    frame.extend_from_slice(&(l3_payload as u16).to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x01]); // ID
    frame.extend_from_slice(&(if df { 0x4000u16 } else { 0x0000u16 }).to_be_bytes());
    frame.extend_from_slice(&[64, 17, 0x00, 0x00]); // TTL, proto UDP, csum
    frame.extend_from_slice(&[198, 51, 100, 20]); // src
    frame.extend_from_slice(&[203, 0, 113, 9]); // dst
    let csum = crate::afxdp::tx::test_support::compute_ipv4_header_checksum(&frame[l3..l3 + 20]);
    frame[l3 + 10..l3 + 12].copy_from_slice(&csum.to_be_bytes());
    // UDP header + payload to fill out to l3_payload.
    frame.extend_from_slice(&49152u16.to_be_bytes());
    frame.extend_from_slice(&5201u16.to_be_bytes());
    frame.extend_from_slice(&((l3_payload - 20) as u16).to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.resize(14 + l3_payload, 0xAB);
    frame
}

/// Forwarding state for the PTB e2e test: egress 80 with `mtu`, plus an
/// egress entry for the ingress interface (ifindex 11) carrying a primary
/// v4 so the reflected error can be built.
fn forwarding_for_ptb(mtu: usize) -> ForwardingState {
    let mut forwarding = test_forwarding_with_egress_mtu(mtu);
    forwarding.egress.insert(
        11,
        EgressInterface {
            bind_ifindex: 11,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0xbf, 0x72, 0x16, 0x00, 0x01],
            zone_id: TEST_TRUST_ZONE_ID,
            redundancy_group: 0,
            primary_v4: Some(std::net::Ipv4Addr::new(10, 0, 1, 1)),
            primary_v6: None,
        },
    );
    forwarding
}

fn run_ptb_dispatch(egress_mtu: usize) -> (Vec<BindingWorker>, DebugPollCounters, Vec<String>) {
    let (bindings, dbg, _counters, reasons) =
        run_ptb_dispatch_with_forwarding(forwarding_for_ptb(egress_mtu));
    (bindings, dbg, reasons)
}

/// #2328: PTB e2e harness parameterized on the full `ForwardingState` so a
/// test can install an output firewall filter / CoS classifier on the egress
/// (ingress-reflected) interface (ifindex 11) and observe the generated PTB
/// being classified by its OWN egress tuple. Returns the `BatchCounters` so
/// the fail-on-revert tests can assert the generated-reply drop counters.
fn run_ptb_dispatch_with_forwarding(
    forwarding: ForwardingState,
) -> (
    Vec<BindingWorker>,
    DebugPollCounters,
    BatchCounters,
    Vec<String>,
) {
    run_ptb_dispatch_with_forwarding_and_vlan(forwarding, 0)
}

/// #6102: PTB e2e harness variant that stamps the ingress frame's meta with a
/// VLAN id, so a test can drive a tagged sub-interface through the physical
/// bind port (ifindex 11) and exercise `resolve_ingress_logical_ifindex` in
/// both the PTB build and classify sites.
fn run_ptb_dispatch_with_forwarding_and_vlan(
    forwarding: ForwardingState,
    ingress_vlan_id: u16,
) -> (
    Vec<BindingWorker>,
    DebugPollCounters,
    BatchCounters,
    Vec<String>,
) {
    run_ptb_dispatch_full(forwarding, ingress_vlan_id, true, 0)
}

/// #9328: the harness with the ingress frame's DF bit parameterised.
/// #9901 (F-074): `tunnel_endpoint_id` overrides the request decision's
/// tunnel id (0 = plain forward) so a cell can drive the native-tunnel
/// inner-MTU path through the full dispatch.
fn run_ptb_dispatch_full(
    forwarding: ForwardingState,
    ingress_vlan_id: u16,
    df: bool,
    tunnel_endpoint_id: u16,
) -> (
    Vec<BindingWorker>,
    DebugPollCounters,
    BatchCounters,
    Vec<String>,
) {
    run_ptb_dispatch_with_mtu(forwarding, ingress_vlan_id, df, tunnel_endpoint_id, 1600, 0)
}

fn run_ptb_dispatch_with_mtu(
    forwarding: ForwardingState,
    ingress_vlan_id: u16,
    df: bool,
    tunnel_endpoint_id: u16,
    l3_len: usize,
    route_mtu: u32,
) -> (
    Vec<BindingWorker>,
    DebugPollCounters,
    BatchCounters,
    Vec<String>,
) {
    run_ptb_dispatch_with_mtu_and_mirror(
        forwarding,
        ingress_vlan_id,
        df,
        tunnel_endpoint_id,
        l3_len,
        route_mtu,
        false,
    )
}

fn run_ptb_dispatch_with_mirror(
    forwarding: ForwardingState,
    ingress_vlan_id: u16,
    df: bool,
    tunnel_endpoint_id: u16,
    l3_len: usize,
    route_mtu: u32,
) -> (
    Vec<BindingWorker>,
    DebugPollCounters,
    BatchCounters,
    Vec<String>,
) {
    run_ptb_dispatch_with_mtu_and_mirror(
        forwarding,
        ingress_vlan_id,
        df,
        tunnel_endpoint_id,
        l3_len,
        route_mtu,
        true,
    )
}

fn run_ptb_dispatch_with_mtu_and_mirror(
    mut forwarding: ForwardingState,
    ingress_vlan_id: u16,
    df: bool,
    tunnel_endpoint_id: u16,
    l3_len: usize,
    route_mtu: u32,
    analyzer_mirror: bool,
) -> (
    Vec<BindingWorker>,
    DebugPollCounters,
    BatchCounters,
    Vec<String>,
) {
    let mut bindings = vec![
        BindingWorker::new_for_mirror_test(0, 0, 11, 0),
        BindingWorker::new_for_mirror_test(1, 0, 22, 0),
    ];
    if analyzer_mirror {
        bindings.push(BindingWorker::new_for_mirror_test(2, 0, 33, 0));
        forwarding.mirror_configs.insert(
            11,
            MirrorRuntimeConfig {
                output_ifindex: 33,
                rate: 0,
            },
        );
    }
    // The fixture can vary packet and selected-route MTUs without changing its dispatch path.
    let frame = large_udp_v4_frame(l3_len, df);
    unsafe { bindings[0].umem.area().slice_mut_unchecked(0, frame.len()) }
        .expect("ingress frame")
        .copy_from_slice(&frame);

    let lookup = WorkerBindingLookup::from_bindings(&bindings);
    let mirror_targets = MirrorTargetMap::default();
    // UDP (not TCP) so the TCP-segmentation path is skipped and the
    // egress-MTU decision is the only oversized handler.
    let mut req = test_live_forward_request_for_frame(
        frame.len(),
        test_forwarding_decision_to_bound_ifindex(22),
    );
    req.meta.protocol = PROTO_UDP;
    req.meta.l3_offset = 14;
    req.meta.l4_offset = 34;
    req.meta.pkt_len = frame.len() as u16;
    // #11074/#11413: keep the transit guard on a valid unicast tuple so the
    // dispatch reaches the egress-MTU decision under test.
    req.meta.flow_src_addr[..4].copy_from_slice(&frame[26..30]);
    req.meta.flow_dst_addr[..4].copy_from_slice(&frame[30..34]);
    req.meta.ingress_vlan_id = ingress_vlan_id;
    req.decision.resolution.tunnel_endpoint_id = tunnel_endpoint_id;
    req.decision.resolution.route_mtu = route_mtu;
    let mut pending = vec![req];
    let mut post_recycles = Vec::new();
    let ingress_ident = bindings[0].identity();
    let ingress_live = &*bindings[0].live as *const BindingLiveState;
    let local_tunnel_deliveries: Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>> =
        Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let worker_commands_by_id: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> = BTreeMap::new();
    let mut dbg = DebugPollCounters::default();
    let mut counters = BatchCounters::default();

    let (left, rest) = bindings.split_at_mut(0);
    let (ingress, right) = rest.split_first_mut().expect("ingress binding");
    enqueue_pending_forwards(
        left,
        0,
        ingress,
        right,
        &lookup,
        &mirror_targets,
        &mut pending,
        &mut post_recycles,
        1,
        &forwarding,
        None,
        &ingress_ident,
        unsafe { &*ingress_live },
        None,
        &local_tunnel_deliveries,
        &recent_exceptions,
        &mut dbg,
        &mut counters,
        0,
        &worker_commands_by_id,
    );
    let reasons: Vec<String> = recent_exceptions
        .lock()
        .expect("exceptions")
        .iter()
        .map(|e| e.reason().to_string())
        .collect();
    (bindings, dbg, counters, reasons)
}

#[test]
fn oversized_forward_emits_ptb_and_drops_original() {
    // #5567: emits a PTB — serialise over the shared PacketTooBig bucket so a
    // concurrent drainer test cannot empty it mid-assertion.
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let (bindings, _dbg, reasons) = run_ptb_dispatch(1400);

    // PTB enqueued back out the INGRESS binding (slot 0).
    let ingress_tx = &bindings[0].tx_pipeline.pending_tx_local;
    assert_eq!(
        ingress_tx.len(),
        1,
        "exactly one ICMP Frag-Needed must be enqueued on the ingress binding"
    );
    let reply = &ingress_tx[0];
    assert_eq!(
        reply.egress_ifindex, 11,
        "PTB leaves via the ingress interface"
    );
    let b = &reply.bytes;
    assert_eq!(
        &b[0..6],
        &[0x00, 0x25, 0x90, 0x12, 0x34, 0x56],
        "reflected to the sender"
    );
    assert_eq!(&b[12..14], &[0x08, 0x00], "IPv4 reply");
    assert_eq!(b[14], 0x45);
    assert_eq!(b[23], PROTO_ICMP, "outer ICMP");
    let icmp = 14 + 20;
    assert_eq!(b[icmp], 3, "ICMP type 3");
    assert_eq!(b[icmp + 1], 4, "code 4 (Frag Needed)");
    assert_eq!(
        u16::from_be_bytes([b[icmp + 6], b[icmp + 7]]),
        1400,
        "advertised next-hop MTU"
    );

    // The oversized original was NOT forwarded to the egress binding.
    assert_eq!(
        bindings[1].tx_pipeline.pending_tx_local.len(),
        0,
        "oversized original must not be forwarded"
    );
    assert_eq!(
        bindings[1].tx_pipeline.pending_tx_prepared.len(),
        0,
        "oversized original must not be prepared for the egress TX ring"
    );
    // Ingress descriptor recycled exactly once (no leak, no double).
    assert_eq!(ingress_recycled_count(&bindings[0]), 1);
    assert!(
        reasons.iter().any(|r| r == "egress_mtu_exceeded"),
        "egress-MTU exception recorded: {reasons:?}"
    );
    // The original was NOT silently dropped without a signal: no
    // oversized_forward_frame / slow-path drop was recorded.
    assert!(
        !reasons.iter().any(|r| r == "oversized_forward_frame"),
        "MTU drop must not be miscounted as a descriptor-capacity overflow: {reasons:?}"
    );
}

#[test]
fn selected_route_mtu_triggers_ptb_with_unchanged_interface_mtu_11411() {
    let frame = large_udp_v4_frame(1450, true);
    let meta = ForwardPacketMeta {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        l3_offset: 14,
        pkt_len: frame.len() as u16,
        ..ForwardPacketMeta::default()
    };
    let forwarding = forwarding_for_ptb(1500);
    let mut decision = test_forwarding_decision_to_bound_ifindex(22);
    decision.resolution.route_mtu = 1400;
    assert!(flow_cache_hit_requires_pending_forward(
        &frame,
        meta,
        &decision,
        &forwarding,
    ));
    decision.resolution.route_mtu = 0;
    assert!(!flow_cache_hit_requires_pending_forward(
        &frame,
        meta,
        &decision,
        &forwarding,
    ));

    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let (bindings, _dbg, _counters, reasons) =
        run_ptb_dispatch_with_mtu(forwarding_for_ptb(1500), 0, true, 0, 1450, 1400);

    let ingress_tx = &bindings[0].tx_pipeline.pending_tx_local;
    assert_eq!(ingress_tx.len(), 1, "route MTU violation emits one PTB");
    let icmp = 14 + 20;
    assert_eq!(ingress_tx[0].bytes[icmp], 3);
    assert_eq!(ingress_tx[0].bytes[icmp + 1], 4);
    assert_eq!(
        u16::from_be_bytes([ingress_tx[0].bytes[icmp + 6], ingress_tx[0].bytes[icmp + 7]]),
        1400,
        "PTB advertises the selected route MTU"
    );
    assert_eq!(bindings[1].tx_pipeline.pending_tx_local.len(), 0);
    assert_eq!(bindings[1].tx_pipeline.pending_tx_prepared.len(), 0);
    assert!(reasons.iter().any(|reason| reason == "egress_mtu_exceeded"));

    let (bindings, _dbg, _counters, reasons) =
        run_ptb_dispatch_with_mtu(forwarding_for_ptb(1500), 0, true, 0, 1450, 0);
    assert!(
        bindings[0].tx_pipeline.pending_tx_local.is_empty(),
        "unknown route MTU leaves the packet below the interface MTU and emits no PTB"
    );
    assert_eq!(
        bindings[1].tx_pipeline.pending_tx_local.len()
            + bindings[1].tx_pipeline.pending_tx_prepared.len(),
        1,
        "the 1450-byte packet forwards with interface MTU 1500"
    );
    assert!(!reasons.iter().any(|reason| reason == "egress_mtu_exceeded"));
}

#[test]
fn in_mtu_forward_emits_no_ptb_counterfactual() {
    // Same 1614-byte frame, but a 9000 (jumbo) egress MTU. The frame now
    // fits, so it forwards normally and NO PTB lands on the ingress. This
    // is the fail-on-revert pin: if the decision wrongly fired on an
    // in-MTU frame, the ingress would carry a spurious ICMP error.
    let (bindings, _dbg, reasons) = run_ptb_dispatch(9000);
    assert_eq!(
        bindings[0].tx_pipeline.pending_tx_local.len(),
        0,
        "no PTB may be generated for an in-MTU frame"
    );
    assert!(
        !reasons.iter().any(|r| r == "egress_mtu_exceeded"),
        "no egress-MTU exception for an in-MTU frame: {reasons:?}"
    );
    // The frame was actually forwarded to the egress binding (slot 1),
    // proving the in-MTU fast path is untouched.
    let egress_tx = bindings[1].tx_pipeline.pending_tx_local.len()
        + bindings[1].tx_pipeline.pending_tx_prepared.len();
    assert_eq!(
        egress_tx, 1,
        "in-MTU frame must forward to the egress binding"
    );
}

/// #2328: build a v4 output firewall filter on the PTB egress interface
/// (ifindex 11 — the ingress interface the PTB is reflected back out of)
/// carrying a single term, and splice it onto `forwarding_for_ptb`. The
/// trigger frame is UDP, so a term keyed on `protocol icmp` fires ONLY for
/// the GENERATED ICMP Frag-Needed reply — proving classify-by-the-PTB's-own
/// egress tuple, not the UDP trigger tuple.
fn forwarding_for_ptb_with_output_term(
    mtu: usize,
    term: crate::FirewallTermSnapshot,
) -> ForwardingState {
    let mut forwarding = forwarding_for_ptb(mtu);
    forwarding.filter_state = crate::filter::parse_filter_state(
        &[crate::FirewallFilterSnapshot {
            name: "ptb-out".into(),
            family: "inet".into(),
            terms: vec![term],
            ..Default::default()
        }],
        &[],
        &[crate::InterfaceSnapshot {
            name: "ge-0/0/0.0".into(),
            ifindex: 11,
            filter_output_v4: "ptb-out".into(),
            ..Default::default()
        }],
        "",
        "",
    )
    .expect("filter state compiles");
    forwarding.tx_selection_enabled_v4 = true;
    forwarding
}

/// #2328: an OUTPUT firewall filter `then discard` matching `protocol icmp`
/// on the PTB egress interface drops the GENERATED Frag-Needed reply — the
/// PTB is now classified by its own egress tuple (#2238 contract parity with
/// Time Exceeded / policy-reject / SYN-cookie). The drop lands on the
/// dedicated `ptb_output_filter_drops` counter. Fail-on-revert: if the PTB
/// enqueue reverts to the pre-#2328 unclassified `cos_queue_id: None,
/// dscp_rewrite: None` (no `classify_generated_reply` call), the PTB would be
/// enqueued and this assertion fails.
#[test]
fn ptb_dropped_by_egress_output_filter_discard() {
    // #5567: the PTB must be built + pass the token before the output-filter
    // classify runs, so this drop-attribution test needs a non-empty bucket.
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let (bindings, _dbg, counters, reasons) =
        run_ptb_dispatch_with_forwarding(forwarding_for_ptb_with_output_term(
            1400,
            crate::FirewallTermSnapshot {
                name: "drop-icmp".into(),
                action: "discard".into(),
                protocols: vec!["icmp".into()],
                ..Default::default()
            },
        ));
    // The generated PTB was DROPPED (not enqueued) by the output `discard`.
    assert_eq!(
        bindings[0].tx_pipeline.pending_tx_local.len(),
        0,
        "an output `then discard` (protocol icmp) on the egress interface must drop the generated PTB"
    );
    // Drop attributed to the dedicated PTB counter, not the parse-error one.
    assert!(
        counters.ptb_output_filter_drops >= 1,
        "output-filter drop of the PTB must land on ptb_output_filter_drops"
    );
    assert_eq!(counters.generated_reply_classify_parse_errors, 0);
    // The oversized original is still dropped (PMTUD), and the descriptor is
    // recycled exactly once — no leak past the fail-closed drop.
    assert_eq!(bindings[1].tx_pipeline.pending_tx_local.len(), 0);
    assert_eq!(bindings[1].tx_pipeline.pending_tx_prepared.len(), 0);
    assert_eq!(ingress_recycled_count(&bindings[0]), 1);
    assert!(reasons.iter().any(|r| r == "egress_mtu_exceeded"));
}

/// #6102 forwarding state: a tagged VLAN sub-interface. The ingress AF_XDP
/// binding is the PHYSICAL parent (ifindex 11); the reflected-reply egress and
/// its output filter live on the LOGICAL unit (ifindex 12, reth0.80). There is
/// NO egress entry for the physical parent 11 — so a physical-keyed build (a
/// reverted #6102 fix) misses and the PTB is silently build-dropped. The
/// daemon's `ingress_logical_ifindex` map resolves `(11, 80) -> 12`.
fn forwarding_for_ptb_vlan_subif_6102(mtu: usize) -> ForwardingState {
    // Base carries the FORWARD egress (ifindex 80, small MTU) that triggers the
    // PTB; it does NOT add an egress for the physical ingress parent 11.
    let mut forwarding = test_forwarding_with_egress_mtu(mtu);
    // The reflected reply's egress, keyed by the LOGICAL unit 12 ONLY.
    forwarding.egress.insert(
        12,
        EgressInterface {
            bind_ifindex: 11,
            vlan_id: 80,
            mtu: 1500,
            src_mac: [0x02, 0xbf, 0x72, 0x00, 0x80, 0x08],
            zone_id: TEST_WAN_ZONE_ID,
            redundancy_group: 0,
            primary_v4: Some(std::net::Ipv4Addr::new(172, 16, 80, 8)),
            primary_v6: None,
        },
    );
    // Daemon-built `(physical bind, vlan) -> logical unit` map (the SSOT the fix
    // resolves through, interfaces.rs:291-301).
    forwarding.ingress_logical_ifindex.insert((11, 80), 12);
    // OUTPUT `then discard protocol icmp` on the LOGICAL unit 12 ONLY; the
    // physical parent 11 carries no filter and no egress.
    forwarding.filter_state = crate::filter::parse_filter_state(
        &[crate::FirewallFilterSnapshot {
            name: "ptb-out".into(),
            family: "inet".into(),
            terms: vec![crate::FirewallTermSnapshot {
                name: "drop-icmp".into(),
                action: "discard".into(),
                protocols: vec!["icmp".into()],
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &[crate::InterfaceSnapshot {
            name: "reth0.80".into(),
            ifindex: 12,
            parent_ifindex: 11,
            vlan_id: 80,
            filter_output_v4: "ptb-out".into(),
            ..Default::default()
        }],
        "",
        "",
    )
    .expect("filter state compiles");
    forwarding.tx_selection_enabled_v4 = true;
    forwarding
}

/// #6102 fail-on-revert (PTB analogue of the Time Exceeded test): the generated
/// egress-MTU PTB on a tagged VLAN sub-interface must be BUILT from and
/// CLASSIFIED on the LOGICAL unit (ifindex 12), resolved from the physical bind
/// port (ifindex 11) + `ingress_vlan_id` 80 — not the physical
/// `ingress_ident.ifindex`. The unit's OWN output `then discard protocol icmp`
/// filter drops the PTB. The double assertion (`len == 0` AND
/// `ptb_output_filter_drops == 1`) fails RED on every revert to the physical
/// index:
///   - revert the BUILD to physical 11 -> `egress.get(11)` = None -> PTB never
///     built -> nothing enqueued but `ptb_output_filter_drops == 0` FAILS RED
///     (this is the primary silent-drop bug the fix closes).
///   - revert the CLASSIFY to physical 11 -> PTB built on 12 but classified on
///     11 (no filter) -> PTB ENQUEUED -> `len == 0` FAILS RED.
#[test]
fn ptb_resolves_logical_ingress_for_build_and_classify_6102() {
    // #5567: the PTB must be built + pass the token before the output-filter
    // classify runs, so this drop-attribution test needs a non-empty bucket.
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let (bindings, _dbg, counters, reasons) =
        run_ptb_dispatch_with_forwarding_and_vlan(forwarding_for_ptb_vlan_subif_6102(1400), 80);
    // Built on logical unit 12 (egress miss on physical 11 would have dropped
    // it) and dropped by unit 12's OWN output `discard` (a physical-keyed
    // classify on parent 11 would have wrongly admitted it).
    assert_eq!(
        bindings[0].tx_pipeline.pending_tx_local.len(),
        0,
        "the VLAN unit's output `then discard protocol icmp` (logical ifindex 12) \
         must drop the generated PTB (#6102); classifying on the physical parent \
         11 (no filter) would wrongly enqueue it"
    );
    assert_eq!(
        counters.ptb_output_filter_drops, 1,
        "the logical-egress output-filter drop must land on ptb_output_filter_drops \
         — a value of 0 means the PTB build was keyed on the physical parent 11 \
         (no egress entry) and was BUILD-dropped, not filter-dropped (a reverted \
         #6102 fix)"
    );
    assert_eq!(counters.generated_reply_classify_parse_errors, 0);
    // The oversized original is still dropped (PMTUD) and recycled once.
    assert_eq!(bindings[1].tx_pipeline.pending_tx_local.len(), 0);
    assert_eq!(ingress_recycled_count(&bindings[0]), 1);
    assert!(reasons.iter().any(|r| r == "egress_mtu_exceeded"));
}

/// #2328: an output filter matching the UDP TRIGGER tuple does NOT drop the
/// generated ICMP PTB — discriminating proof the PTB is classified by its
/// OWN (ICMP) egress tuple, not the trigger's (UDP). Sibling of the Time
/// Exceeded `ignores_trigger_matching_output_filter` test.
#[test]
fn ptb_ignores_trigger_matching_output_filter() {
    // #5567: emits a PTB (Some) — needs a non-empty bucket.
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let (bindings, _dbg, counters, _reasons) =
        run_ptb_dispatch_with_forwarding(forwarding_for_ptb_with_output_term(
            1400,
            crate::FirewallTermSnapshot {
                name: "drop-udp".into(),
                action: "discard".into(),
                protocols: vec!["udp".into()],
                ..Default::default()
            },
        ));
    assert_eq!(
        bindings[0].tx_pipeline.pending_tx_local.len(),
        1,
        "an output filter matching the UDP trigger must NOT drop the generated ICMP PTB"
    );
    assert_eq!(counters.ptb_output_filter_drops, 0);
    assert_eq!(counters.generated_reply_classify_parse_errors, 0);
}

/// #2328: a forwarding-class / DSCP-rewrite output filter matching the
/// generated PTB's ICMP tuple sets the enqueued PTB TxRequest's
/// `dscp_rewrite` from the classifier verdict — NOT the pre-#2328
/// hard-coded `None`. Fail-on-revert: reverting the PTB enqueue to
/// `dscp_rewrite: None` makes the asserted rewrite disappear.
#[test]
fn ptb_dscp_rewrite_comes_from_classifier_not_none() {
    // #5567: emits a PTB (Some) — needs a non-empty bucket.
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let (bindings, _dbg, counters, _reasons) =
        run_ptb_dispatch_with_forwarding(forwarding_for_ptb_with_output_term(
            1400,
            crate::FirewallTermSnapshot {
                name: "mark-icmp".into(),
                action: "accept".into(),
                protocols: vec!["icmp".into()],
                dscp_rewrite: Some(46),
                ..Default::default()
            },
        ));
    let ptb = &bindings[0].tx_pipeline.pending_tx_local;
    assert_eq!(ptb.len(), 1, "PTB accepted (then accept) and enqueued");
    assert_eq!(
        ptb[0].dscp_rewrite,
        Some(46),
        "the PTB TxRequest dscp_rewrite must come from classify_generated_reply, not None"
    );
    assert_eq!(counters.ptb_output_filter_drops, 0);
    assert_eq!(counters.generated_reply_classify_parse_errors, 0);
}

/// #2328 §6.2 fail-CLOSED canary: the PTB path routes a generated-reply parse
/// failure through `classify_generated_reply`, which returns
/// `drop: true, parse_error: true` for bytes it cannot re-parse. The
/// dispatch wiring maps that verdict onto
/// `generated_reply_classify_parse_errors` and drops the PTB (never leaking
/// it past an output `discard`). This pins the shared mechanism the PTB
/// enqueue depends on: truncated/malformed reply bytes fail closed.
#[test]
fn ptb_parse_failure_fails_closed_with_parse_error_verdict() {
    let forwarding = forwarding_for_ptb(1400);
    // Bytes too short for an L3 header — frame_l3_offset / the v4 parser
    // reject them, exactly the canary a malformed PTB builder would hit.
    let malformed: Vec<u8> = vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    let verdict = classify_generated_reply(&forwarding, 11, &malformed, 1);
    assert!(
        verdict.drop,
        "unparseable generated bytes must fail CLOSED (drop)"
    );
    assert!(
        verdict.parse_error,
        "the drop must be attributed as a parse error so the PTB path bumps generated_reply_classify_parse_errors"
    );
    assert_eq!(verdict.cos_queue_id, None);
    assert_eq!(verdict.dscp_rewrite, None);
}

/// #5567 HEADLINE fail-on-revert (PTB sibling of the TE test): a flood of
/// reply-ELIGIBLE-but-UNBUILDABLE Packet-Too-Big triggers — an oversized-DF
/// frame whose ingress interface has NO egress object, so `build_frag_needed_v4`
/// returns None — must NOT consume a PacketTooBig token. Pre-#5567 the token
/// was spent before the build, so such a flood drained the shared per-reason
/// bucket and starved buildable PMTUD on another interface (cross-interface
/// false-deny DoS).
///
/// Proof (mirrors the reject path's #3656 H11): pin the PacketTooBig bucket
/// EMPTY at a far-future epoch (zero refill at the call site's real clock),
/// then drive the dispatch with a forwarding that FIRES the egress-MTU
/// decision (egress 80, small MTU) but has NO egress entry for the ingress
/// interface (ifindex 11), so the PTB is unbuildable. On the fixed code the
/// build returns None and short-circuits BEFORE `allow_generated_error`, so
/// the empty bucket is untouched. On a revert the empty-bucket deny bumps the
/// rate-limited counter → RED. The oversized original is still dropped
/// (`egress_mtu_exceeded`) — the trigger disposition is unchanged.
#[test]
fn ptb_unbuildable_missing_egress_does_not_drain_token_5567() {
    use crate::afxdp::icmp_ratelimit::{
        allow_generated_error_at, global_bucket_test_lock, rate_limited_count,
        reset_bucket_for_test, GeneratedErrorReason,
    };
    let _g = global_bucket_test_lock();
    let far_future = u64::MAX / 2;
    reset_bucket_for_test(GeneratedErrorReason::PacketTooBig, far_future);
    while allow_generated_error_at(GeneratedErrorReason::PacketTooBig, far_future, 1000, 1000) {}
    let before = rate_limited_count(GeneratedErrorReason::PacketTooBig);

    // `test_forwarding_with_egress_mtu` inserts egress ONLY for the forward
    // target (ifindex 80); there is NO egress for the ingress interface
    // (ifindex 11), so `build_frag_needed_v4` returns None: reply-eligible
    // (the decision fires EmitPacketTooBig) but UNBUILDABLE.
    let (bindings, _dbg, _counters, reasons) =
        run_ptb_dispatch_with_forwarding(test_forwarding_with_egress_mtu(1400));

    assert_eq!(
        bindings[0].tx_pipeline.pending_tx_local.len(),
        0,
        "an unbuildable PTB (no egress for the ingress ifindex) enqueues nothing"
    );
    // Trigger disposition unchanged: the oversized original is still dropped.
    assert!(
        reasons.iter().any(|r| r == "egress_mtu_exceeded"),
        "the oversized original must still be dropped: {reasons:?}"
    );
    assert_eq!(bindings[1].tx_pipeline.pending_tx_local.len(), 0);
    assert_eq!(bindings[1].tx_pipeline.pending_tx_prepared.len(), 0);
    assert_eq!(ingress_recycled_count(&bindings[0]), 1);
    assert_eq!(
        rate_limited_count(GeneratedErrorReason::PacketTooBig),
        before,
        "unbuildable PTB attempts must NOT touch the shared PacketTooBig token \
         bucket (pre-#5567 they drained it and starved buildable replies)"
    );
    // Restore a full bucket so sibling emission tests are unaffected.
    reset_bucket_for_test(GeneratedErrorReason::PacketTooBig, 0);
}

/// #11437: if the ingress egress has no v4 primary and there is no same-RI
/// connected address, PTB construction fails and increments the dedicated
/// counter while the oversized original remains dropped.
#[test]
fn ptb_unbuildable_without_same_ri_primary_counts_11437() {
    use crate::afxdp::icmp_ratelimit::global_bucket_test_lock;

    let _g = global_bucket_test_lock();
    let before = crate::afxdp::icmp_ptb::counters::PTB_UNBUILDABLE_TOTAL.load(Ordering::Relaxed);
    let mut forwarding = forwarding_for_ptb(1400);
    forwarding
        .egress
        .get_mut(&11)
        .expect("PTB ingress egress fixture")
        .primary_v4 = None;

    let (bindings, _dbg, _counters, reasons) = run_ptb_dispatch_with_forwarding(forwarding);
    assert_eq!(
        crate::afxdp::icmp_ptb::counters::PTB_UNBUILDABLE_TOTAL.load(Ordering::Relaxed) - before,
        1,
        "one failed PTB construction must increment the dedicated counter"
    );
    assert_eq!(
        bindings[0].tx_pipeline.pending_tx_local.len(),
        0,
        "an unbuildable PTB must not enqueue a generated reply"
    );
    assert_eq!(
        bindings[1].tx_pipeline.pending_tx_local.len(),
        0,
        "an unbuildable PTB must not forward the oversized original"
    );
    assert_eq!(bindings[1].tx_pipeline.pending_tx_prepared.len(), 0);
    assert_eq!(ingress_recycled_count(&bindings[0]), 1);
    assert!(
        reasons.iter().any(|reason| reason == "egress_mtu_exceeded"),
        "the oversized original must still be dropped: {reasons:?}"
    );
}

/// #5567 PTB sibling: a BUILDABLE Packet-Too-Big is still rate-limited when the
/// token is exhausted (rate-limiting preserved), and a buildable PTB under a
/// full bucket is emitted while consuming a token (the rate-limited counter
/// does not move on success). The oversized original is dropped in every case.
#[test]
fn ptb_buildable_respects_and_consumes_token_5567() {
    use crate::afxdp::icmp_ratelimit::{
        allow_generated_error_at, global_bucket_test_lock, rate_limited_count,
        reset_bucket_for_test, GeneratedErrorReason,
    };
    let _g = global_bucket_test_lock();

    // (1) Exhausted bucket: a BUILDABLE PTB is suppressed and the counter bumps.
    let far_future = u64::MAX / 2;
    reset_bucket_for_test(GeneratedErrorReason::PacketTooBig, far_future);
    while allow_generated_error_at(GeneratedErrorReason::PacketTooBig, far_future, 1000, 1000) {}
    let before_rl = rate_limited_count(GeneratedErrorReason::PacketTooBig);
    let (bindings, _dbg, _counters, reasons) =
        run_ptb_dispatch_with_forwarding(forwarding_for_ptb(1400));
    assert_eq!(
        bindings[0].tx_pipeline.pending_tx_local.len(),
        0,
        "a buildable PTB must still be suppressed when the token is exhausted"
    );
    assert!(
        rate_limited_count(GeneratedErrorReason::PacketTooBig) > before_rl,
        "a rate-limited (buildable) PTB must bump the observable PacketTooBig counter"
    );
    assert!(reasons.iter().any(|r| r == "egress_mtu_exceeded"));
    assert_eq!(ingress_recycled_count(&bindings[0]), 1);

    // (2) Full bucket: the buildable PTB is emitted; the counter does not move.
    reset_bucket_for_test(GeneratedErrorReason::PacketTooBig, 0);
    let before_rl = rate_limited_count(GeneratedErrorReason::PacketTooBig);
    let (bindings, _dbg, _counters, reasons) =
        run_ptb_dispatch_with_forwarding(forwarding_for_ptb(1400));
    assert_eq!(
        bindings[0].tx_pipeline.pending_tx_local.len(),
        1,
        "a buildable PTB under a full bucket must be emitted"
    );
    assert_eq!(
        rate_limited_count(GeneratedErrorReason::PacketTooBig),
        before_rl,
        "a successful PTB consumes a token but must not bump the rate-limited counter"
    );
    assert!(reasons.iter().any(|r| r == "egress_mtu_exceeded"));
    reset_bucket_for_test(GeneratedErrorReason::PacketTooBig, 0);
}

/// #9328: an oversized DF-CLEAR IPv4 datagram is FORWARDED at full length and
/// must now be RECORDED, not booked as a plain successful forward.
///
/// This binds the CALL SITE. Measured: with only the decision-level cell in
/// `icmp_ptb_tests.rs`, severing the `record_exception` in the dispatcher
/// SURVIVED — that cell proves the decision is distinguishable and says nothing
/// about whether anything acts on it. Fifth instance of that shape in this
/// campaign, and the reason the exception record is the whole deliverable here: a
/// distinguishable decision nothing records is exactly the silence being fixed.
///
/// #9328 changed no behaviour: it made the outcome stop looking healthy. The
/// behaviour itself is stated on `EgressMtuDecision::ForwardOversizeNoDf`.
#[test]
fn oversized_no_df_is_forwarded_and_counted_9328() {
    let (bindings, _dbg, _counters, reasons) =
        run_ptb_dispatch_full(forwarding_for_ptb(1400), 0, false, 0);

    assert!(
        reasons
            .iter()
            .any(|r| r == "egress_mtu_exceeded_forwarded_no_df"),
        "#9328: an oversized DF-clear datagram forwarded at full length must be \
         recorded. Before this it bumped enqueue_ok / tx_bytes_total and nothing \
         else, so an operator investigating a downstream loss saw a HEALTHY \
         counter — a wrong diagnostic, not a missing one. reasons: {reasons:?}"
    );
    // NO PTB: the sender did not set DF and would not act on one. This is the
    // #2301 decision and it is unchanged.
    assert_eq!(
        bindings[0].tx_pipeline.pending_tx_local.len(),
        0,
        "a DF-clear sender must not be PTB-stormed"
    );
    assert!(
        !reasons.iter().any(|r| r == "egress_mtu_exceeded"),
        "the DF-set exception must NOT fire for a DF-clear frame, or the two \
         populations are indistinguishable in the exception records too: {reasons:?}"
    );
    // STILL FORWARDED, by decision (#9395; see `ForwardOversizeNoDf`).
    let egress_tx = bindings[1].tx_pipeline.pending_tx_local.len()
        + bindings[1].tx_pipeline.pending_tx_prepared.len();
    assert_eq!(
        egress_tx, 1,
        "the oversized DF-clear frame must still be forwarded: #9395 decided to keep \
         forwarding it (see ForwardOversizeNoDf)"
    );
}

/// CONTROL: an in-MTU DF-clear frame records NOTHING. Without it, an exception
/// that fired on every forward would satisfy the cell above and drown the
/// signal it exists to provide.
#[test]
fn in_mtu_no_df_records_no_exception_9328() {
    let (_bindings, _dbg, _counters, reasons) =
        run_ptb_dispatch_full(forwarding_for_ptb(9000), 0, false, 0);
    assert!(
        !reasons
            .iter()
            .any(|r| r == "egress_mtu_exceeded_forwarded_no_df"),
        "an in-MTU DF-clear frame must record no oversize exception: {reasons:?}"
    );
}

/// #9901 (F-074): the PTB forwarding state plus a tunnel endpoint whose mode
/// is NEITHER gre/ip6gre NOR wireguard — the unknown-kind shape whose
/// post-transform inner MTU resolves 0 (mirrors the `icmp_ptb_tests` l2tp
/// fixture, rebuilt here because that module's helpers are private).
fn forwarding_for_ptb_with_unknown_tunnel(mtu: usize) -> ForwardingState {
    let mut forwarding = forwarding_for_ptb(mtu);
    forwarding.tunnel_endpoints.insert(
        7,
        TunnelEndpoint {
            id: 7,
            logical_ifindex: 24,
            mtu: 0,
            interface_label: "tun0".into(),
            interface: "tun0.0".into(),
            redundancy_group: 0,
            mode: "l2tp".into(),
            kind: TunnelKind::Unknown,
            outer_family: libc::AF_INET,
            source: std::net::IpAddr::V4(std::net::Ipv4Addr::new(172, 16, 80, 8)),
            destination: std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 1)),
            key: 0,
            ttl: 64,
            clear_dont_fragment_bit: false,
            transport_table: String::new(),
            wg_listen_port: 51820,
            wg_local_privkey: zeroize::Zeroizing::new([0u8; 32]),
            wg_peers: Vec::new(),
        },
    );
    forwarding
}

/// #9901 (F-074) fail-on-revert: an oversized frame on an UNKNOWN tunnel kind
/// (inner MTU unresolvable, 0) takes the documented fail-open `Forward` arm —
/// NO PTB, NO `egress_mtu_exceeded` — AND bumps
/// `egress_mtu_unknown_forward_total` exactly once. Before F-074 the
/// fail-open was silent: nothing distinguished "fits" from "unknown". (The
/// frame then falls through to the #2327 fail-closed encap build, which
/// drops it — that drop is #2327's domain, pinned there; this cell pins the
/// MTU decision's forward + count.) Severing the bump reds the delta
/// assertion.
#[test]
fn unknown_tunnel_kind_mtu_forwards_and_counts_9901() {
    let before =
        crate::afxdp::icmp_ptb::counters::EGRESS_MTU_UNKNOWN_FORWARD_TOTAL.load(Ordering::Relaxed);
    let (bindings, _dbg, _counters, reasons) =
        run_ptb_dispatch_full(forwarding_for_ptb_with_unknown_tunnel(1400), 0, true, 7);
    assert_eq!(
        crate::afxdp::icmp_ptb::counters::EGRESS_MTU_UNKNOWN_FORWARD_TOTAL.load(Ordering::Relaxed)
            - before,
        1,
        "one unknown-MTU forward must bump the counter exactly once"
    );
    assert_eq!(
        bindings[0].tx_pipeline.pending_tx_local.len(),
        0,
        "no PTB may be generated when no MTU is known (fail-open Forward)"
    );
    assert!(
        !reasons.iter().any(|r| r == "egress_mtu_exceeded"),
        "no egress-MTU exception on the fail-open path: {reasons:?}"
    );
    assert_eq!(
        ingress_recycled_count(&bindings[0]),
        1,
        "the ingress descriptor is recycled exactly once"
    );
}

/// #10705: fixture's outer-MTU input is 1400. GRE obtains it from
/// `tunnel_outer_mtu` (tx_ifindex 22 misses, egress ifindex 80 hits); this
/// peer-less WG fixture takes `wg_selected_peer_outer`'s
/// no-peer fallback to `decision.resolution.egress_ifindex` (80)'s MTU.
/// Thus GRE's inner budget is 1376 (1400 - outer_ip(20) - gre(4)), and WG's
/// is 1340 (1400 - WG_OVERHEAD_V4(60): outer IP(20) + UDP(8) + WG data
/// header(16) + Poly1305 tag(16)). #16499 caps the §5.4.6 pad at this
/// budget, so no worst-case 15-byte pad is subtracted — the pre-#16499
/// pin of 1325 drifted when the pad model changed.
fn forwarding_for_ptb_with_tunnel(mtu: usize, mode: &str) -> ForwardingState {
    let mut forwarding = forwarding_for_ptb(mtu);
    forwarding.tunnel_endpoints.insert(
        7,
        TunnelEndpoint {
            id: 7,
            logical_ifindex: 24,
            mtu: 0,
            interface_label: "tun0".into(),
            interface: "tun0.0".into(),
            redundancy_group: 0,
            mode: mode.into(),
            kind: crate::afxdp::tunnel_mode_kind(mode),
            outer_family: libc::AF_INET,
            source: std::net::IpAddr::V4(std::net::Ipv4Addr::new(172, 16, 80, 8)),
            destination: std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 1)),
            key: 0,
            ttl: 64,
            clear_dont_fragment_bit: false,
            transport_table: String::new(),
            wg_listen_port: 51820,
            wg_local_privkey: zeroize::Zeroizing::new([0u8; 32]),
            wg_peers: Vec::new(),
        },
    );
    forwarding
}

/// #10705 fail-on-revert: an oversized DF-CLEAR UDP inner on a native-GRE
/// path emits an ICMP Frag-Needed advertising the GRE inner MTU (1376)
/// and drops the original — NOT the pre-fix counter-only
/// `GRE_ENCAP_DF_OVERSIZE_DROPS` death. Reverting the dispatcher
/// conversion restores the silent drop and reds every assertion below.
#[test]
fn tunnel_gre_nodf_oversize_emits_ptb_with_inner_mtu_10705() {
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let (bindings, _dbg, _counters, reasons) =
        run_ptb_dispatch_full(forwarding_for_ptb_with_tunnel(1400, "gre"), 0, false, 7);
    let ingress_tx = &bindings[0].tx_pipeline.pending_tx_local;
    assert_eq!(
        ingress_tx.len(),
        1,
        "exactly one ICMP Frag-Needed must be enqueued on the ingress binding"
    );
    let b = &ingress_tx[0].bytes;
    let icmp = 14 + 20;
    assert_eq!(b[icmp], 3, "ICMP type 3");
    assert_eq!(b[icmp + 1], 4, "code 4 (Frag Needed)");
    assert_eq!(
        u16::from_be_bytes([b[icmp + 6], b[icmp + 7]]),
        1376,
        "advertised next-hop MTU = GRE inner budget (1400 - 20 - 4)"
    );
    assert_eq!(
        bindings[1].tx_pipeline.pending_tx_local.len()
            + bindings[1].tx_pipeline.pending_tx_prepared.len(),
        0,
        "oversized original must not be forwarded"
    );
    assert_eq!(ingress_recycled_count(&bindings[0]), 1);
    assert!(
        reasons.iter().any(|r| r == "egress_mtu_exceeded"),
        "egress-MTU exception recorded: {reasons:?}"
    );
    assert!(
        !reasons
            .iter()
            .any(|r| r == "egress_mtu_exceeded_forwarded_no_df"),
        "the frame was signalled, not forwarded-whole: {reasons:?}"
    );
}

/// #10705 WG arm: the same conversion for a WireGuard endpoint, quoting
/// the capped-pad WG inner MTU (1340). The dispatcher override is
/// mode-agnostic (tunnel_endpoint_id + resolved inner budget); this cell
/// pins the WG number, not just the GRE one.
#[test]
fn tunnel_wg_nodf_oversize_emits_ptb_with_inner_mtu_10705() {
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let (bindings, _dbg, _counters, reasons) = run_ptb_dispatch_full(
        forwarding_for_ptb_with_tunnel(1400, "wireguard"),
        0,
        false,
        7,
    );
    let ingress_tx = &bindings[0].tx_pipeline.pending_tx_local;
    assert_eq!(
        ingress_tx.len(),
        1,
        "exactly one ICMP Frag-Needed must be enqueued on the ingress binding"
    );
    let b = &ingress_tx[0].bytes;
    let icmp = 14 + 20;
    assert_eq!(
        u16::from_be_bytes([b[icmp + 6], b[icmp + 7]]),
        1340,
        "advertised next-hop MTU = WG inner budget (1400 - 60, #16499 capped pad)"
    );
    assert_eq!(
        bindings[1].tx_pipeline.pending_tx_local.len()
            + bindings[1].tx_pipeline.pending_tx_prepared.len(),
        0,
        "oversized original must not be forwarded"
    );
    assert_eq!(ingress_recycled_count(&bindings[0]), 1);
    assert!(
        reasons.iter().any(|r| r == "egress_mtu_exceeded"),
        "egress-MTU exception recorded: {reasons:?}"
    );
}

/// #10705 counterfactual: a DF-clear inner that FITS the tunnel inner
/// budget takes no PTB arm — no reply, no MTU exception. (The frame then
/// falls through to the encap build, #2327's domain; this cell pins that
/// the MTU gate itself stays silent, i.e. the retransmitted smaller
/// packet "passes".) Without the transport fixture resolving, this would
/// be the #9901 fail-open instead — the GRE row above keeps it a real
/// budget comparison (1600 < 8976).
#[test]
fn tunnel_nodf_in_mtu_takes_no_ptb_arm_10705() {
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let (bindings, _dbg, _counters, reasons) =
        run_ptb_dispatch_full(forwarding_for_ptb_with_tunnel(9000, "gre"), 0, false, 7);
    assert_eq!(
        bindings[0].tx_pipeline.pending_tx_local.len(),
        0,
        "no PTB for an inner that fits the tunnel budget"
    );
    assert!(
        !reasons.iter().any(|r| r == "egress_mtu_exceeded"),
        "no egress-MTU exception when the inner fits: {reasons:?}"
    );
    assert!(
        !reasons
            .iter()
            .any(|r| r == "egress_mtu_exceeded_forwarded_no_df"),
        "no oversize exception at all when the inner fits: {reasons:?}"
    );
}

#[test]
fn mtu_signalled_forward_does_not_enqueue_mirror_clone_11432() {
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let (bindings, _dbg, _counters, _reasons) =
        run_ptb_dispatch_with_mirror(forwarding_for_ptb(1400), 0, true, 0, 1600, 0);

    assert_eq!(
        bindings[1].tx_pipeline.pending_tx_local.len()
            + bindings[1].tx_pipeline.pending_tx_prepared.len(),
        0,
        "MTU-signalled original must not be forwarded"
    );
    assert!(
        bindings[2].tx_pipeline.pending_tx_prepared.is_empty(),
        "an MTU-signalled packet must not produce an analyzer clone"
    );
    assert_eq!(bindings[0].live.mirrored_packets.load(Ordering::Relaxed), 0);
}

#[test]
fn successful_forward_commits_one_mirror_clone_11432() {
    let frame = large_udp_v4_df_frame(1400);
    let (bindings, dbg, _counters, reasons) =
        run_ptb_dispatch_with_mirror(forwarding_for_ptb(1500), 0, true, 0, 1400, 0);

    assert_eq!(
        bindings[1].tx_pipeline.pending_tx_local.len()
            + bindings[1].tx_pipeline.pending_tx_prepared.len(),
        1,
        "in-MTU original must be forwarded once; rx={} forward={} policy_deny={} no_egress_binding={} build_fail={} enqueue_ok={} reasons={reasons:?}",
        dbg.rx,
        dbg.forward,
        dbg.policy_deny,
        dbg.no_egress_binding,
        dbg.build_fail,
        dbg.enqueue_ok,
    );
    let mirrors = &bindings[2].tx_pipeline.pending_tx_prepared;
    assert_eq!(
        mirrors.len(),
        1,
        "one successfully forwarded packet yields one clone"
    );
    let mirror = mirrors.front().expect("mirror request");
    assert!(mirror.mirror_clone);
    assert_eq!(
        bindings[2]
            .umem
            .area()
            .slice(mirror.offset as usize, mirror.len as usize)
            .expect("mirror frame"),
        frame.as_slice(),
        "the mirror clone keeps the original pre-rewrite packet"
    );
    assert_eq!(bindings[0].live.mirrored_packets.load(Ordering::Relaxed), 1);
    assert!(!reasons.iter().any(|reason| reason == "egress_mtu_exceeded"));
}

/// RAII guard for the #14641 FILL-publish hook (see
/// `mirror_clone_copies_frame_before_fill_publish_14641`): clears the
/// thread-local on drop so a panicking assertion cannot leak the hook into
/// the next test on the same thread.
struct FillHookGuard;
impl Drop for FillHookGuard {
    fn drop(&mut self) {
        crate::afxdp::tx::rings::FILL_PUBLISH_HOOK.with(|h| *h.borrow_mut() = None);
    }
}

/// #14641 fail-on-revert: the staged mirror clone on the non-in-place
/// dispatch arm must copy the ORIGINAL ingress frame even when the
/// success-path recycle publishes that ingress UMEM chunk to the kernel
/// FILL ring before the clone reads it.
///
/// The `FILL_PUBLISH_HOOK` seam fires the instant `drain_pending_fill`
/// publishes a batch and scribbles `0xA5` over the source frame's arena at
/// offset 0 — modelling the kernel DMA-ing a different packet into the
/// now-kernel-owned chunk. Two bindings with distinct UMEMs force the
/// non-in-place arm (no `snapshot_staged_mirror_clone`), 1023 stale
/// entries in `pending_fill_frames` make the very next recycle reach the
/// 1024 threshold and drain mid-dispatch, and a 60-byte UDP frame fits
/// beside the stale offsets.
///
/// Pre-fix (recycle-then-commit): the hook clobbers the arena BEFORE the
/// commit, so the mirror clone becomes `0xA5` bytes and the
/// `mirror == frame` assertion below reds. Post-fix (commit-then-
/// recycle): the clone is copied while the frame is still userspace-owned
/// and the hook fires only afterwards, so the clone equals the frame.
///
/// Controls — both stay green before AND after the fix because the
/// corruption is a cross-ordering defect, not a counting one:
/// `successful_forward_commits_one_mirror_clone_11432` (exactly one clone,
/// no fill-pressure prequeue) and
/// `mtu_signalled_forward_does_not_enqueue_mirror_clone_11432` (MTU arm
/// still suppresses the clone).
#[test]
fn mirror_clone_copies_frame_before_fill_publish_14641() {
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let _hook_guard = FillHookGuard;

    let mut bindings = vec![
        BindingWorker::new_for_mirror_test(0, 0, 11, 0),
        BindingWorker::new_for_mirror_test(1, 0, 22, 0),
        BindingWorker::new_for_mirror_test(2, 0, 33, 0),
    ];
    let frame = large_udp_v4_df_frame(60);
    unsafe { bindings[0].umem.area().slice_mut_unchecked(0, frame.len()) }
        .expect("ingress frame")
        .copy_from_slice(&frame);
    // Stale entries cycle the binding's 256 valid frame bases — only
    // their count matters (it trips the 1024 recycle threshold); every
    // offset stays in-region so no FILL_INVALID drop interferes.
    for i in 0..1023u64 {
        bindings[0]
            .tx_pipeline
            .pending_fill_frames
            .push_back((i % 256) * 4096);
    }

    let mut forwarding = forwarding_for_ptb(1500);
    forwarding.mirror_configs.insert(
        11,
        MirrorRuntimeConfig {
            output_ifindex: 33,
            rate: 0,
        },
    );
    let lookup = WorkerBindingLookup::from_bindings(&bindings);
    let mirror_targets = MirrorTargetMap::default();
    let mut req = test_live_forward_request_for_frame(
        frame.len(),
        test_forwarding_decision_to_bound_ifindex(22),
    );
    req.meta.protocol = PROTO_UDP;
    req.meta.l3_offset = 14;
    req.meta.l4_offset = 34;
    req.meta.pkt_len = frame.len() as u16;
    req.meta.flow_src_addr[..4].copy_from_slice(&frame[26..30]);
    req.meta.flow_dst_addr[..4].copy_from_slice(&frame[30..34]);
    let mut pending = vec![req];
    let mut post_recycles = Vec::new();
    let ingress_ident = bindings[0].identity();
    let ingress_live = &*bindings[0].live as *const BindingLiveState;
    let local_tunnel_deliveries: Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>> =
        Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let worker_commands_by_id: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> = BTreeMap::new();
    let mut dbg = DebugPollCounters::default();

    // Scribble the source chunk the moment it is published to FILL — the
    // modelled kernel DMA that makes the post-publish read observable.
    let frame_len = frame.len();
    crate::afxdp::tx::rings::FILL_PUBLISH_HOOK.with(|h| {
        *h.borrow_mut() = Some(Box::new(move |binding: &mut BindingWorker| {
            binding.telemetry.dbg_fill_submitted += 1;
            let area =
                binding.umem.area() as *const _ as *mut crate::afxdp::umem::MmapArea;
            if let Some(chunk) = unsafe { (*area).slice_mut(0, frame_len) } {
                chunk.fill(0xA5);
            }
        }));
    });

    let (left, rest) = bindings.split_at_mut(0);
    let (ingress, right) = rest.split_first_mut().expect("ingress binding");
    enqueue_pending_forwards(
        left,
        0,
        ingress,
        right,
        &lookup,
        &mirror_targets,
        &mut pending,
        &mut post_recycles,
        1,
        &forwarding,
        None,
        &ingress_ident,
        unsafe { &*ingress_live },
        None,
        &local_tunnel_deliveries,
        &recent_exceptions,
        &mut dbg,
        &mut BatchCounters::default(),
        0,
        &worker_commands_by_id,
    );

    // The 128-entry test fill ring caps every publish: 128 offsets land
    // in the ring and the remaining 896 stay queued (the tail drain stops
    // when a publish makes no progress because the test kernel never
    // consumes). 128 + 896 == 1024 is the exact recycle witness; the
    // mirror-bytes assertion below is the ordering witness (post-fix the
    // publish runs only at the tail drain, after the clone is copied).
    assert_eq!(
        bindings[0].xsk.device.pending(),
        128,
        "the test fill ring (128 entries) must have accepted the batch"
    );
    assert_eq!(
        bindings[0].tx_pipeline.pending_fill_frames.len(),
        896,
        "128 published + 896 queued == the 1024 recycled offsets"
    );
    let reasons: Vec<String> = recent_exceptions
        .lock()
        .expect("exceptions")
        .iter()
        .map(|e| e.reason().to_string())
        .collect();
    assert!(
        !reasons.iter().any(|r| r == "egress_mtu_exceeded"),
        "the 60-byte frame fits the 1500 MTU: {reasons:?}"
    );
    assert_eq!(
        bindings[1].tx_pipeline.pending_tx_local.len()
            + bindings[1].tx_pipeline.pending_tx_prepared.len(),
        1,
        "the in-MTU original must forward exactly once"
    );
    let mirrors = &bindings[2].tx_pipeline.pending_tx_prepared;
    assert_eq!(mirrors.len(), 1, "one successful forward yields one clone");
    let mirror = mirrors.front().expect("mirror request");
    assert!(mirror.mirror_clone);
    assert_eq!(
        bindings[2]
            .umem
            .area()
            .slice(mirror.offset as usize, mirror.len as usize)
            .expect("mirror frame"),
        frame.as_slice(),
        "the mirror clone must copy the original frame BEFORE its chunk is \
         published to FILL (post-publish the chunk reads as 0xA5 DMA bytes)"
    );
    assert_eq!(bindings[0].live.mirrored_packets.load(Ordering::Relaxed), 1);
}

/// #11786 fail-on-revert: PMTUD classification and the queued CoS key must
/// agree on the logical VLAN unit; transmission still uses the physical bind.
#[test]
fn forwarded_ptb_queues_on_logical_vlan_ifindex_11786() {
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let mut forwarding = forwarding_for_ptb(1400);
    forwarding.egress.remove(&11);
    forwarding.egress.insert(
        202,
        EgressInterface {
            bind_ifindex: 11,
            vlan_id: 80,
            mtu: 1500,
            src_mac: [0x02, 0xbf, 0x72, 0x16, 0x00, 0x01],
            zone_id: TEST_TRUST_ZONE_ID,
            redundancy_group: 0,
            primary_v4: Some(std::net::Ipv4Addr::new(10, 0, 1, 1)),
            primary_v6: None,
        },
    );
    forwarding.ingress_logical_ifindex.insert((11, 80), 202);
    forwarding.tx_selection_enabled_v4 = true;
    forwarding
        .cos
        .interfaces
        .insert(202, crate::afxdp::tests_support::test_reply_cos_interface(4));

    let (bindings, _dbg, counters, _reasons) =
        run_ptb_dispatch_with_forwarding_and_vlan(forwarding, 80);
    let request = bindings[0]
        .tx_pipeline
        .pending_tx_local
        .front()
        .expect("generated Packet-Too-Big queued on ingress binding");
    assert_eq!(request.egress_ifindex, 202, "CoS key is logical unit");
    assert_eq!(request.cos_queue_id, Some(4), "logical default queue is selected");
    assert_eq!(counters.ptb_output_filter_drops, 0);
}
