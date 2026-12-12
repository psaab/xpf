// #18531: split-RG failback must not revoke an established SNAT flow on the
// node that keeps the LAN RG.
//
// Live shape (loss/tcp `make test-failover`, P8 iperf LAN 10.0.61.102 ->
// 172.16.80.200:5211, interface SNAT to 172.16.80.8): fw0 crashes, fw1 takes
// every RG and PROMOTES the fw0-originated SyncImport rows it serves
// (`SharedPromote`, locally authored). That slow-path hit judges the row's
// source NAT, but data then rides the flow cache, which never re-judges it,
// while every kernel neighbor batch advances the helper-local neighbor
// generation (#16109) the judgment is stamped with, so it reads Stale at the
// next slow-path hit. About a minute after fw0 rejoins, RG1 (WAN) moves back
// to fw0 while RG2 (LAN) stays on fw1.
//
// `update_ha_state` publishes the inactive RG1 BEFORE the workers drain
// `DemoteOwnerRGS`, and the RG epoch bump invalidates the flow cache, so the
// next LAN packet on the serving worker takes the slow path against a row
// that is still `SharedPromote`. The hit re-resolves to `FabricRedirect`
// (egress = the fabric parent) and persists it (#12265 Owner-persist), then
// the source-NAT revalidation judged that stored fabric egress: no egress row
// -> invalid -> StaleSourceNat revocation -> full-pair teardown + a Close the
// daemon syncs to the new WAN owner, which deletes its live copy. The #16215
// FabricRedirect decline that exists for exactly this shape was keyed on the
// row's ORIGIN (peer-synced only), so a locally-authored row fell through.
//
// The cells drive the real poll pipeline on the captured loss-cluster fw1
// snapshot, with the WAN connected routes restored so fw1 is the owner of
// both RGs before the failback (the FIB still holds them in the live window:
// FRR reloads ~300 ms after the demotion).
use super::tests_support::*;
use super::*;

pub(super) const TCP_ACK: u8 = crate::tcp_flags::TCP_ACK;
pub(super) const LAN_HOST: Ipv4Addr = Ipv4Addr::new(10, 0, 61, 102);
pub(super) const WAN_HOST: Ipv4Addr = Ipv4Addr::new(172, 16, 80, 200);
pub(super) const SNAT_IP: Ipv4Addr = Ipv4Addr::new(172, 16, 80, 8);
pub(super) const SPORT: u16 = 36552;
/// A port-translated (PAT) source port, distinct from SPORT.
pub(super) const PAT_PORT: u16 = 40123;
pub(super) const DPORT: u16 = 5211;
/// Captured fw1 snapshot ifindexes: reth1.0 (LAN) = 5, reth0 (WAN parent)
/// = 6, reth0.80 = 14, fabric parent ge-7-0-0 = 4.
pub(super) const LAN_IFINDEX: i32 = 5;
pub(super) const WAN_PARENT_IFINDEX: i32 = 6;
pub(super) const WAN_UNIT_IFINDEX: i32 = 14;
pub(super) const FABRIC_IFINDEX: i32 = 4;
/// Binding positions in `bindings()`.
pub(super) const WAN: usize = 0;
pub(super) const FABRIC: usize = 1;
pub(super) const LAN: usize = 2;

pub(super) fn rg(active: bool, now_secs: u64) -> HAGroupRuntime {
    HAGroupRuntime {
        active,
        watchdog_timestamp: now_secs,
        lease: if active {
            HAGroupRuntime::active_lease_until(now_secs, now_secs)
        } else {
            HAForwardingLease::Inactive
        },
    }
}

/// fw1 owning both RGs (post crash takeover).
pub(super) fn owner_ha(now_secs: u64) -> BTreeMap<i32, HAGroupRuntime> {
    BTreeMap::from([
        (0, rg(true, now_secs)),
        (1, rg(true, now_secs)),
        (2, rg(true, now_secs)),
    ])
}

/// fw1 after the RG1 failback: WAN peer-owned, LAN still local.
pub(super) fn split_ha(now_secs: u64) -> BTreeMap<i32, HAGroupRuntime> {
    BTreeMap::from([
        (0, rg(true, now_secs)),
        (1, rg(false, now_secs)),
        (2, rg(true, now_secs)),
    ])
}

/// The captured fw1 split snapshot with fw1 restored as the WAN owner: the
/// reth0 units are no longer peer-owned and the WAN connected/default routes
/// replace the cluster-terminal default (what fw1's FIB held while it owned
/// RG1, and still holds in the window before FRR reloads).
pub(super) fn fw1_owner_forwarding() -> ForwardingState {
    build_forwarding_state(&fw1_owner_snapshot())
}

/// The snapshot behind `fw1_owner_forwarding`, for cells that add to it.
pub(super) fn fw1_owner_snapshot() -> crate::ConfigSnapshot {
    let raw = include_str!("testdata_15742h/snap-split-fw1.json");
    let mut v: serde_json::Value = serde_json::from_str(raw).expect("json");
    let snap = v.get_mut("snapshot").expect("snapshot");
    for iface in snap["interfaces"].as_array_mut().expect("interfaces") {
        if iface["connected_rg_peer_owned"].as_bool() == Some(true) {
            iface["connected_rg_peer_owned"] = serde_json::Value::Bool(false);
        }
    }
    let routes = snap["routes"].as_array_mut().expect("routes");
    routes.retain(|r| !(r["table"] == "inet.0" && r["destination"] == "0.0.0.0/0"));
    for (dst, next_hop) in [
        ("0.0.0.0/0", Some("172.16.50.1")),
        ("172.16.50.0/24", None),
        ("172.16.80.0/24", None),
    ] {
        routes.push(serde_json::json!({
            "table": "inet.0", "family": "inet", "destination": dst,
            "next_hops": next_hop.map(|n| vec![n]).unwrap_or_default(),
            "next_hop_weights": [], "discard": false, "reject": false,
            "cluster_terminal": false, "next_table": "", "rule_priority": 0,
            "preference": if next_hop.is_some() { 5 } else { 0 },
        }));
    }
    serde_json::from_value(snap.clone()).expect("decode fw1 owner snapshot")
}

pub(super) fn forward_key() -> crate::session::SessionKey {
    crate::session::SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(LAN_HOST),
        dst_ip: IpAddr::V4(WAN_HOST),
        src_port: SPORT,
        dst_port: DPORT,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

/// The forward row as fw1 (owner of both RGs) exports it: owner RG1 out
/// reth0.80 with interface SNAT to `rewrite_src`, Established.
pub(super) fn imported_pair_entry(
    forwarding: &ForwardingState,
    key: crate::session::SessionKey,
    rewrite_src: IpAddr,
) -> SyncedSessionEntry {
    let next_hop = key.dst_ip;
    SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key,
        decision: SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex: WAN_UNIT_IFINDEX,
                tx_ifindex: WAN_PARENT_IFINDEX,
                tunnel_endpoint_id: 0,
                next_hop: Some(next_hop),
                neighbor_mac: Some([0x10, 0x66, 0x6a, 0x8b, 0x91, 0xa4]),
                src_mac: Some([0x02, 0xbf, 0x72, 0x16, 0x01, 0x01]),
                tx_vlan_id: 80,
                source_ifindex: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: NatDecision {
                rewrite_src: Some(rewrite_src),
                ..NatDecision::default()
            },
            install_table_domain: 0,
            install_table_check: 0,
        },
        metadata: SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: forwarding.zone_name_to_id["lan"],
        egress_zone: forwarding.zone_name_to_id["wan"],
        ingress_zone_check: 0,
        egress_zone_check: 0,
        // #7095: the import carries THIS node's resolved ingress identity.
        ingress_ifindex: LAN_IFINDEX as u32,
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
        // The HA wire carries the admitting NAT scope as a cluster-stable
        // fold that the importer resolves to its own ifindex (reth1.0).
        nat_scope_ifindex: Some(LAN_IFINDEX), },
        persistent_lease_hold: None,
        // Interface SNAT mints dynamic provenance; it rides the HA wire.
        source_nat_static: Some(false),
        leak_incarnation: 0,
        origin: SessionOrigin::SyncImport,
        protocol: PROTO_TCP,
        tcp_flags: TCP_ACK,
        generation: 0,
        session_id: (1u64 << 48) | 12,
        tcp_close_class: 0,
        tcp_handshake_state: crate::session::TcpHandshakeState::Established.to_wire(),
        rev_packets: 100,
        fwd_packets: 100,
        pptp_call_ids: 0,
    }
}

/// The fw0-originated established flow as fw1 imported it (SyncImport pair:
/// forward owner RG1 out reth0.80 with interface SNAT, reverse synthesized by
/// production reverse synthesis exactly as the HA import does).
fn imported_pair(forwarding: &ForwardingState, now_ns: u64, rewrite_src: Ipv4Addr) -> SessionTable {
    let now_secs = now_ns / 1_000_000_000;
    let entry = imported_pair_entry(forwarding, forward_key(), IpAddr::V4(rewrite_src));
    let reverse = crate::afxdp::shared_ops::synthesized_synced_reverse_entry(
        forwarding,
        &owner_ha(now_secs),
        &Arc::new(ShardedNeighborMap::default()),
        &entry,
        now_secs,
    )
    .expect("production reverse synthesis must produce the companion");
    let mut sessions = SessionTable::new();
    for e in [&entry, &reverse] {
        assert!(
            sessions.upsert_synced_with_origin(
                crate::session::SessionInstall {
                    key: e.key.clone(),
                    decision: e.decision,
                    metadata: e.metadata.clone(),
                    source_nat_static: e.source_nat_static,
                    origin: SessionOrigin::SyncImport,
                    now_ns,
                    protocol: PROTO_TCP,
                    tcp_flags: TCP_ACK,
                    generation: 0,
                    session_id: e.session_id,
                    tcp_close_class: 0,
                    tcp_handshake_state: e.tcp_handshake_state,
                    persistent_lease_hold: None,
                    fwd_packets: e.fwd_packets,
                    rev_packets: e.rev_packets,
                },
                false,
            ),
            "fixture: the HA import must install {:?}",
            e.key
        );
    }
    // Same generation the descriptor meta carries (txn_meta_v4: 7 / 9).
    sessions.set_forwarding_revalidation_gen(7, 9);
    sessions
}

/// Fresh bindings per packet: a fresh flow cache stands in for the RG-epoch
/// invalidation that sends the first post-transition packet down the slow
/// path in production.
pub(super) fn bindings() -> Vec<BindingWorker> {
    let mut wan = BindingWorker::new_for_mirror_test(0, 0, WAN_PARENT_IFINDEX, 0);
    wan.interface = Arc::<str>::from("ge-7-0-2");
    let mut fabric = BindingWorker::new_for_mirror_test(1, 0, FABRIC_IFINDEX, 0);
    fabric.interface = Arc::<str>::from("ge-7-0-0");
    let mut lan = BindingWorker::new_for_mirror_test(2, 0, LAN_IFINDEX, 0);
    lan.interface = Arc::<str>::from("ge-7-0-1");
    vec![wan, fabric, lan]
}

pub(super) struct Outcome {
    pub(super) session_hit: u64,
    pub(super) snat_revoked: u64,
    pub(super) tx: [u64; 3],
    pub(super) closes: usize,
    /// Each Close delta's key and NAT decision: what the daemon turns into
    /// the peer's delete of that key and its reverse companion.
    pub(super) closed: Vec<(crate::session::SessionKey, NatDecision)>,
    pub(super) ha_inactive: u64,
}

/// Push one descriptor through the production poll pipeline on binding
/// `ingress` in a pass whose helper-local neighbor generation is
/// `neighbor_generation`. Fresh bindings per packet: a fresh flow cache
/// stands in for the RG-epoch invalidation that sends the first
/// post-transition packet down the slow path in production.
pub(super) fn drive(
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha: &BTreeMap<i32, HAGroupRuntime>,
    ingress: usize,
    frame: &[u8],
    meta: UserspaceDpMeta,
    neighbor_generation: u64,
) -> Outcome {
    drive_at(
        sessions,
        forwarding,
        ha,
        ingress,
        frame,
        meta,
        7,
        neighbor_generation,
    )
}

/// As `drive`, in a pass at config generation `config_generation` (a commit
/// advances it).
#[expect(clippy::too_many_arguments, reason = "test harness")]
fn drive_at(
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha: &BTreeMap<i32, HAGroupRuntime>,
    ingress: usize,
    frame: &[u8],
    meta: UserspaceDpMeta,
    config_generation: u64,
    neighbor_generation: u64,
) -> Outcome {
    let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    drive_at_with_shared(
        sessions,
        forwarding,
        ha,
        ingress,
        frame,
        meta,
        config_generation,
        neighbor_generation,
        &shared,
    )
}

/// As `drive_at`, against the caller's shared `synced` map.
#[expect(clippy::too_many_arguments, reason = "test harness")]
pub(super) fn drive_at_with_shared(
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha: &BTreeMap<i32, HAGroupRuntime>,
    ingress: usize,
    frame: &[u8],
    mut meta: UserspaceDpMeta,
    config_generation: u64,
    neighbor_generation: u64,
    shared: &Arc<crate::afxdp::ShardedSharedSessions>,
) -> Outcome {
    meta.config_generation = config_generation;
    let mut bindings = bindings();
    let (_batch, dbg, _egress) = txn_run_multi_binding_at_generations(
        &mut bindings,
        ingress,
        sessions,
        forwarding,
        ha,
        frame,
        meta,
        shared,
        config_generation,
        neighbor_generation,
    );
    assert_eq!(
        dbg.rx, 1,
        "anti-vacuity: the descriptor must reach the poll body"
    );
    let tx = |b: &BindingWorker| b.live.tx_packets.load(std::sync::atomic::Ordering::Relaxed);
    let closed: Vec<_> = sessions
        .drain_deltas(64)
        .iter()
        .filter(|d| d.kind == crate::session::SessionDeltaKind::Close)
        .map(|d| (d.key.clone(), d.decision.nat))
        .collect();
    Outcome {
        session_hit: dbg.session_hit,
        snat_revoked: dbg.snat_revoked_sessions,
        tx: [
            tx(&bindings[WAN]),
            tx(&bindings[FABRIC]),
            tx(&bindings[LAN]),
        ],
        closes: closed.len(),
        closed,
        ha_inactive: dbg.ha_inactive,
    }
}

/// One mid-stream LAN -> WAN ACK on the LAN binding.
pub(super) fn lan_ack(
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha: &BTreeMap<i32, HAGroupRuntime>,
    neighbor_generation: u64,
) -> Outcome {
    lan_ack_at(sessions, forwarding, ha, 7, neighbor_generation)
}

/// The mid-stream LAN -> WAN ACK frame and its descriptor meta.
fn lan_ack_frame() -> (Vec<u8>, UserspaceDpMeta) {
    let frame = build_txn_tcp_syn_frame_v4(
        LAN_HOST,
        WAN_HOST,
        SPORT,
        DPORT,
        TCP_ACK,
        [0x02, 0xbf, 0x72, 0x16, 0x02, 0x03],
    );
    let mut meta = txn_meta_v4(LAN_IFINDEX as u32, TCP_ACK, frame.len() as u16);
    meta.flow_src_addr[..4].copy_from_slice(&LAN_HOST.octets());
    meta.flow_dst_addr[..4].copy_from_slice(&WAN_HOST.octets());
    meta.flow_src_port = SPORT;
    meta.flow_dst_port = DPORT;
    (frame, meta)
}

/// As `lan_ack`, in a pass at config generation `config_generation`.
fn lan_ack_at(
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha: &BTreeMap<i32, HAGroupRuntime>,
    config_generation: u64,
    neighbor_generation: u64,
) -> Outcome {
    let (frame, meta) = lan_ack_frame();
    drive_at(
        sessions,
        forwarding,
        ha,
        LAN,
        &frame,
        meta,
        config_generation,
        neighbor_generation,
    )
}

fn assert_forward_row_owned_by_rg1(sessions: &SessionTable, when: &str) {
    let (_, metadata, _) = sessions
        .entry_with_origin(&forward_key())
        .unwrap_or_else(|| panic!("forward row present {when}"));
    assert_eq!(
        metadata.owner_rg_id, 1,
        "{when}: the forward row must keep its egress RG (got owner_rg {})",
        metadata.owner_rg_id
    );
    assert!(
        sessions
            .owner_rg_session_keys(&[1])
            .contains(&forward_key()),
        "{when}: the forward row must stay in the RG1 owner index"
    );
}

/// `DemoteOwnerRGS([1])` through the production funnel.
fn demote_rg1(sessions: &mut SessionTable, forwarding: &ForwardingState, now_ns: u64) {
    let now_secs = now_ns / 1_000_000_000;
    let mut cancelled = Vec::new();
    let mut cancelled_seen = FastSet::default();
    crate::afxdp::session_glue::handle_demote_owner_rgs_for_test(
        sessions,
        crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        forwarding,
        &split_ha(now_secs),
        &Arc::new(ShardedNeighborMap::default()),
        vec![1],
        now_ns + 1,
        now_secs,
        &mut cancelled,
        &mut cancelled_seen,
    );
}

/// Apply worker commands (peer delete, HA import) through the production
/// dispatcher.
pub(super) fn apply_commands(
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha: &BTreeMap<i32, HAGroupRuntime>,
    commands: Vec<WorkerCommand>,
) {
    let queue = Arc::new(crate::afxdp::WorkerCommandQueue::from_deque(VecDeque::from(commands)));
    crate::afxdp::session_glue::apply_worker_commands(
        &queue,
        sessions,
        crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        forwarding,
        ha,
        &Arc::new(ShardedNeighborMap::default()),
        0,
        &mut VecDeque::new(),
    );
}

/// fw1 at the RG1 failback instant: the crash-takeover promotion has run, and
/// the inactive RG1 is visible to the packet path before `DemoteOwnerRGS`.
fn promoted_on_owner(forwarding: &ForwardingState, now_ns: u64) -> SessionTable {
    let now_secs = now_ns / 1_000_000_000;
    let mut sessions = imported_pair(forwarding, now_ns, SNAT_IP);
    // Crash takeover: the first LAN packet on the new owner promotes the
    // imported forward row (Owner verdict -> SharedPromote) and forwards it
    // out the WAN. The reverse half is served by another worker in
    // production, so nothing re-stamps this row's source-NAT judgment.
    // #18552 (review F2): the promotion re-reads shared authority under its
    // permit and promotes only the incarnation shared still names. The HA
    // import published the pair to shared before it fanned it out to the
    // workers, so the takeover packet runs against that shared row.
    let imported_shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    for key in [forward_key(), reverse_key()] {
        let entry = sessions
            .synced_entry_for(&key)
            .unwrap_or_else(|| panic!("fixture: the imported pair holds {key:?}"));
        imported_shared
            .lock()
            .expect("imported shared")
            .insert(key, entry);
    }
    let (frame, meta) = lan_ack_frame();
    let takeover = drive_at_with_shared(
        &mut sessions,
        forwarding,
        &owner_ha(now_secs),
        LAN,
        &frame,
        meta,
        7,
        0,
        &imported_shared,
    );
    assert_eq!(
        takeover.session_hit, 1,
        "takeover packet must hit the import"
    );
    assert_eq!(takeover.tx[WAN], 1, "the owner must forward out the WAN");
    let (_, _, origin) = sessions
        .entry_with_origin(&forward_key())
        .expect("forward row present after takeover");
    assert_eq!(
        origin,
        SessionOrigin::SharedPromote,
        "fixture: the takeover hit must promote the import (the live fw1 shape)"
    );
    assert_eq!(
        sessions.source_nat_revalidated_config_generation(&forward_key()),
        Some(7),
        "fixture: the takeover slow-path hit judged the promoted row's SNAT"
    );
    sessions
}

/// RED on origin/master: the first LAN packet after the RG1 failback is
/// StaleSourceNat-revoked on the node that still owns the LAN RG — the pair
/// is deleted and a Close is emitted (which the daemon syncs to the new WAN
/// owner). The packet must instead ride the fabric to the WAN owner with the
/// session intact.
#[test]
fn split_rg_failback_keeps_promoted_snat_flow_18531() {
    let forwarding = fw1_owner_forwarding();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let mut sessions = promoted_on_owner(&forwarding, now_ns);
    assert_eq!(sessions.len(), 2, "fixture: forward + reverse rows");

    // Production: the promoted row then rides the flow cache for ~76 s while
    // kernel neighbor batches advance the helper-local neighbor generation
    // (#16109), so its SNAT judgment reads Stale at the next slow-path hit —
    // the first packet after the RG epoch bump. Generation 1 models that.
    let failback = lan_ack(&mut sessions, &forwarding, &split_ha(now_secs), 1);
    assert_eq!(
        failback.session_hit, 1,
        "the failback packet must hit the session"
    );
    assert_eq!(
        failback.snat_revoked, 0,
        "a FabricRedirect re-resolution carries no local egress to judge the \
         SNAT against; the WAN owner judges it — it must not be revoked here"
    );
    assert_eq!(
        failback.closes, 0,
        "no Close may be emitted: the daemon would sync it to the new WAN owner \
         and delete the owner's live copy"
    );
    assert_eq!(sessions.len(), 2, "both halves must survive the failback");
    assert_eq!(
        failback.tx,
        [0, 1, 0],
        "the LAN packet must be fabric-redirected to the WAN owner (tx wan/fabric/lan)"
    );

    // Witness that the failback hit reached the decline: it persisted the
    // redirect on the still-locally-authored row and left the SNAT judgment
    // unstamped. Without the neighbor-generation bump the hit would neither
    // persist nor judge, and every assertion above would hold on master.
    let (stored, _, origin) = sessions
        .entry_with_origin(&forward_key())
        .expect("forward row present after the failback hit");
    assert_eq!(
        (stored.resolution.disposition, origin),
        (
            ForwardingDisposition::FabricRedirect,
            SessionOrigin::SharedPromote
        ),
        "the failback hit must persist the redirect on the promoted row"
    );
    assert!(
        matches!(
            sessions.source_nat_revalidation_target(&forward_key()),
            crate::session::SourceNatRevalidationTarget::Stale { .. }
        ),
        "the failback hit must have judged and declined, not stamped"
    );
    // The persisted redirect keeps the flow's egress RG (the fabric parent
    // names none), so the row stays in the RG1 index the HA commands walk.
    assert_forward_row_owned_by_rg1(&sessions, "after the failback hit");

    // The demotion command lands afterwards and retags the row.
    demote_rg1(&mut sessions, &forwarding, now_ns);
    let (_, _, origin) = sessions
        .entry_with_origin(&forward_key())
        .expect("forward row present after the demote");
    assert!(
        origin.is_peer_synced(),
        "DemoteOwnerRGS must retag the redirected row (got {origin:?}); a \
         row left locally authored refuses the WAN owner's delete"
    );
    let after = lan_ack(&mut sessions, &forwarding, &split_ha(now_secs), 2);
    assert_eq!((after.snat_revoked, after.closes), (0, 0));
    assert_eq!(sessions.len(), 2);
    assert_eq!(
        after.tx,
        [0, 1, 0],
        "post-demote packet must still redirect"
    );
}

/// Control: the SAME promoted shape whose translation no longer matches any
/// live rule (172.16.80.99 is not reth0.80's address) is still revoked while
/// it resolves to a REAL local egress. The decline must not turn source-NAT
/// revalidation off for locally-authored rows.
#[test]
fn split_rg_failback_control_stale_snat_on_real_egress_still_revokes_18531() {
    let forwarding = fw1_owner_forwarding();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let mut sessions = imported_pair(&forwarding, now_ns, Ipv4Addr::new(172, 16, 80, 99));
    let takeover = lan_ack(&mut sessions, &forwarding, &owner_ha(now_secs), 0);
    assert_eq!(takeover.session_hit, 1);
    assert_eq!(
        takeover.snat_revoked, 1,
        "a translation no live rule produces must still revoke on a real egress"
    );
    assert_eq!(sessions.len(), 0, "the revoked pair is torn down");
}

/// Twin of the decline (dataplane seat, #18532): the decline keys on the
/// JUDGED resolution, not the packet's. Here the packet re-resolves to
/// FabricRedirect (RG1 is the peer's) but the row's stored resolution is a
/// real egress, freshly stamped, so nothing persists the redirect and the
/// stored line is what is judged. Its translation (172.16.80.99) is not one
/// any rule produces, so it must revoke. A decline keyed on the packet's
/// FabricRedirect would keep it.
#[test]
fn split_rg_failback_twin_stored_real_egress_invalid_translation_revokes_18531() {
    let forwarding = fw1_owner_forwarding();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let mut sessions = imported_pair(&forwarding, now_ns, Ipv4Addr::new(172, 16, 80, 99));
    // Stamp the forwarding generation fresh (the HA-transition rewrite does,
    // and clears the SNAT judgment) so the hit does not persist.
    let (decision, metadata, _) = sessions
        .entry_with_origin(&forward_key())
        .expect("fixture: imported forward row");
    assert!(sessions.refresh_for_ha_transition(&forward_key(), decision, metadata, now_ns));
    let out = lan_ack(&mut sessions, &forwarding, &split_ha(now_secs), 0);
    assert_eq!(out.session_hit, 1, "the packet must hit the row");
    assert_eq!(
        out.snat_revoked, 1,
        "a stored real egress with an invalid translation must revoke even \
         when the packet itself redirects"
    );
    assert_eq!(sessions.len(), 0, "the revoked pair is torn down");
}

// ---------------------------------------------------------------------------
// Review of #18532 (HA/security seat): the WAN owner's revocation must still
// reach the LAN node's redirected row, and the row must be judged on its real
// egress the moment RG1 returns.
// ---------------------------------------------------------------------------

/// The flow's reverse key under its interface SNAT.
fn reverse_key() -> crate::session::SessionKey {
    crate::session::reverse_session_key(
        &forward_key(),
        NatDecision {
            rewrite_src: Some(IpAddr::V4(SNAT_IP)),
            ..NatDecision::default()
        },
    )
}

/// fw1's interface-SNAT rules withdrawn by a commit.
fn withdrawn_owner_forwarding() -> ForwardingState {
    let mut forwarding = fw1_owner_forwarding();
    forwarding.source_nat_rules.clear();
    forwarding
}

/// RED at aaed88773b: the failback hit persisted the redirect with owner RG
/// 0 (the fabric parent has no egress row), dropping the row out of the RG1
/// index. `DemoteOwnerRGS` never retagged it, so it stayed `SharedPromote`,
/// and the WAN owner's revocation Close, which reaches this node as a peer
/// `DeleteSynced`, was refused by the locally-owned guard (#9048/#9714).
/// No node could tear the LAN row down. Both orderings: the delete before
/// and after the demote command lands.
#[test]
fn split_rg_failback_wan_owner_delete_removes_lan_row_18531() {
    let forwarding = fw1_owner_forwarding();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    for demote_first in [false, true] {
        let mut sessions = promoted_on_owner(&forwarding, now_ns);
        let failback = lan_ack(&mut sessions, &forwarding, &split_ha(now_secs), 1);
        assert_eq!(
            (failback.snat_revoked, failback.tx),
            (0, [0, 1, 0]),
            "fixture: the failback packet redirects (demote_first={demote_first})"
        );
        if demote_first {
            demote_rg1(&mut sessions, &forwarding, now_ns);
        }
        apply_commands(
            &mut sessions,
            &forwarding,
            &split_ha(now_secs),
            vec![
                WorkerCommand::DeleteSynced(forward_key()),
                WorkerCommand::DeleteSynced(reverse_key()),
            ],
        );
        assert_eq!(
            sessions.len(),
            0,
            "the WAN owner's peer delete must remove both halves on the LAN \
             node (demote_first={demote_first})"
        );
    }
}

/// RED at aaed88773b: with the SNAT rule withdrawn and RG1 back on this node
/// at the SAME generation, the stored FabricRedirect declined the judgment
/// while the live resolution sent the withdrawn translation out the WAN.
/// The live, locally-forwarding resolution must be judged whatever the
/// origin, and the RG1 refresh must reach the row. Three orderings: RG1
/// flaps back before `DemoteOwnerRGS` lands (the row is still locally
/// authored), after it, and after `RefreshOwnerRGS([1])` too.
#[test]
fn split_rg_failback_rg_return_revokes_withdrawn_translation_18531() {
    let forwarding = fw1_owner_forwarding();
    let withdrawn = withdrawn_owner_forwarding();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    for (demoted, refresh_first) in [(false, false), (true, false), (true, true)] {
        let mut sessions = promoted_on_owner(&forwarding, now_ns);
        let failback = lan_ack(&mut sessions, &forwarding, &split_ha(now_secs), 1);
        assert_eq!(
            failback.tx,
            [0, 1, 0],
            "fixture: the failback packet redirects"
        );
        if demoted {
            demote_rg1(&mut sessions, &forwarding, now_ns);
        }
        if refresh_first {
            crate::afxdp::session_glue::handle_refresh_owner_rgs_for_test(
                &mut sessions,
                crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
                &withdrawn,
                &owner_ha(now_secs),
                &Arc::new(ShardedNeighborMap::default()),
                vec![1],
                now_ns + 2,
                now_secs,
            );
        }
        // Same neighbor generation as the failback hit: nothing re-stores
        // the row on its own.
        let back = lan_ack(&mut sessions, &withdrawn, &owner_ha(now_secs), 1);
        assert_eq!(
            back.tx[WAN], 0,
            "a withdrawn translation must not leave on the WAN \
             (demoted={demoted} refresh_first={refresh_first})"
        );
        assert_eq!(
            back.snat_revoked, 1,
            "the live egress must be judged and the withdrawn translation \
             revoked (demoted={demoted} refresh_first={refresh_first})"
        );
        assert_eq!(sessions.len(), 0, "the revoked pair is torn down");
    }
}

/// The WAN owner's half of the safety argument: the node that owns RG1
/// judges a translated flow redirected to it over the fabric. With the rule
/// intact it forwards out the WAN; with the rule withdrawn it revokes and
/// emits the Close the daemon syncs to the LAN node (whose removal the cell
/// above pins). The daemon-side routing of that Close is the existing
/// owner-RG gate in `shouldSyncUserspaceDelta`, not exercised here.
#[test]
fn wan_owner_revokes_redirected_flow_with_withdrawn_translation_18531() {
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let wan_owner_ha = BTreeMap::from([
        (0, rg(true, now_secs)),
        (1, rg(true, now_secs)),
        (2, rg(false, now_secs)),
    ]);
    for withdrawn_rule in [false, true] {
        let forwarding = fw1_owner_forwarding();
        let mut sessions = SessionTable::new();
        sessions.set_forwarding_revalidation_gen(7, 9);
        import_on(&mut sessions, &forwarding, &wan_owner_ha, Family::V4);
        assert_eq!(sessions.len(), 2, "fixture: the owner imported the pair");
        let judge = if withdrawn_rule {
            withdrawn_owner_forwarding()
        } else {
            fw1_owner_forwarding()
        };
        let (frame, meta) = fabric_forward_frame(&judge, Family::V4);
        let out = drive(
            &mut sessions,
            &judge,
            &wan_owner_ha,
            FABRIC,
            &frame,
            meta,
            1,
        );
        assert_eq!(
            out.session_hit, 1,
            "the redirected packet must hit the owner's copy"
        );
        if withdrawn_rule {
            assert_eq!(
                (out.snat_revoked, out.closes, out.tx[WAN]),
                (1, 1, 0),
                "the egress owner must revoke a withdrawn translation and emit its Close"
            );
            assert_eq!(sessions.len(), 0);
        } else {
            assert_eq!(
                (out.snat_revoked, out.closes, out.tx[WAN]),
                (0, 0, 1),
                "the egress owner forwards a valid redirected flow out the WAN"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// The RG-taking node (fw0 in the live run) in the dual-inactive window: fw1
// has demoted RG1 and fabric-redirects the translated flow, fw0 has not
// activated RG1 yet.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Family {
    V4,
    V6,
}

const LAN_HOST6: Ipv6Addr = Ipv6Addr::new(
    0x2001, 0x559, 0x8585, 0xef00, 0x1266, 0x6aff, 0xfe0b, 0xd017,
);
const WAN_HOST6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x559, 0x8585, 0x80, 0, 0, 0, 0x200);
const SNAT_IP6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x559, 0x8585, 0x80, 0, 0, 0, 0x8);
/// fw1's fabric link in the captured snapshot.
pub(super) const LOCAL_FABRIC_MAC: [u8; 6] = [0x10, 0x66, 0x6a, 0x3f, 0x67, 0x60];

pub(super) fn addrs(family: Family) -> (IpAddr, IpAddr, IpAddr) {
    match family {
        Family::V4 => (
            IpAddr::V4(LAN_HOST),
            IpAddr::V4(WAN_HOST),
            IpAddr::V4(SNAT_IP),
        ),
        Family::V6 => (
            IpAddr::V6(LAN_HOST6),
            IpAddr::V6(WAN_HOST6),
            IpAddr::V6(SNAT_IP6),
        ),
    }
}

/// A node that owns neither RG: the captured split snapshot (reth0 units
/// peer-owned, WAN connected prefixes withheld) carrying the split FIB the
/// integration build installs (#18519): the configured default via the
/// peer-owned WAN gateway on reth0.50 is kept, so the WAN destination
/// resolves to a REAL egress, 13, in RG1. Master's FIB cannot bind a gateway
/// inside a withheld prefix, so the fixture leaves reth0.50's prefix
/// connected to reach the same resolution.
pub(super) fn rg_taking_node_forwarding() -> ForwardingState {
    let raw = include_str!("testdata_15742h/snap-split-fw1.json");
    let mut v: serde_json::Value = serde_json::from_str(raw).expect("json");
    let snap = v.get_mut("snapshot").expect("snapshot");
    for iface in snap["interfaces"].as_array_mut().expect("interfaces") {
        if iface["ifindex"].as_i64() == Some(13) {
            iface["connected_rg_peer_owned"] = serde_json::Value::Bool(false);
        }
    }
    let routes = snap["routes"].as_array_mut().expect("routes");
    for (table, family, dst, next_hop) in [
        ("inet.0", "inet", "172.16.50.0/24", None),
        ("inet.0", "inet", "0.0.0.0/0", Some("172.16.50.1")),
        ("inet6.0", "inet6", "2001:559:8585:50::/64", None),
        ("inet6.0", "inet6", "::/0", Some("2001:559:8585:50::1")),
    ] {
        routes.push(serde_json::json!({
            "table": table, "family": family, "destination": dst,
            "next_hops": next_hop.map(|n| vec![n]).unwrap_or_default(),
            "next_hop_weights": [], "discard": false, "reject": false,
            "cluster_terminal": false, "next_table": "", "rule_priority": 0,
            "preference": if next_hop.is_some() { 5 } else { 0 },
        }));
    }
    let snapshot: crate::ConfigSnapshot =
        serde_json::from_value(snap.clone()).expect("decode rg-taking snapshot");
    build_forwarding_state(&snapshot)
}

/// The window: the peer has demoted RG1, this node has not activated it,
/// and RG2 (LAN) is the peer's.
pub(super) fn window_ha(now_secs: u64) -> BTreeMap<i32, HAGroupRuntime> {
    BTreeMap::from([
        (0, rg(false, now_secs)),
        (1, rg(false, now_secs)),
        (2, rg(false, now_secs)),
    ])
}

/// The forward row as fw1 (owner of both RGs) exports it.
pub(super) fn exported_forward(forwarding: &ForwardingState, family: Family) -> SyncedSessionEntry {
    let (lan, wan, snat) = addrs(family);
    let neighbor_mac = match family {
        Family::V4 => [0x10, 0x66, 0x6a, 0x8b, 0x91, 0xa4],
        Family::V6 => [0xf6, 0xf0, 0x06, 0x10, 0x77, 0xd5],
    };
    let mut key = forward_key();
    if family == Family::V6 {
        key.addr_family = libc::AF_INET6 as u8;
    }
    key.src_ip = lan;
    key.dst_ip = wan;
    let mut entry = imported_pair_entry(forwarding, key, snat);
    entry.decision.resolution.next_hop = Some(wan);
    entry.decision.resolution.neighbor_mac = Some(neighbor_mac);
    entry
}

/// Import the exported pair through the production worker dispatcher,
/// with the reverse synthesized the way the HA import does.
fn import_on(
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha: &BTreeMap<i32, HAGroupRuntime>,
    family: Family,
) {
    import_on_with_service(sessions, forwarding, ha, family, true);
}

/// As `import_on`; `served = false` imports the pair with no admitted
/// packets on the wire, so the #16217 established-with-traffic reverse
/// guard cannot be what holds it.
pub(super) fn import_on_with_service(
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha: &BTreeMap<i32, HAGroupRuntime>,
    family: Family,
    served: bool,
) {
    let mut forward = exported_forward(forwarding, family);
    if !served {
        forward.fwd_packets = 0;
        forward.rev_packets = 0;
    }
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let reverse = crate::afxdp::shared_ops::synthesized_synced_reverse_entry(
        forwarding,
        ha,
        &Arc::new(ShardedNeighborMap::default()),
        &forward,
        now_secs,
    )
    .expect("production reverse synthesis must produce the companion");
    apply_commands(
        sessions,
        forwarding,
        ha,
        vec![
            WorkerCommand::UpsertSynced(forward),
            WorkerCommand::UpsertSynced(reverse),
        ],
    );
}

/// fw1's translated forward packet, redirected over the fabric with the
/// LAN zone stamp. Also the #19153 fold-3 wire-alias cells' packet.
pub(super) fn fabric_forward_frame(
    forwarding: &ForwardingState,
    family: Family,
) -> (Vec<u8>, UserspaceDpMeta) {
    let (_, wan, snat) = addrs(family);
    let mut frame = match (snat, wan) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            build_txn_tcp_syn_frame_v4(s, d, SPORT, DPORT, TCP_ACK, LOCAL_FABRIC_MAC)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            build_txn_tcp_frame_v6(s, d, SPORT, DPORT, TCP_ACK, LOCAL_FABRIC_MAC)
        }
        _ => unreachable!("one family"),
    };
    let [_, _, hi, lo] = forwarding.zone_name_to_id["lan"].to_be_bytes();
    frame[6..12].copy_from_slice(&[0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, hi, lo]);
    let mut meta = match family {
        Family::V4 => txn_meta_v4(FABRIC_IFINDEX as u32, TCP_ACK, frame.len() as u16),
        Family::V6 => {
            let mut meta = txn_meta_v6(FABRIC_IFINDEX as u32, frame.len());
            meta.tcp_flags = TCP_ACK;
            meta
        }
    };
    set_flow(&mut meta, snat, wan, SPORT, DPORT);
    (frame, meta)
}

pub(super) fn set_flow(meta: &mut UserspaceDpMeta, src: IpAddr, dst: IpAddr, sport: u16, dport: u16) {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            meta.flow_src_addr[..4].copy_from_slice(&s.octets());
            meta.flow_dst_addr[..4].copy_from_slice(&d.octets());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            meta.flow_src_addr.copy_from_slice(&s.octets());
            meta.flow_dst_addr.copy_from_slice(&d.octets());
        }
        _ => unreachable!("one family"),
    }
    meta.flow_src_port = sport;
    meta.flow_dst_port = dport;
}

/// RED on master/aaed88773b (and the live failback on integ4): the first
/// redirected packet in the window re-resolves to HAInactive on egress 13
/// (reth0.50, the default via the WAN gateway; reth0.80's prefix is
/// withheld on a node that does not own RG1), persists it, and the SNAT
/// validator judged reth0.50's address against the reth0.80 translation:
/// StaleSourceNat, full-pair teardown, one Close. An ownership transient
/// must hold the session and drop the packet. IPv4 and IPv6.
#[test]
fn rg_taking_node_window_keeps_imported_snat_flow_18531() {
    let forwarding = rg_taking_node_forwarding();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    for family in [Family::V4, Family::V6] {
        let mut sessions = SessionTable::new();
        sessions.set_forwarding_revalidation_gen(7, 9);
        import_on(&mut sessions, &forwarding, &window_ha(now_secs), family);
        assert_eq!(sessions.len(), 2, "fixture: imported pair ({family:?})");
        let (frame, meta) = fabric_forward_frame(&forwarding, family);
        let out = drive(
            &mut sessions,
            &forwarding,
            &window_ha(now_secs),
            FABRIC,
            &frame,
            meta,
            1,
        );
        assert_eq!(
            out.session_hit, 1,
            "the redirected packet must hit ({family:?})"
        );
        let (fwd_decision, _, _) = sessions
            .entry_with_origin(&exported_forward(&forwarding, family).key)
            .unwrap_or_else(|| panic!("the forward row must survive the window ({family:?})"));
        assert_eq!(
            fwd_decision.resolution.disposition,
            ForwardingDisposition::HAInactive,
            "fixture: the hit persisted the HA-inactive resolution ({family:?})"
        );
        assert_eq!(
            (out.snat_revoked, out.closes),
            (0, 0),
            "an RG this node does not own yet is no ground to revoke ({family:?})"
        );
        assert_eq!(sessions.len(), 2, "both halves held ({family:?})");
        assert_eq!(
            out.tx,
            [0, 0, 0],
            "the packet is dropped, not forwarded ({family:?})"
        );
    }
}

/// The reverse direction in the same window: a WAN reply arriving on the
/// RG-taking node judges the forward companion, whose stored resolution
/// the redirected forward packet left HA-inactive. It must hold too.
#[test]
fn rg_taking_node_window_reverse_reply_keeps_flow_18531() {
    // `served = false`: no admitted packets on the wire, so the #16217
    // established-with-traffic reverse guard cannot be what holds the
    // flow (with traffic it independently declines this arm).
    for served in [true, false] {
        reverse_reply_case(served);
    }
}

fn reverse_reply_case(served: bool) {
    let forwarding = rg_taking_node_forwarding();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(7, 9);
    import_on_with_service(
        &mut sessions,
        &forwarding,
        &window_ha(now_secs),
        Family::V4,
        served,
    );
    let (frame, meta) = fabric_forward_frame(&forwarding, Family::V4);
    let forward = drive(
        &mut sessions,
        &forwarding,
        &window_ha(now_secs),
        FABRIC,
        &frame,
        meta,
        1,
    );
    assert_eq!(
        (forward.snat_revoked, forward.closes, sessions.len()),
        (0, 0, 2),
        "the forward step must hold the flow (see the forward cell; served={served})"
    );
    let frame = build_txn_tcp_syn_frame_v4(
        WAN_HOST,
        SNAT_IP,
        DPORT,
        SPORT,
        TCP_ACK,
        [0x02, 0xbf, 0x72, 0x16, 0x01, 0x01],
    );
    let mut meta = txn_meta_v4(WAN_UNIT_IFINDEX as u32, TCP_ACK, frame.len() as u16);
    meta.ingress_vlan_id = 80;
    set_flow(
        &mut meta,
        IpAddr::V4(WAN_HOST),
        IpAddr::V4(SNAT_IP),
        DPORT,
        SPORT,
    );
    let reply = drive(
        &mut sessions,
        &forwarding,
        &window_ha(now_secs),
        WAN,
        &frame,
        meta,
        2,
    );
    assert_eq!(reply.session_hit, 1, "the reply must hit the reverse row");
    assert_eq!(
        (reply.snat_revoked, reply.closes),
        (0, 0),
        "the reverse arm judges the HA-inactive forward companion: hold \
         (served={served})"
    );
    assert_eq!(sessions.len(), 2, "both halves held (served={served})");
}

// ---------------------------------------------------------------------------
// #18535 item 1: a forward-wire alias (the Go-synthesized row keyed by the
// translated tuple) of a live flow must survive the RG-taking node's window.
// ---------------------------------------------------------------------------

/// The alias row synthesized for a fabric-redirect delta.
pub(super) fn alias_of(entry: &SyncedSessionEntry) -> SyncedSessionEntry {
    super::tests_support::imported_forward_wire_alias(entry)
}


/// The RG-taking node holding ONLY the alias of the flow (plus its reverse)
/// — the integ3 trace's shape for 36552 on fw0, and the diag6 shape for the
/// five streams fw0 lost. The reverse is the one the import synthesizes from
/// the alias itself (the canonical row was refused, so it is the only forward
/// row the importer saw): its un-NAT names the SNAT address, not the client.
fn import_alias_only(sessions: &mut SessionTable, forwarding: &ForwardingState, family: Family) {
    let now_secs = monotonic_nanos() / 1_000_000_000;
    import_alias_only_under(sessions, forwarding, &window_ha(now_secs), family);
}

/// As `import_alias_only`, under the HA state `ha` (the import's reverse
/// synthesis resolves against it).
fn import_alias_only_under(
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha: &BTreeMap<i32, HAGroupRuntime>,
    family: Family,
) {
    import_alias_only_of(sessions, forwarding, ha, &exported_forward(forwarding, family));
}

/// As `import_alias_only_under`, for the alias of `canonical`.
pub(super) fn import_alias_only_of(
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha: &BTreeMap<i32, HAGroupRuntime>,
    canonical: &SyncedSessionEntry,
) {
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let family = if canonical.key.src_ip.is_ipv4() {
        Family::V4
    } else {
        Family::V6
    };
    let alias = alias_of(canonical);
    let reverse = crate::afxdp::shared_ops::synthesized_synced_reverse_entry(
        forwarding,
        ha,
        &Arc::new(ShardedNeighborMap::default()),
        &alias,
        now_secs,
    )
    .expect("production reverse synthesis must produce the companion");
    assert_eq!(
        reverse.decision.nat.rewrite_dst,
        Some(alias.key.src_ip),
        "fixture: an alias-synthesized reverse un-NATs to the SNAT address ({family:?})"
    );
    apply_commands(
        sessions,
        forwarding,
        ha,
        vec![
            WorkerCommand::UpsertSynced(reverse),
            WorkerCommand::UpsertSynced(alias),
        ],
    );
}

/// RED at 42a2c81a12: the redirected translated packet hits the alias row
/// directly, `should_keep_synced_hit_transient` holds it transient (RG1 not
/// active yet), and `purge_translated_synced_hit` removed it with no Close.
/// The first packet after RG1 activated then missed, so the flow died. The
/// alias must survive the window and serve the flow once RG1 is active.
/// IPv4 and IPv6.
#[test]
fn rg_taking_node_window_keeps_alias_only_flow_18531() {
    let window_fwd = rg_taking_node_forwarding();
    let owner_fwd = fw1_owner_forwarding();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let activated = BTreeMap::from([
        (0, rg(true, now_secs)),
        (1, rg(true, now_secs)),
        (2, rg(false, now_secs)),
    ]);
    // review (dataplane seat): with fw1's captured neighbor table the v4
    // import stores the #326 standby fallback (ForwardCandidate on 14),
    // which validates, so v4 exercised only the purge. With no neighbor
    // (`cold`) the import stores MissingNeighbor on 13 in both families,
    // the disposition the live trace showed, and the stand-in is what keeps
    // v4 too.
    let mut cold_fwd = rg_taking_node_forwarding();
    cold_fwd.neighbors.clear();
    for (family, cold) in [
        (Family::V4, false),
        (Family::V6, false),
        (Family::V4, true),
        (Family::V6, true),
    ] {
        let window_fwd = if cold { &cold_fwd } else { &window_fwd };
        let mut sessions = SessionTable::new();
        sessions.set_forwarding_revalidation_gen(7, 9);
        import_alias_only(&mut sessions, window_fwd, family);
        let alias_key = alias_of(&exported_forward(window_fwd, family)).key;
        assert_eq!(sessions.len(), 2, "fixture: alias + reverse ({family:?} cold={cold})");
        if cold {
            let (stored, _, _) = sessions
                .entry_with_origin(&alias_key)
                .expect("fixture: alias imported");
            // #19171 re-base: the peer-owned WAN prefix now stays in transit, so the import resolves the WAN server on its connected unit reth0.80 (14, where the translation was minted), not by the withheld FIB's gateway line reth0.50 (13).
            assert_eq!(
                (stored.resolution.disposition, stored.resolution.egress_ifindex),
                (ForwardingDisposition::MissingNeighbor, WAN_UNIT_IFINDEX),
                "fixture (#19171): a cold import stores MissingNeighbor on reth0.80 ({family:?})"
            );
        }
        let (frame, meta) = fabric_forward_frame(window_fwd, family);
        let window = drive(
            &mut sessions,
            window_fwd,
            &window_ha(now_secs),
            FABRIC,
            &frame,
            meta,
            1,
        );
        assert_eq!(
            window.session_hit, 1,
            "the redirected packet hits the alias ({family:?} cold={cold})"
        );
        assert_eq!(window.tx, [0, 0, 0], "dropped in the window ({family:?} cold={cold})");
        assert!(
            sessions.entry_with_origin(&alias_key).is_some(),
            "an ownership transient must not remove the alias of a live flow ({family:?} cold={cold})"
        );
        assert_eq!(
            (window.closes, sessions.len()),
            (0, 2),
            "nothing torn down ({family:?} cold={cold})"
        );
        let (frame, meta) = fabric_forward_frame(&owner_fwd, family);
        let after = drive(
            &mut sessions,
            &owner_fwd,
            &activated,
            FABRIC,
            &frame,
            meta,
            2,
        );
        assert_eq!(
            (after.session_hit, after.tx[WAN]),
            (1, 1),
            "once RG1 is active the alias serves the flow out the WAN ({family:?} cold={cold})"
        );
    }
}

/// Control: the #6599 purge of a translated hit that arrives DIRECTLY on a
/// non-owner (a spoofed or martian translated source on the LAN, not a
/// redirect over the fabric) is unchanged: the alias row goes.
#[test]
fn non_owner_direct_translated_arrival_still_purges_alias_18531() {
    let forwarding = rg_taking_node_forwarding();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(7, 9);
    import_alias_only(&mut sessions, &forwarding, Family::V4);
    let alias_key = alias_of(&exported_forward(&forwarding, Family::V4)).key;
    let frame = build_txn_tcp_syn_frame_v4(
        SNAT_IP,
        WAN_HOST,
        SPORT,
        DPORT,
        TCP_ACK,
        [0x02, 0xbf, 0x72, 0x16, 0x02, 0x03],
    );
    let mut meta = txn_meta_v4(LAN_IFINDEX as u32, TCP_ACK, frame.len() as u16);
    set_flow(
        &mut meta,
        IpAddr::V4(SNAT_IP),
        IpAddr::V4(WAN_HOST),
        SPORT,
        DPORT,
    );
    let out = drive(
        &mut sessions,
        &forwarding,
        &window_ha(now_secs),
        LAN,
        &frame,
        meta,
        1,
    );
    assert_eq!(
        out.session_hit, 1,
        "the direct packet must hit the alias row"
    );
    assert!(
        sessions.entry_with_origin(&alias_key).is_none(),
        "a direct translated arrival on a non-owner still purges the alias (#6599)"
    );
}

/// A WAN -> LAN reply of the flow on the WAN unit (reth0.80), addressed to
/// the SNAT address.
fn wan_reply_frame() -> (Vec<u8>, UserspaceDpMeta) {
    wan_reply_frame_for(Family::V4)
}

pub(super) fn wan_reply_frame_for(family: Family) -> (Vec<u8>, UserspaceDpMeta) {
    wan_reply_frame_to(family, SPORT)
}

/// A WAN -> LAN reply addressed to the SNAT address on `dst_port`.
pub(super) fn wan_reply_frame_to(family: Family, dst_port: u16) -> (Vec<u8>, UserspaceDpMeta) {
    let (_, wan, snat) = addrs(family);
    let wan_mac = [0x02, 0xbf, 0x72, 0x16, 0x01, 0x01];
    let (frame, mut meta) = match (wan, snat) {
        (IpAddr::V4(w), IpAddr::V4(s)) => {
            let frame = build_txn_tcp_syn_frame_v4(w, s, DPORT, dst_port, TCP_ACK, wan_mac);
            let meta = txn_meta_v4(WAN_UNIT_IFINDEX as u32, TCP_ACK, frame.len() as u16);
            (frame, meta)
        }
        (IpAddr::V6(w), IpAddr::V6(s)) => {
            let frame = build_txn_tcp_frame_v6(w, s, DPORT, dst_port, TCP_ACK, wan_mac);
            let mut meta = txn_meta_v6(WAN_UNIT_IFINDEX as u32, frame.len());
            meta.tcp_flags = TCP_ACK;
            (frame, meta)
        }
        _ => unreachable!("one family"),
    };
    meta.ingress_vlan_id = 80;
    set_flow(&mut meta, wan, snat, DPORT, dst_port);
    (frame, meta)
}

/// Third failback teardown (diag6, tcp): the five streams fw0 lost at the
/// RG1 failback were exactly the five it held only as the alias. The
/// reverse synthesized from the alias un-NATs to the SNAT address, which is
/// local once RG1 is active. RED at e760f5eef5: the activation refresh
/// re-resolved that reverse to LocalDelivery (the trace's `old_disp=
/// FabricRedirect new_disp=LocalDelivery`), and the next WAN reply ran the
/// host-inbound gate, was denied, and tore the pair down (`TERMINAL-DELETE
/// ... disp=LocalDelivery`). The same happens on the session hit when the
/// reply arrives before the refresh lands. The reply must be handed to the
/// peer that holds the canonical row, with nothing torn down. v4 and v6,
/// refresh first and reply first.
#[test]
fn alias_only_owner_reply_is_handed_to_peer_not_host_18531() {
    let window_fwd = rg_taking_node_forwarding();
    let owner_fwd = fw1_owner_forwarding();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let activated = BTreeMap::from([
        (0, rg(true, now_secs)),
        (1, rg(true, now_secs)),
        (2, rg(false, now_secs)),
    ]);
    // review (seat F): interface SNAT moves the port when it must
    // (`rewrite_src_port: Some`), so the alias carries the translated port
    // too, and the predicate's port conjunct is what matches it. `pat`
    // covers that shape.
    for (family, refresh_first, pat) in [Family::V4, Family::V6]
        .into_iter()
        .flat_map(|f| [(f, true, false), (f, false, false), (f, true, true), (f, false, true)])
    {
        {
            let mut sessions = SessionTable::new();
            sessions.set_forwarding_revalidation_gen(7, 9);
            let mut canonical = exported_forward(&window_fwd, family);
            if pat {
                canonical.decision.nat.rewrite_src_port = Some(PAT_PORT);
            }
            import_alias_only_of(&mut sessions, &window_fwd, &window_ha(now_secs), &canonical);
            let alias = alias_of(&canonical);
            let reverse_key =
                crate::session::reverse_session_key(&alias.key, alias.decision.nat);
            assert!(
                sessions.entry_with_origin(&reverse_key).is_some(),
                "fixture: the alias's reverse is held ({family:?})"
            );
            if refresh_first {
                crate::afxdp::session_glue::handle_refresh_owner_rgs_for_test(
                    &mut sessions,
                    crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
                    &owner_fwd,
                    &activated,
                    &Arc::new(ShardedNeighborMap::default()),
                    vec![1],
                    now_ns + 2,
                    now_secs,
                );
                let (stored, _, _) = sessions
                    .entry_with_origin(&reverse_key)
                    .expect("reverse present after the refresh");
                assert_eq!(
                    stored.resolution.disposition,
                    ForwardingDisposition::FabricRedirect,
                    "the activation refresh must hand the alias's reverse to the peer, \
                     not the host ({family:?} pat={pat})"
                );
            }
            let (frame, meta) = wan_reply_frame_to(family, alias.key.src_port);
            let reply = drive(&mut sessions, &owner_fwd, &activated, WAN, &frame, meta, 2);
            assert_eq!(
                (reply.session_hit, reply.closes, sessions.len()),
                (1, 0, 2),
                "the reply must not tear the flow down ({family:?} refresh_first={refresh_first} pat={pat})"
            );
            assert_eq!(
                reply.tx,
                [0, 1, 0],
                "the reply is handed to the peer over the fabric ({family:?} refresh_first={refresh_first} pat={pat})"
            );
        }
    }
}

/// The synthesis twin: an alias imported AFTER this node activated the
/// egress RG resolves its reverse at import time against a FIB where the
/// SNAT address is already local. RED at e760f5eef5: the import stored
/// LocalDelivery, which the session map publishes for the host. The stored
/// reverse must hand the reply to the peer. v4 and v6.
#[test]
fn alias_reverse_imported_after_activation_is_not_host_bound_18531() {
    let owner_fwd = fw1_owner_forwarding();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let activated = BTreeMap::from([
        (0, rg(true, now_secs)),
        (1, rg(true, now_secs)),
        (2, rg(false, now_secs)),
    ]);
    for family in [Family::V4, Family::V6] {
        let mut sessions = SessionTable::new();
        sessions.set_forwarding_revalidation_gen(7, 9);
        import_alias_only_under(&mut sessions, &owner_fwd, &activated, family);
        let alias = alias_of(&exported_forward(&owner_fwd, family));
        let reverse_key = crate::session::reverse_session_key(&alias.key, alias.decision.nat);
        let (stored, _, _) = sessions
            .entry_with_origin(&reverse_key)
            .expect("fixture: the alias's reverse is held");
        assert_eq!(
            stored.resolution.disposition,
            ForwardingDisposition::FabricRedirect,
            "an alias's reverse imported on the egress owner is handed to the peer ({family:?})"
        );
    }
}

/// The no-bounce branch: a reply that reaches the alias-only owner OVER THE
/// FABRIC is never redirected back to the peer, and is not host-bound
/// either: it is dropped and the pair is held.
#[test]
fn fabric_reply_on_alias_reverse_is_dropped_not_bounced_18531() {
    let window_fwd = rg_taking_node_forwarding();
    let owner_fwd = fw1_owner_forwarding();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let activated = BTreeMap::from([
        (0, rg(true, now_secs)),
        (1, rg(true, now_secs)),
        (2, rg(false, now_secs)),
    ]);
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(7, 9);
    import_alias_only(&mut sessions, &window_fwd, Family::V4);
    let mut frame = build_txn_tcp_syn_frame_v4(
        WAN_HOST,
        SNAT_IP,
        DPORT,
        SPORT,
        TCP_ACK,
        LOCAL_FABRIC_MAC,
    );
    let [_, _, hi, lo] = owner_fwd.zone_name_to_id["wan"].to_be_bytes();
    frame[6..12].copy_from_slice(&[0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, hi, lo]);
    let mut meta = txn_meta_v4(FABRIC_IFINDEX as u32, TCP_ACK, frame.len() as u16);
    set_flow(
        &mut meta,
        IpAddr::V4(WAN_HOST),
        IpAddr::V4(SNAT_IP),
        DPORT,
        SPORT,
    );
    let reply = drive(&mut sessions, &owner_fwd, &activated, FABRIC, &frame, meta, 2);
    assert_eq!(
        (reply.tx, reply.closes, sessions.len()),
        ([0, 0, 0], 0, 2),
        "a fabric-borne reply on an alias's reverse is dropped, never bounced or torn down"
    );
    assert!(
        reply.ha_inactive >= 1,
        "the drop is the HA-inactive disposition, not a local delivery"
    );
}

/// Control (twin): a reverse whose un-NAT names a GENUINELY local endpoint
/// other than its wire destination is still host-bound, and the host-inbound
/// gate still denies it and tears the pair down. Only the un-NAT that
/// rewrites nothing is handed to the peer. Two shapes: the original source
/// is this node's own LAN address, and (review, port conjunct) the original
/// source is the SNAT address itself with the port translated, so the
/// un-NAT keeps the address and changes only the port.
#[test]
fn genuine_local_un_nat_reply_is_still_host_gated_18531() {
    let owner_fwd = fw1_owner_forwarding();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let activated = BTreeMap::from([
        (0, rg(true, now_secs)),
        (1, rg(true, now_secs)),
        (2, rg(true, now_secs)),
    ]);
    let lan_egress = owner_fwd
        .egress
        .get(&LAN_IFINDEX)
        .expect("fixture: the LAN unit has an egress row");
    for (family, same_ip_pat) in [
        (Family::V4, false),
        (Family::V6, false),
        (Family::V4, true),
        (Family::V6, true),
    ] {
        let mut canonical = exported_forward(&owner_fwd, family);
        let local = if same_ip_pat {
            canonical.decision.nat.rewrite_src_port = Some(PAT_PORT);
            canonical.decision.nat.rewrite_src.expect("an SNAT row")
        } else {
            match family {
                Family::V4 => lan_egress.primary_v4.map(IpAddr::V4),
                Family::V6 => lan_egress.primary_v6.map(IpAddr::V6),
            }
            .expect("fixture: the LAN unit has an address")
        };
        canonical.key.src_ip = local;
        let reply_port = crate::session::forward_wire_key(&canonical.key, canonical.decision.nat)
            .src_port;
        let reverse = crate::afxdp::shared_ops::synthesized_synced_reverse_entry(
            &owner_fwd,
            &activated,
            &Arc::new(ShardedNeighborMap::default()),
            &canonical,
            now_secs,
        )
        .expect("production reverse synthesis must produce the companion");
        assert_eq!(
            reverse.decision.nat.rewrite_dst,
            Some(local),
            "fixture: the reverse un-NATs to a local address ({family:?} same_ip_pat={same_ip_pat})"
        );
        let mut sessions = SessionTable::new();
        sessions.set_forwarding_revalidation_gen(7, 9);
        apply_commands(
            &mut sessions,
            &owner_fwd,
            &activated,
            vec![
                WorkerCommand::UpsertSynced(canonical),
                WorkerCommand::UpsertSynced(reverse),
            ],
        );
        assert_eq!(
            sessions.len(),
            2,
            "fixture: pair imported ({family:?} same_ip_pat={same_ip_pat})"
        );
        let (frame, meta) = wan_reply_frame_to(family, reply_port);
        let reply = drive(&mut sessions, &owner_fwd, &activated, WAN, &frame, meta, 2);
        assert_eq!(
            (reply.session_hit, reply.tx, reply.closes, sessions.len()),
            (1, [0, 0, 0], 1, 0),
            "a genuinely host-bound reply is still gated and torn down \
             ({family:?} same_ip_pat={same_ip_pat})"
        );
    }
}

/// Review (seat E, `is_reverse` conjunct): a FORWARD row keyed by its own
/// translated tuple is also what a DNAT-to-local flow's wire alias looks
/// like (its destination is already the local address). It stays
/// host-bound: the host-inbound gate denies the packet and tears the pair
/// down. Only a REVERSE whose un-NAT targets itself is handed to the peer.
#[test]
fn dnat_to_local_forward_alias_is_still_host_gated_18531() {
    let owner_fwd = fw1_owner_forwarding();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let activated = BTreeMap::from([
        (0, rg(true, now_secs)),
        (1, rg(true, now_secs)),
        (2, rg(true, now_secs)),
    ]);
    const CLIENT_PORT: u16 = 40400;
    const SERVICE_PORT: u16 = 6000;
    for family in [Family::V4, Family::V6] {
        let (_, wan, local) = addrs(family);
        let mut alias = exported_forward(&owner_fwd, family);
        alias.key.src_ip = wan;
        alias.key.src_port = CLIENT_PORT;
        alias.key.dst_ip = local;
        alias.key.dst_port = SERVICE_PORT;
        alias.decision.nat = NatDecision {
            rewrite_dst: Some(local),
            rewrite_dst_port: Some(SERVICE_PORT),
            ..NatDecision::default()
        };
        alias.metadata.ingress_zone = owner_fwd.zone_name_to_id["wan"];
        alias.metadata.egress_zone = owner_fwd.zone_name_to_id["wan"];
        alias.metadata.ingress_ifindex = WAN_UNIT_IFINDEX as u32;
        alias.metadata.ingress_vlan_id = 80;
        alias.metadata.nat_scope_ifindex = None;
        alias.source_nat_static = None;
        assert!(
            crate::session::is_forward_wire_alias(&alias.key, alias.decision.nat),
            "fixture: a DNAT-to-local wire alias ({family:?})"
        );
        let mut sessions = SessionTable::new();
        sessions.set_forwarding_revalidation_gen(7, 9);
        apply_commands(
            &mut sessions,
            &owner_fwd,
            &activated,
            vec![WorkerCommand::UpsertSynced(alias.clone())],
        );
        assert!(
            sessions.entry_with_origin(&alias.key).is_some(),
            "fixture: the alias is held ({family:?})"
        );
        // The guard rewrites STORED dispositions on the HA transitions (the
        // original bug was a refresh writing LocalDelivery onto an alias's
        // reverse). A host-bound packet hit on a stored LocalDelivery row
        // never reaches it, so the refresh is where the `is_reverse`
        // conjunct is observable: this forward alias must stay host-bound.
        crate::afxdp::session_glue::handle_refresh_owner_rgs_for_test(
            &mut sessions,
            crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
            &owner_fwd,
            &activated,
            &Arc::new(ShardedNeighborMap::default()),
            vec![1],
            monotonic_nanos(),
            now_secs,
        );
        let (refreshed, _, _) = sessions
            .entry_with_origin(&alias.key)
            .expect("alias present after the refresh");
        assert_eq!(
            refreshed.resolution.disposition,
            ForwardingDisposition::LocalDelivery,
            "a refresh keeps a DNAT-to-local forward alias host-bound ({family:?})"
        );
        let wan_mac = [0x02, 0xbf, 0x72, 0x16, 0x01, 0x01];
        let (frame, mut meta) = match (wan, local) {
            (IpAddr::V4(w), IpAddr::V4(l)) => {
                let frame =
                    build_txn_tcp_syn_frame_v4(w, l, CLIENT_PORT, SERVICE_PORT, TCP_ACK, wan_mac);
                let meta = txn_meta_v4(WAN_UNIT_IFINDEX as u32, TCP_ACK, frame.len() as u16);
                (frame, meta)
            }
            (IpAddr::V6(w), IpAddr::V6(l)) => {
                let frame =
                    build_txn_tcp_frame_v6(w, l, CLIENT_PORT, SERVICE_PORT, TCP_ACK, wan_mac);
                let mut meta = txn_meta_v6(WAN_UNIT_IFINDEX as u32, frame.len());
                meta.tcp_flags = TCP_ACK;
                (frame, meta)
            }
            _ => unreachable!("one family"),
        };
        meta.ingress_vlan_id = 80;
        set_flow(&mut meta, wan, local, CLIENT_PORT, SERVICE_PORT);
        // A generation the row was not resolved under, so the hit
        // re-resolves through the alias-reverse predicate.
        let hit = drive_at(&mut sessions, &owner_fwd, &activated, WAN, &frame, meta, 8, 2);
        assert_eq!(
            (hit.session_hit, hit.tx, hit.closes),
            (1, [0, 0, 0], 1),
            "a DNAT-to-local forward alias stays host-gated and is torn down ({family:?})"
        );
    }
}

/// A coordinator on `forwarding` with no worker registered: a synced import
/// then books no source-NAT allocator (the fixture's interface allocator
/// would refuse the reservation), which is all these cells need.
fn bare_coordinator(forwarding: &ForwardingState) -> crate::afxdp::Coordinator {
    let mut coordinator = crate::afxdp::Coordinator::new();
    coordinator.set_forwarding_for_test(forwarding.clone());
    coordinator
}

/// Register one worker and return its command queue.
fn register_worker(
    coordinator: &mut crate::afxdp::Coordinator,
) -> Arc<crate::afxdp::WorkerCommandQueue> {
    let worker_commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        3,
        crate::afxdp::WorkerRuntimeRecord::for_test(crate::afxdp::WorkerHandle {
            stop: Arc::new(crate::afxdp::CachePaddedAtomicBool::new(false)),
            heartbeat: Arc::new(crate::afxdp::CachePaddedAtomicU64::new(0)),
            commands: worker_commands.clone(),
            session_export_ack: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            cos_status: std::sync::Arc::new(crate::afxdp::WorkerCoSStatusSlot::new()),
            runtime_atomics: Arc::new(crate::afxdp::worker_runtime::WorkerRuntimeAtomics::new()),
            cold_path_atomics: Arc::new(
                crate::afxdp::cold_path_hist::WorkerColdPathAtomics::new(),
            ),
        }),
        None,
    );
    worker_commands
}

/// Review N1 (HA seat), production shape. The RG-taking node that holds only
/// the alias (reverse synthesized from the alias, so it cannot know the
/// original source) revokes the flow once RG1 is active and the SNAT rule is
/// withdrawn. Its Close names the translated tuple, and that is all it can
/// name. RED at e760f5eef5: the LAN node's coordinator matched the peer
/// delete on the exact key, so its canonical pair (original tuple) survived
/// and kept applying the withdrawn translation. The peer delete of the
/// translated key must remove the canonical pair and fan the deletes out to
/// the workers. v4 and v6.
#[test]
fn alias_only_owner_revocation_removes_lan_row_18531() {
    let window_fwd = rg_taking_node_forwarding();
    let judge = withdrawn_owner_forwarding();
    let lan_fwd = fw1_owner_forwarding();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let activated = BTreeMap::from([
        (0, rg(true, now_secs)),
        (1, rg(true, now_secs)),
        (2, rg(false, now_secs)),
    ]);
    for family in [Family::V4, Family::V6] {
        let mut owner = SessionTable::new();
        owner.set_forwarding_revalidation_gen(7, 9);
        import_alias_only(&mut owner, &window_fwd, family);
        let (frame, meta) = fabric_forward_frame(&judge, family);
        let revoke = drive(&mut owner, &judge, &activated, FABRIC, &frame, meta, 2);
        assert_eq!(
            (revoke.snat_revoked, owner.len()),
            (1, 0),
            "fixture: the alias-only owner revokes the withdrawn translation ({family:?})"
        );
        let canonical = exported_forward(&lan_fwd, family);
        let canonical_reverse =
            crate::session::reverse_session_key(&canonical.key, canonical.decision.nat);
        assert_eq!(
            revoke.closed.iter().map(|(key, _)| key.clone()).collect::<Vec<_>>(),
            vec![alias_of(&canonical).key],
            "fixture: an alias-only owner can name only the translated tuple ({family:?})"
        );
        // The LAN node's shared authority.
        let mut coordinator = bare_coordinator(&lan_fwd);
        assert_eq!(
            coordinator.upsert_synced_session(canonical.clone()),
            crate::afxdp::SyncedImportOutcome::Applied,
            "fixture: the LAN node holds the canonical pair ({family:?})"
        );
        let worker_commands = register_worker(&mut coordinator);
        assert!(
            coordinator.synced_session_contains(&canonical.key)
                && coordinator.synced_session_contains(&canonical_reverse),
            "fixture: canonical forward and reverse imported ({family:?})"
        );
        // The daemon's peer delete for each Close: the key, peer-marked.
        for (key, _) in &revoke.closed {
            let _ = coordinator.session_domain().delete_synced(
                key.clone(),
                crate::afxdp::SyncedDeleteMode::PEER,
                false,
            );
        }
        assert_eq!(
            (
                coordinator.synced_session_contains(&canonical.key),
                coordinator.synced_session_contains(&canonical_reverse),
            ),
            (false, false),
            "the alias-only owner's revocation must remove the LAN node's canonical pair ({family:?})"
        );
        let fanned_out = worker_commands
            .lock()
            .unwrap()
            .iter()
            .any(|command| matches!(command, WorkerCommand::DeleteSynced(key) if *key == canonical.key));
        assert!(
            fanned_out,
            "the canonical delete reaches the workers ({family:?})"
        );
    }
}

/// Guard of the N1 resolution: a peer delete of a key this node HOLDS is
/// never widened to the canonical row (Go's #6368 stale-epoch rollback
/// deletes a key whose install landed). Here the node holds both the alias
/// and the canonical row; deleting the alias leaves the canonical row.
#[test]
fn held_key_peer_delete_is_not_widened_to_canonical_18531() {
    let lan_fwd = fw1_owner_forwarding();
    let canonical = exported_forward(&lan_fwd, Family::V4);
    let alias = alias_of(&canonical);
    let coordinator = bare_coordinator(&lan_fwd);
    assert_eq!(
        coordinator.upsert_synced_session(canonical.clone()),
        crate::afxdp::SyncedImportOutcome::Applied,
        "fixture: canonical imported"
    );
    // Hold the alias key as a row of its own (published directly: the
    // import would refuse a second row for the same translation).
    crate::afxdp::shared_ops::publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &alias,
    );
    assert!(
        coordinator.synced_session_contains(&alias.key),
        "fixture: alias held"
    );
    let _ = coordinator.session_domain().delete_synced(
        alias.key.clone(),
        crate::afxdp::SyncedDeleteMode::PEER,
        false,
    );
    assert!(
        !coordinator.synced_session_contains(&alias.key)
            && coordinator.synced_session_contains(&canonical.key),
        "a peer delete of a held key removes that key only, never the canonical row"
    );
}

/// Review (seat E finding 1, seat F finding 2): the widened delete. A
/// SCOPED peer delete (Go's #10512 identity) of a translated tuple this node
/// does not hold refuses the canonical row when the identity differs, and
/// that refusal is what the caller sees (the named key's own outcome would
/// hide it). An UNSCOPED delete carries no identity: it removes whichever
/// row holds that translation now. That is the documented limit, pinned
/// here so it cannot change silently.
#[test]
fn widened_peer_delete_identity_and_outcome_18531() {
    let lan_fwd = fw1_owner_forwarding();
    let canonical = exported_forward(&lan_fwd, Family::V4);
    let alias_key = alias_of(&canonical).key;
    let coordinator = bare_coordinator(&lan_fwd);
    assert_eq!(
        coordinator.upsert_synced_session(canonical.clone()),
        crate::afxdp::SyncedImportOutcome::Applied,
        "fixture: canonical imported"
    );
    let scoped = crate::afxdp::SyncedDeleteMode::peer_mirror_scoped(canonical.session_id + 1)
        .expect("a nonzero identity");
    let refused = coordinator
        .session_domain()
        .delete_synced(alias_key.clone(), scoped, false);
    assert_eq!(
        refused,
        crate::afxdp::SyncedDeleteOutcome::RefusedIdentity,
        "a scoped delete of another incarnation is refused, and the refusal surfaces"
    );
    assert!(
        coordinator.synced_session_contains(&canonical.key),
        "the canonical row survives a scoped delete of another incarnation"
    );
    let _ = coordinator.session_domain().delete_synced(
        alias_key,
        crate::afxdp::SyncedDeleteMode::PEER,
        false,
    );
    assert!(
        !coordinator.synced_session_contains(&canonical.key),
        "an unscoped delete removes whichever row holds the translation now"
    );
}

/// #18927 child 3a: the EMPTY-rule case of the reverse-side window is
/// already closed by child 2's `InvalidNoLiveDynamicRules` reason: with
/// `withdrawn_owner_forwarding()` (no live dynamic rules) the post-refresh
/// reply REVOKES the unjudged pair instead of being delivered (the pin
/// below was split for this reason — see docs/log/18927.md). This cell
/// keeps the pre-refresh legs only: the reply before any refresh is still
/// delivered, the pair is held, NO refresh runs, and the window closes at
/// the first forward slow-path hit, which judges the real egress and
/// revokes the pair; a later reply then has no session.
#[test]
fn rg_return_reply_first_window_closes_at_forward_hit_18531() {
    let forwarding = fw1_owner_forwarding();
    let withdrawn = withdrawn_owner_forwarding();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    for demoted in [false, true] {
        let mut sessions = promoted_on_owner(&forwarding, now_ns);
        let failback = lan_ack(&mut sessions, &forwarding, &split_ha(now_secs), 1);
        assert_eq!(
            (failback.snat_revoked, failback.tx),
            (0, [0, 1, 0]),
            "fixture: the failback packet redirects (demoted={demoted})"
        );
        if demoted {
            demote_rg1(&mut sessions, &forwarding, now_ns);
        }
        let reply = |sessions: &mut SessionTable| {
            let (frame, meta) = wan_reply_frame();
            drive_at(
                sessions,
                &withdrawn,
                &owner_ha(now_secs),
                WAN,
                &frame,
                meta,
                8,
                1,
            )
        };
        let first = reply(&mut sessions);
        assert_eq!(
            (first.snat_revoked, first.tx),
            (0, [0, 0, 1]),
            "the window: a reply before any forward packet is delivered (demoted={demoted})"
        );
        assert_eq!(sessions.len(), 2, "the pair is held before any refresh (demoted={demoted})");
        let forward = lan_ack_at(&mut sessions, &withdrawn, &owner_ha(now_secs), 8, 1);
        assert_eq!(
            (forward.snat_revoked, forward.tx[WAN]),
            (1, 0),
            "the first forward slow-path hit judges the real egress and revokes \
             (demoted={demoted})"
        );
        let last = reply(&mut sessions);
        assert_eq!(
            (last.session_hit, last.tx[LAN]),
            (0, 0),
            "after the revocation the reply has no session (demoted={demoted})"
        );
    }
}

/// #18927 child 3a (split from the #18531 pin): with the SNAT rules fully
/// withdrawn (`withdrawn_owner_forwarding()`), the `RefreshOwnerRGS`
/// rewrite of the stored line to the WAN unit does NOT keep the reverse
/// window open: child 2's `InvalidNoLiveDynamicRules` reason bypasses the
/// #16217 unjudged-epoch keep, so the post-refresh reply revokes the pair
/// and emits exactly one Close on the forward key.
#[test]
fn rg_return_post_refresh_reply_revokes_empty_rules_18927() {
    let forwarding = fw1_owner_forwarding();
    let withdrawn = withdrawn_owner_forwarding();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    for demoted in [false, true] {
        let mut sessions = promoted_on_owner(&forwarding, now_ns);
        let failback = lan_ack(&mut sessions, &forwarding, &split_ha(now_secs), 1);
        assert_eq!(
            (failback.snat_revoked, failback.tx),
            (0, [0, 1, 0]),
            "fixture: the failback packet redirects (demoted={demoted})"
        );
        if demoted {
            demote_rg1(&mut sessions, &forwarding, now_ns);
        }
        let reply = |sessions: &mut SessionTable| {
            let (frame, meta) = wan_reply_frame();
            drive_at(
                sessions,
                &withdrawn,
                &owner_ha(now_secs),
                WAN,
                &frame,
                meta,
                8,
                1,
            )
        };
        let first = reply(&mut sessions);
        assert_eq!(
            (first.snat_revoked, first.tx),
            (0, [0, 0, 1]),
            "the window: a reply before any forward packet is delivered (demoted={demoted})"
        );
        crate::afxdp::session_glue::handle_refresh_owner_rgs_for_test(
            &mut sessions,
            crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
            &withdrawn,
            &owner_ha(now_secs),
            &Arc::new(ShardedNeighborMap::default()),
            vec![1],
            now_ns + 2,
            now_secs,
        );
        let (stored, _, _) = sessions
            .entry_with_origin(&forward_key())
            .expect("forward row present after the refresh");
        assert_eq!(
            (stored.resolution.disposition, stored.resolution.egress_ifindex),
            (ForwardingDisposition::ForwardCandidate, WAN_UNIT_IFINDEX),
            "fixture: the refresh rewrites the stored line to the WAN unit (demoted={demoted})"
        );
        // #18531 (third teardown, the LAN node): fw1's own reverse un-NATs to
        // the client, so an RG change never re-resolves it onto a local
        // address.
        let (reverse_stored, _, _) = sessions
            .entry_with_origin(&reverse_key())
            .expect("reverse row present after the refresh");
        assert_ne!(
            reverse_stored.resolution.disposition,
            ForwardingDisposition::LocalDelivery,
            "the LAN node's own reverse row is never host-bound (demoted={demoted})"
        );
        let second = reply(&mut sessions);
        assert_eq!(
            (second.snat_revoked, second.tx),
            (1, [0, 0, 0]),
            "child 2 closes the empty-rule case: the post-refresh reply revokes \
             (demoted={demoted})"
        );
        assert_eq!(
            sessions.len(),
            0,
            "the revoked pair is gone after the post-refresh reply (demoted={demoted})"
        );
        assert_eq!(
            second.closes, 1,
            "exactly one Close is emitted (demoted={demoted})"
        );
        assert_eq!(
            second.closed.first().map(|(key, _)| key.clone()),
            Some(forward_key()),
            "the Close names the forward key (demoted={demoted})"
        );
        let third = reply(&mut sessions);
        assert_eq!(
            (third.session_hit, third.tx[LAN]),
            (0, 0),
            "after the revocation the reply has no session (demoted={demoted})"
        );
    }
}

/// Alias-only owners (diag6, diag7b): the canonical row and its forward-wire
/// alias compete for ONE translated-tuple reservation, and the importer kept
/// whichever arrived first. Alias first left the node holding only the
/// alias, whose reverse cannot un-NAT; at the full failback the LAN-side
/// packets then missed (no original-tuple row) and the flow died. The
/// canonical row must be held whatever the arrival order, with a reverse
/// that un-NATs to the client. v4 and v6, both orders; a fresh forwarding
/// state per case (its allocators are shared by clones).
#[test]
fn canonical_import_supersedes_its_alias_18531() {
    for family in [Family::V4, Family::V6] {
        for alias_first in [true, false] {
            let forwarding = rg_taking_node_forwarding();
            let mut coordinator = bare_coordinator(&forwarding);
            let worker_commands = register_worker(&mut coordinator);
            let canonical = exported_forward(&forwarding, family);
            let alias = alias_of(&canonical);
            let order = if alias_first {
                [alias.clone(), canonical.clone()]
            } else {
                [canonical.clone(), alias.clone()]
            };
            let outcomes: Vec<_> = order
                .into_iter()
                .map(|entry| coordinator.upsert_synced_session(entry))
                .collect();
            // Review E/F (LOW): the alias that arrives after its canonical row
            // (the daemon's order) is a designed refusal with its own reason,
            // not a reservation failure the reserve-refused metric would read
            // as a flow lost at failover.
            let expected = if alias_first {
                [
                    crate::afxdp::SyncedImportOutcome::Applied,
                    crate::afxdp::SyncedImportOutcome::Applied,
                ]
            } else {
                [
                    crate::afxdp::SyncedImportOutcome::Applied,
                    crate::afxdp::SyncedImportOutcome::RejectedSupersededAlias,
                ]
            };
            assert_eq!(
                outcomes, expected,
                "import outcomes ({family:?} alias_first={alias_first})"
            );
            assert_eq!(
                coordinator
                    .sessions
                    .import_reserve_refused
                    .load(std::sync::atomic::Ordering::Relaxed),
                0,
                "no reservation was refused ({family:?} alias_first={alias_first})"
            );
            // Review E (LOW): the retirement takes the PEER-delete path (the
            // workers keep a row they promoted meanwhile and harvest no CLEAR
            // close for a flow that lives on).
            let alias_deletes: Vec<&'static str> = worker_commands
                .lock()
                .unwrap()
                .iter()
                .filter_map(|command| match command {
                    WorkerCommand::DeleteSynced(key) if *key == alias.key => Some("peer"),
                    WorkerCommand::DeleteLocalControl(key) if *key == alias.key => {
                        Some("local-control")
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(
                alias_deletes,
                if alias_first { vec!["peer"] } else { vec![] },
                "the alias's retirement fan-out ({family:?} alias_first={alias_first})"
            );
            let canonical_reverse =
                crate::session::reverse_session_key(&canonical.key, canonical.decision.nat);
            let reverse_un_nat = coordinator
                .sessions
                .synced
                .lock()
                .unwrap()
                .get(&canonical_reverse)
                .map(|entry| entry.decision.nat.rewrite_dst);
            assert!(
                coordinator.synced_session_contains(&canonical.key),
                "the canonical row must be held whatever the order \
                 ({family:?} alias_first={alias_first} outcomes={outcomes:?})"
            );
            assert_eq!(
                reverse_un_nat,
                Some(Some(canonical.key.src_ip)),
                "the reverse un-NATs to the client ({family:?} alias_first={alias_first})"
            );
            assert!(
                !coordinator.synced_session_contains(&alias.key),
                "the alias is retired or refused once the canonical row is held \
                 ({family:?} alias_first={alias_first})"
            );
        }
    }
}


/// Legacy twin of the coordinator supersede rule: an unmarked alias
/// (older peer) classifies by shape for booking and supersession, so
/// both arrival orders behave exactly as the marked pair does and no
/// reservation is refused (#18927 fold round 2).
#[test]
fn canonical_import_supersedes_its_unmarked_alias_18927() {
    for family in [Family::V4, Family::V6] {
        for alias_first in [true, false] {
            let forwarding = rg_taking_node_forwarding();
            let mut coordinator = bare_coordinator(&forwarding);
            let _worker_commands = register_worker(&mut coordinator);
            let canonical = exported_forward(&forwarding, family);
            let mut alias = alias_of(&canonical);
            alias.metadata.forward_wire_alias_origin = false;
            let order = if alias_first {
                [alias.clone(), canonical.clone()]
            } else {
                [canonical.clone(), alias.clone()]
            };
            let outcomes: Vec<_> = order
                .into_iter()
                .map(|entry| coordinator.upsert_synced_session(entry))
                .collect();
            let expected = if alias_first {
                [
                    crate::afxdp::SyncedImportOutcome::Applied,
                    crate::afxdp::SyncedImportOutcome::Applied,
                ]
            } else {
                [
                    crate::afxdp::SyncedImportOutcome::Applied,
                    crate::afxdp::SyncedImportOutcome::RejectedSupersededAlias,
                ]
            };
            assert_eq!(
                outcomes, expected,
                "unmarked import outcomes ({family:?} alias_first={alias_first})"
            );
            assert_eq!(
                coordinator
                    .sessions
                    .import_reserve_refused
                    .load(std::sync::atomic::Ordering::Relaxed),
                0,
                "no reservation refused for the unmarked pair ({family:?} alias_first={alias_first})"
            );
        }
    }
}

/// Regression (loss diag8): in the split state (RG1 on the peer, RG2 here)
/// the peer holds the canonical row, un-NATs each WAN reply and hands it over
/// the fabric. This node's reverse-synthesis arm installs a reverse row keyed
/// by the already-un-NATed tuple (server to client), and the other workers
/// hold it as a `WorkerLocalImport` replica (diag8 fw1: `key=172.16.80.200:
/// 5211->10.0.61.102:<port> rev=true origin=WorkerLocalImport`). Its
/// `rewrite_dst` is that same client: the self-targeting NAT shape, with the
/// REAL client as target. RED with the guard ungated (6439c2baef): after a
/// generation bump the replica re-resolved into the alias-reverse branch and,
/// on the fabric arrival, every reply was dropped (diag8: the same rows
/// turned `HAInactive` right after `FIB generation 8 -> 9`). The guard now
/// replaces only a `LocalDelivery` answer; the reply must keep reaching the
/// LAN.
#[test]
fn lan_node_unnatted_fabric_reply_keeps_forwarding_18531() {
    let forwarding = fw1_owner_forwarding();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let mut sessions = promoted_on_owner(&forwarding, now_ns);
    let (reverse_decision, reverse_metadata, _) = sessions
        .entry_with_origin(&reverse_key())
        .expect("fixture: the canonical reverse row is held");
    assert_eq!(
        reverse_decision.nat.rewrite_dst,
        Some(IpAddr::V4(LAN_HOST)),
        "fixture: the canonical reverse un-NATs to the client"
    );
    let unnatted_key = crate::session::SessionKey {
        src_ip: IpAddr::V4(WAN_HOST),
        dst_ip: IpAddr::V4(LAN_HOST),
        src_port: DPORT,
        dst_port: SPORT,
        ..reverse_key()
    };
    let mut replica_metadata = reverse_metadata.clone();
    replica_metadata.fabric_ingress = true;
    assert!(
        sessions.install_with_protocol_with_origin(
            unnatted_key.clone(),
            reverse_decision,
            replica_metadata.clone(),
            SessionOrigin::WorkerLocalImport,
            now_ns,
            PROTO_TCP,
            TCP_ACK,
        ),
        "fixture: the un-NATed reply replica installs"
    );
    assert!(
        crate::afxdp::session_glue::reverse_un_nat_targets_itself(
            &unnatted_key,
            reverse_decision.nat,
            &replica_metadata,
        ),
        "fixture: the replica has the self-targeting NAT shape (legacy          SNAT companion arm); the fabric-arrival gate below is what          keeps it forwarding"
    );
    let reply = || {
        let mut frame = build_txn_tcp_syn_frame_v4(
            WAN_HOST,
            LAN_HOST,
            DPORT,
            SPORT,
            TCP_ACK,
            LOCAL_FABRIC_MAC,
        );
        let [_, _, hi, lo] = forwarding.zone_name_to_id["wan"].to_be_bytes();
        frame[6..12].copy_from_slice(&[0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, hi, lo]);
        let mut meta = txn_meta_v4(FABRIC_IFINDEX as u32, TCP_ACK, frame.len() as u16);
        set_flow(
            &mut meta,
            IpAddr::V4(WAN_HOST),
            IpAddr::V4(LAN_HOST),
            DPORT,
            SPORT,
        );
        (frame, meta)
    };
    // A generation the replica was not resolved under: this hit re-resolves.
    for (config_generation, neighbor_generation) in [(8, 2), (9, 3)] {
        let (frame, meta) = reply();
        let hit = drive_at(
            &mut sessions,
            &forwarding,
            &split_ha(now_secs),
            FABRIC,
            &frame,
            meta,
            config_generation,
            neighbor_generation,
        );
        assert_eq!(
            (hit.session_hit, hit.tx[LAN], hit.closes),
            (1, 1, 0),
            "the handed-over reply keeps reaching the LAN after re-resolution \
             (config generation {config_generation})"
        );
    }
}

/// The worker twin of the import rule (review): an alias imported from the
/// peer books no translation on a worker either. Otherwise the alias holds
/// the port, the canonical row's worker reservation is refused (silently,
/// it is best-effort), and retiring the alias then frees the port while the
/// canonical row still uses it. A local replica keyed by the wire tuple
/// (`WorkerLocalImport`, #15966r) still reserves.
#[test]
fn worker_alias_import_books_no_translation_18531() {
    let mut forwarding = ForwardingState::default();
    forwarding.source_nat_rules = crate::nat::parse_source_nat_rules(&[crate::SourceNATRuleSnapshot {
        name: "pool-snat".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        pool_name: "p".to_string(),
        pool_addresses: vec!["203.0.113.1/32".to_string()],
        port_low: 1024,
        port_high: 65535,
        ..crate::SourceNATRuleSnapshot::default()
    }]);
    let used = |forwarding: &ForwardingState| {
        crate::nat::source_nat_pool_statuses(&forwarding.source_nat_rules)[0].used_ports
    };
    let nat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
        rewrite_src_port: Some(40000),
        ..NatDecision::default()
    };
    let canonical_key = crate::afxdp::testfx::test_key();
    let alias_key = crate::session::forward_wire_key(&canonical_key, nat);
    let entry = |key: crate::session::SessionKey| SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key,
        decision: SessionDecision {
            resolution: crate::afxdp::testfx::test_resolution(),
            nat,
            install_table_domain: 0,
            install_table_check: 0,
        },
        metadata: crate::afxdp::testfx::test_metadata(),
        // The alias row carries the producer marker, as on the sync wire;
        // the canonical row below does not (same builder, key differs, so
        // mark only the wire-keyed copy at the call site).
        leak_incarnation: 0,
        origin: SessionOrigin::SyncImport,
        protocol: PROTO_TCP,
        tcp_flags: TCP_ACK,
        generation: 0,
        session_id: 4242,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0,
        fwd_packets: 0,
        pptp_call_ids: 0,
        source_nat_static: None,
        persistent_lease_hold: None,
    };
    let mut sessions = SessionTable::new();
    let ha = BTreeMap::new();
    apply_commands(
        &mut sessions,
        &forwarding,
        &ha,
        vec![WorkerCommand::UpsertSynced({
            let mut e = entry(alias_key.clone());
            e.metadata.forward_wire_alias_origin = true;
            e
        })],
    );
    assert_eq!(used(&forwarding), 0, "a peer-imported alias books no translation");
    apply_commands(
        &mut sessions,
        &forwarding,
        &ha,
        vec![
            WorkerCommand::UpsertSynced(entry(canonical_key.clone())),
            WorkerCommand::DeleteSynced(alias_key),
        ],
    );
    assert_eq!(
        used(&forwarding),
        1,
        "the canonical row holds the translation after the alias is retired"
    );
}

/// Legacy (unmarked) alias twin of the booking rule: an alias row from
/// an older peer carries no producer marker, and booking keys on the
/// alias shape alone, so it still books nothing and never refuses the
/// canonical row in either import order (#18927 fold round 2).
#[test]
fn unmarked_alias_import_books_no_translation_18927() {
    let mut forwarding = ForwardingState::default();
    forwarding.source_nat_rules = crate::nat::parse_source_nat_rules(&[crate::SourceNATRuleSnapshot {
        name: "pool-snat".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        pool_name: "p".to_string(),
        pool_addresses: vec!["203.0.113.1/32".to_string()],
        port_low: 1024,
        port_high: 65535,
        ..crate::SourceNATRuleSnapshot::default()
    }]);
    let used = |forwarding: &ForwardingState| {
        crate::nat::source_nat_pool_statuses(&forwarding.source_nat_rules)[0].used_ports
    };
    let nat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
        rewrite_src_port: Some(40000),
        ..NatDecision::default()
    };
    let canonical_key = crate::afxdp::testfx::test_key();
    let alias_key = crate::session::forward_wire_key(&canonical_key, nat);
    let entry = |key: crate::session::SessionKey| SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key,
        decision: SessionDecision {
            resolution: crate::afxdp::testfx::test_resolution(),
            nat,
            install_table_domain: 0,
            install_table_check: 0,
        },
        metadata: crate::afxdp::testfx::test_metadata(),
        leak_incarnation: 0,
        origin: SessionOrigin::SyncImport,
        protocol: PROTO_TCP,
        tcp_flags: TCP_ACK,
        generation: 0,
        session_id: 4243,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0,
        fwd_packets: 0,
        pptp_call_ids: 0,
        source_nat_static: None,
        persistent_lease_hold: None,
    };
    assert!(
        !entry(alias_key.clone()).metadata.forward_wire_alias_origin,
        "fixture: the legacy alias is unmarked"
    );
    // Alias first, canonical second.
    let mut sessions = SessionTable::new();
    let ha = BTreeMap::new();
    apply_commands(
        &mut sessions,
        &forwarding,
        &ha,
        vec![WorkerCommand::UpsertSynced(entry(alias_key.clone()))],
    );
    assert_eq!(used(&forwarding), 0, "an unmarked alias books no translation");
    apply_commands(
        &mut sessions,
        &forwarding,
        &ha,
        vec![WorkerCommand::UpsertSynced(entry(canonical_key.clone()))],
    );
    assert_eq!(
        used(&forwarding),
        1,
        "the canonical row books after the unmarked alias"
    );
    // Canonical first, alias second: the alias must not displace it.
    let mut sessions = SessionTable::new();
    apply_commands(
        &mut sessions,
        &forwarding,
        &ha,
        vec![
            WorkerCommand::UpsertSynced(entry(canonical_key.clone())),
            WorkerCommand::UpsertSynced(entry(alias_key.clone())),
        ],
    );
    assert_eq!(
        used(&forwarding),
        1,
        "the canonical booking survives the unmarked alias"
    );
}

/// HA state of the node that took RG1 (WAN) while the peer keeps RG2 (LAN):
/// where a fabric hit promotes a peer-synced alias.
fn wan_taken_ha(now_secs: u64) -> BTreeMap<i32, HAGroupRuntime> {
    BTreeMap::from([
        (0, rg(true, now_secs)),
        (1, rg(true, now_secs)),
        (2, rg(false, now_secs)),
    ])
}

/// Review E (MINOR) / F (LOW 2), probe R2-P1: a node that holds a flow only
/// as the alias, and promotes it when a fabric hit arrives after it took
/// RG1, must still take the canonical row when that arrives. The promotion
/// re-publishes the alias as `SharedPromote` and replicates it to the other
/// workers. RED before the fold: each replica booked the translated identity,
/// so the canonical import was refused (`RejectedReserve`) for the flow's
/// lifetime and its original-tuple packets missed at the full failback. The
/// promoted alias, which is this node's live authority, stays beside it.
/// v4 and v6, interface SNAT, a worker registered.
#[test]
fn promoted_alias_does_not_refuse_its_canonical_import_18531() {
    for family in [Family::V4, Family::V6] {
        let forwarding = rg_taking_node_forwarding();
        let now_secs = monotonic_nanos() / 1_000_000_000;
        let mut coordinator = bare_coordinator(&forwarding);
        let _worker_commands = register_worker(&mut coordinator);
        let canonical = exported_forward(&forwarding, family);
        let alias = alias_of(&canonical);
        assert_eq!(
            coordinator.upsert_synced_session(alias.clone()),
            crate::afxdp::SyncedImportOutcome::Applied,
            "fixture: the node holds the flow only as the alias ({family:?})"
        );
        let mut promoted = alias.clone();
        promoted.origin = SessionOrigin::SharedPromote;
        coordinator
            .sessions
            .synced
            .lock()
            .unwrap()
            .get_mut(&alias.key)
            .expect("fixture: the alias is held")
            .origin = SessionOrigin::SharedPromote;
        let mut worker = SessionTable::new();
        apply_commands(
            &mut worker,
            &forwarding,
            &wan_taken_ha(now_secs),
            vec![
                WorkerCommand::UpsertSynced(alias.clone()),
                WorkerCommand::UpsertSynced(promoted),
            ],
        );
        assert_eq!(
            worker.entry_with_origin(&alias.key).map(|(_, _, origin)| origin),
            Some(SessionOrigin::SharedPromote),
            "fixture: the worker holds the promoted replica ({family:?})"
        );
        let outcome = coordinator.upsert_synced_session(canonical.clone());
        assert_eq!(
            outcome,
            crate::afxdp::SyncedImportOutcome::Applied,
            "the canonical import must land beside a promoted alias ({family:?})"
        );
        assert!(
            coordinator.synced_session_contains(&canonical.key),
            "the canonical row is held ({family:?})"
        );
        let canonical_reverse =
            crate::session::reverse_session_key(&canonical.key, canonical.decision.nat);
        assert_eq!(
            coordinator
                .sessions
                .synced
                .lock()
                .unwrap()
                .get(&canonical_reverse)
                .map(|entry| entry.decision.nat.rewrite_dst),
            Some(Some(canonical.key.src_ip)),
            "the reverse un-NATs to the client ({family:?})"
        );
        assert_eq!(
            coordinator
                .sessions
                .synced
                .lock()
                .unwrap()
                .get(&alias.key)
                .map(|entry| entry.origin),
            Some(SessionOrigin::SharedPromote),
            "the promoted alias stays: it is this node's live authority ({family:?})"
        );
    }
}

/// Review E (LOW): the canonical import decides to retire its alias before
/// the import and removes it after. A worker that promotes the alias in
/// between must keep it: the removal re-checks the row under the shared-map
/// lock. RED before the fold: the retirement removed the now-promoted row
/// from the shared, BPF and steering maps while the workers kept their
/// copies. The hook models the promotion's re-publish landing in that
/// window (RG1 locally active, so the #9714 guard holds the row).
#[test]
fn alias_promoted_during_the_canonical_import_is_kept_18531() {
    for family in [Family::V4, Family::V6] {
        let forwarding = rg_taking_node_forwarding();
        let now_secs = monotonic_nanos() / 1_000_000_000;
        let mut coordinator = bare_coordinator(&forwarding);
        let worker_commands = register_worker(&mut coordinator);
        coordinator
            .ha
            .rg_runtime
            .store(Arc::new(wan_taken_ha(now_secs)));
        let canonical = exported_forward(&forwarding, family);
        let alias = alias_of(&canonical);
        assert_eq!(
            coordinator.upsert_synced_session(alias.clone()),
            crate::afxdp::SyncedImportOutcome::Applied,
            "fixture: the node holds the flow only as the alias ({family:?})"
        );
        let promoted_in_window = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hook_ran = Arc::clone(&promoted_in_window);
        let alias_key = alias.key.clone();
        coordinator
            .session_domain()
            .set_synced_delete_after_clone_hook_for_test(move |domain, key| {
                if *key == alias_key
                    && let Some(row) = domain.sessions.synced.lock().unwrap().get_mut(key)
                {
                    row.origin = SessionOrigin::SharedPromote;
                    hook_ran.store(true, std::sync::atomic::Ordering::Relaxed);
                }
            });
        assert_eq!(
            coordinator.upsert_synced_session(canonical.clone()),
            crate::afxdp::SyncedImportOutcome::Applied,
            "the canonical import lands ({family:?})"
        );
        assert!(
            promoted_in_window.load(std::sync::atomic::Ordering::Relaxed),
            "fixture: the promotion landed between the decision and the removal ({family:?})"
        );
        assert!(
            coordinator.synced_session_contains(&canonical.key),
            "the canonical row is held ({family:?})"
        );
        assert_eq!(
            coordinator
                .sessions
                .synced
                .lock()
                .unwrap()
                .get(&alias.key)
                .map(|entry| entry.origin),
            Some(SessionOrigin::SharedPromote),
            "the alias promoted in the window stays in the shared map ({family:?})"
        );
        assert!(
            !worker_commands.lock().unwrap().iter().any(|command| matches!(
                command,
                WorkerCommand::DeleteSynced(key)
                    | WorkerCommand::DeleteLocalControl(key)
                    | WorkerCommand::DeleteLocalSibling(key)
                    if *key == alias.key
            )),
            "no worker is told to delete the promoted alias ({family:?})"
        );
    }
}

/// A pool translation address: answered by proxy ARP, configured on no
/// interface, so it is not a local address.
fn pool_addr(family: Family) -> IpAddr {
    match family {
        Family::V4 => IpAddr::V4(Ipv4Addr::new(172, 16, 80, 7)),
        Family::V6 => IpAddr::V6(Ipv6Addr::new(0x2001, 0x559, 0x8585, 0x80, 0, 0, 0, 0x7)),
    }
}

/// Review F (NIT, mutant G2): the synthesis arm's guard is not gated on the
/// target lookup answering `LocalDelivery`. A pool alias's reverse un-NATs to
/// the pool address, which is not local, so its target lookup answers the WAN
/// neighbor path, not `LocalDelivery`. It must still be handed to the peer
/// (or held `HAInactive` on a fabric arrival), never sent toward the pool
/// address on the WAN. v4 and v6, on the node that took RG1.
#[test]
fn pool_alias_reverse_is_handed_to_peer_at_synthesis_18531() {
    let owner_fwd = fw1_owner_forwarding();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    for family in [Family::V4, Family::V6] {
        let mut canonical = exported_forward(&owner_fwd, family);
        canonical.decision.nat.rewrite_src = Some(pool_addr(family));
        for fabric in [false, true] {
            let mut alias = alias_of(&canonical);
            alias.metadata.fabric_ingress = fabric;
            let reverse = crate::afxdp::shared_ops::synthesized_synced_reverse_entry(
                &owner_fwd,
                &wan_taken_ha(now_secs),
                &Arc::new(ShardedNeighborMap::default()),
                &alias,
                now_secs,
            )
            .expect("production reverse synthesis must produce the companion");
            assert_eq!(
                reverse.decision.nat.rewrite_dst,
                Some(pool_addr(family)),
                "fixture: the pool alias's reverse un-NATs to the pool address ({family:?})"
            );
            let expected = if fabric {
                ForwardingDisposition::HAInactive
            } else {
                ForwardingDisposition::FabricRedirect
            };
            assert_eq!(
                reverse.decision.resolution.disposition, expected,
                "the pool alias's reverse is the peer's ({family:?} fabric={fabric})"
            );
        }
    }
}

/// #18566 (seat W, alias-reverse twin). On the RG-taking node (RG1/WAN
/// active, RG2/LAN the peer's) an alias-only reverse hands every WAN reply to
/// the peer: its target is the SNAT address, connected on the now-ACTIVE RG1,
/// and the slow path redirects it again however it is re-resolved
/// (`alias_reverse_return_resolution`). The #18566 cache arm must not evict
/// that redirect, or every reply takes the slow path. Three replies through
/// the same bindings, v4 and v6: the first seeds the cache, the next three
/// hit it, and the #18566 arm never fires (seats V and W). RED if the arm
/// accepts a LocalDelivery answer (hits stay 0, the arm counts 1, 2, 3);
/// delivery is the same either way.
#[test]
fn alias_reverse_reply_keeps_its_cached_redirect_18566() {
    let window_fwd = rg_taking_node_forwarding();
    let owner_fwd = fw1_owner_forwarding();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let activated = BTreeMap::from([
        (0, rg(true, now_secs)),
        (1, rg(true, now_secs)),
        (2, rg(false, now_secs)),
    ]);
    let arm = crate::afxdp::flow_cache::FlowCacheEvictionArm::PostHitFabricRedirectDestinationNowLocal;
    for family in [Family::V4, Family::V6] {
        let mut sessions = SessionTable::new();
        sessions.set_forwarding_revalidation_gen(7, 9);
        let canonical = exported_forward(&window_fwd, family);
        import_alias_only_of(&mut sessions, &window_fwd, &window_ha(now_secs), &canonical);
        let alias = alias_of(&canonical);
        // ONE set of bindings for every reply, so the flow cache persists
        // (the #18531 harness builds fresh bindings per packet).
        let mut bindings = bindings();
        let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
        for i in 0..4u64 {
            let (frame, mut meta) = wan_reply_frame_to(family, alias.key.src_port);
            meta.config_generation = 7;
            txn_run_multi_binding_at_generations(
                &mut bindings, WAN, &mut sessions, &owner_fwd, &activated, &frame, meta, &shared, 7, 2,
            );
            let fabric_tx = bindings[FABRIC].live.tx_packets.load(std::sync::atomic::Ordering::Relaxed);
            assert_eq!(fabric_tx, i + 1, "{family:?} reply {i} is handed to the peer over the fabric");
        }
        let fc = &bindings[WAN].flow.flow_cache;
        assert_eq!(fc.evictions_for(arm), 0, "{family:?}: the #18566 arm must not evict the alias redirect");
        assert_eq!(fc.hits, 3, "{family:?}: replies 2-4 are served from the cache");
    }
}

/// #18535: a pool-SNAT alias's reverse must ALSO hand its replies to the
/// peer after an RG activation refresh, not only at synthesis. The synthesis
/// arm is ungated, but `reresolve_stored_session` replaces only a
/// `LocalDelivery` answer; a pool address is answered by proxy ARP and is not
/// local, so its lookup answers the WAN neighbor path and the refresh leaves
/// the row on `MissingNeighbor` toward the pool address — the alias-only
/// owner then loses every reply. v4 and v6, on the node that took RG1.
#[test]
fn pool_alias_reverse_stays_with_peer_after_refresh_18535() {
    let window_fwd = rg_taking_node_forwarding();
    let mut owner_fwd = fw1_owner_forwarding();
    // The captured snapshot includes only the v4 pool; give the v6 twin an
    // equivalent configured pool so the pool-SNAT shape is exercised twice.
    owner_fwd.source_nat_rules.extend(crate::nat::parse_source_nat_rules(&[
        crate::SourceNATRuleSnapshot {
            name: "pool-snat-v6".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["::/0".to_string()],
            pool_name: "pool-snat-v6".to_string(),
            pool_addresses: vec![format!("{}/128", pool_addr(Family::V6))],
            port_low: 30000,
            port_high: 49999,
            ..crate::SourceNATRuleSnapshot::default()
        },
    ]));
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let activated = BTreeMap::from([
        (0, rg(true, now_secs)),
        (1, rg(true, now_secs)),
        (2, rg(false, now_secs)),
    ]);
    for family in [Family::V4, Family::V6] {
        assert!(
            owner_fwd
                .source_nat_rules
                .iter()
                .any(|rule| rule.pool_contains_address(pool_addr(family))),
            "fixture: a source-NAT pool holds the target address ({family:?})"
        );
        let mut sessions = SessionTable::new();
        sessions.set_forwarding_revalidation_gen(7, 9);
        let mut canonical = exported_forward(&window_fwd, family);
        canonical.decision.nat.rewrite_src = Some(pool_addr(family));
        import_alias_only_of(&mut sessions, &window_fwd, &window_ha(now_secs), &canonical);
        let alias = alias_of(&canonical);
        let reverse_key = crate::session::reverse_session_key(&alias.key, alias.decision.nat);
        let (before, _, _) = sessions
            .entry_with_origin(&reverse_key)
            .expect("fixture: the pool alias's reverse is held");
        assert_eq!(
            before.resolution.disposition,
            ForwardingDisposition::FabricRedirect,
            "the pool alias's reverse is handed to the peer at synthesis ({family:?})"
        );
        crate::afxdp::session_glue::handle_refresh_owner_rgs_for_test(
            &mut sessions,
            crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
            &owner_fwd,
            &activated,
            &Arc::new(ShardedNeighborMap::default()),
            vec![1],
            now_ns + 2,
            now_secs,
        );
        let (stored, _, _) = sessions
            .entry_with_origin(&reverse_key)
            .expect("reverse present after the refresh");
        assert_eq!(
            stored.resolution.disposition,
            ForwardingDisposition::FabricRedirect,
            "after RefreshOwnerRGS the pool alias's reverse must stay with the \
             peer, not strand on the WAN neighbor path ({family:?})"
        );
        assert_eq!(sessions.len(), 2, "the pair is held ({family:?})");
    }
}

/// #18927 child 3b (RED before the matcher-exit reason): the old, stored
/// dynamic translation is disjoint from the sole rebound pool. The rules are
/// non-empty, so child 2's `InvalidNoLiveDynamicRules` proof does not apply.
/// After RG1 returns and `RefreshOwnerRGS` rewrites the forward line to the
/// real WAN egress while clearing its judgment, the first reverse hit must
/// revoke the now-unexpressible translation rather than use the #16217
/// unjudged-epoch keep.
#[test]
fn rg_return_reply_revokes_after_refresh_on_rebound_rule_18927() {
    let forwarding = fw1_owner_forwarding();
    let mut rebound = withdrawn_owner_forwarding();
    rebound.source_nat_rules = crate::nat::parse_source_nat_rules(&[
        crate::protocol::SourceNATRuleSnapshot {
            name: "rebound-pool-snat-18927".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["10.0.61.0/24".to_string()],
            pool_addresses: vec!["172.16.80.99/32".to_string()],
            port_low: 30_000,
            port_high: 49_999,
            ..crate::protocol::SourceNATRuleSnapshot::default()
        },
    ]);
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let mut sessions = promoted_on_owner(&forwarding, now_ns);
    let failback = lan_ack(&mut sessions, &forwarding, &split_ha(now_secs), 1);
    assert_eq!(
        (failback.snat_revoked, failback.tx),
        (0, [0, 1, 0]),
        "fixture: the failback packet redirects under split HA"
    );
    let reply = |sessions: &mut SessionTable| {
        let (frame, meta) = wan_reply_frame();
        drive_at(
            sessions,
            &rebound,
            &owner_ha(now_secs),
            WAN,
            &frame,
            meta,
            8,
            1,
        )
    };
    let first = reply(&mut sessions);
    assert_eq!(
        (first.snat_revoked, first.tx),
        (0, [0, 0, 1]),
        "a reverse reply before RefreshOwnerRGS is delivered through the window"
    );
    crate::afxdp::session_glue::handle_refresh_owner_rgs_for_test(
        &mut sessions,
        crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
        &rebound,
        &owner_ha(now_secs),
        &Arc::new(ShardedNeighborMap::default()),
        vec![1],
        now_ns + 2,
        now_secs,
    );
    let (stored, _, _) = sessions
        .entry_with_origin(&forward_key())
        .expect("forward row present after the refresh");
    assert_eq!(
        (stored.resolution.disposition, stored.resolution.egress_ifindex),
        (ForwardingDisposition::ForwardCandidate, WAN_UNIT_IFINDEX),
        "fixture: the refresh rewrites the stored line to the WAN unit"
    );
    let second = reply(&mut sessions);
    assert_eq!(
        (second.snat_revoked, second.tx),
        (1, [0, 0, 0]),
        "the rebound rule cannot authorize the old stored translation"
    );
    assert_eq!(sessions.len(), 0, "the revoked pair must be gone");
    assert_eq!(second.closes, 1, "exactly one Close must be emitted");
    assert_eq!(
        second.closed.first().map(|(key, _)| key.clone()),
        Some(forward_key()),
        "the Close must name the canonical forward key"
    );
    let third = reply(&mut sessions);
    assert_eq!(
        (third.session_hit, third.tx[LAN]),
        (0, 0),
        "after revocation the next reverse packet has no session"
    );
}

// ---------------------------------------------------------------------------
// #18927 child 4: DNAT-only and port-only forward-wire alias reverses.
// The receiver hands off only a reverse synthesized from an import explicitly
// marked by the Go producer as its extra forward-wire alias. DNAT-only alias
// reverses un-NAT on the source side; port-only aliases rewrite only a port.
// Both must reach the peer that holds the canonical row.
// ---------------------------------------------------------------------------

/// The captured snapshot only permits LAN -> WAN. DNAT replies exercise the
/// opposite forward zone pair, so add the matching inbound permit rather than
/// letting this pipeline cell test the fixture's unrelated default deny.
fn dnat_owner_forwarding() -> ForwardingState {
    let mut snapshot = fw1_owner_snapshot();
    snapshot.policies.push(crate::protocol::PolicyRuleSnapshot {
        rule_id: "wan->lan/allow-dnat-18927".to_string(),
        policy_id: 18927,
        name: "allow-dnat-18927".to_string(),
        from_zone: "wan".to_string(),
        to_zone: "lan".to_string(),
        source_literals: vec!["any".to_string()],
        destination_literals: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        action: "permit".to_string(),
        ..crate::protocol::PolicyRuleSnapshot::default()
    });
    build_forwarding_state(&snapshot)
}

fn dnat_forward_fixture(
    forwarding: &ForwardingState,
    family: Family,
    rewrite_dst_port: Option<u16>,
) -> SyncedSessionEntry {
    let (lan, wan, snat) = addrs(family);
    let mut entry = exported_forward(forwarding, family);
    entry.key.src_ip = wan;
    entry.key.dst_ip = snat;
    entry.key.src_port = SPORT;
    entry.key.dst_port = DPORT;
    entry.decision.nat = NatDecision {
        rewrite_dst: Some(lan),
        rewrite_dst_port,
        ..NatDecision::default()
    };
    entry.metadata.ingress_zone = forwarding.zone_name_to_id["wan"];
    entry.metadata.egress_zone = forwarding.zone_name_to_id["lan"];
    entry.metadata.ingress_ifindex = WAN_UNIT_IFINDEX as u32;
    entry.metadata.ingress_vlan_id = 80;
    entry.metadata.nat_scope_ifindex = None;
    entry.source_nat_static = None;
    entry
}

/// DNAT-only (address-only) and DNAT address+port alias reverses must be
/// handed to the peer at synthesis: FabricRedirect off the fabric, HAInactive
/// on a fabric arrival. The alias's reverse un-NATs the reply source to its
/// own wire source; only the canonical row has the public destination needed
/// to translate the reply correctly.
#[test]
fn dnat_alias_reverse_is_handed_to_peer_at_synthesis_18927() {
    let owner_fwd = fw1_owner_forwarding();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let mut mismatches = Vec::new();
    for family in [Family::V4, Family::V6] {
        // Address-only DNAT, then address+port DNAT.
        for rewrite_dst_port in [None, Some(PAT_PORT)] {
            let canonical = dnat_forward_fixture(&owner_fwd, family, rewrite_dst_port);
            for fabric in [false, true] {
                let mut alias = alias_of(&canonical);
                alias.metadata.fabric_ingress = fabric;
                let reverse = crate::afxdp::shared_ops::synthesized_synced_reverse_entry(
                    &owner_fwd,
                    &owner_ha(now_secs),
                    &Arc::new(ShardedNeighborMap::default()),
                    &alias,
                    now_secs,
                )
                .expect("production reverse synthesis must produce the companion");
                assert_eq!(
                    reverse.decision.nat.rewrite_src,
                    Some(alias.key.dst_ip),
                    "fixture: the DNAT alias's reverse un-NATs to its own source \
                     ({family:?} port={rewrite_dst_port:?})"
                );
                let expected = if fabric {
                    ForwardingDisposition::HAInactive
                } else {
                    ForwardingDisposition::FabricRedirect
                };
                if reverse.decision.resolution.disposition != expected {
                    mismatches.push(format!(
                        "{family:?} port={rewrite_dst_port:?} fabric={fabric}: \
                         got {:?}, wanted {expected:?}",
                        reverse.decision.resolution.disposition
                    ));
                }
            }
        }
    }
    assert!(
        mismatches.is_empty(),
        "DNAT-only alias reverse synthesis must hand off each shape: {mismatches:?}"
    );
}

/// The marker is derived at the peer-import boundary and copied into the
/// synthesized reverse. An identity-DNAT canonical row has the same
/// key/NAT fixed-point shape but no producer marker, so it stays unmarked.
#[test]
fn synced_alias_origin_is_import_stamped_and_reverse_propagated_18927() {
    let forwarding = dnat_owner_forwarding();
    let canonical = dnat_forward_fixture(&forwarding, Family::V4, None);
    assert!(
        !canonical.metadata.forward_wire_alias_origin,
        "canonical fixture must not carry the extra-row marker"
    );
    let alias = alias_of(&canonical);
    let alias_reverse_key =
        crate::session::reverse_session_key(&alias.key, alias.decision.nat);
    let alias_coordinator = bare_coordinator(&forwarding);
    assert_eq!(
        alias_coordinator.upsert_synced_session(alias.clone()),
        crate::afxdp::SyncedImportOutcome::Applied,
        "the marked wire alias imports"
    );
    let alias_rows =
        (alias_coordinator.sessions.synced).lock_recover_for_test();
    assert!(
        alias_rows
            .get(&alias.key)
            .expect("imported forward alias")
            .metadata
            .forward_wire_alias_origin,
        "the importer retains a shape-validated marker"
    );
    let alias_reverse = alias_rows
        .get(&alias_reverse_key)
        .expect("synthesized reverse alias");
    assert!(
        alias_reverse.metadata.forward_wire_alias_origin,
        "the synthesized reverse inherits the forward import marker"
    );
    assert!(
        crate::afxdp::session_glue::reverse_un_nat_targets_itself(
            &alias_reverse.key,
            alias_reverse.decision.nat,
            &alias_reverse.metadata,
        ),
        "the imported alias reverse passes the origin-and-shape gate"
    );
    drop(alias_rows);

    let (lan, _, _) = addrs(Family::V4);
    let mut identity = dnat_forward_fixture(&forwarding, Family::V4, None);
    identity.key.dst_ip = lan;
    assert_eq!(
        crate::session::forward_wire_key(&identity.key, identity.decision.nat),
        identity.key,
        "identity control has the alias-shaped tuple fixed point"
    );
    let identity_reverse_key =
        crate::session::reverse_session_key(&identity.key, identity.decision.nat);
    let identity_coordinator = bare_coordinator(&forwarding);
    assert_eq!(
        identity_coordinator.upsert_synced_session(identity.clone()),
        crate::afxdp::SyncedImportOutcome::Applied,
        "the unmarked identity canonical imports"
    );
    let identity_rows =
        (identity_coordinator.sessions.synced).lock_recover_for_test();
    assert!(
        !identity_rows
            .get(&identity.key)
            .expect("imported identity canonical")
            .metadata
            .forward_wire_alias_origin,
        "an identity canonical remains unmarked at import"
    );
    let identity_reverse = identity_rows
        .get(&identity_reverse_key)
        .expect("synthesized identity reverse");
    assert!(
        !identity_reverse.metadata.forward_wire_alias_origin,
        "an identity reverse does not inherit alias provenance"
    );
    assert!(
        !crate::afxdp::session_glue::reverse_un_nat_targets_itself(
            &identity_reverse.key,
            identity_reverse.decision.nat,
            &identity_reverse.metadata,
        ),
        "tuple/NAT equality alone cannot turn identity DNAT into an alias"
    );
}

/// Port-only alias reverses: a DNAT that keeps the server address and moves
/// only its port, and an SNAT PAT that keeps the address and moves only the
/// source port. Ports are TCP/UDP identity only; the helper must not treat an
/// ICMP id sentinel as a translated port.
#[test]
fn port_only_alias_reverse_is_handed_to_peer_at_synthesis_18927() {
    let owner_fwd = fw1_owner_forwarding();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let mut mismatches = Vec::new();
    for family in [Family::V4, Family::V6] {
        let (lan, wan, _) = addrs(family);
        let mut dnat = exported_forward(&owner_fwd, family);
        dnat.key.src_ip = wan;
        dnat.key.dst_ip = lan;
        dnat.key.src_port = SPORT;
        dnat.key.dst_port = DPORT;
        dnat.decision.nat = NatDecision {
            rewrite_dst: Some(lan),
            rewrite_dst_port: Some(PAT_PORT),
            ..NatDecision::default()
        };
        dnat.metadata.ingress_zone = owner_fwd.zone_name_to_id["wan"];
        dnat.metadata.egress_zone = owner_fwd.zone_name_to_id["lan"];
        dnat.metadata.ingress_ifindex = WAN_UNIT_IFINDEX as u32;
        dnat.metadata.ingress_vlan_id = 80;
        dnat.metadata.nat_scope_ifindex = None;
        dnat.source_nat_static = None;

        let mut pat = exported_forward(&owner_fwd, family);
        // Production PAT shape: the source address rewrite is present
        // (here the address itself is unchanged) beside the port
        // rewrite, as nat/source/match_rules.rs emits.
        pat.decision.nat = NatDecision {
            rewrite_src: Some(pat.key.src_ip),
            rewrite_src_port: Some(PAT_PORT),
            ..NatDecision::default()
        };
        for (label, canonical) in [("dnat", &dnat), ("pat", &pat)] {
            for fabric in [false, true] {
                let mut alias = alias_of(canonical);
                alias.metadata.fabric_ingress = fabric;
                let reverse = crate::afxdp::shared_ops::synthesized_synced_reverse_entry(
                    &owner_fwd,
                    &owner_ha(now_secs),
                    &Arc::new(ShardedNeighborMap::default()),
                    &alias,
                    now_secs,
                )
                .expect("production reverse synthesis must produce the companion");
                let expected = if fabric {
                    ForwardingDisposition::HAInactive
                } else {
                    ForwardingDisposition::FabricRedirect
                };
                if reverse.decision.resolution.disposition != expected {
                    mismatches.push(format!(
                        "{family:?} {label} fabric={fabric}: got {:?}, \
                         wanted {expected:?}",
                        reverse.decision.resolution.disposition
                    ));
                }
            }
        }
    }
    assert!(
        mismatches.is_empty(),
        "port-only alias reverse synthesis must hand off each shape: {mismatches:?}"
    );
}

/// Each control keeps the public destination or original destination port.
/// The producer marker, not this shape alone, distinguishes them from aliases.
#[test]
fn canonical_dnat_reverse_is_not_handed_to_peer_18927() {
    let owner_fwd = fw1_owner_forwarding();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    for family in [Family::V4, Family::V6] {
        let (lan, wan, snat) = addrs(family);
        for (label, dst, rewrite_dst, rewrite_dst_port) in [
            ("addr-only", snat, Some(lan), None),
            ("addr+port", snat, Some(lan), Some(PAT_PORT)),
            ("port-only", lan, Some(lan), Some(PAT_PORT)),
        ] {
            let mut canonical = exported_forward(&owner_fwd, family);
            canonical.key.src_ip = wan;
            canonical.key.dst_ip = dst;
            canonical.key.src_port = SPORT;
            canonical.key.dst_port = DPORT;
            canonical.decision.nat = NatDecision {
                rewrite_dst,
                rewrite_dst_port,
                ..NatDecision::default()
            };
            canonical.metadata.ingress_zone = owner_fwd.zone_name_to_id["wan"];
            canonical.metadata.egress_zone = owner_fwd.zone_name_to_id["lan"];
            canonical.metadata.ingress_ifindex = WAN_UNIT_IFINDEX as u32;
            canonical.metadata.ingress_vlan_id = 80;
            canonical.metadata.nat_scope_ifindex = None;
            canonical.source_nat_static = None;
            let canonical = imported_forward_canonical(&canonical);
            assert!(
                !canonical.metadata.forward_wire_alias_origin,
                "canonical import must not carry alias origin ({family:?} {label})"
            );
            let reverse = crate::afxdp::shared_ops::synthesized_synced_reverse_entry(
                &owner_fwd,
                &owner_ha(now_secs),
                &Arc::new(ShardedNeighborMap::default()),
                &canonical,
                now_secs,
            )
            .expect("production reverse synthesis must produce the companion");
            assert!(
                !crate::afxdp::session_glue::reverse_un_nat_targets_itself(
                    &reverse.key,
                    reverse.decision.nat,
                    &reverse.metadata,
                ),
                "canonical DNAT reverse is not an alias ({family:?} {label})"
            );
            assert_ne!(
                reverse.decision.resolution.disposition,
                ForwardingDisposition::FabricRedirect,
                "a canonical DNAT reverse is never handed to the peer ({family:?} {label})"
            );
            assert_ne!(
                reverse.decision.resolution.disposition,
                ForwardingDisposition::HAInactive,
                "a canonical DNAT reverse is never held HA-inactive ({family:?} {label})"
            );
        }
        // Shape adversary: address-only DNAT changes the destination address,
        // while a no-op destination-port mapping leaves the reverse source
        // port self-targeted. The unmarked canonical must not be handed off
        // for either shape alone.
        let canonical = dnat_forward_fixture(&owner_fwd, family, Some(DPORT));
        assert_ne!(
            canonical.key,
            crate::session::forward_wire_key(&canonical.key, canonical.decision.nat),
            "provenance control must be canonical ({family:?})"
        );
        let canonical = imported_forward_canonical(&canonical);
        assert!(
            !canonical.metadata.forward_wire_alias_origin,
            "canonical wire marker remains absent ({family:?})"
        );
        let reverse = crate::afxdp::shared_ops::synthesized_synced_reverse_entry(
            &owner_fwd,
            &owner_ha(now_secs),
            &Arc::new(ShardedNeighborMap::default()),
            &canonical,
            now_secs,
        )
        .expect("production reverse synthesis must produce the companion");
        assert!(
            !crate::afxdp::session_glue::reverse_un_nat_targets_itself(
                &reverse.key,
                reverse.decision.nat,
                &reverse.metadata,
            ),
            "the self-targeted port does not make a canonical reverse an alias ({family:?})"
        );
        assert_ne!(
            reverse.decision.resolution.disposition,
            ForwardingDisposition::FabricRedirect,
            "a canonical reverse is never handed to the peer ({family:?})"
        );
        assert_ne!(
            reverse.decision.resolution.disposition,
            ForwardingDisposition::HAInactive,
            "a canonical reverse is never held HA-inactive ({family:?})"
        );
    }
}

/// A wide-prefix identity DNAT match retains its explicit producer shape
/// through import and reverse synthesis, while the absent alias marker keeps
/// the canonical reverse local.
#[test]
fn wide_prefix_identity_dnat_reverse_is_not_handed_to_peer_18927() {
    let owner_fwd = dnat_owner_forwarding();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let (_, wan, dst) = addrs(Family::V4);
    let table = crate::nat::DnatTable::from_snapshots(
        &[crate::protocol::DestinationNATRuleSnapshot {
            name: "identity-prefix-18927".to_string(),
            from_zone: "wan".to_string(),
            destination_prefix: "172.16.0.0/16".to_string(),
            pool_address: dst.to_string(),
            protocol: "tcp".to_string(),
            ..crate::protocol::DestinationNATRuleSnapshot::default()
        }],
        &crate::nat::NatCounterStore::default(),
    );
    let identity = table
        .lookup(crate::ip_proto::PROTO_TCP, wan, dst, DPORT, "wan")
        .expect("the wide-prefix rule matches the canonical destination");
    assert_eq!(
        identity,
        NatDecision {
            rewrite_dst: Some(dst),
            ..NatDecision::default()
        },
        "identity DNAT retains its stored-session rewrite field"
    );

    let mut canonical = exported_forward(&owner_fwd, Family::V4);
    canonical.key.src_ip = wan;
    canonical.key.dst_ip = dst;
    canonical.key.src_port = SPORT;
    canonical.key.dst_port = DPORT;
    canonical.decision.nat = identity;
    canonical.metadata.ingress_zone = owner_fwd.zone_name_to_id["wan"];
    canonical.metadata.egress_zone = owner_fwd.zone_name_to_id["lan"];
    canonical.metadata.ingress_ifindex = WAN_UNIT_IFINDEX as u32;
    canonical.metadata.ingress_vlan_id = 80;
    canonical.metadata.nat_scope_ifindex = None;
    canonical.source_nat_static = None;
    let canonical = imported_forward_canonical(&canonical);
    assert!(
        !canonical.metadata.forward_wire_alias_origin,
        "canonical identity import must not carry alias origin"
    );
    let reverse = crate::afxdp::shared_ops::synthesized_synced_reverse_entry(
        &owner_fwd,
        &owner_ha(now_secs),
        &Arc::new(ShardedNeighborMap::default()),
        &canonical,
        now_secs,
    )
    .expect("production reverse synthesis must produce the companion");
    assert!(
        !crate::afxdp::session_glue::reverse_un_nat_targets_itself(
            &reverse.key,
            reverse.decision.nat,
            &reverse.metadata,
        ),
        "an imported identity DNAT reverse remains canonical"
    );
    assert_ne!(
        reverse.decision.resolution.disposition,
        ForwardingDisposition::FabricRedirect,
        "an identity DNAT reverse is not handed to the peer"
    );
    assert_ne!(
        reverse.decision.resolution.disposition,
        ForwardingDisposition::HAInactive,
        "an identity DNAT reverse is not held HA-inactive"
    );
}

#[test]
fn nptv6_alias_reverse_is_handed_to_peer_at_synthesis_18927() {
    let mut forwarding = dnat_owner_forwarding();
    forwarding.nptv6 = crate::nptv6::Nptv6State::from_snapshots(&[
        crate::protocol::Nptv6RuleSnapshot {
            name: "nptv6-alias-18927".to_string(),
            from_zone: "wan".to_string(),
            internal_prefix: "2001:559:8585:ef00::/64".to_string(),
            external_prefix: "2001:559:8585:81::/64".to_string(),
        },
    ]);
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let (lan, wan, _) = addrs(Family::V6);
    let IpAddr::V6(mut external_src) = lan else {
        unreachable!("V6 fixture");
    };
    assert_eq!(
        forwarding
            .nptv6
            .translate_outbound_result(&mut external_src, "wan"),
        crate::nptv6::Nptv6Translation::Translated,
        "fixture: the internal endpoint must match the production NPTv6 state"
    );
    let mut canonical = exported_forward(&forwarding, Family::V6);
    canonical.key.src_ip = lan;
    canonical.key.dst_ip = wan;
    canonical.key.src_port = SPORT;
    canonical.key.dst_port = DPORT;
    canonical.decision.nat = NatDecision {
        rewrite_src: Some(IpAddr::V6(external_src)),
        nptv6: true,
        ..NatDecision::default()
    };
    canonical.metadata.ingress_zone = forwarding.zone_name_to_id["lan"];
    canonical.metadata.egress_zone = forwarding.zone_name_to_id["wan"];
    canonical.metadata.ingress_ifindex = LAN_IFINDEX as u32;
    canonical.metadata.nat_scope_ifindex = None;
    canonical.source_nat_static = None;

    for fabric in [false, true] {
        let mut alias = alias_of(&canonical);
        alias.metadata.fabric_ingress = fabric;
        let reverse = crate::afxdp::shared_ops::synthesized_synced_reverse_entry(
            &forwarding,
            &owner_ha(now_secs),
            &Arc::new(ShardedNeighborMap::default()),
            &alias,
            now_secs,
        )
        .expect("production reverse synthesis must produce the companion");
        assert!(
            crate::afxdp::session_glue::reverse_un_nat_targets_itself(
                &reverse.key,
                reverse.decision.nat,
                &reverse.metadata,
            ),
            "the NPTv6 alias passes the import-origin and self-target shape gate (fabric={fabric})"
        );
        assert_eq!(
            reverse.decision.resolution.disposition,
            if fabric {
                ForwardingDisposition::HAInactive
            } else {
                ForwardingDisposition::FabricRedirect
            },
            "NPTv6 alias reverse disposition (fabric={fabric})"
        );
    }
}


/// Controls use import-stamped alias metadata, then vary only the tuple and
/// NAT decision to pin the structural exclusions.
#[test]
fn no_nat_reverse_is_never_self_targeting_18927() {
    let forwarding = fw1_owner_forwarding();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let canonical = exported_forward(&forwarding, Family::V4);
    let alias = alias_of(&canonical);
    let reverse = crate::afxdp::shared_ops::synthesized_synced_reverse_entry(
        &forwarding,
        &owner_ha(now_secs),
        &Arc::new(ShardedNeighborMap::default()),
        &alias,
        now_secs,
    )
    .expect("production reverse synthesis must propagate imported alias metadata");
    let metadata = reverse.metadata;

    assert!(
        !crate::afxdp::session_glue::reverse_un_nat_targets_itself(
            &reverse.key,
            NatDecision::default(),
            &metadata,
        ),
        "a no-NAT reverse rewrites nothing and never matches"
    );
    assert!(
        !crate::afxdp::session_glue::reverse_un_nat_targets_itself(
            &alias.key,
            alias.decision.nat,
            &alias.metadata,
        ),
        "a forward row never matches the reverse arm"
    );
    let nat64 = NatDecision {
        rewrite_src: Some(reverse.key.src_ip),
        nat64: true,
        ..NatDecision::default()
    };
    assert!(
        !crate::afxdp::session_glue::reverse_un_nat_targets_itself(
            &reverse.key,
            nat64,
            &metadata,
        ),
        "NAT64 reverse rows are structurally excluded"
    );

    let mut icmp_key = reverse.key.clone();
    icmp_key.protocol = crate::ip_proto::PROTO_ICMP;
    icmp_key.src_port = 0;
    icmp_key.dst_port = 0;
    let icmp_zero = NatDecision {
        rewrite_src_port: Some(0),
        ..NatDecision::default()
    };
    assert!(
        !crate::afxdp::session_glue::reverse_un_nat_targets_itself(
            &icmp_key,
            icmp_zero,
            &metadata,
        ),
        "ICMP id Some(0) is not a TCP/UDP port-only alias"
    );
}

/// Pipeline cell: a server reply hitting a DNAT alias's reverse while WAN RG1
/// is locally active is handed to the peer over the fabric (tx=[0,1,0]), the
/// pair is held (closes=0), and after RefreshOwnerRGS the reverse keeps its
/// FabricRedirect so the next reply takes the same leg.
#[test]
fn dnat_alias_reverse_reply_is_handed_to_peer_18927() {
    let owner_fwd = dnat_owner_forwarding();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let activated = owner_ha(now_secs);
    let mut mismatches = Vec::new();
    for family in [Family::V4, Family::V6] {
        let (lan, wan, _) = addrs(family);
        for rewrite_dst_port in [None, Some(PAT_PORT)] {
            let canonical = dnat_forward_fixture(&owner_fwd, family, rewrite_dst_port);
            let alias = alias_of(&canonical);
            let reverse = crate::afxdp::shared_ops::synthesized_synced_reverse_entry(
                &owner_fwd,
                &activated,
                &Arc::new(ShardedNeighborMap::default()),
                &alias,
                now_secs,
            )
            .expect("production reverse synthesis must produce the companion");
            let mut sessions = SessionTable::new();
            sessions.set_forwarding_revalidation_gen(7, 9);
            apply_commands(
                &mut sessions,
                &owner_fwd,
                &activated,
                vec![
                    WorkerCommand::UpsertSynced(reverse),
                    WorkerCommand::UpsertSynced(alias.clone()),
                ],
            );
            let reverse_key =
                crate::session::reverse_session_key(&alias.key, alias.decision.nat);
            assert!(
                sessions.entry_with_origin(&reverse_key).is_some(),
                "fixture: the DNAT alias's reverse is held ({family:?} port={rewrite_dst_port:?})"
            );
            let reply = || {
                let lan_mac = [0x02, 0xbf, 0x72, 0x16, 0x02, 0x03];
                let reply_src_port = alias.key.dst_port;
                let (frame, mut meta) = match (lan, wan) {
                    (IpAddr::V4(l), IpAddr::V4(w)) => {
                        let frame = build_txn_tcp_syn_frame_v4(
                            l, w, reply_src_port, SPORT, TCP_ACK, lan_mac,
                        );
                        let meta = txn_meta_v4(LAN_IFINDEX as u32, TCP_ACK, frame.len() as u16);
                        (frame, meta)
                    }
                    (IpAddr::V6(l), IpAddr::V6(w)) => {
                        let frame =
                            build_txn_tcp_frame_v6(l, w, reply_src_port, SPORT, TCP_ACK, lan_mac);
                        let mut meta = txn_meta_v6(LAN_IFINDEX as u32, frame.len());
                        meta.tcp_flags = TCP_ACK;
                        (frame, meta)
                    }
                    _ => unreachable!("one family"),
                };
                set_flow(&mut meta, lan, wan, reply_src_port, SPORT);
                (frame, meta)
            };
            let (frame, meta) = reply();
            let first = drive(&mut sessions, &owner_fwd, &activated, LAN, &frame, meta, 2);
            if (first.tx, first.closes, sessions.len(), first.session_hit)
                != ([0, 1, 0], 0, 2, 1)
            {
                mismatches.push(format!(
                    "{family:?} port={rewrite_dst_port:?} first reply: \
                     tx={:?}, session_hit={}, snat_revoked={}, closes={}, \
                     sessions={}, closed={:?}",
                    first.tx,
                    first.session_hit,
                    first.snat_revoked,
                    first.closes,
                    sessions.len(),
                    first.closed
                ));
            }
            crate::afxdp::session_glue::handle_refresh_owner_rgs_for_test(
                &mut sessions,
                crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
                &owner_fwd,
                &activated,
                &Arc::new(ShardedNeighborMap::default()),
                vec![1],
                now_ns + 2,
                now_secs,
            );
            let Some((stored, _, _)) = sessions.entry_with_origin(&reverse_key) else {
                mismatches.push(format!(
                    "{family:?} port={rewrite_dst_port:?} refresh removed reverse \
                     (sessions={})",
                    sessions.len()
                ));
                continue;
            };
            if stored.resolution.disposition != ForwardingDisposition::FabricRedirect {
                mismatches.push(format!(
                    "{family:?} port={rewrite_dst_port:?} refresh disposition: {:?}",
                    stored.resolution.disposition
                ));
            }
            let (frame, meta) = reply();
            let second = drive(&mut sessions, &owner_fwd, &activated, LAN, &frame, meta, 3);
            if (second.tx, second.closes, sessions.len(), second.session_hit)
                != ([0, 1, 0], 0, 2, 1)
            {
                mismatches.push(format!(
                    "{family:?} port={rewrite_dst_port:?} refreshed reply: \
                     tx={:?}, session_hit={}, snat_revoked={}, closes={}, \
                     sessions={}, closed={:?}",
                    second.tx,
                    second.session_hit,
                    second.snat_revoked,
                    second.closes,
                    sessions.len(),
                    second.closed
                ));
            }
        }
    }
    assert!(
        mismatches.is_empty(),
        "DNAT alias replies must keep the fabric leg before and after refresh: \
         {mismatches:?}"
    );
}
