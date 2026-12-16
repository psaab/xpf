use super::*;
use crate::event_stream::DataplaneEventRateLimitConfig;
use crate::event_stream::codec::DataplaneEventKind;
use crate::test_zone_ids::TEST_LAN_ZONE_ID;

const TEST_NOW_SECS: u64 = 128;
/// #3607: monotonic-ns companion of `TEST_NOW_SECS` for the token-bucket
/// screen paths (`stage_screen_check` / the standby-ACK stage now take a
/// `now_ns` before `now_secs`).
const TEST_NOW_NS: u64 = TEST_NOW_SECS * 1_000_000_000;
const TCP_FLAG_ACK: u8 = 0x10;

/// Test wrapper for `stage_link_layer_classify` (#5288 added a `now_ns` +
/// per-worker `KernelNeighborProgramLimiter` to its signature). These tests
/// assert on the learned userspace neighbor MAP, which `insert_if_changed`
/// updates unconditionally; the #5288 limiter only gates the (un-observable)
/// netlink `add_kernel_neighbor` syscall, so a fresh limiter per call is
/// correct here. The limiter's own repeat/flood gating is pinned directly in
/// `neighbor_program_limiter::tests`.
fn classify(frame: &[u8], meta: UserspaceDpMeta, ctx: &WorkerContext) -> StageOutcome<()> {
    let mut neigh_limiter = KernelNeighborProgramLimiter::new();
    stage_link_layer_classify(frame, meta, TEST_NOW_NS, &mut neigh_limiter, ctx)
}

fn tcp_v4_frame(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    flags: u8,
    seq: u32,
    ack: u32,
) -> Vec<u8> {
    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        [0x00, 0x25, 0x90, 0x12, 0x34, 0x56],
        0,
        0x0800,
    );
    frame.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 64, PROTO_TCP, 0x00, 0x00,
    ]);
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    let ip_csum = checksum16(&frame[14..34]);
    frame[24..26].copy_from_slice(&ip_csum.to_be_bytes());
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&seq.to_be_bytes());
    frame.extend_from_slice(&ack.to_be_bytes());
    frame.extend_from_slice(&[0x50, flags, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00]);
    recompute_l4_checksum_ipv4(&mut frame[14..], 20, PROTO_TCP, false).expect("tcp checksum");
    frame
}

fn tcp_v4_meta(frame: &[u8], flags: u8) -> UserspaceDpMeta {
    UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 24,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 54,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        tcp_flags: flags,
        ..UserspaceDpMeta::default()
    }
}

/// Build an IPv4 TCP SYN with the L2 header chosen by `vlan`:
/// `Vlan::None` → 14-byte untagged header; `Vlan::PriorityTagged`
/// → an 802.1p priority tag (TPID 0x8100, PCP 5, **VID 0**), so the
/// L3 header starts at offset 18 while `ingress_vlan_id` is 0. The
/// IPv4 header is built with `ihl` 32-bit words (5 = no options;
/// 6 = one option word carrying an LSRR source-route option, which
/// trips the `ip-source-route` screen — #2973 requires a real
/// LSRR/SSRR option, not just `ihl > 5`).
fn tcp_v4_syn_frame_with_l2(vlan: Vlan, ihl: u8) -> Vec<u8> {
    let mut frame = Vec::new();
    let dst_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    let src_mac = [0x00, 0x25, 0x90, 0x12, 0x34, 0x56];
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    if let Vlan::PriorityTagged = vlan {
        // 802.1Q TPID + TCI. TCI = PCP(3) | DEI(1) | VID(12); here
        // PCP=5, DEI=0, VID=0 — the priority-tagged-VLAN-0 shape
        // that #2145 mis-parsed.
        frame.extend_from_slice(&0x8100u16.to_be_bytes());
        frame.extend_from_slice(&(0x5u16 << 13).to_be_bytes());
    }
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    let l3 = frame.len();
    let ihl_bytes = ihl as usize * 4;
    // IPv4 header: version/IHL, then the fixed 20-byte base header,
    // then `ihl_bytes - 20` NOP option bytes.
    frame.push(0x40 | ihl);
    frame.push(0x00);
    let total_len = (ihl_bytes + 20) as u16; // IP header + 20-byte TCP
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, PROTO_TCP, 0x00, 0x00]);
    frame.extend_from_slice(&Ipv4Addr::new(192, 0, 2, 10).octets());
    frame.extend_from_slice(&Ipv4Addr::new(198, 51, 100, 20).octets());
    // IPv4 options to reach `ihl_bytes`. When options are present
    // (ihl > 5) the first option is an actual LSRR (Loose Source
    // Route, option type 131) so the `ip-source-route` screen fires.
    // #2973 made that screen require a real LSRR/SSRR option (the
    // extractor decodes the options TLVs) instead of dropping on any
    // ihl > 5, so a NOP-only options region no longer trips it. The
    // remaining bytes stay NOP (0x01); the extractor detects the
    // source-route option from the kind byte alone.
    frame.resize(l3 + ihl_bytes, 0x01);
    if ihl > 5 {
        frame[l3 + 20] = 131; // LSRR
    }
    let ip_csum = checksum16(&frame[l3..l3 + ihl_bytes]);
    frame[l3 + 10..l3 + 12].copy_from_slice(&ip_csum.to_be_bytes());
    // TCP SYN.
    let l4 = frame.len();
    frame.extend_from_slice(&49152u16.to_be_bytes());
    frame.extend_from_slice(&443u16.to_be_bytes());
    frame.extend_from_slice(&1u32.to_be_bytes()); // seq
    frame.extend_from_slice(&0u32.to_be_bytes()); // ack
    frame.extend_from_slice(&[0x50, TCP_FLAG_SYN, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00]);
    recompute_l4_checksum_ipv4(&mut frame[l3..], ihl_bytes, PROTO_TCP, false)
        .expect("tcp checksum");
    let _ = l4;
    frame
}

#[derive(Clone, Copy)]
enum Vlan {
    None,
    PriorityTagged,
}

/// Metadata mirroring the shim contract for the frame built above:
/// tagged frames carry `ingress_vlan_present = 1` with
/// `ingress_vlan_id = 0` (priority tag) and `l3_offset = 18`;
/// untagged frames carry `present = 0`, `l3_offset = 14`.
fn tcp_v4_syn_meta_with_l2(frame: &[u8], vlan: Vlan) -> UserspaceDpMeta {
    let (l3, present): (u16, u8) = match vlan {
        Vlan::None => (14, 0),
        Vlan::PriorityTagged => (18, 1),
    };
    UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 24,
        ingress_vlan_id: 0,
        ingress_pcp: if present != 0 { 5 } else { 0 },
        ingress_vlan_present: present,
        l3_offset: l3,
        l4_offset: l3 + 20,
        payload_offset: l3 + 40,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        tcp_flags: TCP_FLAG_SYN,
        ..UserspaceDpMeta::default()
    }
}

/// #5806: a ScreenState carrying ONLY an unresolved profile reference — the
/// tolerant-load shape where the `security screen` definitions are gone
/// entirely but a zone still names one. No resolved profile exists, so
/// `has_profiles()` is false.
fn missing_only_screen() -> ScreenState {
    let mut screen = ScreenState::new();
    let mut missing = FxHashMap::default();
    missing.insert(
        "lan".to_string(),
        UnresolvedProfileRef {
            profile: "ghost".to_string(),
            alarm_without_drop: false,
        },
    );
    screen.update_missing_profiles(missing);
    screen
}

/// #5806: an unresolved reference for `lan` ALONGSIDE a resolved profile for a
/// different zone, so `has_profiles()` is true and the screen stage actually
/// runs for the `lan` packet.
fn missing_plus_resolved_screen() -> ScreenState {
    let mut profiles = FxHashMap::default();
    profiles.insert(
        "other".to_string(),
        ScreenProfile {
            source_route: true,
            ..ScreenProfile::default()
        },
    );
    let mut screen = ScreenState::new();
    screen.update_profiles(profiles);
    let mut missing = FxHashMap::default();
    missing.insert(
        "lan".to_string(),
        UnresolvedProfileRef {
            profile: "ghost".to_string(),
            alarm_without_drop: false,
        },
    );
    screen.update_missing_profiles(missing);
    screen
}

/// #12875: profiles resolving ONLY `wan` — `nat_snapshot`'s other zone —
/// so the GLOBAL stage gates (`has_screen_state()` / `has_profiles()`) arm
/// while `lan` (the fixture's ifindex-24 zone) has no screen configuration
/// at all: one screened zone, one unscreened zone.
fn wan_only_profiles() -> FxHashMap<String, ScreenProfile> {
    let mut profiles = FxHashMap::default();
    profiles.insert(
        "wan".to_string(),
        ScreenProfile {
            source_route: true,
            ..ScreenProfile::default()
        },
    );
    profiles
}

/// Screen state with only the IP source-route check armed. The
/// check fires on an actual LSRR/SSRR option decoded from the IPv4
/// options region (post-#2973) read from the frame at the computed
/// L3 offset, so the verdict is a direct probe of whether the screen
/// stage parsed the IP header at the right offset.
fn source_route_screen() -> ScreenState {
    let mut profiles = FxHashMap::default();
    profiles.insert(
        "lan".to_string(),
        ScreenProfile {
            source_route: true,
            ..ScreenProfile::default()
        },
    );
    let mut screen = ScreenState::new();
    screen.update_profiles(profiles);
    screen
}

fn syn_cookie_screen() -> ScreenState {
    let mut profiles = FxHashMap::default();
    profiles.insert(
        "lan".to_string(),
        ScreenProfile {
            syn_flood_threshold: 1,
            syn_cookie: true,
            ..ScreenProfile::default()
        },
    );
    let mut screen = ScreenState::new();
    screen.update_profiles(profiles);
    screen.update_syn_cookie_master_key(Some([0x42; 16]));
    screen
}

#[test]
fn session_miss_ack_stage_invokes_syn_cookie_runtime_validation() {
    let mut screen = syn_cookie_screen();
    let forwarding = build_forwarding_state(&super::super::test_fixtures::nat_snapshot());
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("reth1.0"),
        ifindex: 24,
    };
    let binding_lookup = WorkerBindingLookup::default();
    let mirror_targets = MirrorTargetMap::default();
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();

    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let (event_handle, event_rx) = crate::event_stream::test_worker_handle(
        8,
        DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let __pptp_control_7699 =
        std::sync::Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let worker_ctx = WorkerContext {
        pptp_control: &__pptp_control_7699,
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
        event_stream: Some(&event_handle),
        local_tunnel_deliveries: &local_tunnel_deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };

    let client = Ipv4Addr::new(192, 0, 2, 10);
    let server = Ipv4Addr::new(198, 51, 100, 20);
    let syn_frame = tcp_v4_frame(client, server, 49152, 443, TCP_FLAG_SYN, 1, 0);
    let syn_meta = tcp_v4_meta(&syn_frame, TCP_FLAG_SYN);
    let syn_flow =
        parse_session_flow_from_bytes(&syn_frame, syn_meta).expect("session flow from SYN");
    let syn_info = extract_screen_info(
        &syn_frame,
        syn_meta.addr_family,
        syn_meta.protocol,
        syn_meta.tcp_flags,
        syn_meta.pkt_len,
        syn_flow.src_ip,
        syn_flow.dst_ip,
        syn_flow.forward_key.src_port,
        syn_flow.forward_key.dst_port,
        syn_meta.l3_offset as usize,
    )
    .expect("valid SYN frame parses");

    assert_eq!(
        screen.check_packet_with_zone_id("lan", TEST_LAN_ZONE_ID, &syn_info, TEST_NOW_SECS),
        ScreenVerdict::Pass
    );
    let _challenge =
        match screen.check_packet_with_zone_id("lan", TEST_LAN_ZONE_ID, &syn_info, TEST_NOW_SECS) {
            ScreenVerdict::SynCookieChallenge(challenge) => challenge,
            other => panic!("expected SYN-cookie challenge, got {other:?}"),
        };

    let invalid_ack_frame = tcp_v4_frame(client, server, 49152, 443, TCP_FLAG_ACK, 2, 0xdead_beef);
    let invalid_ack_meta = tcp_v4_meta(&invalid_ack_frame, TCP_FLAG_ACK);
    let invalid_ack_flow = parse_session_flow_from_bytes(&invalid_ack_frame, invalid_ack_meta)
        .expect("session flow from invalid ACK");
    let mut invalid_counters = BatchCounters::default();

    assert!(matches!(
        stage_screen_syn_cookie_ack_on_session_miss(
            Some(&invalid_ack_flow),
            &invalid_ack_frame,
            invalid_ack_meta,
            None,
            TEST_NOW_NS,
            TEST_NOW_SECS,
            &mut screen,
            &mut invalid_counters,
            &worker_ctx,
        ),
        StageOutcome::RecycleAndContinue
    ));
    assert!(
        invalid_counters.touched,
        "invalid cookie ACK must be counted as a screen drop"
    );
    assert_eq!(invalid_counters.screen_drops, 1);
    assert_eq!(invalid_counters.syn_cookie_ack_invalid, 1);
    assert_eq!(
        invalid_counters.screen_reason_drops
            [crate::screen::screen_reason_drop_index("syn-cookie-invalid").unwrap()],
        1,
        "bad-MAC drops have their own indexed reason"
    );
    let screen_event = event_rx
        .try_recv()
        .expect("screen-drop event")
        .decode_dataplane_event()
        .expect("screen-drop payload");
    assert_eq!(screen_event.kind, DataplaneEventKind::ScreenDrop);
    assert_eq!(screen_event.ingress_zone_id, TEST_LAN_ZONE_ID as u16);
    assert_eq!(screen_event.ingress_ifindex, 24);
    assert_eq!(screen_event.screen_id, 1 << 14);
    assert_eq!(event_handle.dataplane_event_stats().screen_drop.sent, 1);

    let challenge =
        match screen.check_packet_with_zone_id("lan", TEST_LAN_ZONE_ID, &syn_info, TEST_NOW_SECS) {
            ScreenVerdict::SynCookieChallenge(challenge) => challenge,
            other => panic!("invalid ACK must not install SYN-cookie bypass, got {other:?}"),
        };

    let ack_frame = tcp_v4_frame(
        client,
        server,
        49152,
        443,
        TCP_FLAG_ACK,
        2,
        challenge.cookie_isn.wrapping_add(1),
    );
    let ack_meta = tcp_v4_meta(&ack_frame, TCP_FLAG_ACK);
    let ack_flow =
        parse_session_flow_from_bytes(&ack_frame, ack_meta).expect("session flow from ACK");
    let mut counters = BatchCounters::default();

    assert!(matches!(
        stage_screen_syn_cookie_ack_on_session_miss(
            Some(&ack_flow),
            &ack_frame,
            ack_meta,
            None,
            TEST_NOW_NS,
            TEST_NOW_SECS,
            &mut screen,
            &mut counters,
            &worker_ctx,
        ),
        StageOutcome::Continue(SynCookieAckOutcome::Validated)
    ));
    assert!(
        counters.touched,
        "valid cookie ACK must be counted without counting a screen drop"
    );
    assert_eq!(counters.screen_drops, 0);
    assert_eq!(counters.syn_cookie_ack_valid, 1);
    assert!(
        event_rx.try_recv().is_err(),
        "valid cookie ACK must not emit a screen-drop event"
    );

    assert_eq!(
        screen.check_packet_with_zone_id("lan", TEST_LAN_ZONE_ID, &syn_info, TEST_NOW_SECS),
        ScreenVerdict::SynCookieBypass,
        "poll-stage session-miss ACK handling must invoke SYN-cookie validation"
    );
    // #9419 re-anchor. This used to assert that the SECOND matching SYN is
    // challenged again — "validated SYN-cookie bypass must be single-use".
    // Single-use was the defect: the validated ACK is answered with a RST, so
    // the client's next SYN comes from a NEW ephemeral port on a NEW
    // connection, and a single-use entry has already been burned by the
    // reconnect that follows. What this cell is actually FOR — that the poll
    // stage invokes SYN-cookie validation at all — is the assertion above.
    // The bound is kept here in the form that survives: the bypass is scoped
    // to the validated CLIENT, so a different source is still challenged.
    let mut reconnect = syn_info.clone();
    reconnect.src_port = 49153;
    assert_eq!(
        screen.check_packet_with_zone_id("lan", TEST_LAN_ZONE_ID, &reconnect, TEST_NOW_SECS),
        ScreenVerdict::SynCookieBypass,
        "the validated client's post-RST reconnect must be admitted (#9419)"
    );
    let mut other_source = syn_info.clone();
    other_source.src_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99));
    other_source.src_port = 49154;
    assert!(
        matches!(
            screen.check_packet_with_zone_id("lan", TEST_LAN_ZONE_ID, &other_source, TEST_NOW_SECS),
            ScreenVerdict::SynCookieChallenge(_)
        ),
        "the SYN-cookie bypass must not widen past the validated client"
    );
}

// #5806 (binds the "policy evaluation is unaffected" claim, and records a second
// finding). The Go-side status text and metric HELP assert that when a zone's
// screen profile reference does not resolve, "no screen checks are applied to
// this zone; policy evaluation is unaffected". Go cannot demonstrate that — the
// decision lives here — so it is bound at the stage where it is decidable.
//
// What "policy evaluation is unaffected" MEANS at this seam: the stage must
// return `StageOutcome::Continue(ScreenCheckOutcome::Pass)` — the EXACT variant,
// not merely `Continue(_)`. `Continue` alone is too weak: its sibling payload
// `ScreenCheckOutcome::SynCookieChallenge` also continues, but the caller then
// answers the packet with a challenge instead of carrying it on to policy, so
// `Continue(_)` would accept an outcome that does NOT satisfy the claim.
// `RecycleAndContinue` is the drop outcome.
//
// The second subtest records a REAL GAP found while binding this, filed as
// #6860. It is NOT a property of this change: `stage_screen_check`
// short-circuits on `!screen.has_profiles()` (poll_stages.rs), and
// `has_profiles()` is `!self.zones.is_empty()` — the RESOLVED map only. So when
// the `security screen` stanza is absent ENTIRELY, which is exactly the
// tolerant-load shape that strands a reference, the stage returns before
// `maybe_warn_missing_profile` can run and THE RATE-LIMITED RUNTIME WARN
// specifically cannot fire. Stated precisely: other reporting still exists
// (tolerant-load configuration warnings, daemon logging), so this is NOT "no
// diagnostic anywhere" — it is that the runtime dataplane WARN #5806 relies on
// is unreachable in that configuration.
//
// Asserting `warns == 0` alone would bind NOTHING: zero is also the failure
// default if the missing-profile threading were deleted outright or
// `update_missing_profiles` were a no-op. The subtest therefore ARMS the gate
// afterwards on the SAME state — adding a resolved profile for an unrelated
// zone, leaving the `lan` reference untouched — and requires the warn to
// appear. That pair distinguishes "the gate suppresses a working mechanism"
// from "there is no mechanism".
//
// #6860 has since been FIXED, and the second subtest is inverted rather than
// deleted: the gate now asks has_screen_state() (something to enforce OR
// something to report) instead of has_profiles() (something to enforce). The
// recorded gap became the assertion that it is closed, plus a negative control
// that an EMPTY state still short-circuits -- without which widening the gate to
// an unconditional true would satisfy everything else here.
//
// RED on revert: make the missing-profile None branch drop instead of pass and
// the first subtest fails; revert the gate to has_profiles() and the #6860
// subtest fails; widen has_screen_state() to always-true and the negative
// control fails.
#[test]
fn unresolved_screen_profile_zone_continues_to_policy_5806() {
    let forwarding = build_forwarding_state(&super::super::test_fixtures::nat_snapshot());
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("reth1.0"),
        ifindex: 24,
    };
    let binding_lookup = WorkerBindingLookup::default();
    let mirror_targets = MirrorTargetMap::default();
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();

    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let (event_handle, _event_rx) = crate::event_stream::test_worker_handle(
        8,
        DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let __pptp_control_7699 =
        std::sync::Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let worker_ctx = WorkerContext {
        pptp_control: &__pptp_control_7699,
        ident: &ident,
        binding_lookup: &binding_lookup,
        forwarding: &forwarding,
        mirror_targets: &mirror_targets,
        ha_state: &ha_state,
        forwarding_active_rgs: &*EMPTY_FWD_ACTIVE_RGS_16217,
        dynamic_neighbors: &dynamic_neighbors,
        shared_sessions: &shared_sessions,
        shared_nat_sessions: &shared_nat_sessions,
        shared_forward_wire_sessions: &shared_forward_wire_sessions,
        shared_owner_rg_indexes: &shared_owner_rg_indexes,
        ike_exchanges: &ike_exchanges,
        local_tunnel_deliveries: &local_tunnel_deliveries,
        neighbor_resolver: None,
        slow_path: None,
        event_stream: Some(&event_handle),
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };

    let run = |screen: &mut ScreenState| -> (bool, u64) {
        let frame = tcp_v4_syn_frame_with_l2(Vlan::None, 5);
        let meta = tcp_v4_syn_meta_with_l2(&frame, Vlan::None);
        let flow = parse_session_flow_from_bytes(&frame, meta).expect("session flow from SYN");
        let mut counters = BatchCounters::default();
        let outcome = stage_screen_check(
            Some(&flow),
            &frame,
            meta,
            None,
            TEST_NOW_NS,
            TEST_NOW_SECS,
            screen,
            &mut counters,
            &worker_ctx,
        );
        (
            matches!(outcome, StageOutcome::Continue(ScreenCheckOutcome::Pass)),
            screen.missing_profile_warn_count(),
        )
    };

    // A zone whose profile reference does not resolve, with the screen stage
    // actually running: the packet CONTINUES. It is not dropped and the
    // descriptor is not consumed, so the poll loop goes on to evaluate zone
    // policy — which is precisely what the operator-facing wording claims.
    let mut screen = missing_plus_resolved_screen();
    let (continued, warns) = run(&mut screen);
    assert!(
        continued,
        "#5806: an unresolved screen-profile zone must CONTINUE through the screen          stage (no drop, descriptor not consumed) so policy evaluation still runs"
    );
    assert_eq!(
        warns, 1,
        "the runtime WARN must fire when the stage actually runs for the zone"
    );

    // #6860, FIXED. This subtest recorded the gap and is now inverted.
    //
    // With NO resolved profile anywhere -- the exact tolerant-load shape that
    // strands a reference -- has_profiles() is still false, and that is
    // correct: it answers "is there anything to ENFORCE?". The stage gate no
    // longer asks it. It asks has_screen_state(), which is true when there is
    // something to enforce OR something to REPORT, so the rate-limited runtime
    // WARN now fires in the one configuration it was written for.
    let mut only_missing = missing_only_screen();
    assert!(
        !only_missing.has_profiles(),
        "has_profiles() counts RESOLVED profiles only — an unresolved reference \
         alone must not claim there is something to enforce"
    );
    assert!(
        only_missing.has_screen_state(),
        "#6860: an unresolved reference IS screen state — there is something to \
         report, which is what the stage gate must now ask about"
    );
    let (continued, warns) = run(&mut only_missing);
    assert!(
        continued,
        "the unresolved-reference path must still continue to policy: #6860 makes \
         the stage RUN, and running it must not start dropping packets a zone \
         with no enforceable profile should carry"
    );
    assert_eq!(
        warns, 1,
        "#6860: with every screen definition absent, the runtime WARN must fire. \
         A zone the operator believes is screened and which screens NOTHING is \
         exactly the state this warning exists for, and it is reachable only \
         through the tolerant paths — strict commit rejects a dangling reference"
    );

    // The gate is the DIFFERENCE, not the mechanism. Arming has_profiles() on
    // the SAME state -- adding a resolved profile for an UNRELATED zone, `lan`
    // untouched -- must still warn exactly once. Before #6860 this pair
    // distinguished "the gate suppresses a working mechanism" from "there is no
    // mechanism"; it now guards the other direction, that widening the gate did
    // not double-count.
    let mut armed = FxHashMap::default();
    armed.insert(
        "other".to_string(),
        ScreenProfile {
            source_route: true,
            ..ScreenProfile::default()
        },
    );
    only_missing.update_profiles(armed);
    assert!(
        only_missing.has_profiles(),
        "adding a resolved profile must arm has_profiles()"
    );
    let (_, warns_armed) = run(&mut only_missing);
    assert_eq!(
        warns_armed, 1,
        "the SAME unresolved `lan` reference must warn exactly once with the \
         resolved profile present too — one warn per packet, not one per gate"
    );

    // NEGATIVE CONTROL for the widened gate. An EMPTY state -- nothing resolved,
    // nothing missing -- must still short-circuit. Without this, widening the
    // gate to `true` unconditionally would satisfy every assertion above while
    // running the screen stage for every packet on a box with no screen
    // configuration at all.
    let mut empty = ScreenState::new();
    assert!(
        !empty.has_screen_state(),
        "#6860: an empty screen state must NOT arm the stage — the widened gate \
         must still be false when there is nothing to enforce and nothing to report"
    );
    let (continued_empty, warns_empty) = run(&mut empty);
    assert!(
        continued_empty,
        "an empty screen state must continue to policy"
    );
    assert_eq!(
        warns_empty, 0,
        "an empty screen state has no unresolved reference, so there is nothing \
         to warn about"
    );
}

/// #12875: the screen stages' gates were GLOBAL (`has_screen_state()` in
/// `stage_screen_check`, `has_profiles()` in the session-miss SYN-cookie
/// stage), so with a profile resolved for ONE zone, a DIFFERENT zone with no
/// screen configuration at all still ran `extract_screen_info` and
/// fail-closed its parse error (#2146/#4167): a malformed frame ingressing
/// the unscreened zone was recycled as an `ip-malformed` screen drop and
/// never reached policy — a screen-specific denial manufactured purely by a
/// profile bound to another zone. The one-screened-zone (`wan`) /
/// one-unscreened-zone (`lan`, the fixture's ifindex-24 zone) shape, same
/// truncated IPv4 frame through both stages:
///
/// - the unscreened zone must return the EXACT `Continue(Pass)` variant with
///   no counter and no event;
/// - a zone that IS screened keeps the #2146 fail-close (not weakened);
/// - a zone carrying an UNRESOLVED or INERT reference keeps the #7168/#7888
///   substituted-default fail-close (tolerant doctrine stays fail-closed).
///
/// RED on revert: drop the per-zone gate and the two Pass subtests fail (the
/// stages recycle the frame); widen the gate to resolved-profiles-only and
/// the missing/inert controls fail.
#[test]
fn screen_parse_fail_on_unscreened_zone_passes_12875() {
    let forwarding = build_forwarding_state(&super::super::test_fixtures::nat_snapshot());
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("reth1.0"),
        ifindex: 24,
    };
    let binding_lookup = WorkerBindingLookup::default();
    let mirror_targets = MirrorTargetMap::default();
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();

    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let (event_handle, event_rx) = crate::event_stream::test_worker_handle(
        8,
        DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let __pptp_control_12875 =
        std::sync::Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let worker_ctx = WorkerContext {
        pptp_control: &__pptp_control_12875,
        ident: &ident,
        binding_lookup: &binding_lookup,
        forwarding: &forwarding,
        mirror_targets: &mirror_targets,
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
        event_stream: Some(&event_handle),
        local_tunnel_deliveries: &local_tunnel_deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };

    // Ethernet header + 10 bytes of IPv4 header: 10 bytes short of the
    // mandatory 20-byte base header at l3_off 14, so `extract_screen_info`
    // returns `Err(TruncatedIpv4Header)` (#4167) regardless of zone.
    let mut truncated = Vec::new();
    write_eth_header(
        &mut truncated,
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        [0x00, 0x25, 0x90, 0x12, 0x34, 0x56],
        0,
        0x0800,
    );
    truncated.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x40, 0x00, 64, PROTO_TCP,
    ]);
    let truncated_meta = tcp_v4_meta(&truncated, TCP_FLAG_SYN);
    // The flow-present arm needs a `SessionFlow`; the frame bytes (not the
    // flow) decide the extractor's Err, so parse the flow off a well-formed
    // frame and hand the stage the truncated one.
    let flow_frame = tcp_v4_frame(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(198, 51, 100, 20),
        49152,
        443,
        TCP_FLAG_SYN,
        1,
        0,
    );
    let flow = parse_session_flow_from_bytes(&flow_frame, tcp_v4_meta(&flow_frame, TCP_FLAG_SYN))
        .expect("session flow from well-formed SYN");

    // (stage passed, screen_drops) for one `stage_screen_check` run.
    let run = |screen: &mut ScreenState,
               flow: Option<&SessionFlow>,
               counters: &mut BatchCounters|
     -> bool {
        matches!(
            stage_screen_check(
                flow,
                &truncated,
                truncated_meta,
                None,
                TEST_NOW_NS,
                TEST_NOW_SECS,
                screen,
                counters,
                &worker_ctx,
            ),
            StageOutcome::Continue(ScreenCheckOutcome::Pass)
        )
    };

    // THE DEFECT: `wan` carries the only resolved profile, so the GLOBAL
    // gate is armed; `lan` (ifindex 24) has no screen configuration at all.
    // Pre-#12875 the stage still fail-closed `lan`'s parse error on BOTH
    // the flowless and the flow-backed arm.
    let mut wan_resolved = ScreenState::new();
    wan_resolved.update_profiles(wan_only_profiles());
    let mut counters = BatchCounters::default();
    assert!(
        run(&mut wan_resolved, None, &mut counters),
        "#12875 flowless: a malformed frame on a zone with NO screen state \
         must Continue(Pass) — the profile belongs to another zone"
    );
    assert_eq!(counters.screen_drops, 0, "no screen drop may be recorded");
    assert!(!counters.touched, "no counter batch may be touched");
    let mut counters = BatchCounters::default();
    assert!(
        run(&mut wan_resolved, Some(&flow), &mut counters),
        "#12875 flow-backed: same stage, same frame, same verdict — the \
         extract fail-close must not run for an unscreened zone"
    );
    assert_eq!(counters.screen_drops, 0, "no screen drop may be recorded");
    assert!(
        event_rx.try_recv().is_err(),
        "no screen-drop event may be emitted for an unscreened zone"
    );

    // CONTROL (fail-close preserved): `lan` itself screened. The #2146
    // parse-error drop is untouched by the per-zone gate.
    let mut lan_screened = source_route_screen();
    let mut counters = BatchCounters::default();
    assert!(
        !run(&mut lan_screened, Some(&flow), &mut counters),
        "a screened zone keeps the #2146 fail-close on an unparseable frame"
    );
    assert_eq!(counters.screen_drops, 1);
    let screen_event = event_rx
        .try_recv()
        .expect("screen-drop event for the screened-zone control")
        .decode_dataplane_event()
        .expect("screen-drop payload");
    assert_eq!(screen_event.kind, DataplaneEventKind::ScreenDrop);
    assert_eq!(screen_event.ingress_zone_id, TEST_LAN_ZONE_ID as u16);

    // CONTROL (tolerant doctrine stays fail-closed): `lan` carries an
    // UNRESOLVED reference while `wan` resolves. The #7168 substituted
    // conservative default still drops the unparseable frame.
    let mut missing = missing_plus_resolved_screen();
    let mut counters = BatchCounters::default();
    assert!(
        !run(&mut missing, Some(&flow), &mut counters),
        "#7168: an unresolved reference keeps the substituted-default \
         fail-close — the per-zone gate admits it and the stage still drops"
    );
    assert_eq!(counters.screen_drops, 1);

    // CONTROL (#7888, same doctrine): `lan` carries an INERT reference (a
    // defined profile enabling no check) while `wan` resolves. Same
    // fail-close.
    let mut inert = FxHashMap::default();
    inert.insert(
        "lan".to_string(),
        crate::screen::UnresolvedProfileRef {
            profile: "inert-profile".to_string(),
            alarm_without_drop: false,
        },
    );
    let mut lan_inert = ScreenState::new();
    lan_inert.update_profiles(wan_only_profiles());
    lan_inert.update_inert_profiles(inert);
    let mut counters = BatchCounters::default();
    assert!(
        !run(&mut lan_inert, Some(&flow), &mut counters),
        "#7888: an inert reference keeps the substituted-default fail-close"
    );
    assert_eq!(counters.screen_drops, 1);
}

/// #12875: the session-miss SYN-cookie-ACK stage had the same shape — a
/// GLOBAL `has_profiles()` gate, then an unconditional
/// `extract_screen_info` whose #2146 parse error dropped the frame before
/// the stage ever consulted whether THIS zone had a profile to validate a
/// cookie against. With the profile on `wan` only, a malformed ACK-frame on
/// the unscreened `lan` zone was recycled as a screen drop. The per-zone
/// gate returns the EXACT `Continue(Pass)` variant; the screened-zone
/// control keeps the fail-close.
///
/// RED on revert: drop the per-zone gate and the Pass assertion fails.
#[test]
fn syn_cookie_ack_stage_parse_fail_on_unscreened_zone_passes_12875() {
    let forwarding = build_forwarding_state(&super::super::test_fixtures::nat_snapshot());
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("reth1.0"),
        ifindex: 24,
    };
    let binding_lookup = WorkerBindingLookup::default();
    let mirror_targets = MirrorTargetMap::default();
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();

    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let (event_handle, event_rx) = crate::event_stream::test_worker_handle(
        8,
        DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let __pptp_control_12875 =
        std::sync::Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let worker_ctx = WorkerContext {
        pptp_control: &__pptp_control_12875,
        ident: &ident,
        binding_lookup: &binding_lookup,
        forwarding: &forwarding,
        mirror_targets: &mirror_targets,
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
        event_stream: Some(&event_handle),
        local_tunnel_deliveries: &local_tunnel_deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };

    let mut truncated = Vec::new();
    write_eth_header(
        &mut truncated,
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        [0x00, 0x25, 0x90, 0x12, 0x34, 0x56],
        0,
        0x0800,
    );
    truncated.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x40, 0x00, 64, PROTO_TCP,
    ]);
    let truncated_meta = tcp_v4_meta(&truncated, TCP_FLAG_ACK);
    let ack_frame = tcp_v4_frame(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(198, 51, 100, 20),
        49152,
        443,
        TCP_FLAG_ACK,
        2,
        0xdead_beef,
    );
    let flow = parse_session_flow_from_bytes(&ack_frame, tcp_v4_meta(&ack_frame, TCP_FLAG_ACK))
        .expect("session flow from well-formed ACK");

    let run = |screen: &mut ScreenState, counters: &mut BatchCounters| -> bool {
        matches!(
            stage_screen_syn_cookie_ack_on_session_miss(
                Some(&flow),
                &truncated,
                truncated_meta,
                None,
                TEST_NOW_NS,
                TEST_NOW_SECS,
                screen,
                counters,
                &worker_ctx,
            ),
            StageOutcome::Continue(SynCookieAckOutcome::Pass)
        )
    };

    // THE DEFECT: profile resolved for `wan` only; the malformed ACK on the
    // unscreened `lan` zone must fall through to the ordinary session-miss
    // path, not be dropped by a screen the zone does not have.
    let mut wan_resolved = ScreenState::new();
    wan_resolved.update_profiles(wan_only_profiles());
    let mut counters = BatchCounters::default();
    assert!(
        run(&mut wan_resolved, &mut counters),
        "#12875: a malformed session-miss ACK on a zone with NO screen \
         state must Continue(Pass)"
    );
    assert_eq!(counters.screen_drops, 0, "no screen drop may be recorded");
    assert!(!counters.touched, "no counter batch may be touched");
    assert!(
        event_rx.try_recv().is_err(),
        "no screen-drop event may be emitted for an unscreened zone"
    );

    // CONTROL (fail-close preserved): `lan` itself screened — the stage's
    // #2146 parse-error drop is untouched by the per-zone gate.
    let mut lan_screened = source_route_screen();
    let mut counters = BatchCounters::default();
    assert!(
        !run(&mut lan_screened, &mut counters),
        "a screened zone keeps the #2146 fail-close on an unparseable frame"
    );
    assert_eq!(counters.screen_drops, 1);
    let screen_event = event_rx
        .try_recv()
        .expect("screen-drop event for the screened-zone control")
        .decode_dataplane_event()
        .expect("screen-drop payload");
    assert_eq!(screen_event.kind, DataplaneEventKind::ScreenDrop);
    assert_eq!(screen_event.ingress_zone_id, TEST_LAN_ZONE_ID as u16);
}

/// #2145 regression: a priority-tagged VLAN-0 SYN
/// (`ingress_vlan_present = 1`, `ingress_vlan_id = 0`) must have its
/// IP header parsed at offset 18 by the screen + SYN-cookie stages,
/// not at the untagged offset 14. The screen carries an IPv4 header
/// with IHL = 6 holding an LSRR source-route option, so the
/// `ip-source-route` check fires *iff* the stage reads the IP header
/// (and decodes the option) from the real header at offset 18.
/// Pre-fix (`ingress_vlan_id > 0`) the stage used offset 14, read the
/// 802.1Q TPID byte (0x81) as the IP header → `ip_ihl = 1`,
/// source-route did NOT fire, and the SYN passed. An untagged
/// control frame (with the same IHL-6 header at offset 14) keeps
/// dropping, proving the assertion is not tautological.
///
/// KEEP THIS DOC ADJACENT TO ITS `fn`. #6839 round 2: the #5806 test was
/// inserted between this block and this declaration. Plain `//` comments are
/// whitespace to the parser, so the `///` block kept attaching to whatever item
/// came next — it documented `unresolved_screen_profile_zone_continues_to_policy_5806`
/// as the #2145 VLAN-0 regression and left this test undocumented. The same
/// class was already caught and fixed once in this file during the previous
/// round; it recurs because inserting above a declaration is the natural place
/// to add code and nothing in the build can see the transfer.
#[test]
fn priority_tagged_vlan0_screen_stage_parses_l3_at_offset_18() {
    let forwarding = build_forwarding_state(&super::super::test_fixtures::nat_snapshot());
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("reth1.0"),
        ifindex: 24,
    };
    let binding_lookup = WorkerBindingLookup::default();
    let mirror_targets = MirrorTargetMap::default();
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();

    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let (event_handle, _event_rx) = crate::event_stream::test_worker_handle(
        8,
        DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let __pptp_control_7699 =
        std::sync::Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let worker_ctx = WorkerContext {
        pptp_control: &__pptp_control_7699,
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
        event_stream: Some(&event_handle),
        local_tunnel_deliveries: &local_tunnel_deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };

    // Run one SYN through stage_screen_check and return the verdict
    // (true = dropped) plus the screen_drops delta.
    let run_screen = |vlan: Vlan| -> bool {
        let mut screen = source_route_screen();
        let frame = tcp_v4_syn_frame_with_l2(vlan, 6);
        let meta = tcp_v4_syn_meta_with_l2(&frame, vlan);
        let flow =
            parse_session_flow_from_bytes(&frame, meta).expect("session flow from tagged SYN");
        let mut counters = BatchCounters::default();
        let outcome = stage_screen_check(
            Some(&flow),
            &frame,
            meta,
            None,
            TEST_NOW_NS,
            TEST_NOW_SECS,
            &mut screen,
            &mut counters,
            &worker_ctx,
        );
        matches!(outcome, StageOutcome::RecycleAndContinue)
    };

    // Priority-tagged VID-0 frame: real IP header (IHL 6) sits at
    // offset 18. Post-fix the stage reads it and source-route fires.
    assert!(
        run_screen(Vlan::PriorityTagged),
        "priority-tagged VLAN-0 SYN with IHL=6 must be parsed at \
         offset 18 and dropped by ip-source-route (#2145)"
    );
    // Untagged control: same IHL-6 header at offset 14, still dropped.
    assert!(
        run_screen(Vlan::None),
        "untagged SYN with IHL=6 must still be parsed at offset 14 \
         and dropped by ip-source-route"
    );

    // The same offset bug lives in the SYN-cookie ACK stage. The
    // returning cookie ACK's TCP acknowledgement number is read
    // from the frame at l3_off + ihl*4 + 8; if l3_off is wrong, the
    // cookie ack is read from the wrong bytes and validation fails.
    // Drive a real challenge/validate cycle with priority-tagged
    // VID-0 frames (IHL 5, so the TCP ack sits at offset 18+20+8 =
    // 46). Post-fix the stage reads the correct cookie+1 and
    // returns Validated; pre-fix it read offset 14, parsed garbage,
    // and returned Invalid → RecycleAndContinue.
    let mut cookie_screen = syn_cookie_screen();
    let syn_frame = tcp_v4_syn_frame_with_l2(Vlan::PriorityTagged, 5);
    let syn_meta = tcp_v4_syn_meta_with_l2(&syn_frame, Vlan::PriorityTagged);
    let syn_flow =
        parse_session_flow_from_bytes(&syn_frame, syn_meta).expect("session flow from tagged SYN");
    let syn_info = extract_screen_info(
        &syn_frame,
        syn_meta.addr_family,
        syn_meta.protocol,
        syn_meta.tcp_flags,
        syn_meta.pkt_len,
        syn_flow.src_ip,
        syn_flow.dst_ip,
        syn_flow.forward_key.src_port,
        syn_flow.forward_key.dst_port,
        syn_meta.l3_offset as usize,
    )
    .expect("valid SYN frame parses");
    // First SYN passes; second crosses the flood threshold and
    // mints the cookie challenge (mirrors the SYN-cookie test).
    assert_eq!(
        cookie_screen.check_packet_with_zone_id("lan", TEST_LAN_ZONE_ID, &syn_info, TEST_NOW_SECS),
        ScreenVerdict::Pass
    );
    let challenge = match cookie_screen.check_packet_with_zone_id(
        "lan",
        TEST_LAN_ZONE_ID,
        &syn_info,
        TEST_NOW_SECS,
    ) {
        ScreenVerdict::SynCookieChallenge(challenge) => challenge,
        other => panic!("expected SYN-cookie challenge, got {other:?}"),
    };

    // Returning ACK: priority-tagged VID-0, ack = cookie + 1, with
    // the TCP ack field written at the correct offset-18 layout.
    let ack_frame = {
        let mut f = tcp_v4_syn_frame_with_l2(Vlan::PriorityTagged, 5);
        // l3=18, ihl=20 → TCP at 38, flags byte at 38+13=51, ack
        // field at 38+8=46.
        f[51] = TCP_FLAG_ACK;
        f[46..50].copy_from_slice(&challenge.cookie_isn.wrapping_add(1).to_be_bytes());
        recompute_l4_checksum_ipv4(&mut f[18..], 20, PROTO_TCP, false).expect("tcp checksum");
        f
    };
    let ack_meta = tcp_v4_syn_meta_with_l2(&ack_frame, Vlan::PriorityTagged);
    // The shim contract reports the real protocol/flags; flip the
    // meta's TCP flag to ACK so the stage routes this as a returning
    // ACK (the meta tcp_flags field is set by the parser, not read
    // from the frame's l3 offset).
    let ack_meta = UserspaceDpMeta {
        tcp_flags: TCP_FLAG_ACK,
        ..ack_meta
    };
    let ack_flow =
        parse_session_flow_from_bytes(&ack_frame, ack_meta).expect("session flow from tagged ACK");
    let mut counters = BatchCounters::default();
    assert!(
        matches!(
            stage_screen_syn_cookie_ack_on_session_miss(
                Some(&ack_flow),
                &ack_frame,
                ack_meta,
                None,
                TEST_NOW_NS,
                TEST_NOW_SECS,
                &mut cookie_screen,
                &mut counters,
                &worker_ctx,
            ),
            StageOutcome::Continue(SynCookieAckOutcome::Validated)
        ),
        "priority-tagged VLAN-0 cookie ACK must be parsed at offset \
         18 by the SYN-cookie stage so its TCP ack matches cookie+1 \
         (#2145); pre-fix it read offset 14 and rejected the cookie"
    );
    assert_eq!(
        counters.syn_cookie_ack_valid, 1,
        "the tagged cookie ACK must validate exactly once"
    );
}

// ===================================================================
// #2370 — learned dynamic neighbors must be keyed by the LOGICAL
// (L3 / VLAN sub-interface) ifindex the forwarder looks them up by,
// not the physical/parent ingress ifindex they arrived on.
// ===================================================================

/// Build a `WorkerContext` over the supplied forwarding state and a
/// fresh empty dynamic-neighbor map, returning the map so the test
/// can assert the key the stage inserted under.
///
/// The boxed values are intentionally `Box::leak`'d to obtain the
/// `&'static` borrows the `WorkerContext<'a>` shape requires, instead
/// of threading a dozen owned locals through every call site. The
/// leak is NOT one-shot: a single test binary runs many tests in one
/// process, so each `neighbor_learn_ctx` call adds a small, bounded
/// allocation that persists for the test-binary lifetime. This is
/// test-only and the per-call footprint is tiny (a handful of empty
/// maps + the context struct), so the accumulation is harmless.
fn neighbor_learn_ctx(
    forwarding: &'static ForwardingState,
) -> (&'static WorkerContext<'static>, Arc<ShardedNeighborMap>) {
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let ident = Box::leak(Box::new(BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-0"),
        ifindex: 11,
    }));
    let binding_lookup = Box::leak(Box::new(WorkerBindingLookup::default()));
    let mirror_targets = Box::leak(Box::new(MirrorTargetMap::default()));
    let ha_state = Box::leak(Box::new(BTreeMap::new()));
    let dynamic_neighbors_ref = Box::leak(Box::new(dynamic_neighbors.clone())) as &'static Arc<_>;
    let shared_sessions = Box::leak(Box::new(std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new())));
    let shared_nat_sessions = Box::leak(Box::new(Arc::new(Mutex::new(FastMap::default()))));
    let shared_forward_wire_sessions =
        Box::leak(Box::new(Arc::new(Mutex::new(FastMap::default()))));
    let shared_owner_rg_indexes = Box::leak(Box::new(SharedSessionOwnerRgIndexes::default()));
    let ike_exchanges = Box::leak(Box::new(Arc::new(
        crate::afxdp::forwarding::IkeExchangeTable::new(),
    )));
    let local_tunnel_deliveries =
        Box::leak(Box::new(Arc::new(ArcSwap::from_pointee(BTreeMap::new()))));
    let recent_exceptions = Box::leak(Box::new(Arc::new(Mutex::new(ExceptionEventRing::new()))));
    let last_resolution = Box::leak(Box::new(Arc::new(Mutex::new(None))));
    let peer_worker_commands = Box::leak(Box::new(Vec::new()));
    let rg_epochs = Box::leak(Box::new(std::array::from_fn(|_| AtomicU32::new(0))));
    let __pptp_control_7699 = Box::leak(Box::new(std::sync::Arc::new(
        crate::session::pptp_control::PptpControlInbox::default(),
    )));
    let ctx = Box::leak(Box::new(WorkerContext {
        pptp_control: __pptp_control_7699,
        ident,
        binding_lookup,
        mirror_targets,
        forwarding,
        ha_state,
        forwarding_active_rgs: &*EMPTY_FWD_ACTIVE_RGS_16217,
        dynamic_neighbors: dynamic_neighbors_ref,
        neighbor_resolver: None,
        shared_sessions,
        shared_nat_sessions,
        shared_forward_wire_sessions,
        shared_owner_rg_indexes,
        ike_exchanges,
        slow_path: None,
        event_stream: None,
        local_tunnel_deliveries,
        recent_exceptions,
        last_resolution,
        peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs,
        cold_path_sample_mask: 0xff,
    }));
    (ctx, dynamic_neighbors)
}
fn with_neighbor_learn_ctx_ha<R>(
    forwarding: &ForwardingState,
    ha_state: BTreeMap<i32, crate::afxdp::HAGroupRuntime>,
    run: impl for<'a> FnOnce(&WorkerContext<'a>, &Arc<ShardedNeighborMap>) -> R,
) -> R {
    let ha_state = Box::leak(Box::new(ha_state));
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-0"),
        ifindex: 21,
    };
    let binding_lookup = WorkerBindingLookup::default();
    let mirror_targets = MirrorTargetMap::default();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let pptp_control = Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();

    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let ctx = WorkerContext {
        pptp_control: &pptp_control,
        ident: &ident,
        binding_lookup: &binding_lookup,
        mirror_targets: &mirror_targets,
        forwarding,
        ha_state,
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
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };
    run(&ctx, &dynamic_neighbors)
}

fn with_neighbor_learn_ctx<R>(
    forwarding: &ForwardingState,
    run: impl for<'a> FnOnce(&WorkerContext<'a>, &Arc<ShardedNeighborMap>) -> R,
) -> R {
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-0"),
        ifindex: 11,
    };
    let binding_lookup = WorkerBindingLookup::default();
    let mirror_targets = MirrorTargetMap::default();
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let pptp_control = Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();

    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let ctx = WorkerContext {
        pptp_control: &pptp_control,
        ident: &ident,
        binding_lookup: &binding_lookup,
        mirror_targets: &mirror_targets,
        forwarding,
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
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };
    run(&ctx, &dynamic_neighbors)
}

/// ARP reply frame (untagged) with a configurable sender IP. The
/// stage classifies it as `Reply` and learns `(learn_ifindex,
/// sender_ip) -> sender_mac`.
fn arp_reply_frame(sender_ip: Ipv4Addr, sender_mac: [u8; 6]) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // dst
    f.extend_from_slice(&sender_mac); // src
    f.extend_from_slice(&[0x08, 0x06]); // ethertype ARP
    // htype=1, ptype=0x0800, hlen=6, plen=4, op=2 (reply)
    f.extend_from_slice(&[0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x02]);
    f.extend_from_slice(&sender_mac); // sender mac
    f.extend_from_slice(&sender_ip.octets()); // sender ip
    f.extend_from_slice(&[0x00; 6]); // target mac
    f.extend_from_slice(&[10, 0, 0, 1]); // target ip
    f
}

fn gratuitous_arp_reply_frame(sender_ip: Ipv4Addr, sender_mac: [u8; 6]) -> Vec<u8> {
    let mut frame = arp_reply_frame(sender_ip, sender_mac);
    frame[38..42].copy_from_slice(&sender_ip.octets());
    frame
}

/// Meta for a frame arriving on physical ifindex `parent` with the
/// given `vlan` (0 = untagged). Only the fields the link-layer stage
/// reads (`ingress_ifindex`, `ingress_vlan_id`) matter here.
fn link_layer_meta(parent: u32, vlan: u16) -> UserspaceDpMeta {
    UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: parent,
        ingress_vlan_id: vlan,
        ingress_vlan_present: (vlan != 0) as u8,
        l3_offset: 14,
        ..UserspaceDpMeta::default()
    }
}

/// #2370 fail-on-revert (ARP, VLAN sub-interface). The `nat_snapshot`
/// fixture defines `reth0.80` as logical ifindex 12 on parent
/// ifindex 11 / VLAN 80. An ARP reply arriving on (parent=11,
/// vlan=80) MUST be learned under the LOGICAL ifindex 12 — the key
/// the forwarder's connected-route lookup uses — NOT the physical
/// ifindex 11. If the insert reverts to `meta.ingress_ifindex` the
/// entry lands under (11, ip), `lookup_neighbor_entry` (which probes
/// the logical ifindex 12) misses, and these asserts fail.
#[test]
fn arp_learns_vlan_neighbor_under_logical_ifindex_2370() {
    let forwarding: &'static ForwardingState = Box::leak(Box::new(build_forwarding_state(
        &super::super::test_fixtures::nat_snapshot(),
    )));
    let (ctx, neighbors) = neighbor_learn_ctx(forwarding);

    let sender_ip = Ipv4Addr::new(172, 16, 80, 9);
    let sender_mac = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x09];
    let frame = arp_reply_frame(sender_ip, sender_mac);
    let meta = link_layer_meta(11, 80);

    // Sanity: the fixture really maps (parent=11, vlan=80) -> 12.
    assert_eq!(
        resolve_ingress_logical_ifindex(forwarding, 11, 80),
        Some(12),
        "fixture must map parent ifindex 11 / VLAN 80 to logical 12"
    );

    let outcome = classify(&frame, meta, ctx);
    assert!(matches!(outcome, StageOutcome::RecycleAndContinue));

    // The forwarder looks up by the logical (route egress) ifindex.
    let found = lookup_neighbor_entry(
        forwarding,
        Some(&neighbors),
        12, // logical ifindex (reth0.80)
        IpAddr::V4(sender_ip),
    );
    assert_eq!(
        found.map(|e| e.mac),
        Some(sender_mac),
        "ARP learned on a VLAN sub-interface must be found by the \
         forwarder's LOGICAL-ifindex (12) lookup (#2370); a physical \
         ifindex (11) key would miss here"
    );
    // And it must NOT have landed under the physical/parent ifindex.
    assert!(
        neighbors.get(&(11, IpAddr::V4(sender_ip))).is_none(),
        "the learned entry must not be keyed by the physical/parent \
         ifindex 11 (the bug); only the logical ifindex 12"
    );
}

/// #2370 — a non-VLAN (physical == logical) ARP neighbor still
/// learns under the interface ifindex unchanged. `reth1.0` in the
/// fixture has ifindex 24 and no parent (untagged), so
/// `resolve_ingress_logical_ifindex(24, 0)` resolves to 24 and the
/// learn key equals the lookup key.
#[test]
fn arp_learns_untagged_neighbor_under_same_ifindex_2370() {
    let forwarding: &'static ForwardingState = Box::leak(Box::new(build_forwarding_state(
        &super::super::test_fixtures::nat_snapshot(),
    )));
    let (ctx, neighbors) = neighbor_learn_ctx(forwarding);

    let sender_ip = Ipv4Addr::new(10, 0, 61, 50);
    let sender_mac = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x18];
    let frame = arp_reply_frame(sender_ip, sender_mac);
    let meta = link_layer_meta(24, 0);

    let outcome = classify(&frame, meta, ctx);
    assert!(matches!(outcome, StageOutcome::RecycleAndContinue));

    let found = lookup_neighbor_entry(forwarding, Some(&neighbors), 24, IpAddr::V4(sender_ip));
    assert_eq!(
        found.map(|e| e.mac),
        Some(sender_mac),
        "untagged ARP must learn under the (logical==physical) ifindex 24"
    );
}

/// #10704 fail-on-revert: a one-shot solicited ARP reply installs the live
/// binding, but a later unsolicited gratuitous reply with a different MAC
/// cannot overwrite it. A new local probe still authorizes a real failover.
/// Reverting the ARP stage to unconditional `insert_if_changed` makes the
/// cached MAC assert fail and does not increment the gratuitous-overwrite
/// refusal count.
#[test]
fn unsolicited_gratuitous_arp_reply_preserves_solicited_binding_10704() {
    let forwarding = build_forwarding_state(&super::super::test_fixtures::nat_snapshot());
    with_neighbor_learn_ctx(&forwarding, |ctx, neighbors| {
        let sender_ip = Ipv4Addr::new(10, 0, 61, 50);
        let key = (24, IpAddr::V4(sender_ip));
        let live_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
        let spoofed_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        let meta = link_layer_meta(24, 0);

        neighbors.record_neighbor_probe(key, TEST_NOW_NS - 1);
        assert!(matches!(
            classify(&arp_reply_frame(sender_ip, live_mac), meta, ctx),
            StageOutcome::RecycleAndContinue
        ));
        assert_eq!(neighbors.get(&key).map(|entry| entry.mac), Some(live_mac));

        let refusals_before = neighbors.arp_overwrite_refusals();
        assert!(matches!(
            classify(
                &gratuitous_arp_reply_frame(sender_ip, spoofed_mac),
                meta,
                ctx
            ),
            StageOutcome::RecycleAndContinue
        ));
        assert_eq!(
            neighbors.get(&key).map(|entry| entry.mac),
            Some(live_mac),
            "an unsolicited gratuitous ARP must not replace the solicited live binding"
        );
        assert_eq!(
            neighbors.arp_overwrite_refusals(),
            refusals_before + 1,
            "the refused gratuitous overwrite must be counted for the rate-limited alarm"
        );

        // Re-resolution remains the explicit override path for a genuine
        // link-layer failover.
        let failover_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02];
        neighbors.record_neighbor_probe(key, TEST_NOW_NS);
        assert!(matches!(
            classify(&arp_reply_frame(sender_ip, failover_mac), meta, ctx),
            StageOutcome::RecycleAndContinue
        ));
        assert_eq!(
            neighbors.get(&key).map(|entry| entry.mac),
            Some(failover_mac),
            "a newly solicited reply must retain legitimate MAC-change convergence"
        );
        assert_eq!(
            neighbors.arp_overwrite_refusals(),
            refusals_before + 1,
            "a solicited failover must not count as a gratuitous-overwrite refusal"
        );
    });
}

/// #2370 multi-VLAN no-collision. Two VLAN sub-interfaces (VID 80 and
/// VID 50) share ONE physical parent (ifindex 11) but own distinct
/// logical ifindexes (12 and 13). Both have a connected 172.16.99.0/24,
/// so the SAME on-link neighbor IP can be learned on each VLAN under
/// DISTINCT keys (12, ip) and (13, ip) — proving the logical-ifindex key
/// keeps them apart. Keying by the shared physical ifindex would collapse
/// both into (11, ip) and the second learn would overwrite the first,
/// corrupting one VLAN's neighbor entry.
#[test]
fn arp_two_vlans_same_ip_distinct_logical_keys_2370() {
    let forwarding: &'static ForwardingState =
        Box::leak(Box::new(build_forwarding_state(&two_vlan_snapshot())));
    let (ctx, neighbors) = neighbor_learn_ctx(forwarding);

    assert_eq!(
        resolve_ingress_logical_ifindex(forwarding, 11, 80),
        Some(12),
        "parent 11 / VLAN 80 -> logical 12"
    );
    assert_eq!(
        resolve_ingress_logical_ifindex(forwarding, 11, 50),
        Some(13),
        "parent 11 / VLAN 50 -> logical 13"
    );

    // #15247 (50e1a767fd): on-link on both VLAN logicals, same collision premise.
    let ip = Ipv4Addr::new(172, 16, 99, 99);
    let mac_v80 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x80];
    let mac_v50 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x50];

    // Same physical port (11), same neighbor IP, different VLANs.
    let _ = classify(&arp_reply_frame(ip, mac_v80), link_layer_meta(11, 80), ctx);
    let _ = classify(&arp_reply_frame(ip, mac_v50), link_layer_meta(11, 50), ctx);

    assert_eq!(
        neighbors.get(&(12, IpAddr::V4(ip))).map(|e| e.mac),
        Some(mac_v80),
        "VLAN-80 neighbor must be keyed by logical ifindex 12"
    );
    assert_eq!(
        neighbors.get(&(13, IpAddr::V4(ip))).map(|e| e.mac),
        Some(mac_v50),
        "VLAN-50 neighbor must be keyed by logical ifindex 13 — a \
         physical-ifindex key would collide both into (11, ip)"
    );
    assert!(
        neighbors.get(&(11, IpAddr::V4(ip))).is_none(),
        "neither learn may land under the shared physical ifindex 11"
    );
}

/// #2370 NDP variant. A valid Neighbor Advertisement (hop-limit 255,
/// code 0, valid ICMPv6 checksum, TLLA option) arriving on a VLAN
/// sub-interface must learn its target under the LOGICAL ifindex too.
/// Shares the exact `learn_ifindex` computation with the ARP path.
#[test]
fn ndp_learns_vlan_neighbor_under_logical_ifindex_2370() {
    let forwarding: &'static ForwardingState = Box::leak(Box::new(build_forwarding_state(
        &super::super::test_fixtures::nat_snapshot(),
    )));
    let (ctx, neighbors) = neighbor_learn_ctx(forwarding);

    let (frame, target_ip, target_mac) = ndp_na_frame();
    // Frame is built untagged; the meta declares VLAN 80 on parent
    // 11 (the shim conveys the VLAN out-of-band in meta, not in the
    // already-stripped L2 header for the learn-key decision).
    let meta = link_layer_meta(11, 80);

    let outcome = classify(&frame, meta, ctx);
    assert!(matches!(outcome, StageOutcome::Continue(())));

    let found = lookup_neighbor_entry(forwarding, Some(&neighbors), 12, target_ip);
    assert_eq!(
        found.map(|e| e.mac),
        Some(target_mac),
        "NDP NA learned on a VLAN sub-interface must be found by the \
         forwarder's LOGICAL-ifindex (12) lookup (#2370)"
    );
    assert!(
        neighbors.get(&(11, target_ip)).is_none(),
        "the NDP entry must not be keyed by the physical ifindex 11"
    );
}

/// #6261 outline regression. The ARP-reply and NDP-NA learn-and-program
/// tails were moved out of the inline `stage_link_layer_classify` into
/// dedicated `#[cold] #[inline(never)]` handlers
/// (`outline_arp_reply_learn_and_program` /
/// `outline_ndp_na_learn_and_program`). That is a pure codegen/layout
/// change and MUST remain behavior-preserving: driving a valid ARP reply
/// and a valid NDP NA through the stage must still learn the neighbor
/// under the LOGICAL ifindex AND preserve the ARP-recycle vs NDP-continue
/// dispositions. If the extraction ever drops the learn, mis-passes an
/// argument, or flips a disposition, these asserts fail.
#[test]
fn outlined_arp_ndp_handlers_still_learn_and_program_6261() {
    let forwarding: &'static ForwardingState = Box::leak(Box::new(build_forwarding_state(
        &super::super::test_fixtures::nat_snapshot(),
    )));
    let (ctx, neighbors) = neighbor_learn_ctx(forwarding);

    // ARP reply on VLAN 80 (parent 11 -> logical 12): the outlined ARP
    // handler must learn AND the stage must still recycle the ARP frame.
    let arp_ip = Ipv4Addr::new(172, 16, 80, 61);
    let arp_mac = [0x02, 0x00, 0x00, 0x00, 0x62, 0x61];
    let arp_outcome = classify(
        &arp_reply_frame(arp_ip, arp_mac),
        link_layer_meta(11, 80),
        ctx,
    );
    assert!(
        matches!(arp_outcome, StageOutcome::RecycleAndContinue),
        "ARP frames must still recycle after outlining (#6261)"
    );
    assert_eq!(
        neighbors.get(&(12, IpAddr::V4(arp_ip))).map(|e| e.mac),
        Some(arp_mac),
        "outlined ARP handler must still learn under logical ifindex 12 (#6261)"
    );

    // NDP NA on VLAN 80: the outlined NDP handler must learn AND the
    // stage must still Continue (the NA frame transits).
    let (na_frame, na_ip, na_mac) = ndp_na_frame();
    let na_outcome = classify(&na_frame, link_layer_meta(11, 80), ctx);
    assert!(
        matches!(na_outcome, StageOutcome::Continue(())),
        "NDP NA must still Continue (transit) after outlining (#6261)"
    );
    assert_eq!(
        neighbors.get(&(12, na_ip)).map(|e| e.mac),
        Some(na_mac),
        "outlined NDP handler must still learn under logical ifindex 12 (#6261)"
    );
}

/// A `nat_snapshot`-shaped config with TWO VLAN sub-interfaces on the
/// same physical parent (ifindex 11): `reth0.80` (logical 12, VID 80)
/// and `reth0.50` (logical 13, VID 50). Both share a connected /24.
fn two_vlan_snapshot() -> crate::ConfigSnapshot {
    let mut snap = super::super::test_fixtures::nat_snapshot();
    // #15247 (50e1a767fd): give both logical units the same connected /24,
    // allowing the identical sender IP to exercise each ingress on-link gate.
    let reth0_80 = snap
        .interfaces
        .iter_mut()
        .find(|iface| iface.name == "reth0.80")
        .expect("reth0.80 snapshot interface");
    reth0_80.addresses.push(crate::InterfaceAddressSnapshot {
        family: "inet".to_string(),
        address: "172.16.99.8/24".to_string(),
        scope: 0,
        ..Default::default()
    });
    // Existing reth0.80 already has ifindex 12, parent 11, VID 80.
    snap.interfaces.push(crate::InterfaceSnapshot {
        name: "reth0.50".to_string(),
        zone: "wan".to_string(),
        linux_name: "ge-0-0-0.50".to_string(),
        ifindex: 13,
        parent_ifindex: 11,
        redundancy_group: 1,
        vlan_id: 50,
        hardware_addr: "02:bf:72:00:50:08".to_string(),
        addresses: vec![
            crate::InterfaceAddressSnapshot {
                family: "inet".to_string(),
                address: "172.16.50.8/24".to_string(),
                scope: 0,
                ..Default::default()
            },
            crate::InterfaceAddressSnapshot {
                family: "inet".to_string(),
                address: "172.16.99.50/24".to_string(),
                scope: 0,
                ..Default::default()
            },
        ],
        ..Default::default()
    });
    snap
}

/// Build a minimal but VALID untagged IPv6 Neighbor Advertisement
/// (hop-limit 255, code 0, TLLA option, correct ICMPv6 checksum) and
/// return `(frame, target_ip, target_mac)`. Mirrors the parser-test
/// builder; the checksum is stamped so the strict #2368 NA parser
/// accepts it.
fn ndp_na_frame() -> (Vec<u8>, IpAddr, [u8; 6]) {
    // Default advertised target: fe80::abcd:ef01:0:42 (a legitimate,
    // non-own unicast neighbor). #2851 tests pass an own-IP target.
    ndp_na_frame_with_target([
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0xab, 0xcd, 0xef, 0x01, 0x00, 0x00, 0x00, 0x42,
    ])
}

/// Same builder, but with a caller-supplied advertised target address.
/// Used by the #2851 own-IP anti-poisoning tests to advertise one of
/// the router's OWN configured IPv6 addresses.
fn ndp_na_frame_with_target(target_bytes: [u8; 16]) -> (Vec<u8>, IpAddr, [u8; 6]) {
    ndp_na_frame_with_target_and_mac(target_bytes, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
}

/// #9115: as `ndp_na_frame_with_target`, with the TLLA hardware address chosen
/// by the caller.
///
/// A cell CANNOT get this by rewriting the finished frame's bytes: the builder
/// stamps the ICMPv6 checksum over the TLLA, and the NA parser is strict about
/// it, so a post-hoc edit makes `parse_ndp_neighbor_advert` return None and the
/// cell then passes for the wrong reason — it measures a malformed frame rather
/// than the guard. That is exactly what a first version of the #9115 NDP cells
/// did, and the mutation that should have killed them survived.
fn ndp_na_frame_with_target_and_mac(
    target_bytes: [u8; 16],
    target_mac: [u8; 6],
) -> (Vec<u8>, IpAddr, [u8; 6]) {
    const NEXT_HEADER_ICMPV6: u8 = 58;
    const ICMPV6_TYPE_NA: u8 = 136;
    const NDP_OPT_TARGET_LL: u8 = 2;
    let mut f = Vec::new();
    f.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // dst
    f.extend_from_slice(&target_mac); // src
    f.extend_from_slice(&[0x86, 0xdd]); // ethertype IPv6
    let l3_start = 14usize;
    let payload_len = 32u16; // NA(24) + TLLA(8)
    f.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    f.extend_from_slice(&payload_len.to_be_bytes());
    f.push(NEXT_HEADER_ICMPV6);
    f.push(255); // hop limit (required)
    // src ip fe80::abcd:ef01:0:1
    f.extend_from_slice(&[
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0xab, 0xcd, 0xef, 0x01, 0x00, 0x00, 0x00, 0x01,
    ]);
    // dst ip (all-ff placeholder; not validated for unicast target)
    f.extend_from_slice(&[0xff; 16]);
    let l4_start = l3_start + 40;
    f.push(ICMPV6_TYPE_NA);
    f.push(0); // code
    f.extend_from_slice(&[0x00, 0x00]); // checksum placeholder
    f.extend_from_slice(&[0; 4]); // flags
    // target (caller-supplied)
    f.extend_from_slice(&target_bytes);
    // TLLA option
    f.push(NDP_OPT_TARGET_LL);
    f.push(1);
    f.extend_from_slice(&target_mac);
    let packet_end = l3_start + 40 + payload_len as usize;
    // Shared stamper (single source of truth, also used by the #2368
    // parser tests) — the strict NA parser requires a valid checksum.
    super::super::test_fixtures::stamp_icmpv6_checksum(&mut f, l3_start, l4_start, packet_end);
    (f, IpAddr::V6(Ipv6Addr::from(target_bytes)), target_mac)
}

/// #2790 fail-on-revert (ARP). A valid unicast on-subnet sender IS
/// learned; an ARP reply whose sender protocol address is unspecified
/// (`0.0.0.0`), the limited broadcast (`255.255.255.255`), or
/// multicast (`224.0.0.1`) is NOT learned — the frame is still
/// recycled (ARP never transits) but no neighbor write occurs.
///
/// Reverting the `neighbor_ip_is_learnable(arp.sender_ip)` gate in
/// `stage_link_layer_classify` caches the bad sender IPs, so the
/// "must NOT be present" asserts fail RED. The valid-unicast assert
/// keeps the gate from over-rejecting a legitimate neighbor.
#[test]
fn arp_invalid_sender_ip_not_learned_2790() {
    let forwarding: &'static ForwardingState = Box::leak(Box::new(build_forwarding_state(
        &super::super::test_fixtures::nat_snapshot(),
    )));
    let (ctx, neighbors) = neighbor_learn_ctx(forwarding);

    // reth1.0 is logical==physical ifindex 24 (untagged) in 10.0.61.0/24.
    let meta = link_layer_meta(24, 0);

    // 1) Valid unicast on-subnet sender — MUST be learned.
    let good_ip = Ipv4Addr::new(10, 0, 61, 50);
    let good_mac = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x18];
    let outcome = classify(&arp_reply_frame(good_ip, good_mac), meta, ctx);
    assert!(matches!(outcome, StageOutcome::RecycleAndContinue));
    assert_eq!(
        neighbors.get(&(24, IpAddr::V4(good_ip))).map(|e| e.mac),
        Some(good_mac),
        "a valid unicast on-subnet ARP sender must be learned (#2790 \
         gate must not over-reject)"
    );

    // 2) Illegitimate senders — each recycled but NEVER cached.
    for bad_ip in [
        Ipv4Addr::new(0, 0, 0, 0),         // unspecified
        Ipv4Addr::new(255, 255, 255, 255), // limited broadcast
        Ipv4Addr::new(224, 0, 0, 1),       // multicast
        Ipv4Addr::new(127, 0, 0, 1),       // loopback
    ] {
        let bad_mac = [0x02, 0x00, 0x00, 0x00, 0xba, 0xad];
        let outcome = classify(&arp_reply_frame(bad_ip, bad_mac), meta, ctx);
        // ARP is always recycled (it never transits the firewall).
        assert!(
            matches!(outcome, StageOutcome::RecycleAndContinue),
            "ARP reply with sender {bad_ip} must still be recycled"
        );
        assert!(
            neighbors.get(&(24, IpAddr::V4(bad_ip))).is_none(),
            "ARP reply claiming illegitimate sender {bad_ip} must NOT be \
             cached (#2790 cache-pollution gate)"
        );
    }
}

/// #2790 direct predicate coverage — `neighbor_ip_is_learnable`
/// accepts only legitimate unicast addresses (the contract the ARP /
/// NDP learn sites rely on).
#[test]
fn neighbor_ip_is_learnable_rejects_non_unicast_2790() {
    // Learnable unicast.
    assert!(neighbor_ip_is_learnable(IpAddr::V4(Ipv4Addr::new(
        10, 0, 61, 50
    ))));
    assert!(neighbor_ip_is_learnable(IpAddr::V6(Ipv6Addr::from([
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0xab, 0xcd, 0xef, 0x01, 0x00, 0x00, 0x00, 0x42,
    ]))));
    // Rejected IPv4 classes.
    assert!(!neighbor_ip_is_learnable(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
    assert!(!neighbor_ip_is_learnable(IpAddr::V4(Ipv4Addr::BROADCAST)));
    assert!(!neighbor_ip_is_learnable(IpAddr::V4(Ipv4Addr::new(
        224, 0, 0, 1
    ))));
    assert!(!neighbor_ip_is_learnable(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    // Rejected IPv6 classes (no broadcast in v6).
    assert!(!neighbor_ip_is_learnable(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
    assert!(!neighbor_ip_is_learnable(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(!neighbor_ip_is_learnable(IpAddr::V6(Ipv6Addr::new(
        0xff02, 0, 0, 0, 0, 0, 0, 1
    ))));
}

/// #2851 fail-on-revert (ARP own-IP anti-poisoning). An ARP reply
/// claiming one of the router's OWN configured interface IPs
/// (`reth1.0` = 10.0.61.1 in the `nat_snapshot` fixture) must NOT be
/// learned — neither into `dynamic_neighbors` nor (by extension) the
/// kernel ARP table. A legitimate NON-own neighbor on the same
/// interface must still learn unchanged (the own-IP gate must not
/// over-reject). The frame is still recycled (ARP never transits).
///
/// Reverting the `!worker_ctx.forwarding.owns_configured_ip(...)`
/// guard in `stage_link_layer_classify` caches `(24, 10.0.61.1) ->
/// attacker_mac`, so the "must NOT be present" assert fails RED; the
/// non-own learn assert keeps the gate honest.
#[test]
fn arp_own_ip_reply_not_learned_2851() {
    let forwarding: &'static ForwardingState = Box::leak(Box::new(build_forwarding_state(
        &super::super::test_fixtures::nat_snapshot(),
    )));
    // The router's own reth1.0 (lan zone, ifindex 24) IPv4 must be in
    // the local-delivery set — the authoritative own-IP set this gate
    // reuses. (The wan reth0.80 IP is excluded as an interface-mode
    // SNAT translated address, which is why we assert on the lan IP.)
    let own_ip = Ipv4Addr::new(10, 0, 61, 1);
    assert!(
        forwarding.owns_configured_ip(IpAddr::V4(own_ip)),
        "test precondition: reth1.0 10.0.61.1 must be a configured \
         own IP in local_v4"
    );
    let (ctx, neighbors) = neighbor_learn_ctx(forwarding);
    let meta = link_layer_meta(24, 0);

    // 1) Spoofed reply claiming the router's OWN IP — must NOT learn.
    let attacker_mac = [0x02, 0x00, 0x00, 0x00, 0xba, 0xad];
    let outcome = classify(&arp_reply_frame(own_ip, attacker_mac), meta, ctx);
    assert!(
        matches!(outcome, StageOutcome::RecycleAndContinue),
        "an ARP reply (even an own-IP one) is still recycled"
    );
    assert!(
        neighbors.get(&(24, IpAddr::V4(own_ip))).is_none(),
        "an ARP reply claiming the router's OWN configured IP must NOT \
         be learned (#2851 anti-poisoning gate)"
    );

    // 2) A legitimate NON-own neighbor on the same interface still
    //    learns — the own-IP gate must not over-reject.
    let good_ip = Ipv4Addr::new(10, 0, 61, 50);
    let good_mac = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x18];
    let _ = classify(&arp_reply_frame(good_ip, good_mac), meta, ctx);
    assert_eq!(
        neighbors.get(&(24, IpAddr::V4(good_ip))).map(|e| e.mac),
        Some(good_mac),
        "a legitimate non-own ARP neighbor must still be learned"
    );
}

/// #2851 fail-on-revert (NDP NA own-IP anti-poisoning). A Neighbor
/// Advertisement advertising one of the router's OWN configured IPv6
/// addresses (`reth1.0` = 2001:559:8585:ef00::1) must NOT be learned.
/// A legitimate non-own NA still learns. Mirrors the ARP test above.
#[test]
fn ndp_own_ip_advert_not_learned_2851() {
    let forwarding: &'static ForwardingState = Box::leak(Box::new(build_forwarding_state(
        &super::super::test_fixtures::nat_snapshot(),
    )));
    let own_v6_bytes = [
        0x20, 0x01, 0x05, 0x59, 0x85, 0x85, 0xef, 0x00, 0, 0, 0, 0, 0, 0, 0, 0x01,
    ];
    let own_v6 = IpAddr::V6(Ipv6Addr::from(own_v6_bytes));
    assert!(
        forwarding.owns_configured_ip(own_v6),
        "test precondition: reth1.0 2001:559:8585:ef00::1 must be a \
         configured own IP in local_v6"
    );
    let (ctx, neighbors) = neighbor_learn_ctx(forwarding);
    // reth1.0 is untagged logical==physical ifindex 24; the NA learn
    // resolves to ifindex 24 too. (The own-IP gate is global, so the
    // exact learn ifindex is immaterial to the rejection.)
    let meta = link_layer_meta(24, 0);

    // 1) NA advertising the router's OWN IPv6 — must NOT learn.
    let (frame, target_ip, _mac) = ndp_na_frame_with_target(own_v6_bytes);
    assert_eq!(target_ip, own_v6, "frame target must be the own IPv6");
    let outcome = classify(&frame, meta, ctx);
    assert!(matches!(outcome, StageOutcome::Continue(())));
    assert!(
        neighbors.get(&(24, own_v6)).is_none(),
        "an NDP NA advertising the router's OWN configured IPv6 must \
         NOT be learned (#2851 anti-poisoning gate)"
    );

    // 2) A legitimate non-own NA still learns (own-IP gate must not
    //    over-reject). The default `ndp_na_frame()` advertises
    //    fe80::abcd:ef01:0:42 (non-own).
    let (good_frame, good_target, good_mac) = ndp_na_frame();
    assert!(
        !forwarding.owns_configured_ip(good_target),
        "the default NA target must be a non-own neighbor"
    );
    let _ = classify(&good_frame, meta, ctx);
    assert_eq!(
        neighbors.get(&(24, good_target)).map(|e| e.mac),
        Some(good_mac),
        "a legitimate non-own NDP NA neighbor must still be learned"
    );
}

/// Flip the RFC 4861 §4.4 Override (O) bit ON in an already-built NA
/// frame and re-stamp its ICMPv6 checksum (the strict parser rejects a
/// bad checksum). The flags byte sits at `l4_start + 4` = 58 for the
/// untagged `ndp_na_frame_with_target` layout (l3=14, l4=54).
fn set_na_override(frame: &mut [u8]) {
    frame[58] |= 0x20;
    super::super::test_fixtures::stamp_icmpv6_checksum(frame, 14, 54, 86);
}

/// Flip the Solicited (S) bit ON alongside Override (#11069).
fn set_na_override_solicited(frame: &mut [u8]) {
    frame[58] |= 0x20 | 0x40;
    super::super::test_fixtures::stamp_icmpv6_checksum(frame, 14, 54, 86);
}

/// #4475 fail-on-revert (NDP NA Override honoring). An NA with
/// Override=0 MUST NOT overwrite a cached neighbor entry that maps to a
/// DIFFERENT link-layer address — the unsolicited-NA next-hop hijack
/// primitive. An NA with Override=1 (a legitimate link-layer-address
/// change announcement per §7.2.6) still updates it. Reverting the
/// `!na.override_flag && existing-differing` skip in
/// `stage_link_layer_classify` lets the Override=0 NA overwrite the
/// live entry, failing the "unchanged" assert RED.
#[test]
fn ndp_na_override0_does_not_overwrite_live_differing_lla_4475() {
    let forwarding: &'static ForwardingState = Box::leak(Box::new(build_forwarding_state(
        &super::super::test_fixtures::nat_snapshot(),
    )));
    let (ctx, neighbors) = neighbor_learn_ctx(forwarding);
    let meta = link_layer_meta(24, 0);

    // Default NA target fe80::abcd:ef01:0:42 (non-own, learnable),
    // advertised LLA aa:bb:cc:dd:ee:ff.
    let (frame_ov0, target, na_mac) = ndp_na_frame();
    assert!(!forwarding.owns_configured_ip(target));

    // Pre-seed a LIVE entry with a DIFFERENT MAC (a legitimately
    // resolved gateway) — the entry a poison would try to hijack.
    let live_mac = [0x02, 0x00, 0x00, 0x00, 0x0a, 0x0a];
    assert_ne!(live_mac, na_mac);
    neighbors.insert((24, target), NeighborEntry { mac: live_mac });

    // 1) Override=0 (default) NA advertising a DIFFERENT MAC — must be
    //    refused; the live entry is left untouched. The NA frame still
    //    transits (Continue).
    let outcome = classify(&frame_ov0, meta, ctx);
    assert!(matches!(outcome, StageOutcome::Continue(())));
    assert_eq!(
        neighbors.get(&(24, target)).map(|e| e.mac),
        Some(live_mac),
        "an Override=0 NA must NOT overwrite a live entry with a \
         different LLA (#4475 next-hop hijack gate)"
    );

    // 2) SOLICITED Override=1 NA (legitimate §7.2.6 LLA-change
    //    announcement) — must update the binding ONLY after a firewall
    //    probe is recorded (#11069/#19230: wire S=1|O=1 alone without a
    //    local probe token is refused).
    let mut frame_ov1 = frame_ov0.clone();
    set_na_override_solicited(&mut frame_ov1);
    let parsed_ov1 = parser::parse_ndp_neighbor_advert(&frame_ov1).expect("override NA parses");
    assert!(parsed_ov1.override_flag, "test frame must carry Override=1");
    assert!(parsed_ov1.solicited, "test frame must carry Solicited=1");
    neighbors.record_neighbor_probe((24, target), TEST_NOW_NS);
    let outcome = classify(&frame_ov1, meta, ctx);
    assert!(matches!(outcome, StageOutcome::Continue(())));
    assert_eq!(
        neighbors.get(&(24, target)).map(|e| e.mac),
        Some(na_mac),
        "a firewall-solicited Override=1 NA must update the binding (legit LLA change)"
    );
}

/// #11069/#19230 stage proof: an UNSOLICITED Override=1 NA against a live
/// differing LLA is refused AND counted exactly once through the production
/// wiring (map gate + caller report); a firewall-solicited Override=1 NA
/// converges.
#[test]
fn ndp_na_unsolicited_override1_refused_and_counted_once_11069() {
    let forwarding: &'static ForwardingState = Box::leak(Box::new(build_forwarding_state(
        &super::super::test_fixtures::nat_snapshot(),
    )));
    let (ctx, neighbors) = neighbor_learn_ctx(forwarding);
    let meta = link_layer_meta(24, 0);
    let (frame_base, target, na_mac) = ndp_na_frame();
    let live_mac = [0x02, 0x00, 0x00, 0x00, 0x0a, 0x0a];
    assert_ne!(live_mac, na_mac);
    neighbors.insert((24, target), NeighborEntry { mac: live_mac });

    // Unsolicited Override=1 (O bit only): refused, counted once.
    let mut frame_unsol = frame_base.clone();
    set_na_override(&mut frame_unsol);
    let outcome = classify(&frame_unsol, meta, ctx);
    assert!(matches!(outcome, StageOutcome::Continue(())));
    assert_eq!(
        neighbors.get(&(24, target)).map(|e| e.mac),
        Some(live_mac),
        "unsolicited Override=1 must NOT overwrite a live differing LLA"
    );
    assert_eq!(
        neighbors.na_unsolicited_override_refusals(),
        1,
        "exactly one count per refused packet (map + report must not double-count)"
    );

    // Firewall-solicited Override=1 (wire S=1|O=1 + local probe): converges,
    // no further count.
    neighbors.record_neighbor_probe((24, target), TEST_NOW_NS);
    let mut frame_sol = frame_base.clone();
    set_na_override_solicited(&mut frame_sol);
    let outcome = classify(&frame_sol, meta, ctx);
    assert!(matches!(outcome, StageOutcome::Continue(())));
    assert_eq!(
        neighbors.get(&(24, target)).map(|e| e.mac),
        Some(na_mac),
        "firewall-solicited Override=1 must converge legitimate failover"
    );
    assert_eq!(neighbors.na_unsolicited_override_refusals(), 1);
}

/// #19230 fail-on-revert: XSK NDP NA learn MUST NOT trust the wire S flag
/// alone as proof of solicitation. A spoofed wire S=1|O=1 (flags 0x60) NA
/// with no recorded probe against a live differing MAC must be refused and
/// counted (`na_unsolicited_override_refusals`), a MAC-bound probe for the
/// held MAC must still refuse the attacker MAC without losing the held-MAC
/// token, wire S=0|O=1 must be refused even with a key-only probe without
/// burning it, and legitimate failover converges only after
/// `record_neighbor_probe` (consuming the one-shot token so a follow-up
/// spoof is refused).
#[test]
fn ndp_na_wire_solicited_override_without_probe_refused_19230() {
    let forwarding = build_forwarding_state(&super::super::test_fixtures::nat_snapshot());
    with_neighbor_learn_ctx(&forwarding, |ctx, neighbors| {
        let meta = link_layer_meta(24, 0);
        let (frame_base, target, attacker_mac) = ndp_na_frame();
        let key = (24, target);
        let live_mac = [0x02, 0x00, 0x00, 0x00, 0x0a, 0x0a];
        let attacker2_mac = [0x02, 0x00, 0x00, 0x00, 0xde, 0xad];
        assert_ne!(live_mac, attacker_mac);
        assert_ne!(attacker_mac, attacker2_mac);

        neighbors.insert(key, NeighborEntry { mac: live_mac });
        let epoch_before = neighbors.mac_change_epoch_for(&key);
        let gen_before = neighbors.insert_generation();

        // Build wire S=1|O=1 (0x60) NA with attacker TLLA and verify parser flags.
        let mut frame_s1_o1 = frame_base.clone();
        set_na_override_solicited(&mut frame_s1_o1);
        let parsed = parser::parse_ndp_neighbor_advert(&frame_s1_o1).expect("S=1|O=1 NA parses");
        assert!(parsed.override_flag && parsed.solicited);
        assert_eq!(parsed.target_mac, Some(attacker_mac));

        // 1) No probe recorded: wire S=1|O=1 MUST be refused, counted once,
        //    with zero epoch/generation bump.
        assert!(matches!(
            classify(&frame_s1_o1, meta, ctx),
            StageOutcome::Continue(())
        ));
        assert_eq!(
            neighbors.get(&key).map(|e| e.mac),
            Some(live_mac),
            "wire S=1|O=1 NA with no recorded probe must NOT overwrite live binding (#19230)"
        );
        assert_eq!(neighbors.na_unsolicited_override_refusals(), 1);
        assert_eq!(neighbors.mac_change_epoch_for(&key), epoch_before);
        assert_eq!(neighbors.insert_generation(), gen_before);

        // 2) MAC-bound probe for held MAC (`live_mac`, #15097/#19231):
        //    attacker S=1|O=1 MUST still be refused, counted, and must NOT
        //    clobber the held-MAC token.
        neighbors.record_neighbor_probe_for_mac(key, Some(live_mac), TEST_NOW_NS);
        assert!(matches!(
            classify(&frame_s1_o1, meta, ctx),
            StageOutcome::Continue(())
        ));
        assert_eq!(neighbors.get(&key).map(|e| e.mac), Some(live_mac));
        assert_eq!(neighbors.na_unsolicited_override_refusals(), 2);
        assert!(
            neighbors.peek_arp_reply_solicited_for_mac(&key, Some(live_mac), TEST_NOW_NS),
            "refused differing-MAC NA must leave held-MAC probe token intact"
        );

        // 3) Key-only probe recorded, but wire S=0|O=1 (unsolicited on wire):
        //    still refused, counted, and must NOT burn the key-only probe token.
        neighbors.record_neighbor_probe(key, TEST_NOW_NS);
        let mut frame_s0_o1 = frame_base.clone();
        set_na_override(&mut frame_s0_o1);
        assert!(matches!(
            classify(&frame_s0_o1, meta, ctx),
            StageOutcome::Continue(())
        ));
        assert_eq!(neighbors.get(&key).map(|e| e.mac), Some(live_mac));
        assert_eq!(neighbors.na_unsolicited_override_refusals(), 3);
        assert!(
            neighbors.peek_arp_reply_solicited_for_mac(&key, Some(attacker_mac), TEST_NOW_NS),
            "refused wire S=0|O=1 NA must not consume the live key-only probe token"
        );

        // 4) Wire S=1|O=1 WITH the recorded key-only probe: converges, bumps
        //    shard epoch, and does not increment refusal counter.
        assert!(matches!(
            classify(&frame_s1_o1, meta, ctx),
            StageOutcome::Continue(())
        ));
        assert_eq!(
            neighbors.get(&key).map(|e| e.mac),
            Some(attacker_mac),
            "firewall-solicited S=1|O=1 NA must converge after record_neighbor_probe"
        );
        assert_eq!(neighbors.mac_change_epoch_for(&key), epoch_before + 1);
        assert_eq!(neighbors.na_unsolicited_override_refusals(), 3);

        // 5) One-shot token consumption: an immediate follow-up wire S=1|O=1
        //    NA with a third MAC MUST be refused within the same 5s window.
        let target_bytes = match target {
            IpAddr::V6(v6) => v6.octets(),
            IpAddr::V4(_) => unreachable!(),
        };
        let (mut frame_followup, _, _) =
            ndp_na_frame_with_target_and_mac(target_bytes, attacker2_mac);
        set_na_override_solicited(&mut frame_followup);
        assert!(matches!(
            classify(&frame_followup, meta, ctx),
            StageOutcome::Continue(())
        ));
        assert_eq!(
            neighbors.get(&key).map(|e| e.mac),
            Some(attacker_mac),
            "one-shot probe token must be consumed on convergence"
        );
        assert_eq!(neighbors.na_unsolicited_override_refusals(), 4);
    });
}

/// #19230 companion: first learn after `record_neighbor_probe` consumes the
/// one-shot probe token so an immediate follow-up spoofed `S=1|O=1` NA
/// cannot hijack the freshly-learned IPv6 neighbor.
#[test]
fn ndp_na_first_learn_consumes_probe_and_blocks_followup_spoof_19230() {
    let forwarding = build_forwarding_state(&super::super::test_fixtures::nat_snapshot());
    with_neighbor_learn_ctx(&forwarding, |ctx, neighbors| {
        let meta = link_layer_meta(24, 0);
        let target_bytes = [
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0xab, 0xcd, 0xef, 0x01, 0x00, 0x00, 0x00, 0x92,
        ];
        let legit_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let spoof_mac = [0x02, 0x66, 0x77, 0x88, 0x99, 0xaa];
        let (mut legit_frame, target, _) =
            ndp_na_frame_with_target_and_mac(target_bytes, legit_mac);
        let (mut spoof_frame, _, _) = ndp_na_frame_with_target_and_mac(target_bytes, spoof_mac);
        set_na_override_solicited(&mut legit_frame);
        set_na_override_solicited(&mut spoof_frame);
        let key = (24, target);

        neighbors.record_neighbor_probe(key, TEST_NOW_NS);
        assert!(matches!(
            classify(&legit_frame, meta, ctx),
            StageOutcome::Continue(())
        ));
        assert_eq!(neighbors.get(&key).map(|e| e.mac), Some(legit_mac));
        assert_eq!(neighbors.na_unsolicited_override_refusals(), 0);

        // Follow-up spoof inside the same 5s window must be refused.
        assert!(matches!(
            classify(&spoof_frame, meta, ctx),
            StageOutcome::Continue(())
        ));
        assert_eq!(
            neighbors.get(&key).map(|e| e.mac),
            Some(legit_mac),
            "first learn must consume the probe token so follow-up S=1|O=1 spoof fails"
        );
        assert_eq!(neighbors.na_unsolicited_override_refusals(), 1);
    });
}

/// #19230/#13661 companion: a same-MAC NDP NA refresh MUST NOT consume an
/// active probe token, so a subsequent solicited failover NA still converges.
#[test]
fn ndp_na_same_mac_refresh_preserves_probe_token_19230() {
    let forwarding = build_forwarding_state(&super::super::test_fixtures::nat_snapshot());
    with_neighbor_learn_ctx(&forwarding, |ctx, neighbors| {
        let meta = link_layer_meta(24, 0);
        let target_bytes = [
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0xab, 0xcd, 0xef, 0x01, 0x00, 0x00, 0x00, 0x93,
        ];
        let live_mac = [0x02, 0x10, 0x20, 0x30, 0x40, 0x50];
        let failover_mac = [0x02, 0x10, 0x20, 0x30, 0x40, 0x51];
        let (mut same_frame, target, _) = ndp_na_frame_with_target_and_mac(target_bytes, live_mac);
        let (mut failover_frame, _, _) =
            ndp_na_frame_with_target_and_mac(target_bytes, failover_mac);
        set_na_override_solicited(&mut same_frame);
        set_na_override_solicited(&mut failover_frame);
        let key = (24, target);

        neighbors.insert(key, NeighborEntry { mac: live_mac });
        neighbors.record_neighbor_probe(key, TEST_NOW_NS);

        // Same-MAC refresh must not consume the token.
        assert!(matches!(
            classify(&same_frame, meta, ctx),
            StageOutcome::Continue(())
        ));
        assert_eq!(neighbors.get(&key).map(|e| e.mac), Some(live_mac));
        assert!(neighbors.peek_arp_reply_solicited(&key, TEST_NOW_NS));

        // Failover NA consumes the preserved token and converges.
        assert!(matches!(
            classify(&failover_frame, meta, ctx),
            StageOutcome::Continue(())
        ));
        assert_eq!(neighbors.get(&key).map(|e| e.mac), Some(failover_mac));
        assert_eq!(neighbors.na_unsolicited_override_refusals(), 0);
    });
}

/// #19230 static-table parity: a live IPv6 neighbor present ONLY in
/// `forwarding.neighbors` (absent from `dynamic_neighbors`, e.g. static
/// snapshot or post-`bulk_remove_manager_keys`) MUST NOT be hijacked by an
/// unsolicited `S=1|O=1` or `S=0|O=0` NA, a same-MAC NA MUST NOT program
/// `NUD_STALE` into the kernel (preserving `NUD_PERMANENT`/`NUD_REACHABLE`),
/// and a firewall-solicited `S=1|O=1` NA after `record_neighbor_probe`
/// converges cleanly.
#[test]
fn ndp_na_static_only_neighbor_protected_and_no_stale_downgrade_19230() {
    let mut forwarding = build_forwarding_state(&super::super::test_fixtures::nat_snapshot());
    let target_bytes = [
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0xab, 0xcd, 0xef, 0x01, 0x00, 0x00, 0x00, 0x94,
    ];
    let live_mac = [0x02, 0x20, 0x30, 0x40, 0x50, 0x60];
    let attacker_mac = [0x02, 0xde, 0xad, 0xbe, 0xef, 0x01];
    let failover_mac = [0x02, 0x20, 0x30, 0x40, 0x50, 0x61];
    let (same_base, target, _) = ndp_na_frame_with_target_and_mac(target_bytes, live_mac);
    let (atk_base, _, _) = ndp_na_frame_with_target_and_mac(target_bytes, attacker_mac);
    let (mut failover_frame, _, _) = ndp_na_frame_with_target_and_mac(target_bytes, failover_mac);
    set_na_override_solicited(&mut failover_frame);

    let key = (24, target);
    forwarding
        .neighbors
        .insert(key, NeighborEntry { mac: live_mac });

    with_neighbor_learn_ctx(&forwarding, |ctx, neighbors| {
        let meta = link_layer_meta(24, 0);
        assert!(
            neighbors.get(&key).is_none(),
            "precondition: neighbor exists ONLY in static forwarding.neighbors"
        );
        let epoch_before = neighbors.mac_change_epoch_for(&key);

        // 1) Unsolicited S=1|O=1 with attacker MAC and no probe: refused and
        //    counted once, dynamic_neighbors remains empty, no epoch bump.
        let mut atk_s1_o1 = atk_base.clone();
        set_na_override_solicited(&mut atk_s1_o1);
        assert!(matches!(
            classify(&atk_s1_o1, meta, ctx),
            StageOutcome::Continue(())
        ));
        assert!(
            neighbors.get(&key).is_none(),
            "unsolicited S=1|O=1 NA must not hijack a static-only neighbor (#19230)"
        );
        assert_eq!(neighbors.na_unsolicited_override_refusals(), 1);
        assert_eq!(neighbors.mac_change_epoch_for(&key), epoch_before);

        // 2) Unsolicited S=0|O=0 with attacker MAC and no probe: silently
        //    refused (no extra counter bump), dynamic_neighbors remains empty.
        assert!(matches!(
            classify(&atk_base, meta, ctx),
            StageOutcome::Continue(())
        ));
        assert!(
            neighbors.get(&key).is_none(),
            "S=0|O=0 NA must not hijack a static-only neighbor (#19230)"
        );
        assert_eq!(neighbors.na_unsolicited_override_refusals(), 1);
        assert_eq!(neighbors.mac_change_epoch_for(&key), epoch_before);

        // 3) Same-MAC NA on static-only neighbor: no-op (no dynamic shadow,
        //    no kernel NUD_STALE program through neigh_limiter).
        let mut same_s1_o1 = same_base.clone();
        set_na_override_solicited(&mut same_s1_o1);
        let mut neigh_limiter = KernelNeighborProgramLimiter::new();
        assert!(matches!(
            stage_link_layer_classify(&same_s1_o1, meta, TEST_NOW_NS, &mut neigh_limiter, ctx),
            StageOutcome::Continue(())
        ));
        assert!(neighbors.get(&key).is_none());
        assert_eq!(neighbors.na_unsolicited_override_refusals(), 1);
        assert_eq!(neighbors.mac_change_epoch_for(&key), epoch_before);
        // If stage_link_layer_classify had programmed `(key, live_mac)`,
        // `should_program(key, live_mac, true, TEST_NOW_NS)` would return
        // `false` (owning way already holds `live_mac`). Returning `true`
        // proves no NUD_STALE kernel program was triggered.
        assert!(
            neigh_limiter.should_program(key, live_mac, true, TEST_NOW_NS),
            "same-MAC NA on a static-only neighbor must not program NUD_STALE"
        );

        // 4) Firewall-solicited S=1|O=1 after record_neighbor_probe: converges
        //    into dynamic_neighbors, bumps shard epoch, and consumes the token.
        neighbors.record_neighbor_probe(key, TEST_NOW_NS);
        assert!(matches!(
            classify(&failover_frame, meta, ctx),
            StageOutcome::Continue(())
        ));
        assert_eq!(neighbors.get(&key).map(|e| e.mac), Some(failover_mac));
        assert_eq!(neighbors.mac_change_epoch_for(&key), epoch_before + 1);
        assert_eq!(neighbors.na_unsolicited_override_refusals(), 1);
        assert!(!neighbors.peek_arp_reply_solicited(&key, TEST_NOW_NS));
    });
}

/// #15247 (A66-03) FAIL-ON-REVERT: off-link ARP senders / NA targets are
/// not learned; on-link and link-local controls still learn, and the
/// XSK-learned entries age out without kernel backing.
#[test]
fn off_link_arp_na_not_learned_and_xsk_learn_ages_15247() {
    let forwarding = build_forwarding_state(&super::super::test_fixtures::nat_snapshot());
    with_neighbor_learn_ctx(&forwarding, |ctx, neighbors| {
        let meta = link_layer_meta(24, 0);
        let mac = [0x02, 0x00, 0x00, 0x00, 0x15, 0x47];
        let off_ip = Ipv4Addr::new(10, 0, 99, 50);
        assert!(matches!(
            classify(&arp_reply_frame(off_ip, mac), meta, ctx),
            StageOutcome::RecycleAndContinue
        ));
        assert!(
            neighbors.get(&(24, IpAddr::V4(off_ip))).is_none(),
            "off-link ARP sender must not be learned (#15247)"
        );
        let on_ip = Ipv4Addr::new(10, 0, 61, 50);
        assert!(matches!(
            classify(&arp_reply_frame(on_ip, mac), meta, ctx),
            StageOutcome::RecycleAndContinue
        ));
        assert_eq!(
            neighbors.get(&(24, IpAddr::V4(on_ip))).map(|e| e.mac),
            Some(mac)
        );
        let (off_frame, off_target, _) = ndp_na_frame_with_target([
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99,
        ]);
        assert!(matches!(
            classify(&off_frame, meta, ctx),
            StageOutcome::Continue(())
        ));
        assert!(
            neighbors.get(&(24, off_target)).is_none(),
            "off-link NA target must not be learned (#15247)"
        );
        let (on_frame, on_target, on_mac) = ndp_na_frame_with_target([
            0x20, 0x01, 0x05, 0x59, 0x85, 0x85, 0xef, 0x00, 0, 0, 0, 0, 0, 0, 0, 0x42,
        ]);
        assert!(matches!(
            classify(&on_frame, meta, ctx),
            StageOutcome::Continue(())
        ));
        assert_eq!(neighbors.get(&(24, on_target)).map(|e| e.mac), Some(on_mac));
        let (ll_frame, ll_target, ll_mac) = ndp_na_frame();
        assert!(matches!(
            classify(&ll_frame, meta, ctx),
            StageOutcome::Continue(())
        ));
        assert_eq!(neighbors.get(&(24, ll_target)).map(|e| e.mac), Some(ll_mac));
        let removed = neighbors.age_rx_learned_neighbors(
            TEST_NOW_NS
                + super::sharded_neighbor::RX_LEARNED_NEIGHBOR_MAX_AGE_NS
                + super::sharded_neighbor::RX_LEARNED_NEIGHBOR_COALESCE_GRACE_NS,
            super::sharded_neighbor::RX_LEARNED_NEIGHBOR_MAX_AGE_NS,
            &Default::default(),
        );
        assert_eq!(
            removed, 3,
            "XSK ARP/NA learns must age out without kernel backing (#15247)"
        );
    });
}

/// #4475 companion: the Override honor must NOT break legitimate
/// resolution. An Override=0 NA for an ABSENT neighbor (no cached
/// entry) still creates it — the anti-hijack skip only fires when a
/// live entry with a DIFFERENT LLA already exists.
#[test]
fn ndp_na_override0_first_time_learn_still_creates_4475() {
    let forwarding: &'static ForwardingState = Box::leak(Box::new(build_forwarding_state(
        &super::super::test_fixtures::nat_snapshot(),
    )));
    let (ctx, neighbors) = neighbor_learn_ctx(forwarding);
    let meta = link_layer_meta(24, 0);

    // A different non-own learnable target with no pre-seeded entry.
    let target_bytes = [
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0xab, 0xcd, 0xef, 0x01, 0x00, 0x00, 0x00, 0x43,
    ];
    let (frame, target, na_mac) = ndp_na_frame_with_target(target_bytes);
    assert!(!forwarding.owns_configured_ip(target));
    assert!(neighbors.get(&(24, target)).is_none());
    assert!(
        !parser::parse_ndp_neighbor_advert(&frame)
            .expect("NA parses")
            .override_flag,
        "the base frame is Override=0"
    );

    let outcome = classify(&frame, meta, ctx);
    assert!(matches!(outcome, StageOutcome::Continue(())));
    assert_eq!(
        neighbors.get(&(24, target)).map(|e| e.mac),
        Some(na_mac),
        "a first-time Override=0 NA learn must still create the entry \
         (#4475 gate must not over-reject legit resolution)"
    );
}

/// #3182 fail-on-revert (ARP own-IP anti-poison, NAT-EXCLUDED interface
/// IP). The `nat_snapshot` fixture has `reth0.80` (wan zone, logical
/// ifindex 12) with IP `172.16.80.8`. The wan zone is an interface-mode
/// SNAT `to_zone`, so `nat_translated_local_exclusions` strips
/// `172.16.80.8` from `local_v4` (it lands in `interface_nat_v4`). Under
/// #2851 the anti-poison gate read `local_v4`, so an ARP reply claiming
/// the router's OWN WAN IP was NOT rejected — it was learned + written to
/// the kernel ARP table. The #3182 gate is driven from the NAT-decoupled
/// `configured_iface_v4` set, so it is now REJECTED.
///
/// Reverting `owns_configured_ip` to the NAT-excluded `local_v4` set
/// (`self.local_v4.contains(&v4)`) makes the "must NOT be present" assert
/// fail RED (172.16.80.8 is not in `local_v4`); the non-own learn assert
/// keeps the gate honest.
#[test]
fn arp_nat_excluded_wan_ip_not_learned_3182() {
    let forwarding: &'static ForwardingState = Box::leak(Box::new(build_forwarding_state(
        &super::super::test_fixtures::nat_snapshot(),
    )));
    let wan_ip = Ipv4Addr::new(172, 16, 80, 8);
    // Precondition that distinguishes #3182 from #2851: the WAN/SNAT IP
    // is NAT-excluded from local_v4 yet IS an owned interface IP via the
    // decoupled set. (If this IP were in local_v4 the test would not
    // prove the decoupling.)
    assert!(
        !forwarding.local_v4.contains(&wan_ip),
        "test precondition: the interface-mode-SNAT WAN IP must be \
         NAT-excluded from local_v4"
    );
    assert!(
        forwarding.owns_configured_ip(IpAddr::V4(wan_ip)),
        "the WAN IP must be owned via the decoupled configured_iface_v4 set"
    );
    let (ctx, neighbors) = neighbor_learn_ctx(forwarding);
    // Arrive on (parent=11, vlan=80) → logical reth0.80 (ifindex 12).
    let meta = link_layer_meta(11, 80);

    // 1) Spoofed reply claiming the router's OWN WAN IP — must NOT learn.
    let attacker_mac = [0x02, 0x00, 0x00, 0x00, 0xba, 0xad];
    let outcome = classify(&arp_reply_frame(wan_ip, attacker_mac), meta, ctx);
    assert!(matches!(outcome, StageOutcome::RecycleAndContinue));
    assert!(
        neighbors.get(&(12, IpAddr::V4(wan_ip))).is_none(),
        "an ARP reply claiming the router's OWN NAT-excluded WAN IP must \
         NOT be learned (#3182)"
    );
    assert!(
        neighbors.get(&(11, IpAddr::V4(wan_ip))).is_none(),
        "and not under the physical/parent ifindex either"
    );

    // 2) A legitimate NON-own neighbor on the same VLAN still learns.
    let good_ip = Ipv4Addr::new(172, 16, 80, 9);
    let good_mac = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x09];
    let _ = classify(&arp_reply_frame(good_ip, good_mac), meta, ctx);
    assert_eq!(
        neighbors.get(&(12, IpAddr::V4(good_ip))).map(|e| e.mac),
        Some(good_mac),
        "a legitimate non-own ARP neighbor on the WAN VLAN must still learn"
    );
}

/// #3182 — same NAT-excluded own-IP anti-poison, NDP NA / IPv6 side.
/// `reth0.80`'s IPv6 `2001:559:8585:80::8` is NAT-excluded from
/// `local_v6` (interface-mode SNAT to_zone), so the #2851 gate did not
/// reject an NA advertising it. The #3182 decoupled set does.
#[test]
fn ndp_nat_excluded_wan_ip_not_learned_3182() {
    let forwarding: &'static ForwardingState = Box::leak(Box::new(build_forwarding_state(
        &super::super::test_fixtures::nat_snapshot(),
    )));
    let wan_v6_bytes = [
        0x20, 0x01, 0x05, 0x59, 0x85, 0x85, 0x00, 0x80, 0, 0, 0, 0, 0, 0, 0, 0x08,
    ];
    let wan_v6 = IpAddr::V6(Ipv6Addr::from(wan_v6_bytes));
    assert!(
        !forwarding.local_v6.contains(&Ipv6Addr::from(wan_v6_bytes)),
        "test precondition: the SNAT WAN IPv6 must be NAT-excluded from \
         local_v6"
    );
    assert!(
        forwarding.owns_configured_ip(wan_v6),
        "the WAN IPv6 must be owned via the decoupled configured_iface_v6 set"
    );
    let (ctx, neighbors) = neighbor_learn_ctx(forwarding);
    let meta = link_layer_meta(11, 80);

    let (frame, target_ip, _mac) = ndp_na_frame_with_target(wan_v6_bytes);
    assert_eq!(target_ip, wan_v6, "frame target must be the own WAN IPv6");
    let outcome = classify(&frame, meta, ctx);
    assert!(matches!(outcome, StageOutcome::Continue(())));
    assert!(
        neighbors.get(&(12, wan_v6)).is_none() && neighbors.get(&(11, wan_v6)).is_none(),
        "an NDP NA advertising the router's OWN NAT-excluded WAN IPv6 must \
         NOT be learned (#3182)"
    );
}

/// #3182 fail-on-revert (RX source-MAC learn path own-IP anti-poison).
/// `learn_dynamic_neighbor` (the #1787 RX learn, reached via
/// `stage_parse_flow_and_learn`) caches `(ingress_ifindex, flow.src_ip)
/// -> src_mac` from every transit packet's source. An attacker can spoof
/// a packet whose SOURCE is one of the router's own interface IPs. The
/// #3182 guard rejects such a learn before the `learn_pair_if_changed`
/// insert; a non-own source still caches.
///
/// Removing the `if forwarding.owns_configured_ip(src_ip) { return; }`
/// guard at the top of `learn_dynamic_neighbor` makes the "own-IP must
/// NOT be present" asserts fail RED; the non-own assert keeps it honest.
#[test]
fn rx_learn_own_wan_ip_rejected_3182() {
    let forwarding = build_forwarding_state(&super::super::test_fixtures::nat_snapshot());
    let neighbors = Arc::new(ShardedNeighborMap::default());

    let wan_ip = Ipv4Addr::new(172, 16, 80, 8);
    let own_wan = IpAddr::V4(wan_ip);
    assert!(
        !forwarding.local_v4.contains(&wan_ip),
        "test precondition: the WAN IP is NAT-excluded from local_v4"
    );
    assert!(
        forwarding.owns_configured_ip(own_wan),
        "the WAN IP is owned via the decoupled set"
    );

    // 1) Spoofed transit packet sourced FROM the router's own WAN IP —
    //    must NOT be cached under either the physical (11) or logical
    //    (12) ifindex.
    let attacker_mac = [0x02, 0x00, 0x00, 0x00, 0xba, 0xad];
    crate::afxdp::neighbor_dispatch::learn_dynamic_neighbor(
        &forwarding,
        &neighbors,
        11,
        80,
        own_wan,
        attacker_mac,
    );
    assert!(
        neighbors.get(&(12, own_wan)).is_none() && neighbors.get(&(11, own_wan)).is_none(),
        "the RX learn path must reject an own-IP source (#3182)"
    );

    // 2) A non-own transit source still caches (under the logical
    //    ifindex 12, the route-egress key).
    let good = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 9));
    let good_mac = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x09];
    crate::afxdp::neighbor_dispatch::learn_dynamic_neighbor(
        &forwarding,
        &neighbors,
        11,
        80,
        good,
        good_mac,
    );
    assert_eq!(
        neighbors.get(&(12, good)).map(|e| e.mac),
        Some(good_mac),
        "a non-own RX-learned source must still cache (#3182 guard must \
         not over-reject)"
    );
}

/// #4889 fail-on-revert (RX source-MAC learn path illegitimate source-IP
/// CLASS anti-poison). The #1787 RX learn path (`learn_dynamic_neighbor`,
/// reached via `stage_parse_flow_and_learn`) derives the neighbor identity
/// from a LIVE transit frame's L3 source. Before #4889 it validated only
/// the Ethernet source-MAC class and the own-IP overlap (#3182) — NOT the
/// source-IP class. A packet with a unicast source MAC but a spoofed source
/// IP whose class can never name a real next-hop (loopback / multicast /
/// limited-broadcast / unspecified, v4 and v6) therefore seeded an
/// impossible `(ingress_ifindex, spoofed_ip) -> src_mac` entry into the
/// userspace `dynamic_neighbors` cache — the same poisoning the ARP-reply
/// and NDP-NA learn arms already reject via `neighbor_ip_is_learnable`
/// (#2790).
///
/// This drives each spoofed class (both address families) with a valid
/// unicast source MAC and asserts NO entry is cached under either the
/// physical (11) or resolved logical (12) ifindex, plus a legitimate
/// unicast source that IS still learned (no over-rejection regression).
///
/// Removing the `if !neighbor_ip_is_learnable(src_ip) { return; }` guard at
/// the top of `learn_dynamic_neighbor` makes every spoofed-class assert
/// fail RED (the illegitimate entry would be inserted); the legitimate-learn
/// assert keeps the guard honest against over-rejection.
#[test]
fn rx_learn_non_unicast_src_ip_rejected_4889() {
    let forwarding = build_forwarding_state(&super::super::test_fixtures::nat_snapshot());
    let neighbors = Arc::new(ShardedNeighborMap::default());

    // A syntactically valid, locally-administered UNICAST source MAC —
    // the source-MAC class gate (frame[6] & 1 == 0) accepts it, so only
    // the source-IP class gate can stop the spoofed learn.
    let unicast_mac = [0x02, 0x00, 0x00, 0x00, 0xba, 0xad];

    // Every illegitimate source-IP class the ARP/NDP paths reject, v4 + v6:
    //   loopback (127/8, ::1), multicast (224/4, ff00::/8),
    //   limited broadcast (255.255.255.255), unspecified (0.0.0.0, ::).
    let spoofed: [IpAddr; 6] = [
        IpAddr::V4(Ipv4Addr::LOCALHOST),                        // 127.0.0.1
        IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),                // multicast
        IpAddr::V4(Ipv4Addr::BROADCAST),                        // 255.255.255.255
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),                      // 0.0.0.0
        IpAddr::V6(Ipv6Addr::LOCALHOST),                        // ::1
        IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)), // ff02::1
    ];

    for src in spoofed {
        // Physical ingress 11 + VLAN 80 resolves the logical (route-egress)
        // ifindex 12 in this fixture — the #3182 test exercises the same
        // key pair. A rejected learn must touch NEITHER key.
        crate::afxdp::neighbor_dispatch::learn_dynamic_neighbor(
            &forwarding,
            &neighbors,
            11,
            80,
            src,
            unicast_mac,
        );
        assert!(
            neighbors.get(&(11, src)).is_none() && neighbors.get(&(12, src)).is_none(),
            "the RX learn path must reject an illegitimate source-IP class \
             ({src}) even with a unicast source MAC (#4889)"
        );
    }

    // A legitimate unicast source is still learned (caches under the
    // resolved logical ifindex 12), proving the class gate does not
    // over-reject.
    let good = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 42));
    let good_mac = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x2a];
    crate::afxdp::neighbor_dispatch::learn_dynamic_neighbor(
        &forwarding,
        &neighbors,
        11,
        80,
        good,
        good_mac,
    );
    assert_eq!(
        neighbors.get(&(12, good)).map(|e| e.mac),
        Some(good_mac),
        "a legitimate unicast RX-learned source must still cache (#4889 \
         guard must not over-reject)"
    );
}

/// #14945: the pre-cache learn in `stage_parse_flow_and_learn` is gated on
/// the per-worker dedup state. A repeat packet from the same source inside
/// the refresh interval must not re-enter the sharded-map learn: the map
/// entry (removed between calls) stays removed and `insert_generation`
/// does not advance, while the first packet after the interval runs the
/// full learn again. The frame is written into a fresh `MmapArea` at
/// addr 0, exactly as the poll loop hands the UMEM descriptor to the
/// stage; the first call learns `(12, src) -> src_mac` under the resolved
/// logical ifindex (parent 11 / VLAN 80 in the `nat_snapshot` fixture).
#[test]
fn pre_cache_learn_skips_sharded_map_inside_dedup_interval_14945() {
    let forwarding = build_forwarding_state(&super::super::test_fixtures::nat_snapshot());
    with_neighbor_learn_ctx(&forwarding, |ctx, neighbors| {
        let src = Ipv4Addr::new(172, 16, 80, 9);
        let src_ip = IpAddr::V4(src);
        let src_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x09];
        let mut frame = tcp_v4_frame(src, Ipv4Addr::new(10, 0, 0, 5), 12345, 443, 0x10, 1, 1);
        // The frame builder writes its own source MAC; stamp the
        // learnable source MAC the dedup key is derived from.
        frame[6..12].copy_from_slice(&src_mac);
        let mut meta = tcp_v4_meta(&frame, 0x10);
        meta.ingress_ifindex = 11;
        meta.ingress_vlan_id = 80;

        let mut area = MmapArea::new(4096).expect("mmap");
        area.slice_mut(0, frame.len())
            .expect("umem slice")
            .copy_from_slice(&frame);
        let desc = crate::xsk_ffi::XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        };
        let t0 = 1_000_000_000u64;
        let mut dedup = LearnedNeighborDedup::default();

        // First packet: full learn lands under the logical ifindex.
        let flow = stage_parse_flow_and_learn(
            &area, desc, &frame, meta, None, true, t0, &mut dedup, ctx, None,
        );
        assert!(flow.is_some(), "fixture frame must parse to a flow");
        assert_eq!(
            neighbors.get(&(12, src_ip)).map(|e| e.mac),
            Some(src_mac),
            "first packet must learn the source neighbor"
        );
        assert!(
            dedup.key.is_some(),
            "the learn must stamp the per-worker dedup state"
        );
        let generation_after_first = neighbors.insert_generation();

        // Remove the learned entry. A gated repeat must NOT recreate it —
        // that is the observable difference between "the sharded-map learn
        // ran" and "the dedup gate skipped it".
        neighbors.remove(&(12, src_ip));
        neighbors.remove(&(11, src_ip));
        let repeat_ns = t0 + super::sharded_neighbor::RX_LEARNED_NEIGHBOR_REFRESH_INTERVAL_NS / 2;
        let flow = stage_parse_flow_and_learn(
            &area, desc, &frame, meta, None, true, repeat_ns, &mut dedup, ctx, None,
        );
        assert!(flow.is_some());
        assert!(
            neighbors.get(&(12, src_ip)).is_none() && neighbors.get(&(11, src_ip)).is_none(),
            "#14945: a dedup-matching repeat inside the refresh interval must \
             skip the sharded-map learn (the removed entry must stay removed)"
        );
        assert_eq!(
            neighbors.insert_generation(),
            generation_after_first,
            "the gated repeat must not advance the neighbor insert generation"
        );

        // After the refresh interval elapses the full learn runs again and
        // recreates the entry.
        let refresh_ns = t0 + super::sharded_neighbor::RX_LEARNED_NEIGHBOR_REFRESH_INTERVAL_NS + 1;
        let flow = stage_parse_flow_and_learn(
            &area, desc, &frame, meta, None, true, refresh_ns, &mut dedup, ctx, None,
        );
        assert!(flow.is_some());
        assert_eq!(
            neighbors.get(&(12, src_ip)).map(|e| e.mac),
            Some(src_mac),
            "once the refresh interval elapses the learn must run again"
        );
    });
}

// ===================================================================
// #3021 / #3022 — the ingress ZONE lookup (zone-pair policy for
// forwarding, and screen/SYN-cookie zone resolution) must key on the
// LOGICAL (VLAN sub-interface) ifindex resolved through
// `resolve_ingress_logical_ifindex`, NOT the raw physical
// `meta.ingress_ifindex`. `ifindex_to_zone_id` is keyed by the logical
// unit ifindex; the parent physical ifindex only ever maps to its
// FIRST sub-interface's zone (forwarding_build/interfaces.rs:77), so a
// parent carrying two VLAN units in DISTINCT zones would evaluate the
// wrong zone — wrong policy (#3021) and the wrong/absent screen
// profile (#3022) — for every unit but the first.
// ===================================================================

/// A snapshot with TWO VLAN sub-interfaces on the same physical parent
/// (ifindex 11) in DISTINCT zones: `reth0.80` (logical 12, VID 80,
/// zone `wan`, the parent's first sub-interface) and `reth0.50`
/// (logical 13, VID 50, zone `lan`). The parent ifindex 11 inherits
/// only the first sub-interface's zone (`wan`), so a physical-keyed
/// lookup for the VID-50 unit returns `wan` instead of its own `lan`.
fn two_vlan_distinct_zone_snapshot() -> crate::ConfigSnapshot {
    let mut snap = super::super::test_fixtures::nat_snapshot();
    // reth0.80 (logical 12, parent 11, VID 80) is already zone "wan".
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
    snap
}

/// #3021 fail-on-revert. `zone_pair_ids_for_flow_with_override` derives
/// the FROM-zone from the ingress ifindex it is handed. The forwarder
/// (poll_descriptor/mod.rs) now resolves the logical ifindex first; this
/// test proves the VID-50 unit's `from_zone` is its OWN `lan`, and that
/// the pre-fix physical-keyed call would return the parent's `wan`. If
/// the fix reverts to `meta.ingress_ifindex as i32`, the "correct"
/// branch below collapses onto the "pre-fix" value and the distinct-zone
/// assert fails RED.
#[test]
fn forwarding_zone_pair_uses_logical_ingress_ifindex_3021() {
    use crate::test_zone_ids::TEST_LAN_ZONE_ID;
    let forwarding = build_forwarding_state(&two_vlan_distinct_zone_snapshot());

    // Fixture sanity: parent 11 / VID 50 -> logical 13 (zone lan);
    // parent 11 / VID 80 -> logical 12 (zone wan).
    assert_eq!(
        resolve_ingress_logical_ifindex(&forwarding, 11, 50),
        Some(13),
        "parent 11 / VLAN 50 must resolve to logical ifindex 13"
    );
    assert_eq!(
        forwarding.ifindex_to_zone_id.get(&13).copied(),
        Some(TEST_LAN_ZONE_ID),
        "logical ifindex 13 (reth0.50) is zone lan"
    );

    // egress is the WAN unit (logical 12) — to_zone is irrelevant here;
    // we only assert the from_zone (ingress) resolution.
    let egress_ifindex = 12;

    // Correct (#3021): classify the VID-50 ingress on the LOGICAL
    // ifindex 13 -> from_zone == lan.
    let logical = resolve_ingress_logical_ifindex(&forwarding, 11, 50).unwrap();
    let (from_correct, _) =
        zone_pair_ids_for_flow_with_override(&forwarding, logical, None, egress_ifindex);
    assert_eq!(
        from_correct, TEST_LAN_ZONE_ID,
        "the VID-50 unit must evaluate its OWN ingress zone (lan)"
    );

    // Pre-fix: classify on the raw PHYSICAL parent ifindex 11 ->
    // from_zone == wan (the parent's first-sub-interface zone). This is
    // the #3021 bug: the VID-50 unit would be policed under wan's
    // zone-pair, not lan's.
    let (from_physical, _) =
        zone_pair_ids_for_flow_with_override(&forwarding, 11, None, egress_ifindex);
    // #7509 RETARGET of the counter-factual, re-expressed rather than deleted --
    // and the new claim is STRICTLY STRONGER than the one it replaces.
    //
    // This reconstructed the pre-#3021 behaviour to prove the fix matters: feed
    // the raw parent 11 to the zone-pair helper and show it yields `wan`, i.e.
    // a DIFFERENT zone from the unit's own `lan`. The contrast was "lan vs some
    // other zone".
    //
    // A contested parent now carries no zone, so the reconstruction yields 0.
    // The counter-factual still does its job -- a physical-keyed implementation
    // still gets the wrong answer for the VID-50 unit -- and the contrast is
    // now "lan vs NO zone", which additionally distinguishes "resolved
    // correctly" from "resolved to some other zone". The old form could not:
    // any two differing values satisfied it.
    assert_eq!(
        from_physical, 0,
        "the raw physical parent ifindex 11 resolves to NO zone, because its \
         units disagree (#7509); a physical-keyed lookup therefore still gets \
         the wrong answer for the VID-50 unit, which is what #3021 fixes"
    );
    assert_ne!(
        from_correct, from_physical,
        "logical-keyed (lan) and physical-keyed (wan) FROM-zones must \
         diverge, proving the fix changes the evaluated zone-pair"
    );
}

/// #3022 fail-on-revert (literal — drives `stage_screen_check`).
/// `source_route_screen()` arms the `ip-source-route` profile ONLY on
/// the `lan` zone. A SYN arriving on the VID-50 unit (logical 13, zone
/// `lan`, parent physical 11) with an IHL-6 IP header must be DROPPED:
/// the stage resolves the logical ifindex 13 -> zone lan -> the armed
/// profile fires. If #3022 reverts to `meta.ingress_ifindex` (physical
/// 11), the lookup returns the parent's first-sub-interface zone `wan`,
/// which has NO profile, the stage returns `Pass`, and the drop assert
/// fails RED. The untagged control (logical == physical) still drops,
/// keeping the assertion non-tautological / preserving non-VLAN behavior.
#[test]
fn screen_zone_lookup_uses_logical_ingress_ifindex_3022() {
    let forwarding = build_forwarding_state(&two_vlan_distinct_zone_snapshot());
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-0"),
        ifindex: 11,
    };
    let binding_lookup = WorkerBindingLookup::default();
    let mirror_targets = MirrorTargetMap::default();
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();

    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let (event_handle, _event_rx) = crate::event_stream::test_worker_handle(
        8,
        DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let __pptp_control_7699 =
        std::sync::Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let worker_ctx = WorkerContext {
        pptp_control: &__pptp_control_7699,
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
        event_stream: Some(&event_handle),
        local_tunnel_deliveries: &local_tunnel_deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };

    // Source-route SYN arriving on the VID-50 unit. The shim strips the
    // VLAN tag and conveys the VID out of band in meta (present=0, l3 at
    // 14), exactly as the ARP/NDP learn tests model it.
    let frame = tcp_v4_syn_frame_with_l2(Vlan::None, 6);
    let mut meta = tcp_v4_syn_meta_with_l2(&frame, Vlan::None);
    meta.ingress_ifindex = 11; // physical parent
    meta.ingress_vlan_id = 50; // -> logical 13 (zone lan)
    let flow =
        parse_session_flow_from_bytes(&frame, meta).expect("session flow from source-route SYN");

    // #20302: drive the SAME production `screen_zone_roles_with_logical` +
    // `stage_screen_check_with_roles` boundary that `poll_descriptor/mod.rs`
    // calls, feeding the frame-resolved logical ifindex rather than the
    // test-only `stage_screen_check` wrapper.
    let mut screen = source_route_screen();
    let mut counters = BatchCounters::default();
    let logical_ingress = crate::afxdp::forwarding::resolve_ingress_logical_ifindex_with_frame(
        worker_ctx.forwarding,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
        &frame,
    )
    .unwrap_or(meta.ingress_ifindex as i32);
    assert_eq!(logical_ingress, 13, "VID-50 must resolve to logical unit 13");
    let roles = screen_zone_roles_with_logical(&worker_ctx, logical_ingress, None, None, &screen);
    let outcome = stage_screen_check_with_roles(
        Some(&flow),
        &frame,
        meta,
        roles,
        TEST_NOW_NS,
        TEST_NOW_SECS,
        &mut screen,
        &mut counters,
        &worker_ctx,
    );
    assert!(
        matches!(outcome, StageOutcome::RecycleAndContinue),
        "the VID-50 unit (logical 13, zone lan) must resolve its OWN \
         lan screen profile and DROP the source-route SYN (#3022/#20302); a \
         physical-keyed lookup resolves zone wan (no profile) and would \
         wrongly Pass"
    );
    assert_eq!(
        counters.screen_drops, 1,
        "exactly one screen drop must be recorded for the VID-50 unit"
    );

    // Negative control (#20302): passing the raw physical parent (11) instead
    // of logical unit (13) resolves zone wan (no screen profile) and Passes,
    // proving the roles boundary is load-bearing.
    let mut screen_phys = source_route_screen();
    let mut counters_phys = BatchCounters::default();
    let phys_roles = screen_zone_roles_with_logical(
        &worker_ctx,
        meta.ingress_ifindex as i32,
        None,
        None,
        &screen_phys,
    );
    let phys_outcome = stage_screen_check_with_roles(
        Some(&flow),
        &frame,
        meta,
        phys_roles,
        TEST_NOW_NS,
        TEST_NOW_SECS,
        &mut screen_phys,
        &mut counters_phys,
        &worker_ctx,
    );
    assert!(
        matches!(phys_outcome, StageOutcome::Continue(ScreenCheckOutcome::Pass)),
        "parent ifindex 11 is zone wan (no screen profile) so substituting physical parent passes"
    );
    assert_eq!(counters_phys.screen_drops, 0);

    // Counterfactual / non-VLAN preservation: the SAME source-route SYN
    // on the UNTAGGED reth1.0 (logical == physical == 24, zone lan) is
    // also dropped — the resolution is identity there, so the fix does
    // not change non-VLAN behavior, and the drop above is not a fluke of
    // a globally-armed profile.
    let mut frame_untagged = tcp_v4_syn_frame_with_l2(Vlan::None, 6);
    let _ = &mut frame_untagged;
    let mut meta_untagged = tcp_v4_syn_meta_with_l2(&frame_untagged, Vlan::None);
    meta_untagged.ingress_ifindex = 24;
    meta_untagged.ingress_vlan_id = 0;
    let flow_untagged = parse_session_flow_from_bytes(&frame_untagged, meta_untagged)
        .expect("session flow from untagged source-route SYN");
    let mut screen2 = source_route_screen();
    let mut counters2 = BatchCounters::default();
    let logical_untagged = crate::afxdp::forwarding::resolve_ingress_logical_ifindex_with_frame(
        worker_ctx.forwarding,
        meta_untagged.ingress_ifindex as i32,
        meta_untagged.ingress_vlan_id,
        &frame_untagged,
    )
    .unwrap_or(meta_untagged.ingress_ifindex as i32);
    let roles_untagged =
        screen_zone_roles_with_logical(&worker_ctx, logical_untagged, None, None, &screen2);
    let outcome_untagged = stage_screen_check_with_roles(
        Some(&flow_untagged),
        &frame_untagged,
        meta_untagged,
        roles_untagged,
        TEST_NOW_NS,
        TEST_NOW_SECS,
        &mut screen2,
        &mut counters2,
        &worker_ctx,
    );
    assert!(
        matches!(outcome_untagged, StageOutcome::RecycleAndContinue),
        "the untagged reth1.0 unit (logical == physical 24, zone lan) \
         still drops the source-route SYN — non-VLAN behavior unchanged"
    );
}

/// Build an untagged IPv4 fragment frame (#3064 tests). `frag_off` is
/// the raw 16-bit fragment-offset field (top 3 bits flags: 0x2000=MF;
/// low 13 bits = offset in 8-byte units). `payload_len` bytes of zeroed
/// L4/data follow the fixed 20-byte IPv4 header. IHL is 5 (no options).
fn ipv4_fragment_frame(frag_off: u16, protocol: u8, payload_len: usize) -> Vec<u8> {
    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        [0x00, 0x25, 0x90, 0x12, 0x34, 0x56],
        0,
        0x0800,
    );
    let l3 = frame.len();
    frame.push(0x45); // IPv4, IHL 5
    frame.push(0x00); // DSCP/ECN
    let total_len = (20 + payload_len) as u16;
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x01]); // identification
    frame.extend_from_slice(&frag_off.to_be_bytes()); // flags + frag offset
    frame.push(64); // TTL
    frame.push(protocol);
    frame.extend_from_slice(&[0x00, 0x00]); // header checksum placeholder
    frame.extend_from_slice(&Ipv4Addr::new(192, 0, 2, 10).octets());
    frame.extend_from_slice(&Ipv4Addr::new(198, 51, 100, 20).octets());
    let ip_csum = checksum16(&frame[l3..l3 + 20]);
    frame[l3 + 10..l3 + 12].copy_from_slice(&ip_csum.to_be_bytes());
    frame.resize(frame.len() + payload_len, 0x00);
    frame
}

/// Metadata for the untagged IPv4 fragment frame above: L3 at offset 14,
/// ingress on ifindex 24 (zone `lan` in `nat_snapshot`). `tcp_flags` is
/// 0 — a non-first fragment carries no L4 header.
fn ipv4_fragment_meta(frame: &[u8], protocol: u8) -> UserspaceDpMeta {
    UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 24,
        ingress_vlan_id: 0,
        ingress_vlan_present: 0,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 34,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol,
        tcp_flags: 0,
        ..UserspaceDpMeta::default()
    }
}

/// Screen profile (zone `lan`) arming the L3 fragment screens
/// (ping-of-death, teardrop, icmp-fragment) PLUS three flow/L4-only
/// screens (land, syn-fin, no-flag). The flow-only screens are armed
/// deliberately: on the flowless non-first-fragment path they MUST NOT
/// run. In particular `land` would drop the placeholder unspecified
/// (src == dst) tuple if the flowless path wrongly invoked the full
/// `check_packet_with_zone_id`, so a PASS on a benign fragment proves
/// the #2344 flowless fast path is preserved (no transport
/// classification, no land/flag screens).
fn fragment_screen() -> ScreenState {
    let mut profiles = FxHashMap::default();
    profiles.insert(
        "lan".to_string(),
        ScreenProfile {
            ping_death: true,
            teardrop: true,
            icmp_fragment: true,
            land: true,
            syn_fin: true,
            no_flag: true,
            ..ScreenProfile::default()
        },
    );
    let mut screen = ScreenState::new();
    screen.update_profiles(profiles);
    screen
}

/// Drive ONE packet through the live `stage_screen_check` against a
/// `nat_snapshot` forwarding state (ifindex 24 -> zone `lan`). Returns
/// `(dropped, screen_drops)`. The whole worker context is built and torn
/// down inside this helper so the #3064 cases below can be independent
/// `#[test]` functions (each observable under fail-on-revert).
fn run_stage_screen(
    screen: &mut ScreenState,
    frame: &[u8],
    meta: UserspaceDpMeta,
    flow: Option<&SessionFlow>,
) -> (bool, u64) {
    let (dropped, drops, _events) = run_stage_screen_capture(screen, frame, meta, flow);
    (dropped, drops)
}

/// #5190: same live drive as `run_stage_screen`, but also DRAINS the
/// worker event stream so a test can assert on the emitted screen-drop
/// event frame (not just the counter). Needed to bind the
/// `screen_parse_error_info_flowless` call site inside the real
/// `stage_screen_check`, not just the constructor in isolation.
fn run_stage_screen_capture(
    screen: &mut ScreenState,
    frame: &[u8],
    meta: UserspaceDpMeta,
    flow: Option<&SessionFlow>,
) -> (
    bool,
    u64,
    Vec<crate::event_stream::codec::DataplaneEventPayload>,
) {
    let forwarding = build_forwarding_state(&super::super::test_fixtures::nat_snapshot());
    run_stage_screen_capture_in(&forwarding, screen, frame, meta, flow)
}

/// #7086: the same live drive, against a CALLER-OWNED forwarding state.
///
/// `run_stage_screen_capture` builds a fresh `ForwardingState` per call, which
/// also means a fresh `FloodCounterStore` per call. That is invisible to a test
/// asserting a verdict, but fatal to one asserting an accumulated per-zone
/// tally: the thread-local accumulator survives across calls while the store it
/// would fold into does not, so there is no run in which N packets and their
/// totals meet. Owning the state lets a test drive the stage repeatedly and
/// then flush ONCE into the store those packets actually accumulated against.
fn run_stage_screen_capture_in(
    forwarding: &ForwardingState,
    screen: &mut ScreenState,
    frame: &[u8],
    meta: UserspaceDpMeta,
    flow: Option<&SessionFlow>,
) -> (
    bool,
    u64,
    Vec<crate::event_stream::codec::DataplaneEventPayload>,
) {
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("reth1.0"),
        ifindex: 24,
    };
    let binding_lookup = WorkerBindingLookup::default();
    let mirror_targets = MirrorTargetMap::default();
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();

    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let (event_handle, event_rx) = crate::event_stream::test_worker_handle(
        8,
        DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let __pptp_control_7699 =
        std::sync::Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let worker_ctx = WorkerContext {
        pptp_control: &__pptp_control_7699,
        ident: &ident,
        binding_lookup: &binding_lookup,
        mirror_targets: &mirror_targets,
        forwarding,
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
        event_stream: Some(&event_handle),
        local_tunnel_deliveries: &local_tunnel_deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };
    let mut counters = BatchCounters::default();
    let outcome = stage_screen_check(
        flow,
        frame,
        meta,
        None,
        TEST_NOW_NS,
        TEST_NOW_SECS,
        screen,
        &mut counters,
        &worker_ctx,
    );
    let events: Vec<crate::event_stream::codec::DataplaneEventPayload> = std::iter::from_fn(|| {
        event_rx
            .try_recv()
            .ok()
            .map(|frame| frame.decode_dataplane_event())
    })
    .flatten()
    .collect();
    (
        matches!(outcome, StageOutcome::RecycleAndContinue),
        counters.screen_drops,
        events,
    )
}

const FRAG_PROTO_UDP: u8 = 17;

/// #3064 fail-on-revert (1/4): a Teardrop non-first fragment (offset 1
/// unit = 8 bytes, MF=0, payload 4 < 8) is DROPPED by the LIVE
/// `stage_screen_check` even though it is flowless (#2344). Restoring the
/// early `Continue(Pass)` on `flow == None` turns this RED.
#[test]
fn flowless_teardrop_fragment_dropped_3064() {
    // #9426: MF=1 (0x2000) so this stays a teardrop under the corrected rule.
    // The fixture was `0x0001` — offset 1 with MF=0, i.e. a LAST fragment
    // carrying 4 bytes, which is LEGAL IP and is no longer dropped. This cell
    // is about the flowless PATH, not about the teardrop boundary, so the
    // trigger is repaired and the claim below is unchanged.
    let frame = ipv4_fragment_frame(0x2001, FRAG_PROTO_UDP, 4);
    let meta = ipv4_fragment_meta(&frame, FRAG_PROTO_UDP);
    assert!(
        parse_session_flow_from_bytes(&frame, meta).is_none(),
        "a non-first fragment must be flowless (#2344) so the live \
         screen stage sees flow == None"
    );
    let mut screen = fragment_screen();
    let (dropped, drops) = run_stage_screen(&mut screen, &frame, meta, None);
    assert!(
        dropped && drops == 1,
        "teardrop non-first fragment (payload < 8) must be DROPPED by \
         the flowless screen path (#3064)"
    );
}

/// #3064 fail-on-revert (2/4): a Ping-of-Death non-first fragment whose
/// offset*8 + total length overflows the 65535 reassembly ceiling is
/// DROPPED. frag_off 0x1FFE -> offset 8190 units -> 65520 bytes;
/// total_len = 20 + 64 = 84 -> 65604 > 65535. Restoring the early
/// `Continue(Pass)` on `flow == None` turns this RED.
#[test]
fn flowless_ping_of_death_fragment_dropped_3064() {
    let frame = ipv4_fragment_frame(0x1FFE, FRAG_PROTO_UDP, 64);
    let meta = ipv4_fragment_meta(&frame, FRAG_PROTO_UDP);
    assert!(parse_session_flow_from_bytes(&frame, meta).is_none());
    let mut screen = fragment_screen();
    let (dropped, drops) = run_stage_screen(&mut screen, &frame, meta, None);
    assert!(
        dropped && drops == 1,
        "ping-of-death non-first fragment (offset*8 + total > 65535) \
         must be DROPPED by the flowless screen path (#3064)"
    );
}

/// #5190 (A1-b1-F5) fail-on-revert: the fail-closed screen drop emitted
/// from the FLOWLESS branch of the live `stage_screen_check` must carry
/// the authoritative `meta.protocol` and the real L3 addresses, not the
/// hard-coded `protocol: 0` + UNSPECIFIED placeholder that
/// `screen_parse_error_info_flowless` used to mint from `addr_family`
/// alone.
///
/// Fixture: a NON-FIRST IPv4 fragment (offset 10 units -> flowless per
/// #2344) whose IHL claims a 60-byte header while only the fixed 20
/// bytes plus 4 payload bytes were captured. `extract_screen_info`
/// therefore fails CLOSED (`TruncatedIpv4Header` -> reason
/// `ip-malformed`, #4167), while the 20 fixed bytes ARE present so
/// `flowless_l3_addrs` reads the REAL source/destination — which is
/// exactly what makes the pre-#5190 placeholder observable.
///
/// Reverting the constructor to `protocol: 0` / the UNSPECIFIED
/// addresses, or reverting the call site to stop threading `meta` and
/// the derived addresses, turns the protocol and address assertions RED.
#[test]
fn flowless_parse_error_drop_event_carries_meta_protocol_and_addrs_5190() {
    let mut frame = ipv4_fragment_frame(0x000A, FRAG_PROTO_UDP, 4);
    // IHL = 15 (60-byte header) but only 24 bytes captured past l3 ->
    // l3_offset + ihl*4 > frame.len() -> #4167 fail-closed parse error.
    frame[14] = 0x4F;
    let meta = ipv4_fragment_meta(&frame, FRAG_PROTO_UDP);
    assert!(
        parse_session_flow_from_bytes(&frame, meta).is_none(),
        "a non-first fragment must be flowless (#2344) so the live screen \
         stage takes the #3064 flowless branch"
    );
    let mut screen = fragment_screen();
    let (dropped, drops, events) = run_stage_screen_capture(&mut screen, &frame, meta, None);
    assert!(
        dropped && drops == 1,
        "an IPv4 header whose IHL runs past the captured frame must be \
         DROPPED fail-closed (#4167) on the flowless path"
    );
    let event = events
        .iter()
        .find(|e| e.kind == DataplaneEventKind::ScreenDrop)
        .expect("fail-closed flowless screen drop must emit a ScreenDrop event");
    assert_eq!(
        event.protocol, FRAG_PROTO_UDP,
        "#5190: the flowless malformed-packet screen drop must report the \
         authoritative meta.protocol, not the hard-coded 0"
    );
    assert_eq!(
        event.addr_family,
        libc::AF_INET as u8,
        "#5190: address family must survive to the event"
    );
    assert_eq!(
        event.src_ip,
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        "#5190: the flowless screen drop must report the REAL source read \
         from the IP header, not the UNSPECIFIED placeholder"
    );
    assert_eq!(
        event.dst_ip,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        "#5190: the flowless screen drop must report the REAL destination"
    );
}

/// #3064 fail-on-revert (3/4): a benign non-first fragment (offset 10
/// units = 80 bytes, 100-byte payload, UDP) PASSES — no L3 fragment
/// screen fires AND no flow/port classification happens. The flow-only
/// `land`/`syn-fin`/`no-flag` screens are armed but MUST NOT run on the
/// flowless path (if the full `check_packet` ran, `land` would drop the
/// placeholder src == dst tuple). This proves the #2344 flowless fast
/// path is preserved, and it STAYS GREEN under the early-return revert.
#[test]
fn flowless_benign_fragment_passes_and_skips_classification_3064() {
    let frame = ipv4_fragment_frame(0x000A, FRAG_PROTO_UDP, 100);
    let meta = ipv4_fragment_meta(&frame, FRAG_PROTO_UDP);
    assert!(
        parse_session_flow_from_bytes(&frame, meta).is_none(),
        "benign non-first fragment is flowless — proves the #2344 fast \
         path is intact (no port classification)"
    );
    let mut screen = fragment_screen();
    let (dropped, drops) = run_stage_screen(&mut screen, &frame, meta, None);
    assert!(
        !dropped && drops == 0,
        "benign non-first fragment must PASS — no false positive and no \
         flow/port classification (land/syn-fin/no-flag must not fire)"
    );
}

/// #3064 fail-on-revert (4/4) — regression: a non-fragmented packet
/// still takes the FLOW path and is screened by the full `check_packet`.
/// `land` (a flow-only screen) fires on src == dst; a benign packet
/// passes. This proves the flow-present path behaves exactly as before
/// the #3064 change, and it STAYS GREEN under the early-return revert.
#[test]
fn flow_path_nonfragment_still_screens_3064() {
    let land_frame = tcp_v4_frame(
        Ipv4Addr::new(203, 0, 113, 7),
        Ipv4Addr::new(203, 0, 113, 7),
        40000,
        443,
        TCP_FLAG_SYN,
        1,
        0,
    );
    let land_meta = tcp_v4_meta(&land_frame, TCP_FLAG_SYN);
    let land_flow = parse_session_flow_from_bytes(&land_frame, land_meta)
        .expect("non-fragmented TCP yields a session flow (flow path)");
    let mut screen = fragment_screen();
    let (dropped, drops) = run_stage_screen(&mut screen, &land_frame, land_meta, Some(&land_flow));
    assert!(
        dropped && drops == 1,
        "regression: a non-fragmented packet still flows through the \
         flow path and the full check_packet runs land (src == dst)"
    );

    let benign_frame = tcp_v4_frame(
        Ipv4Addr::new(203, 0, 113, 7),
        Ipv4Addr::new(203, 0, 113, 9),
        40000,
        443,
        TCP_FLAG_ACK,
        1,
        1,
    );
    let benign_meta = tcp_v4_meta(&benign_frame, TCP_FLAG_ACK);
    let benign_flow = parse_session_flow_from_bytes(&benign_frame, benign_meta)
        .expect("non-fragmented TCP yields a session flow (flow path)");
    let mut screen = fragment_screen();
    let (dropped, drops) =
        run_stage_screen(&mut screen, &benign_frame, benign_meta, Some(&benign_flow));
    assert!(
        !dropped && drops == 0,
        "regression: a benign non-fragmented packet still passes the \
         flow path with no false positive"
    );
}

/// A `fragment_screen()` profile plus the Junos profile-wide
/// `alarm-without-drop` audit modifier.
fn fragment_screen_alarm_without_drop() -> ScreenState {
    let mut profiles = FxHashMap::default();
    profiles.insert(
        "lan".to_string(),
        ScreenProfile {
            ping_death: true,
            teardrop: true,
            icmp_fragment: true,
            land: true,
            syn_fin: true,
            no_flag: true,
            alarm_without_drop: true,
            ..ScreenProfile::default()
        },
    );
    let mut screen = ScreenState::new();
    screen.update_profiles(profiles);
    screen
}

/// fable-review-164 L-10 fail-on-revert: Junos `alarm-without-drop` audit
/// mode FORWARDS a packet that would otherwise trip a screen — exercising
/// BOTH verdict consumers (the flowless L3 teardrop path AND the flow-path
/// land screen) — while still raising a log-only alarm and counting it.
/// Without the modifier the identical packets DROP (the baseline arms
/// prove the drop is real). Reverting either consumer's alarm branch turns
/// the `!dropped`/`drops == 0`/`alarm_without_drop_events == 1` asserts RED.
#[test]
fn alarm_without_drop_forwards_but_alarms_l10() {
    // (1) Flowless teardrop fragment (offset 1 unit, payload 4 < 8).
    // #9426: MF=1 (0x2000) so the trigger is still a teardrop. The fixture was
    // `0x0001` — offset 1 with MF=0, a LAST fragment carrying 4 bytes, which is
    // LEGAL IP and is no longer dropped. This cell is about
    // alarm-without-drop, not about the teardrop boundary.
    let frag = ipv4_fragment_frame(0x2001, FRAG_PROTO_UDP, 4);
    let frag_meta = ipv4_fragment_meta(&frag, FRAG_PROTO_UDP);
    assert!(
        parse_session_flow_from_bytes(&frag, frag_meta).is_none(),
        "teardrop non-first fragment is flowless"
    );
    let mut base = fragment_screen();
    let (d0, n0) = run_stage_screen(&mut base, &frag, frag_meta, None);
    assert!(d0 && n0 == 1, "baseline: teardrop fragment must DROP");

    let mut alarm = fragment_screen_alarm_without_drop();
    let (d1, n1) = run_stage_screen(&mut alarm, &frag, frag_meta, None);
    assert!(
        !d1 && n1 == 0,
        "alarm-without-drop must FORWARD the teardrop fragment on the \
         flowless path (no drop, no screen_drop counter)"
    );
    assert_eq!(
        alarm.alarm_without_drop_events(),
        1,
        "alarm-without-drop raises exactly one log-only alarm (flowless)"
    );

    // (2) Flow-path land screen (src == dst) on a non-fragmented SYN.
    let land = tcp_v4_frame(
        Ipv4Addr::new(203, 0, 113, 7),
        Ipv4Addr::new(203, 0, 113, 7),
        40000,
        443,
        TCP_FLAG_SYN,
        1,
        0,
    );
    let land_meta = tcp_v4_meta(&land, TCP_FLAG_SYN);
    let land_flow = parse_session_flow_from_bytes(&land, land_meta)
        .expect("non-fragmented TCP yields a session flow (flow path)");
    let mut base2 = fragment_screen();
    let (d2, n2) = run_stage_screen(&mut base2, &land, land_meta, Some(&land_flow));
    assert!(d2 && n2 == 1, "baseline: land (src == dst) must DROP");

    let mut alarm2 = fragment_screen_alarm_without_drop();
    let (d3, n3) = run_stage_screen(&mut alarm2, &land, land_meta, Some(&land_flow));
    assert!(
        !d3 && n3 == 0,
        "alarm-without-drop must FORWARD the land packet on the flow path"
    );
    assert_eq!(
        alarm2.alarm_without_drop_events(),
        1,
        "alarm-without-drop raises exactly one log-only alarm (flow path)"
    );
}

/// Zone `lan` screen arming ONLY the UDP flood counter (per-zone /
/// per-destination), threshold `n`. Used to prove the #4155 fabric skip:
/// a fabric-redirected packet must NOT tick this counter on the owner.
fn udp_flood_screen(n: u32) -> ScreenState {
    let mut profiles = FxHashMap::default();
    profiles.insert(
        "lan".to_string(),
        ScreenProfile {
            udp_flood_threshold: n,
            ..ScreenProfile::default()
        },
    );
    let mut screen = ScreenState::new();
    screen.update_profiles(profiles);
    screen
}

/// #4155 fail-on-revert (integration, flood double-count): drive the LIVE
/// `stage_screen_check` with a benign flowless non-first UDP fragment on
/// zone `lan` well past a UDP flood threshold of 2, once with a
/// FABRIC-INGRESS meta (`meta_flags = FABRIC_INGRESS_FLAG`, as stage 9
/// sets for a fabric-redirected packet) and once with a DIRECT-ingress
/// meta. The fabric packet must NEVER drop (the ingress node already
/// counted it; the owner must not re-count), while the direct packet
/// crosses the threshold and drops. Reverting the
/// `skip_rate_flood`/`FABRIC_INGRESS_FLAG` gate re-counts the fabric
/// packet and turns the fabric-Pass assertion RED.
#[test]
fn fabric_ingress_skips_rate_flood_direct_still_counts_4155() {
    // frag_off field 185 (offset 1480 bytes, MF=0) → benign non-first
    // tail fragment: flowless (#2344) and trips no L3 fragment screen
    // (payload 100 ≥ 8; 1480 + 120 < 65535). Only the source-independent
    // UDP flood counter can act on it.
    const FRAG_PROTO_UDP: u8 = 17;
    let frame = ipv4_fragment_frame(0x00B9, FRAG_PROTO_UDP, 100);
    let direct_meta = ipv4_fragment_meta(&frame, FRAG_PROTO_UDP);
    assert!(
        parse_session_flow_from_bytes(&frame, direct_meta).is_none(),
        "benign non-first fragment must be flowless so the flowless \
         screen path (with the rate flood counter) runs"
    );
    let mut fabric_meta = direct_meta;
    fabric_meta.meta_flags |= FABRIC_INGRESS_FLAG;

    // Fabric-redirected: the owner must NOT tick the UDP flood counter,
    // so the packet passes on every iteration regardless of rate.
    let mut fab_screen = udp_flood_screen(2);
    for i in 0..8 {
        let (dropped, drops) = run_stage_screen(&mut fab_screen, &frame, fabric_meta, None);
        assert!(
            !dropped && drops == 0,
            "iteration {i}: a FABRIC-redirected packet was already \
             flood-screened on the ingress node; the owner must not \
             re-count it (double-count would false-trip udp-flood)"
        );
    }

    // Direct ingress on the SAME zone: the counter runs and the third
    // packet (threshold 2) drops — proving the skip is scoped to fabric
    // traffic and the flood screen still protects direct ingress at the
    // CORRECT count (not halved by a phantom fabric double-count).
    let mut direct_screen = udp_flood_screen(2);
    let (d1, c1) = run_stage_screen(&mut direct_screen, &frame, direct_meta, None);
    let (d2, c2) = run_stage_screen(&mut direct_screen, &frame, direct_meta, None);
    let (d3, c3) = run_stage_screen(&mut direct_screen, &frame, direct_meta, None);
    assert!(!d1 && c1 == 0, "1st direct packet under threshold passes");
    assert!(!d2 && c2 == 0, "2nd direct packet at threshold passes");
    assert!(
        d3 && c3 == 1,
        "3rd direct packet crosses udp-flood threshold 2 and DROPS"
    );
}

/// Zone `lan` UDP-flood screen at threshold `n`, PLUS the Junos profile-wide
/// `alarm-without-drop` audit modifier. Same profile as `udp_flood_screen`
/// otherwise, so the pair differs on exactly the axis under test (#7086).
fn udp_flood_screen_alarm_without_drop(n: u32) -> ScreenState {
    let mut profiles = FxHashMap::default();
    profiles.insert(
        "lan".to_string(),
        ScreenProfile {
            udp_flood_threshold: n,
            alarm_without_drop: true,
            ..ScreenProfile::default()
        },
    );
    let mut screen = ScreenState::new();
    screen.update_profiles(profiles);
    screen
}

/// #7086 fail-on-revert: a zone under `alarm-without-drop` that is tripping a
/// flood check must accumulate per-zone flood ALARMS, and must NOT accumulate
/// per-zone flood DROPS.
///
/// This is the issue's exact statement, driven through the LIVE
/// `stage_screen_check` rather than through `record_zone_flood_alarm` directly:
/// the defect was that the alarm arm never reached the tally at all, so a test
/// that calls the recorder itself would pass against the broken tree. What is
/// under test is the WIRING of the three alarm arms, not the recorder.
///
/// The two legs differ on exactly one axis — `alarm_without_drop` — and the
/// drop leg is the positive control: it proves the fixture really crosses the
/// UDP-flood threshold, so the alarm leg's empty drop snapshot is the
/// suppression under test and not a flood that never happened. Without it,
/// a fixture that tripped nothing would produce an identical "no drops" row.
///
/// It also binds the SEPARATION both ways: drop mode records drops and zero
/// alarms, alarm mode records alarms and zero drops. Folding the alarm arm
/// into the drop counter — the obvious fix this issue rejects — turns the
/// alarm leg's `snapshot().is_empty()` assertion RED.
#[test]
fn alarm_without_drop_flood_tallies_zone_alarms_not_drops_7086() {
    use crate::afxdp::flood_counters::flush_recorded_flood_counters;
    const FRAG_PROTO_UDP: u8 = 17;
    // Same benign flowless non-first UDP fragment the #4155 test uses: it
    // trips NO L3 fragment screen, so only the source-independent UDP flood
    // counter can act on it and the reason is unambiguously "udp-flood".
    let frame = ipv4_fragment_frame(0x00B9, FRAG_PROTO_UDP, 100);
    let meta = ipv4_fragment_meta(&frame, FRAG_PROTO_UDP);
    assert!(
        parse_session_flow_from_bytes(&frame, meta).is_none(),
        "the fragment must be flowless so the flowless screen path runs"
    );

    // --- Leg 1, POSITIVE CONTROL: no alarm modifier. Threshold 2, four
    // packets, so packets 3 and 4 cross and DROP.
    let drop_fwd = build_forwarding_state(&super::super::test_fixtures::nat_snapshot());
    let mut drop_screen = udp_flood_screen(2);
    let mut observed_drops = 0u64;
    for _ in 0..4 {
        let (_, drops, _) =
            run_stage_screen_capture_in(&drop_fwd, &mut drop_screen, &frame, meta, None);
        observed_drops += drops;
    }
    assert_eq!(
        observed_drops, 2,
        "control: threshold 2 over four packets must DROP exactly the 3rd \
         and 4th. If this is 0 the fixture never reached the flood check and \
         the alarm leg below would prove nothing"
    );
    flush_recorded_flood_counters(
        &drop_fwd.flood_counter_store,
        &drop_fwd.flood_counter_slot_map,
        &drop_fwd.flood_counter_caches,
    );
    let drop_rows = crate::afxdp::flood_counters::flood_counter_snapshot(&drop_fwd.flood_counter_store);
    assert_eq!(
        drop_rows.len(),
        1,
        "control: exactly one zone must carry per-zone flood DROPS"
    );
    assert_eq!(
        drop_rows[0].udp_flood_events, 2,
        "control: both suppressible drops are attributed to the ingress zone"
    );
    assert!(
        crate::afxdp::flood_counters::flood_alarm_zones_for_test(&drop_fwd.flood_counter_store)
            .is_empty(),
        "control: a DROPPING zone raises no alarms, so the alarm triple must \
         stay empty — the two arms are separate tallies, not one renamed"
    );

    // --- Leg 2, THE SUBJECT: identical inputs plus `alarm-without-drop`.
    let alarm_fwd = build_forwarding_state(&super::super::test_fixtures::nat_snapshot());
    let mut alarm_screen = udp_flood_screen_alarm_without_drop(2);
    for i in 0..4 {
        let (dropped, drops, _) =
            run_stage_screen_capture_in(&alarm_fwd, &mut alarm_screen, &frame, meta, None);
        assert!(
            !dropped && drops == 0,
            "iteration {i}: alarm-without-drop must FORWARD and take no drop"
        );
    }
    assert_eq!(
        alarm_screen.alarm_without_drop_events(),
        2,
        "the same two packets that dropped in the control must raise two \
         suppressed-drop alarms here"
    );
    flush_recorded_flood_counters(
        &alarm_fwd.flood_counter_store,
        &alarm_fwd.flood_counter_slot_map,
        &alarm_fwd.flood_counter_caches,
    );

    // The reported gap: before #7086 this zone had NOTHING published, so
    // ReadFloodCounters returned ErrCounterNotPopulated and every surface
    // rendered "the zone has recorded no flood events" during a live flood.
    let alarm_rows = crate::afxdp::flood_counters::flood_alarm_zones_for_test(&alarm_fwd.flood_counter_store);
    assert_eq!(
        alarm_rows.len(),
        1,
        "a zone under a live flood ALARM must appear in the per-zone alarm \
         tally; empty here is the #7086 defect (nothing published, surface \
         renders \"not available\")"
    );
    assert_eq!(
        alarm_rows[0].1,
        (0, 0, 2),
        "both alarms must land in the UDP family of the alarming zone"
    );
    assert!(
        crate::afxdp::flood_counters::flood_counter_snapshot(&alarm_fwd.flood_counter_store).is_empty(),
        "an ALARMING zone dropped nothing, so the DROP triple must stay \
         empty. Feeding the alarm arm into record_zone_flood_drop — the \
         obvious fix #7086 rejects — reds here: it would make a counter \
         whose name and call-site contract say DROP report packets that \
         were permitted and forwarded"
    );
}

/// #7086 drift guard: EVERY `alarm-without-drop` arm must record a per-zone
/// flood alarm.
///
/// The drop side cannot drift, because every screen drop site funnels through
/// the one `BatchCounters::record_screen_drop` method and the tally hangs off
/// that. The alarm side has no such funnel — the suppression is decided inline
/// in three separate arms of `stage_screen_check`, and `record_alarm_without_drop`
/// lives in the `screen` module, which cannot see the afxdp slot map. So the
/// per-zone call is made at each arm, and nothing but this test stops a fourth
/// arm from being added with the alarm event and without the tally, which is
/// #7086 re-created for whatever check that arm serves.
///
/// Asserts the pairing, not a magic number: the count is derived from the arms
/// themselves, so adding a properly-wired arm keeps this green.
#[test]
fn every_alarm_without_drop_arm_records_a_zone_flood_alarm_7086() {
    let src = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("afxdp")
            .join("poll_stages.rs"),
    )
    .expect("poll_stages.rs must be readable");
    // Strip line comments: this test file and the call sites both NAME the
    // symbols below, and a scan satisfied by prose describing what it should
    // find would pass against arms that record nothing.
    let code: String = src
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");

    let arms = code.matches("screen.record_alarm_without_drop();").count();
    let tallies = code.matches("record_zone_flood_alarm(").count();

    // Non-vacuity first: if the alarm arms were restructured away, the
    // equality below holds at 0 == 0 and this guard silently stops guarding.
    assert!(
        arms > 0,
        "found no alarm-without-drop arms in poll_stages.rs — either the \
         suppression moved, in which case this guard scans the wrong file, or \
         it was removed. Either way it is not evidence the arms are wired"
    );
    assert_eq!(
        arms, tallies,
        "{arms} alarm-without-drop arm(s) but {tallies} per-zone flood alarm \
         tally call(s): an arm suppresses a flood drop without recording it, \
         so that zone publishes nothing and every flood surface renders \
         \"the zone has recorded no flood events\" during a live alarm (#7086)"
    );
}

// --- #3616: Stage 11 IPsec passthrough ratified host-inbound exemption ---
//
// Stage 11 recognizes host-terminated IPsec (ESP/AH/IKE) and reinjects it
// toward the kernel XFRM stack BEFORE the per-zone host-inbound admission
// gate, so the passthrough is EXEMPT from that gate — the ratified
// userspace-dataplane semantic (#3616 Option A). The genuine parity gate
// for NEW inbound IKE lives on the PRIMARY kernel nftables path
// (`pkg/daemon/daemon_nft.go`): it gates NEW IKE on `system-services
// ike`/`ipsec`, accepts raw ESP/AH globally, and rides established/return
// IKE on `ct established,related accept`. Gating NEW IKE / inner-ESP at
// Stage 11 (this SECONDARY AF_XDP path) is deferred hardening (Option B).
//
// These pins fail-on-revert on BOTH halves of the ratified decision:
//   1. the synthetic reinject decision keeps `local_ifindex` (and the other
//      routing ifindexes) at 0 — a non-zero value diverts the reinject into
//      the GRE `local_tunnel_deliveries` channel and mis-delivers
//      IPsec-to-self (it does NOT enforce host-inbound); and
//   2. the stage intercepts every IPsec class with `RecycleAndContinue`
//      and leaves non-IPsec traffic untouched (`Continue`).
// If Option B is ever implemented these tests must be updated deliberately.

/// A firewall-LOCAL-destined IPsec flow. Since #5620, Stage 11 claims the
/// kernel-XFRM passthrough short-circuit ONLY when `flow.dst_ip` is an address
/// the firewall owns, so the exemption / host-inbound-gate assertions below —
/// which are all about LOCAL-destined IPsec — must use a firewall-local
/// destination. `10.0.61.1` / `2001:559:8585:ef00::1` is the lan interface IP
/// in both the `nat_snapshot` and `ike_gate_snapshot` fixtures (it lives in
/// `local_v*` AND `configured_iface_v*`). Remote/transit-destination cases use
/// [`ipsec_flow_to`] with a non-firewall address.
fn ipsec_flow(family: i32, protocol: u8, dst_port: u16) -> SessionFlow {
    let dst_ip = if family == libc::AF_INET6 {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x559, 0x8585, 0xef00, 0, 0, 0, 0x1))
    } else {
        IpAddr::V4(Ipv4Addr::new(10, 0, 61, 1))
    };
    ipsec_flow_to(family, protocol, dst_port, dst_ip)
}

/// As [`ipsec_flow`] but with an explicit destination — used by the #5620
/// remote/transit-destination tests (a non-firewall dst that `owns_configured_ip`
/// rejects) and the DNAT-to-self preservation test (a NAT external in `local_v*`).
fn ipsec_flow_to(family: i32, protocol: u8, dst_port: u16, dst_ip: IpAddr) -> SessionFlow {
    let src_ip = if family == libc::AF_INET6 {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10))
    } else {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))
    };
    SessionFlow {
        src_ip,
        dst_ip,
        forward_key: SessionKey {
            addr_family: family as u8,
            protocol,
            src_ip,
            dst_ip,
            src_port: 40000,
            dst_port,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    }
}

#[test]
fn ipsec_passthrough_decision_keeps_local_ifindex_zero_3616() {
    let decision = ipsec_passthrough_decision();
    assert_eq!(
        decision.resolution.disposition,
        ForwardingDisposition::LocalDelivery
    );
    // #3616: these MUST stay 0. A non-zero `local_ifindex` makes
    // `maybe_reinject_slow_path_from_frame` route the reinject through the
    // GRE `local_tunnel_deliveries` channel instead of the generic kernel
    // TUN injector (`tx/dispatch/slow_path.rs`), mis-delivering
    // IPsec-to-self. Carrying a real ingress ifindex here does NOT enforce
    // host-inbound — Stage 11 short-circuits before the gate.
    assert_eq!(decision.resolution.local_ifindex, 0);
    assert_eq!(decision.resolution.egress_ifindex, 0);
    assert_eq!(decision.resolution.tx_ifindex, 0);
    assert_eq!(decision.resolution.tunnel_endpoint_id, 0);
}

#[test]
fn stage_ipsec_passthrough_exempts_all_classes_3616() {
    // Full worker-context harness (slow_path: None — the reinject records a
    // slow-path exception, but the stage's return value is what we pin).
    let forwarding = build_forwarding_state(&super::super::test_fixtures::nat_snapshot());
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("reth1.0"),
        ifindex: 24,
    };
    let live = BindingLiveState::new();
    let binding_lookup = WorkerBindingLookup::default();
    let mirror_targets = MirrorTargetMap::default();
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();

    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let (event_handle, _event_rx) = crate::event_stream::test_worker_handle(
        8,
        DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let __pptp_control_7699 =
        std::sync::Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let worker_ctx = WorkerContext {
        pptp_control: &__pptp_control_7699,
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
        event_stream: Some(&event_handle),
        local_tunnel_deliveries: &local_tunnel_deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };

    // A benign IPv4 frame; classification keys on `meta.protocol` +
    // `flow.forward_key.dst_port`, not on the frame bytes, and the stage
    // returns `RecycleAndContinue` regardless of whether the reinject
    // succeeds — so the exact frame is immaterial to the pin.
    let frame = tcp_v4_frame(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(198, 51, 100, 1),
        40000,
        500,
        TCP_FLAG_ACK,
        1,
        1,
    );

    // UNCONDITIONALLY-EXEMPT classes: raw ESP/AH are passed through
    // (reinjected) regardless of the zone host-inbound config — the
    // negotiated SA is the authorization, mirroring the kernel chain's global
    // `meta l4proto { 50, 51 } accept`. The `nat_snapshot` fixture zones
    // carry `system-services all`, but the ESP/AH exemption holds identically
    // on a zone that OMITS ike/ipsec (Stage 11 never consults the
    // host-inbound set for these classes). AH is v4-only (the shim walks the
    // IPv6 NEXTHDR_AUTH header, see README). IKE (UDP 500/4500) admission is
    // now GATED on host-inbound (#4323) and is covered separately by
    // `stage_ipsec_passthrough_gates_new_ike_4323`. (family, proto, dst).
    let exempt = [
        (libc::AF_INET, PROTO_ESP, 0u16),  // IPv4 ESP
        (libc::AF_INET, PROTO_AH, 0u16),   // IPv4 AH (v4-only)
        (libc::AF_INET6, PROTO_ESP, 0u16), // IPv6 ESP
    ];
    for (family, protocol, dst_port) in exempt {
        let flow = ipsec_flow(family, protocol, dst_port);
        let mut meta = tcp_v4_meta(&frame, TCP_FLAG_ACK);
        meta.addr_family = family as u8;
        meta.protocol = protocol;
        let outcome = stage_ipsec_passthrough_check(
            Some(&flow),
            &frame,
            meta,
            None,
            None,
            None,
            &live,
            &worker_ctx,
            TEST_NOW_NS,
            TEST_NOW_SECS,
        );
        assert!(
            matches!(outcome, IpsecPassthroughOutcome::Passthrough),
            "Stage 11 must exempt raw IPsec (family {family}, proto {protocol}, \
             dst_port {dst_port}) from host-inbound and reinject it \
             (Passthrough) — ratified #3616 Option A / #4323 ESP-AH exemption"
        );
    }

    // Non-IPsec traffic is NOT intercepted — it falls through Stage 11
    // unchanged (`NotClaimed`).
    let non_ipsec = ipsec_flow(libc::AF_INET, PROTO_UDP, 443);
    let mut meta = tcp_v4_meta(&frame, TCP_FLAG_ACK);
    meta.protocol = PROTO_UDP;
    assert!(
        matches!(
            stage_ipsec_passthrough_check(
                Some(&non_ipsec),
                &frame,
                meta,
                None,
            None,
                None,
                &live,
                &worker_ctx,
                TEST_NOW_NS,
                TEST_NOW_SECS,
            ),
            IpsecPassthroughOutcome::NotClaimed
        ),
        "non-IPsec UDP (dst_port 443) must fall through Stage 11 unchanged"
    );

    // A flowless packet (no SessionFlow) is never claimed by Stage 11.
    let meta = tcp_v4_meta(&frame, TCP_FLAG_ACK);
    assert!(
        matches!(
            stage_ipsec_passthrough_check(
                None,
                &frame,
                meta,
                None,
                None,
                None,
                &live,
                &worker_ctx,
                TEST_NOW_NS,
                TEST_NOW_SECS
            ),
            IpsecPassthroughOutcome::NotClaimed
        ),
        "a flowless packet is not claimed by Stage 11"
    );
}

/// #4323: build a minimal IPv4/UDP frame whose UDP payload (offset 42, after
/// a 14-byte Ethernet + 20-byte IPv4 + 8-byte UDP header) carries an ISAKMP
/// header. `natt_marker` prepends the RFC 3948 4-byte non-ESP marker (as on
/// NAT-T UDP 4500); `responder_spi_zero` controls the Responder SPI — zero
/// marks the FIRST packet of a new exchange (a NEW inbound IKE), non-zero an
/// established/reply packet. Only the byte layout at/after `l4_offset` matters
/// to `classify_ipsec_admission`; the L2/L3/UDP header bytes are filler (the
/// stage reads `meta.protocol`, not the IP header, and does not verify
/// checksums).
fn ike_v4_frame(natt_marker: bool, responder_spi_zero: bool) -> Vec<u8> {
    ike_v4_frame_spis(
        natt_marker,
        0x1122_3344_5566_7788,
        if responder_spi_zero {
            0
        } else {
            0xdead_beef_cafe_0001
        },
    )
}

/// #6471: as [`ike_v4_frame`] but with explicit Initiator/Responder SPIs — a
/// FORGED "established" packet picks arbitrary non-zero Responder bytes with
/// an Initiator SPI that matches no seeded exchange.
fn ike_v4_frame_spis(natt_marker: bool, initiator_spi: u64, responder_spi: u64) -> Vec<u8> {
    let mut frame = vec![0u8; 42];
    frame[12] = 0x08; // IPv4 ethertype (readability only)
    frame[13] = 0x00;
    frame[14] = 0x45; // IPv4 version/IHL
    frame[23] = PROTO_UDP; // IP protocol (readability only)
    if natt_marker {
        frame.extend_from_slice(&[0, 0, 0, 0]); // NAT-T non-ESP marker
    }
    // ISAKMP: Initiator SPI, Responder SPI.
    frame.extend_from_slice(&initiator_spi.to_be_bytes());
    frame.extend_from_slice(&responder_spi.to_be_bytes());
    // next-payload / version (2.0) / exchange (34 = IKE_SA_INIT) / flags.
    frame.extend_from_slice(&[0x00, 0x20, 0x22, 0x08]);
    frame.extend_from_slice(&0u32.to_be_bytes()); // message id
    frame.extend_from_slice(&0u32.to_be_bytes()); // length (filler)
    let udp_len = (frame.len() - 34) as u16;
    frame[38..40].copy_from_slice(&udp_len.to_be_bytes());
    frame
}

/// #4323: an ESP-in-UDP frame on UDP 4500 — the first payload word is a
/// NON-zero ESP SPI (NOT the all-zero non-ESP marker), so it is the IPsec
/// data plane and must stay EXEMPT, never gated as IKE.
fn esp_in_udp_v4_frame() -> Vec<u8> {
    let mut frame = vec![0u8; 42];
    frame[12] = 0x08;
    frame[13] = 0x00;
    frame[14] = 0x45;
    frame[23] = PROTO_UDP;
    frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]); // ESP SPI (non-zero)
    frame.extend_from_slice(&[0u8; 16]); // ESP seq + start of payload
    let udp_len = (frame.len() - 34) as u16;
    frame[38..40].copy_from_slice(&udp_len.to_be_bytes());
    frame
}

fn ike_v4_meta(frame: &[u8], ingress_ifindex: u32) -> UserspaceDpMeta {
    UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 42,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        ..UserspaceDpMeta::default()
    }
}

/// #4323: a snapshot with a DENY zone (`deny-zone`, ifindex 24, host-inbound
/// omits `ike`) and a PERMIT zone (`permit-zone`, ifindex 25, host-inbound
/// lists `ike`), so the Stage-11 IKE gate can be exercised on both.
fn ike_gate_snapshot() -> crate::ConfigSnapshot {
    use crate::test_zone_ids::{TEST_LAN_ZONE_ID, TEST_WAN_ZONE_ID};
    crate::ConfigSnapshot {
        zones: vec![
            crate::ZoneSnapshot {
                name: "deny-zone".to_string(),
                id: TEST_LAN_ZONE_ID,
                host_inbound_configured: true,
                // ping only — NO ike/ipsec, so a NEW inbound IKE is denied.
                host_inbound_system_services: vec!["ping".to_string()],
                ..Default::default()
            },
            crate::ZoneSnapshot {
                name: "permit-zone".to_string(),
                id: TEST_WAN_ZONE_ID,
                host_inbound_configured: true,
                host_inbound_system_services: vec!["ike".to_string()],
                ..Default::default()
            },
        ],
        interfaces: vec![
            crate::InterfaceSnapshot {
                name: "ge-0-0-1".to_string(),
                zone: "deny-zone".to_string(),
                linux_name: "ge-0-0-1".to_string(),
                ifindex: 24,
                hardware_addr: "02:bf:72:01:00:01".to_string(),
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.0.61.1/24".to_string(),
                    scope: 0,
                ..Default::default()
            }],
                ..Default::default()
            },
            crate::InterfaceSnapshot {
                name: "ge-0-0-2".to_string(),
                zone: "permit-zone".to_string(),
                linux_name: "ge-0-0-2".to_string(),
                ifindex: 25,
                hardware_addr: "02:bf:72:02:00:01".to_string(),
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "172.16.80.8/24".to_string(),
                    scope: 0,
                ..Default::default()
            }],
                ..Default::default()
            },
        ],
        default_policy: "deny".to_string(),
        ..Default::default()
    }
}

/// #4323 RED-on-revert: Stage 11 gates a NEW inbound IKE initiation on the
/// ingress zone's host-inbound `ike`/`ipsec` admission, while ESP/AH and the
/// IPsec data plane (ESP-in-UDP) stay exempt (unconditional passthrough).
/// #6471: an "established" (Responder-SPI-set) IKE packet is exempt ONLY with
/// a matching live-exchange seed; an unseeded one faces the same gate.
///
/// - NEW IKE (Responder SPI == 0) from a zone OMITTING ike  → `Denied`.
/// - NEW IKE from a zone LISTING ike                        → `Passthrough` + seeds.
/// - NEW NAT-T IKE (4500 + non-ESP marker) from deny zone   → `Denied`.
/// - established IKE matching the seeded exchange, deny zone → `Passthrough`.
/// - FORGED established IKE (Responder SPI set, no seed) on deny zone → `Denied`.
/// - ESP-in-UDP (4500, non-marker) from deny zone           → `Passthrough`.
/// - raw ESP from deny zone                                  → `Passthrough`.
///
/// Fail-on-revert: drop the `NewInboundIke` gate (always reinject) and the
/// `Denied` assertions flip — a NEW inbound IKE from an unpermitted source
/// would reach the local IKE daemon unfiltered.
#[test]
fn stage_ipsec_passthrough_gates_new_ike_4323() {
    const DENY_IF: u32 = 24;
    const PERMIT_IF: u32 = 25;

    let forwarding = build_forwarding_state(&ike_gate_snapshot());
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-1"),
        ifindex: DENY_IF as i32,
    };
    let live = BindingLiveState::new();
    let binding_lookup = WorkerBindingLookup::default();
    let mirror_targets = MirrorTargetMap::default();
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();

    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let (event_handle, _event_rx) = crate::event_stream::test_worker_handle(
        8,
        DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let __pptp_control_7699 =
        std::sync::Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let worker_ctx = WorkerContext {
        pptp_control: &__pptp_control_7699,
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
        event_stream: Some(&event_handle),
        local_tunnel_deliveries: &local_tunnel_deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };

    // NEW inbound IKE (Responder SPI == 0) on the DENY zone → dropped.
    let new_ike = ike_v4_frame(false, true);
    let flow = ipsec_flow(libc::AF_INET, PROTO_UDP, 500);
    let outcome = stage_ipsec_passthrough_check(
        Some(&flow),
        &new_ike,
        ike_v4_meta(&new_ike, DENY_IF),
        None,
            None,
        None,
        &live,
        &worker_ctx,
        TEST_NOW_NS,
        TEST_NOW_SECS,
    );
    assert!(
        matches!(
            outcome,
            IpsecPassthroughOutcome::Denied {
                from_zone_id
            } if from_zone_id == TEST_LAN_ZONE_ID
        ),
        "NEW inbound IKE from a zone omitting `ike` must be Denied (silent \
         drop), not reach the IKE daemon (#4323)",
    );

    // NEW inbound IKE on the PERMIT zone → admitted (passthrough). Stage 11
    // no longer seeds here: #10525 moves the side effect into the poll-loop
    // caller, after the lo0 and fine policy gates pass.
    let permit_flow = ipsec_flow(libc::AF_INET, PROTO_UDP, 500);
    assert!(
        matches!(
            stage_ipsec_passthrough_check(
                Some(&permit_flow),
                &new_ike,
                ike_v4_meta(&new_ike, PERMIT_IF),
                None,
            None,
                None,
                &live,
                &worker_ctx,
                TEST_NOW_NS,
                TEST_NOW_SECS,
            ),
            IpsecPassthroughOutcome::Passthrough
        ),
        "NEW inbound IKE from a zone listing `ike` must be admitted (Passthrough)",
    );
    assert_eq!(
        ike_exchanges.len(),
        0,
        "#10525: stage admission alone must not seed before the caller's fine gates"
    );
    ike_exchanges.seed(
        crate::afxdp::forwarding::IkeExchangeKey::new(
            0x1122_3344_5566_7788,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 61, 1)),
            crate::test_zone_ids::TEST_LAN_ZONE_ID,
            0,
        ),
        TEST_NOW_NS,
    );

    // NEW NAT-T IKE (UDP 4500 + non-ESP marker, Responder SPI == 0) on the
    // DENY zone → dropped.
    let new_natt = ike_v4_frame(true, true);
    let natt_flow = ipsec_flow(libc::AF_INET, PROTO_UDP, 4500);
    assert!(
        matches!(
            stage_ipsec_passthrough_check(
                Some(&natt_flow),
                &new_natt,
                ike_v4_meta(&new_natt, DENY_IF),
                None,
            None,
                None,
                &live,
                &worker_ctx,
                TEST_NOW_NS,
                TEST_NOW_SECS,
            ),
            IpsecPassthroughOutcome::Denied { .. }
        ),
        "NEW inbound NAT-T IKE (4500) from a zone omitting `ike` must be Denied",
    );

    // ESTABLISHED IKE (Responder SPI set) matching the seeded exchange on the
    // DENY zone → passthrough (#6471: the live-exchange seed is the
    // established discriminator, mirroring `ct established,related accept`;
    // return/reply IKE of a REAL exchange never drops).
    let est_ike = ike_v4_frame(false, false);
    assert!(
        matches!(
            stage_ipsec_passthrough_check(
                Some(&flow),
                &est_ike,
                ike_v4_meta(&est_ike, DENY_IF),
                None,
            None,
                None,
                &live,
                &worker_ctx,
                TEST_NOW_NS,
                TEST_NOW_SECS,
            ),
            IpsecPassthroughOutcome::Passthrough
        ),
        "established/reply IKE matching a seeded exchange must stay admitted \
         even on a zone omitting `ike` — established-first ordering (#6471)",
    );

    // ESP-in-UDP (UDP 4500, first word a non-zero ESP SPI, NOT a marker) on
    // the DENY zone → passthrough (IPsec data plane, exempt like raw ESP).
    let esp_udp = esp_in_udp_v4_frame();
    assert!(
        matches!(
            stage_ipsec_passthrough_check(
                Some(&natt_flow),
                &esp_udp,
                ike_v4_meta(&esp_udp, DENY_IF),
                None,
            None,
                None,
                &live,
                &worker_ctx,
                TEST_NOW_NS,
                TEST_NOW_SECS,
            ),
            IpsecPassthroughOutcome::Passthrough
        ),
        "ESP-in-UDP on 4500 must stay exempt (data plane), never gated as IKE",
    );

    // Raw ESP (proto 50) on the DENY zone → passthrough (SA authorizes).
    let esp_flow = ipsec_flow(libc::AF_INET, PROTO_ESP, 0);
    let mut esp_meta = ike_v4_meta(&new_ike, DENY_IF);
    esp_meta.protocol = PROTO_ESP;
    assert!(
        matches!(
            stage_ipsec_passthrough_check(
                Some(&esp_flow),
                &new_ike,
                esp_meta,
                None,
            None,
                None,
                &live,
                &worker_ctx,
                TEST_NOW_NS,
                TEST_NOW_SECS,
            ),
            IpsecPassthroughOutcome::Passthrough
        ),
        "raw ESP must stay unconditionally exempt on any zone (#4323)",
    );
}

/// #6471 RED-on-revert: a FORGED Responder-SPI-nonzero IKE packet to a
/// firewall-local address on the secondary path must NOT ride the
/// established exemption — without a matching live-exchange seed it faces the
/// same host-inbound `ike` gate a NEW initiation faces (denied on a zone
/// that omits `ike`), while the legitimate follow-up of a seeded exchange is
/// admitted.
///
/// - forged Responder-SPI IKE (500) on DENY zone, no seed        → `Denied`.
/// - forged NAT-T Responder-SPI IKE (4500) on DENY zone, no seed → `Denied`.
/// - forged Responder-SPI IKE on PERMIT zone, no seed            → `Passthrough`
///   (the zone admits IKE by configuration — primary-path parity: the kernel
///   chain also admits NEW IKE there).
/// - seeded exchange follow-up (matching Initiator SPI + addrs) on DENY zone
///   → `Passthrough`.
/// - seeded exchange, WRONG Initiator SPI / WRONG peer address   → `Denied`.
/// - ESP-in-UDP (non-marker 4500) on DENY zone                   → `Passthrough`
///   (data plane untouched by the discriminator).
///
/// Fail-on-revert: restore the unconditional `Exempt` for Responder-SPI-set
/// IKE and every `Denied` assertion below flips to `Passthrough` — the
/// forged packet would reach strongSwan on a zone the operator closed to IKE.
#[test]
fn stage_ipsec_passthrough_gates_forged_responder_spi_6471() {
    const DENY_IF: u32 = 24;
    const PERMIT_IF: u32 = 25;

    let forwarding = build_forwarding_state(&ike_gate_snapshot());
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-1"),
        ifindex: DENY_IF as i32,
    };
    let live = BindingLiveState::new();
    let binding_lookup = WorkerBindingLookup::default();
    let mirror_targets = MirrorTargetMap::default();
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();

    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let (event_handle, _event_rx) = crate::event_stream::test_worker_handle(
        8,
        DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let __pptp_control_7699 =
        std::sync::Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let worker_ctx = WorkerContext {
        pptp_control: &__pptp_control_7699,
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
        event_stream: Some(&event_handle),
        local_tunnel_deliveries: &local_tunnel_deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };

    let flow = ipsec_flow(libc::AF_INET, PROTO_UDP, 500);
    let natt_flow = ipsec_flow(libc::AF_INET, PROTO_UDP, 4500);

    // FORGED "established" IKE (Responder SPI set, Initiator SPI matching NO
    // seed) on the DENY zone → Denied. On the pre-#6471 code this was
    // unconditionally Exempt → the fail-on-revert core.
    let forged = ike_v4_frame_spis(false, 0x0102_0304_0506_0708, 0xaabb_ccdd_eeff_0011);
    assert!(
        matches!(
            stage_ipsec_passthrough_check(
                Some(&flow),
                &forged,
                ike_v4_meta(&forged, DENY_IF),
                None,
            None,
                None,
                &live,
                &worker_ctx,
                TEST_NOW_NS,
                TEST_NOW_SECS,
            ),
            IpsecPassthroughOutcome::Denied { .. }
        ),
        "forged Responder-SPI IKE with no live-exchange seed must be Denied \
         on a zone omitting `ike` (#6471)",
    );

    // Same forgery over NAT-T (4500 + non-ESP marker) → Denied.
    let forged_natt = ike_v4_frame_spis(true, 0x0102_0304_0506_0708, 0xaabb_ccdd_eeff_0011);
    assert!(
        matches!(
            stage_ipsec_passthrough_check(
                Some(&natt_flow),
                &forged_natt,
                ike_v4_meta(&forged_natt, DENY_IF),
                None,
            None,
                None,
                &live,
                &worker_ctx,
                TEST_NOW_NS,
                TEST_NOW_SECS,
            ),
            IpsecPassthroughOutcome::Denied { .. }
        ),
        "forged NAT-T Responder-SPI IKE with no live-exchange seed must be \
         Denied on a zone omitting `ike` (#6471)",
    );

    // The same forged packet on the PERMIT zone → admitted: the zone lists
    // `ike`, so IKE to it is config-sanctioned (primary-path parity — the
    // kernel chain admits NEW IKE there too).
    assert!(
        matches!(
            stage_ipsec_passthrough_check(
                Some(&flow),
                &forged,
                ike_v4_meta(&forged, PERMIT_IF),
                None,
            None,
                None,
                &live,
                &worker_ctx,
                TEST_NOW_NS,
                TEST_NOW_SECS,
            ),
            IpsecPassthroughOutcome::Passthrough
        ),
        "a zone listing `ike` admits IKE regardless of the exchange seed \
         (config-sanctioned openness)",
    );

    // SEED a live exchange exactly as the firewall-initiated outbound path
    // does (`maybe_seed_local_origin_ike` in the GRE local-origin thread):
    // the peer 192.0.2.10, the firewall-local address 10.0.61.1, Initiator
    // SPI 0x5152....
    let seeded_key = crate::afxdp::forwarding::IkeExchangeKey::new(
        0x5152_5354_5556_5758,
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 61, 1)),
        crate::test_zone_ids::TEST_LAN_ZONE_ID,
        0,
    );
    ike_exchanges.seed(seeded_key, TEST_NOW_NS);

    // The legitimate Responder packet of that established exchange on the
    // DENY zone → admitted (the seed — not the SPI bytes alone — vouches).
    let legit = ike_v4_frame_spis(false, 0x5152_5354_5556_5758, 0xdead_beef_cafe_0001);
    assert!(
        matches!(
            stage_ipsec_passthrough_check(
                Some(&flow),
                &legit,
                ike_v4_meta(&legit, DENY_IF),
                None,
            None,
                None,
                &live,
                &worker_ctx,
                TEST_NOW_NS,
                TEST_NOW_SECS,
            ),
            IpsecPassthroughOutcome::Passthrough
        ),
        "the Responder packet of a seeded live exchange must be admitted even \
         on a zone omitting `ike` (#6471 established-first parity)",
    );

    // Same packet shape but a WRONG Initiator SPI (no matching seed) → Denied.
    let wrong_spi = ike_v4_frame_spis(false, 0x6152_5354_5556_5758, 0xdead_beef_cafe_0001);
    assert!(
        matches!(
            stage_ipsec_passthrough_check(
                Some(&flow),
                &wrong_spi,
                ike_v4_meta(&wrong_spi, DENY_IF),
                None,
            None,
                None,
                &live,
                &worker_ctx,
                TEST_NOW_NS,
                TEST_NOW_SECS,
            ),
            IpsecPassthroughOutcome::Denied { .. }
        ),
        "a Responder-SPI packet whose Initiator SPI matches no seed must be \
         Denied on a zone omitting `ike` (#6471)",
    );

    // Same SPIs but from a DIFFERENT peer address (no matching seed) → Denied.
    let mut wrong_peer_flow = ipsec_flow(libc::AF_INET, PROTO_UDP, 500);
    wrong_peer_flow.src_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11));
    wrong_peer_flow.forward_key.src_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11));
    assert!(
        matches!(
            stage_ipsec_passthrough_check(
                Some(&wrong_peer_flow),
                &legit,
                ike_v4_meta(&legit, DENY_IF),
                None,
            None,
                None,
                &live,
                &worker_ctx,
                TEST_NOW_NS,
                TEST_NOW_SECS,
            ),
            IpsecPassthroughOutcome::Denied { .. }
        ),
        "a packet matching the seed's SPIs but not its address pair must be \
         Denied on a zone omitting `ike` (#6471)",
    );

    // ESP-in-UDP on 4500 (non-zero ESP SPI, no marker) → data plane, still
    // unconditionally exempt.
    let esp_udp = esp_in_udp_v4_frame();
    assert!(
        matches!(
            stage_ipsec_passthrough_check(
                Some(&natt_flow),
                &esp_udp,
                ike_v4_meta(&esp_udp, DENY_IF),
                None,
            None,
                None,
                &live,
                &worker_ctx,
                TEST_NOW_NS,
                TEST_NOW_SECS,
            ),
            IpsecPassthroughOutcome::Passthrough
        ),
        "ESP-in-UDP must stay exempt — the #6471 discriminator touches IKE \
         only, never the IPsec data plane",
    );
}

/// #14124 RED-on-revert (integration): seed an established exchange on
/// the PERMIT zone, then replay the same SPI/source/destination on the
/// DENY zone — the seed must NOT supply admission there. Also asserts
/// (a) the same packet on the seeding zone still passes (positive
/// control), and (b) an ingress in a different routing domain (VRF)
/// on the SAME denied-zone interface misses the seed even when the
/// flow's stamped domain differs. Denied means the packet falls to
/// the ingress zone's coarse host-inbound gate, NOT that fine policy
/// or strongSwan authentication is bypassed — those remain separate.
///
/// Fail-on-revert: restore the pre-#14124 key (SPI + address pair
/// only) and the DENY-zone replay returns `Passthrough`.
#[test]
fn stage_ipsec_established_seed_does_not_cross_zone_or_vrf_14124() {
    const DENY_IF: u32 = 24;
    const PERMIT_IF: u32 = 25;
    let forwarding = build_forwarding_state(&ike_gate_snapshot());
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-1"),
        ifindex: DENY_IF as i32,
    };
    let live = BindingLiveState::new();
    let binding_lookup = WorkerBindingLookup::default();
    let mirror_targets = MirrorTargetMap::default();
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();

    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let (event_handle, _event_rx) = crate::event_stream::test_worker_handle(
        8,
        DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let __pptp_control_7699 =
        std::sync::Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let worker_ctx = WorkerContext {
        pptp_control: &__pptp_control_7699,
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
        event_stream: Some(&event_handle),
        local_tunnel_deliveries: &local_tunnel_deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };
    // Seed as the PERMIT zone (wan id) admitted it.
    ike_exchanges.seed(
        crate::afxdp::forwarding::IkeExchangeKey::new(
            0x5152_5354_5556_5758,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 61, 1)),
            crate::test_zone_ids::TEST_WAN_ZONE_ID,
            0,
        ),
        TEST_NOW_NS,
    );
    let est = ike_v4_frame_spis(false, 0x5152_5354_5556_5758, 0xdead_beef_cafe_0001);
    let flow = ipsec_flow(libc::AF_INET, PROTO_UDP, 500);
    // Positive control: same packet on the seeding (permit) zone passes.
    assert!(
        matches!(
            stage_ipsec_passthrough_check(
                Some(&flow),
                &est,
                ike_v4_meta(&est, PERMIT_IF),
                None,
            None,
                None,
                &live,
                &worker_ctx,
                TEST_NOW_NS,
                TEST_NOW_SECS,
            ),
            IpsecPassthroughOutcome::Passthrough
        ),
        "control: the seeded exchange must still pass on its own zone (#14124)"
    );
    // Cross-zone: same SPI/addrs on the DENY zone must be gated.
    assert!(
        matches!(
            stage_ipsec_passthrough_check(
                Some(&flow),
                &est,
                ike_v4_meta(&est, DENY_IF),
                None,
            None,
                None,
                &live,
                &worker_ctx,
                TEST_NOW_NS,
                TEST_NOW_SECS,
            ),
            IpsecPassthroughOutcome::Denied { .. }
        ),
        "an exchange admitted on the permit zone must not supply the \
         established exemption on the deny zone (#14124)"
    );
    // Cross-VRF: same denied-zone ingress, flow stamped with the
    // tenant's REAL install domain, adjudicated against a forwarding
    // state where ifindex 24 belongs to tenant-a — exactly the
    // production shape (a synthetic unregistered stamp now fails the
    // claim closed before the exchange check, #14314, which would
    // mask the key assertion). The dst (10.0.61.1) IS tenant-a-owned
    // in this state, so the claim succeeds and the ONLY thing that
    // can deny is the exchange key: the seed is keyed to the default
    // VRF (domain 0) + permit zone and must not vouch here.
    let mut vrf_snapshot = ike_gate_snapshot();
    for iface in vrf_snapshot.interfaces.iter_mut() {
        if iface.ifindex == DENY_IF as i32 {
            iface.routing_instance = "tenant-a".to_string();
            iface.routing_domain = crate::session::install_table_identity("tenant-a").0;
        }
    }
    let vrf_forwarding = build_forwarding_state(&vrf_snapshot);
    let mut vrf_flow = ipsec_flow(libc::AF_INET, PROTO_UDP, 500);
    vrf_flow.forward_key.routing_domain = crate::session::install_table_identity("tenant-a").0;
    assert!(
        matches!(
            run_stage11_on_ifindex(
                &vrf_forwarding,
                &vrf_flow,
                &est,
                ike_v4_meta(&est, DENY_IF),
                DENY_IF,
            ),
            IpsecPassthroughOutcome::Denied { .. }
        ),
        "a default-VRF seed must not vouch for a tenant-VRF ingress (#14124)"
    );
}

/// #14124: the local-destination claim is VRF-scoped. An address
/// configured only in tenant-a (`tenant-a.inet.0`) is NOT a local XFRM
/// destination for a packet ingressing the default instance, and IS
/// for a packet ingressing tenant-a; the unscoped predicate stays
/// global (its other callers' contract is unchanged).
#[test]
fn owns_ipsec_local_destination_in_table_is_vrf_scoped_14124() {
    let mut snapshot = ike_gate_snapshot();
    for iface in snapshot.interfaces.iter_mut() {
        if iface.ifindex == 24 {
            iface.routing_instance = "tenant-a".to_string();
            iface.routing_domain = 100_001;
        }
    }
    let forwarding = build_forwarding_state(&snapshot);
    let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 1));
    assert!(
        forwarding.owns_ipsec_local_destination(dst),
        "premise: unscoped predicate remains address-global"
    );
    assert!(
        forwarding.owns_ipsec_local_destination_in_table(dst, "tenant-a.inet.0"),
        "the owning VRF must claim its interface address (#14124)"
    );
    assert!(
        !forwarding.owns_ipsec_local_destination_in_table(dst, "inet.0"),
        "a tenant-a address must not be locally terminated in the \
         default VRF absent a transit DNAT override (#14124)"
    );
}
/// #14314 decisive regression: Stage 11 adjudicates local ownership in
/// the packet's EFFECTIVE table. The fixture puts `10.0.61.1` in
/// `inet.0` (ifindex 24, default instance) and `172.16.80.8` in
/// `vrf_blue` (ifindex 25), mirroring the issue's `172.16.0.1` /
/// `vrf_blue.inet.0` shape:
///
/// - a PBR `RouteOverride::Table("vrf_blue.inet.0")` steer must NOT
///   claim the `inet.0`-owned destination (pre-fix the claim read the
///   physical ingress table and returned `Passthrough`, bypassing the
///   tenant VRF's transit policy) and MUST claim the `vrf_blue`-owned
///   one;
/// - a flow stamped with the `vrf_blue` routing domain (the stage-9b
///   fabric/PBR scope) must claim in `vrf_blue.inet.0` even when the
///   physical ingress is the default-instance interface, and must not
///   claim the `inet.0`-owned destination;
/// - a validated fabric scope (`meta.fabric_ingress_ifindex` naming
///   the `vrf_blue` interface, flow domain unstamped) must claim in
///   `vrf_blue.inet.0`;
/// - a nonzero domain with no install-table row fails closed.
///
/// ESP is used so the host-inbound IKE gate never masks the claim
/// outcome. Fail-on-revert: restoring the physical-ingress table
/// derivation flips every steered cell.
#[test]
fn stage_ipsec_claim_follows_effective_table_14314() {
    const INET_IF: u32 = 24;
    const BLUE_IF: i32 = 25;
    let (blue_domain, _) = crate::session::install_table_identity("vrf_blue");
    let mut snapshot = ike_gate_snapshot();
    for iface in snapshot.interfaces.iter_mut() {
        if iface.ifindex == BLUE_IF {
            iface.routing_instance = "vrf_blue".to_string();
            iface.routing_domain = blue_domain;
        }
    }
    let forwarding = build_forwarding_state(&snapshot);
    // Fixture premises: both addresses are locally owned, each in
    // exactly its own table, and the domain registry resolves.
    let inet_dst = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 1));
    let blue_dst = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8));
    assert!(forwarding.owns_ipsec_local_destination_in_table(inet_dst, "inet.0"));
    assert!(!forwarding.owns_ipsec_local_destination_in_table(inet_dst, "vrf_blue.inet.0"));
    assert!(forwarding.owns_ipsec_local_destination_in_table(blue_dst, "vrf_blue.inet.0"));
    assert!(!forwarding.owns_ipsec_local_destination_in_table(blue_dst, "inet.0"));
    assert_eq!(
        forwarding
            .install_tables
            .get(&blue_domain)
            .and_then(|row| row.v4.as_deref()),
        Some("vrf_blue.inet.0"),
        "FIXTURE: vrf_blue domain must resolve to its canonical table"
    );

    let live = BindingLiveState::new();
    with_neighbor_learn_ctx(&forwarding, |worker_ctx, _neighbors| {
        let esp = ike_v4_frame(false, true);
        let run = |flow: &SessionFlow,
                   meta: UserspaceDpMeta,
                   table: Option<&str>|
         -> IpsecPassthroughOutcome {
            stage_ipsec_passthrough_check(
                Some(flow),
                &esp,
                meta,
                None,
            None,
                table,
                &live,
                worker_ctx,
                TEST_NOW_NS,
                TEST_NOW_SECS,
            )
        };
        let esp_meta = |ingress: u32| UserspaceDpMeta {
            protocol: PROTO_ESP,
            ..ike_v4_meta(&esp, ingress)
        };

        // Control: unsteered ingress on the default instance claims
        // its own address (pre-#14314 behaviour preserved).
        let flow = ipsec_flow_to(libc::AF_INET, PROTO_ESP, 0, inet_dst);
        assert!(
            matches!(
                run(&flow, esp_meta(INET_IF), None),
                IpsecPassthroughOutcome::Passthrough
            ),
            "control: inet.0 ingress must claim the inet.0-owned dst (#14314)"
        );

        // PBR steer into vrf_blue: the inet.0-owned dst is transit in
        // the tenant VRF, NOT a local XFRM destination.
        assert!(
            matches!(
                run(&flow, esp_meta(INET_IF), Some("vrf_blue.inet.0")),
                IpsecPassthroughOutcome::NotClaimed
            ),
            "PBR Table(vrf_blue) must not claim an inet.0-owned dst (#14314)"
        );
        // ... and the vrf_blue-owned dst IS claimed under the steer.
        let blue_flow = ipsec_flow_to(libc::AF_INET, PROTO_ESP, 0, blue_dst);
        assert!(
            matches!(
                run(&blue_flow, esp_meta(INET_IF), Some("vrf_blue.inet.0")),
                IpsecPassthroughOutcome::Passthrough
            ),
            "PBR Table(vrf_blue) must claim a vrf_blue-owned dst (#14314)"
        );

        // Flow-domain scope (stage-9b fabric stamp): same pair of
        // outcomes with no explicit PBR table.
        let mut domain_flow = ipsec_flow_to(libc::AF_INET, PROTO_ESP, 0, blue_dst);
        domain_flow.forward_key.routing_domain = blue_domain;
        assert!(
            matches!(
                run(&domain_flow, esp_meta(INET_IF), None),
                IpsecPassthroughOutcome::Passthrough
            ),
            "a vrf_blue-stamped flow must claim its VRF-owned dst (#14314)"
        );
        let mut domain_inet_flow = ipsec_flow_to(libc::AF_INET, PROTO_ESP, 0, inet_dst);
        domain_inet_flow.forward_key.routing_domain = blue_domain;
        assert!(
            matches!(
                run(&domain_inet_flow, esp_meta(INET_IF), None),
                IpsecPassthroughOutcome::NotClaimed
            ),
            "a vrf_blue-stamped flow must not claim an inet.0-owned dst (#14314)"
        );

        // Validated fabric scope: the meta names the vrf_blue ingress
        // interface while the raw ingress is the default instance.
        let mut fabric_meta = esp_meta(INET_IF);
        fabric_meta.fabric_ingress_ifindex = BLUE_IF as u32;
        assert!(
            matches!(
                run(&blue_flow, fabric_meta, None),
                IpsecPassthroughOutcome::Passthrough
            ),
            "a validated fabric scope in vrf_blue must claim its dst (#14314)"
        );
        assert!(
            matches!(
                run(&flow, fabric_meta, None),
                IpsecPassthroughOutcome::NotClaimed
            ),
            "a validated fabric scope in vrf_blue must not claim an inet.0 dst (#14314)"
        );

        // Fail-closed: a nonzero domain with no registry row never
        // falls back to inet.0.
        let mut orphan_flow = ipsec_flow_to(libc::AF_INET, PROTO_ESP, 0, inet_dst);
        orphan_flow.forward_key.routing_domain = 99;
        assert!(
            !forwarding.install_tables.contains_key(&99),
            "FIXTURE: domain 99 unresolvable"
        );
        assert!(
            matches!(
                run(&orphan_flow, esp_meta(INET_IF), None),
                IpsecPassthroughOutcome::NotClaimed
            ),
            "an unresolvable routing domain must fail closed (#14314)"
        );
    });
}

/// #5620 test harness: run Stage 11 against `forwarding` with a full but inert
/// (`slow_path: None`) WorkerContext and return the stage outcome. The frame /
/// meta are supplied by the caller; the ingress ifindex (24) matches the lan
/// interface in `nat_snapshot`, so the #4323 host-inbound resolve keys the lan
/// zone (which carries `system-services all`).
fn run_stage11(
    forwarding: &ForwardingState,
    flow: &SessionFlow,
    frame: &[u8],
    meta: UserspaceDpMeta,
) -> IpsecPassthroughOutcome {
    run_stage11_on_ifindex(forwarding, flow, frame, meta, 24)
}

fn run_stage11_on_ifindex(
    forwarding: &ForwardingState,
    flow: &SessionFlow,
    frame: &[u8],
    meta: UserspaceDpMeta,
    ingress_ifindex: u32,
) -> IpsecPassthroughOutcome {
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from(if ingress_ifindex == 25 {
            "ge-0-0-2"
        } else {
            "reth1.0"
        }),
        ifindex: ingress_ifindex as i32,
    };
    let live = BindingLiveState::new();
    let binding_lookup = WorkerBindingLookup::default();
    let mirror_targets = MirrorTargetMap::default();
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();

    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let (event_handle, _event_rx) = crate::event_stream::test_worker_handle(
        8,
        DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let __pptp_control_7699 =
        std::sync::Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let worker_ctx = WorkerContext {
        pptp_control: &__pptp_control_7699,
        ident: &ident,
        binding_lookup: &binding_lookup,
        mirror_targets: &mirror_targets,
        forwarding,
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
        event_stream: Some(&event_handle),
        local_tunnel_deliveries: &local_tunnel_deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };
    stage_ipsec_passthrough_check(
        Some(flow),
        frame,
        meta,
        None,
            None,
        None,
        &live,
        &worker_ctx,
        TEST_NOW_NS,
        TEST_NOW_SECS,
    )
}

/// #5620 RED-on-revert: Stage 11 must NOT claim the kernel-XFRM passthrough
/// short-circuit for IPsec whose destination is REMOTE (not a firewall-local
/// address). Before the fix, `is_ipsec_traffic` claimed ANY ESP/AH/IKE packet
/// regardless of destination, so a TRANSIT ESP/AH/IKE packet was reinjected to
/// the local XFRM stack and skipped transit zone-policy enforcement.
///
/// A remote-destination UDP/500, UDP/4500, IPv4 AH (proto 51), IPv4 ESP
/// (proto 50) and IPv6 ESP packet must each return `NotClaimed` so it falls
/// through to normal transit forwarding + policy.
///
/// Fail-on-revert: dropping the `owns_ipsec_local_destination(flow.dst_ip)`
/// predicate in `stage_ipsec_passthrough_check` makes every assertion below
/// return `Passthrough` — the transit-policy bypass returns.
#[test]
fn stage_ipsec_passthrough_rejects_remote_transit_dst_5620() {
    let forwarding = build_forwarding_state(&super::super::test_fixtures::nat_snapshot());

    // Frame bytes are immaterial: the #5620 predicate returns `NotClaimed`
    // before `classify_ipsec_admission` ever parses the frame. Classification
    // keys on `meta.protocol` + `flow.forward_key.dst_port` + `flow.dst_ip`.
    let frame = tcp_v4_frame(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(198, 51, 100, 1),
        40000,
        500,
        TCP_FLAG_ACK,
        1,
        1,
    );
    let remote_v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let remote_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x1));

    // (family, proto, dst_port, remote_dst, label)
    let cases: [(i32, u8, u16, IpAddr, &str); 5] = [
        (libc::AF_INET, PROTO_UDP, 500, remote_v4, "IKE UDP/500 v4"),
        (
            libc::AF_INET,
            PROTO_UDP,
            4500,
            remote_v4,
            "NAT-T UDP/4500 v4",
        ),
        (libc::AF_INET, PROTO_AH, 0, remote_v4, "AH proto 51 v4"),
        (libc::AF_INET, PROTO_ESP, 0, remote_v4, "ESP proto 50 v4"),
        (libc::AF_INET6, PROTO_ESP, 0, remote_v6, "ESP proto 50 v6"),
    ];
    for (family, protocol, dst_port, dst_ip, label) in cases {
        let flow = ipsec_flow_to(family, protocol, dst_port, dst_ip);
        let mut meta = tcp_v4_meta(&frame, TCP_FLAG_ACK);
        meta.addr_family = family as u8;
        meta.protocol = protocol;
        assert!(
            matches!(
                run_stage11(&forwarding, &flow, &frame, meta),
                IpsecPassthroughOutcome::NotClaimed
            ),
            "#5620: remote-destination {label} must NOT be claimed by Stage 11 \
             (NotClaimed) — it must fall through to transit zone policy, not be \
             reinjected to the local XFRM stack",
        );
    }
}

/// #5620 over-reject guard + NAT-to-self preservation: Stage 11 MUST still
/// claim legitimate LOCAL-destined IPsec after the nat-to-self distinction is
/// added. This pins the CRITICAL preservation cases the fix must not break
/// (breaking VPN termination is worse than the transit bypass):
///
///   - ESP to the lan interface IP (`10.0.61.1`, a configured interface IP) → Passthrough
///   - ESP to the WAN/SNAT interface IP (`172.16.80.8`) — EXCLUDED from
///     `local_v*` by interface-mode-SNAT `nat_translated_local_exclusions` but
///     present in `configured_iface_v*` → Passthrough
///   - ESP to a DNAT-to-self external (`203.0.113.9`) — its target is a
///     configured interface address, so its nat-to-self metadata keeps the
///     raw pre-NAT destination local → Passthrough
///   - ESP to a static-NAT transit VIP (`203.0.113.11`) — proxy-owned in
///     `local_v*`, but translated to another host → `NotClaimed`
///   - ESP to static-NAT-to-self (`203.0.113.12`) — translated to a configured
///     interface address → Passthrough
///
/// A never-configured remote address (`203.0.113.200`) is the control: it is
/// in neither `configured_iface_v*` nor the nat-to-self map → `NotClaimed`.
///
/// Fail-on-revert: this test guards AGAINST over-reject; it stays GREEN with
/// the fix and would break if the predicate rejected a firewall-owned dst.
#[test]
fn stage_ipsec_passthrough_claims_local_and_nat_to_self_dst_5620() {
    let mut snap = super::super::test_fixtures::nat_snapshot();
    // DNAT a public external (UDP/500 IKE) to the firewall itself — NAT-to-self.
    // Its nat-to-self metadata, not proxy-ARP ownership alone, keeps the raw
    // pre-NAT destination eligible for local XFRM delivery.
    snap.destination_nat_rules = vec![crate::DestinationNATRuleSnapshot {
        name: "ike-dnat-to-self".to_string(),
        from_zone: "wan".to_string(),
        destination_address: "203.0.113.9".to_string(),
        destination_port: 500,
        protocol: "udp".to_string(),
        pool_address: "10.0.61.1".to_string(),
        pool_port: 500,
        ..Default::default()
    }];
    snap.static_nat_rules = vec![
        crate::StaticNATRuleSnapshot {
            name: "static-nat-to-transit".to_string(),
            external_ip: "203.0.113.11".to_string(),
            internal_ip: "10.0.61.102".to_string(),
            ..Default::default()
        },
        crate::StaticNATRuleSnapshot {
            name: "static-nat-to-self".to_string(),
            external_ip: "203.0.113.12".to_string(),
            internal_ip: "10.0.61.1".to_string(),
            ..Default::default()
        },
    ];
    let forwarding = build_forwarding_state(&snap);
    // Proxy-ARP ownership is not enough: only the external whose translation
    // target is a configured firewall interface address is local to XFRM.
    assert!(
        forwarding.owns_configured_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11))),
        "the transit static-NAT VIP remains proxy-owned"
    );
    assert!(
        !forwarding.owns_ipsec_local_destination(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11))),
        "the transit static-NAT target is not firewall-owned"
    );
    assert!(
        forwarding.owns_ipsec_local_destination(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 12))),
        "static NAT to a firewall interface remains local to XFRM"
    );
    assert!(!forwarding.owns_ipsec_local_destination(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 200))));

    let frame = tcp_v4_frame(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(203, 0, 113, 9),
        40000,
        500,
        TCP_FLAG_ACK,
        1,
        1,
    );

    // (dst, expect_passthrough, label)
    let cases: [(IpAddr, bool, &str); 6] = [
        (
            IpAddr::V4(Ipv4Addr::new(10, 0, 61, 1)),
            true,
            "lan interface IP (local_v4)",
        ),
        (
            IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8)),
            true,
            "WAN/SNAT interface IP (configured_iface_v4 only)",
        ),
        (
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
            true,
            "DNAT-to-self external (nat-to-self metadata)",
        ),
        (
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11)),
            false,
            "static-NAT transit VIP (proxy-owned, not firewall-owned)",
        ),
        (
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 12)),
            true,
            "static-NAT-to-self VIP",
        ),
        (
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 200)),
            false,
            "never-configured remote (control)",
        ),
    ];
    for (dst, expect_passthrough, label) in cases {
        // Raw ESP: unconditionally exempt from the #4323 host-inbound gate, so
        // this isolates the #5620 local-destination predicate.
        let flow = ipsec_flow_to(libc::AF_INET, PROTO_ESP, 0, dst);
        let mut meta = tcp_v4_meta(&frame, TCP_FLAG_ACK);
        meta.protocol = PROTO_ESP;
        let outcome = run_stage11(&forwarding, &flow, &frame, meta);
        if expect_passthrough {
            assert!(
                matches!(outcome, IpsecPassthroughOutcome::Passthrough),
                "#5620: LOCAL-destined ESP to {label} must stay claimed \
                 (Passthrough) — over-rejecting it would break VPN termination",
            );
        } else {
            assert!(
                matches!(outcome, IpsecPassthroughOutcome::NotClaimed),
                "#5620: ESP to {label} must be NotClaimed (proves the claim is \
                 scoped to firewall-owned addresses, not a blanket accept)",
            );
        }
    }
}

/// #11439: a transit DNAT rule may use the WAN interface address itself as its
/// external VIP. UDP/500 to the matching VIP must continue to transit, but an
/// unrelated ESP packet to the same interface address remains local.
#[test]
fn stage_ipsec_transit_dnat_on_interface_ip_overrides_only_matching_flow_11439() {
    let mut snapshot = super::super::tests_support::inbound_dnat_snapshot(
        super::super::tests_support::wan_to_lan_permit("any", "allow-dnat-ike"),
    );
    let rule = &mut snapshot.destination_nat_rules[0];
    rule.destination_port = 500;
    rule.protocol = "udp".to_string();
    rule.pool_port = 500;
    let forwarding = build_forwarding_state(&snapshot);
    let vip = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8));
    let ike_frame = ike_v4_frame(false, true);
    let ike_flow = ipsec_flow_to(libc::AF_INET, PROTO_UDP, 500, vip);
    assert!(
        matches!(
            run_stage11_on_ifindex(
                &forwarding,
                &ike_flow,
                &ike_frame,
                ike_v4_meta(&ike_frame, 12),
                12,
            ),
            IpsecPassthroughOutcome::NotClaimed
        ),
        "a matching transit DNAT to the WAN interface IP must override its \
         ordinary interface-local membership"
    );

    let esp_flow = ipsec_flow_to(libc::AF_INET, PROTO_ESP, 0, vip);
    let mut esp_meta = ike_v4_meta(&ike_frame, 12);
    esp_meta.protocol = PROTO_ESP;
    assert!(
        matches!(
            run_stage11_on_ifindex(&forwarding, &esp_flow, &ike_frame, esp_meta, 12),
            IpsecPassthroughOutcome::Passthrough
        ),
        "a different IPsec protocol with no matching DNAT rule remains local"
    );
}

/// #11439 RED-on-revert: Stage 11 must not claim a transit DNAT IKE VIP merely
/// because proxy-ARP owns the external address. It must return `NotClaimed`
/// before the local IKE host-inbound gate, allowing the packet to reach DNAT,
/// forwarding, and transit policy.
#[test]
fn stage_ipsec_passthrough_does_not_claim_transit_dnat_ike_11439() {
    let mut snapshot = ike_gate_snapshot();
    snapshot.destination_nat_rules = vec![crate::DestinationNATRuleSnapshot {
        name: "transit-ike".to_string(),
        from_zone: "permit-zone".to_string(),
        destination_address: "203.0.113.9".to_string(),
        destination_port: 500,
        protocol: "udp".to_string(),
        pool_address: "10.0.99.1".to_string(),
        pool_port: 500,
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snapshot);
    let frame = ike_v4_frame(false, true);
    let flow = ipsec_flow_to(
        libc::AF_INET,
        PROTO_UDP,
        500,
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
    );
    let outcome = run_stage11_on_ifindex(&forwarding, &flow, &frame, ike_v4_meta(&frame, 25), 25);
    assert!(
        matches!(outcome, IpsecPassthroughOutcome::NotClaimed),
        "transit DNAT IKE must continue through normal NAT/forwarding and \
         transit policy, not be reinjected into local XFRM"
    );
}

/// #11439 preservation: a DNAT-to-self IKE VIP remains local to XFRM, but the
/// existing host-inbound `ike` gate still denies it on an unpermitted zone.
#[test]
fn stage_ipsec_passthrough_dnat_to_self_ike_keeps_host_inbound_gate_11439() {
    let mut snapshot = ike_gate_snapshot();
    snapshot.destination_nat_rules = vec![crate::DestinationNATRuleSnapshot {
        name: "local-ike".to_string(),
        from_zone: "permit-zone".to_string(),
        destination_address: "203.0.113.10".to_string(),
        destination_port: 500,
        protocol: "udp".to_string(),
        pool_address: "10.0.61.1".to_string(),
        pool_port: 500,
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snapshot);
    let frame = ike_v4_frame(false, true);
    let flow = ipsec_flow_to(
        libc::AF_INET,
        PROTO_UDP,
        500,
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
    );
    assert!(
        matches!(
            run_stage11_on_ifindex(&forwarding, &flow, &frame, ike_v4_meta(&frame, 25), 25,),
            IpsecPassthroughOutcome::Passthrough
        ),
        "DNAT-to-self IKE on a zone permitting ike remains local"
    );
    assert!(
        matches!(
            run_stage11_on_ifindex(&forwarding, &flow, &frame, ike_v4_meta(&frame, 24), 24,),
            IpsecPassthroughOutcome::Denied { .. }
        ),
        "DNAT-to-self IKE on a zone omitting ike remains denied by host-inbound"
    );
}

/// #16047 RED-on-revert: the transit-DNAT discriminator must scope on the
/// LOGICAL VLAN unit, not the raw physical ifindex. The trunk parent 11
/// carries reth0.80 (logical 12, zone wan) and reth0.50 (logical 13, zone
/// lan, RI tenant-b); the WAN interface address 172.16.80.8 is the DNAT VIP.
/// A UDP/500 DNAT scoped `from zone wan` to an internal host must override
/// interface locality ONLY on the wan unit; on the lan unit the same packet
/// stays local. Pre-fix the probe read zone/ifname/RI from raw ifindex 11
/// (contested parent, no zone), so the wan-scoped rule never matched and the
/// wan-unit packet was wrongly claimed by local charon.
#[test]
fn stage_ipsec_transit_dnat_discriminator_uses_logical_vlan_16047() {
    let mut snap = super::super::test_fixtures::nat_snapshot();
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
    snap.destination_nat_rules = vec![crate::DestinationNATRuleSnapshot {
        name: "transit-ike-vlan".to_string(),
        from_zone: "wan".to_string(),
        destination_address: "172.16.80.8".to_string(),
        destination_port: 500,
        protocol: "udp".to_string(),
        pool_address: "10.0.61.102".to_string(),
        pool_port: 500,
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snap);
    assert_eq!(
        resolve_ingress_logical_ifindex(&forwarding, 11, 80),
        Some(12),
        "FIXTURE: VID 80 must resolve to the wan logical unit"
    );
    assert_eq!(
        resolve_ingress_logical_ifindex(&forwarding, 11, 50),
        Some(13),
        "FIXTURE: VID 50 must resolve to the lan logical unit"
    );
    let vip = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8));
    let frame = ike_v4_frame(false, true);
    let flow = ipsec_flow_to(libc::AF_INET, PROTO_UDP, 500, vip);
    // Wan unit (VID 80, physical 11): the wan-scoped transit DNAT matches
    // on the logical identity, so Stage 11 must NOT claim the packet.
    let mut wan_meta = ike_v4_meta(&frame, 11);
    wan_meta.ingress_vlan_id = 80;
    assert!(
        matches!(
            run_stage11_on_ifindex(&forwarding, &flow, &frame, wan_meta, 11),
            IpsecPassthroughOutcome::NotClaimed
        ),
        "#16047: UDP/500 on the wan VLAN unit matching a wan-scoped transit \
         DNAT to an internal host must continue to transit DNAT/policy, not \
         be claimed by local charon"
    );
    // Lan unit (VID 50, same physical 11): the wan-scoped rule must NOT
    // match, so the interface-local destination remains claimed.
    let mut lan_meta = ike_v4_meta(&frame, 11);
    lan_meta.ingress_vlan_id = 50;
    assert!(
        matches!(
            run_stage11_on_ifindex(&forwarding, &flow, &frame, lan_meta, 11),
            IpsecPassthroughOutcome::Passthrough
        ),
        "#16047: UDP/500 on the lan VLAN unit must not match the wan-scoped \
         transit DNAT; the local destination stays claimed"
    );
    // Interface-scoped sibling: a DNAT scoped `from interface reth0.50`
    // must match only the lan unit's ifname, never the wan unit's.
    let mut snap2 = snap.clone();
    snap2.destination_nat_rules[0].from_zone = String::new();
    snap2.destination_nat_rules[0].from_interface = "reth0.50".to_string();
    let forwarding2 = build_forwarding_state(&snap2);
    let mut lan_meta2 = ike_v4_meta(&frame, 11);
    lan_meta2.ingress_vlan_id = 50;
    assert!(
        matches!(
            run_stage11_on_ifindex(&forwarding2, &flow, &frame, lan_meta2, 11),
            IpsecPassthroughOutcome::NotClaimed
        ),
        "#16047: a `from interface reth0.50` transit DNAT must match on the \
         lan unit's logical ifname"
    );
    let mut wan_meta2 = ike_v4_meta(&frame, 11);
    wan_meta2.ingress_vlan_id = 80;
    assert!(
        matches!(
            run_stage11_on_ifindex(&forwarding2, &flow, &frame, wan_meta2, 11),
            IpsecPassthroughOutcome::Passthrough
        ),
        "#16047: a `from interface reth0.50` transit DNAT must not match on \
         the wan unit (reth0.80)"
    );
}

/// #16047 ambiguous negative: an ambiguous fabric stamp's claimed zone must
/// not grant its scoped transit DNAT before owner proof. The claimed zone
/// (wan, TEST_WAN_ZONE_ID) scopes a UDP/500 DNAT on the WAN VIP to an
/// internal host; with no owner-RG promotion (`gated_override` stays None
/// because the destination's owner RG is not locally active in this
/// fixture's empty HA state), the discriminator must fail closed — the
/// packet stays claimed local and faces the host-inbound gate under the
/// logical/fabric zone. Passing the claimed zone directly (pre-fix raw
/// behaviour for a validated override conflated with an ambiguous claim)
/// would flip this to NotClaimed (transit to the internal host).
#[test]
fn stage_ipsec_ambiguous_claim_does_not_grant_transit_dnat_16047() {
    let mut snapshot = ike_gate_snapshot();
    snapshot.destination_nat_rules = vec![crate::DestinationNATRuleSnapshot {
        name: "claimed-transit-ike".to_string(),
        from_zone: "permit-zone".to_string(),
        destination_address: "172.16.80.8".to_string(),
        destination_port: 500,
        protocol: "udp".to_string(),
        pool_address: "10.0.99.1".to_string(),
        pool_port: 500,
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snapshot);
    let frame = ike_v4_frame(false, true);
    let flow = ipsec_flow_to(
        libc::AF_INET,
        PROTO_UDP,
        500,
        IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8)),
    );
    // Ingress on the deny-zone interface (24) carrying an ambiguous claim
    // for the permit zone. Without owner proof the claimed zone's DNAT
    // must not override locality: NEW IKE is gated on the deny zone.
    let outcome = {
        // run via the scoped entry with an explicit ambiguous claim and no
        // validated override; HA state is empty so no promotion occurs.
        let ident = BindingIdentity {
            slot: 0,
            queue_id: 0,
            worker_id: 0,
            interface: Arc::<str>::from("ge-0-0-1"),
            ifindex: 24,
        };
        let live = BindingLiveState::new();
        let binding_lookup = WorkerBindingLookup::default();
        let mirror_targets = MirrorTargetMap::default();
        let ha_state = BTreeMap::new();
        let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
        let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
        let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
        let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
        let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
        let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
        let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
        let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
        let last_resolution = Arc::new(Mutex::new(None));
        let peer_worker_commands = Vec::new();

        let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
        let (event_handle, _event_rx) = crate::event_stream::test_worker_handle(
            8,
            DataplaneEventRateLimitConfig {
                events_per_second: 0,
                burst: 0,
                session_close_events_per_second: 0,
                session_close_burst: 0,
                session_create_events_per_second: 0,
                session_create_burst: 0,
            },
        );
        let __pptp_control_7699 =
            std::sync::Arc::new(crate::session::pptp_control::PptpControlInbox::default());
        let worker_ctx = WorkerContext {
            pptp_control: &__pptp_control_7699,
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
            event_stream: Some(&event_handle),
            local_tunnel_deliveries: &local_tunnel_deliveries,
            recent_exceptions: &recent_exceptions,
            last_resolution: &last_resolution,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
            rg_epochs: &rg_epochs,
            cold_path_sample_mask: 0xff,
        };
        stage_ipsec_passthrough_check_with_scope(
            Some(&flow),
            &frame,
            ike_v4_meta(&frame, 24),
            None,
            Some(crate::test_zone_ids::TEST_WAN_ZONE_ID),
            Some(25),
            None,
            &live,
            &worker_ctx,
            TEST_NOW_NS,
            TEST_NOW_SECS,
        )
    };
    assert!(
        matches!(outcome, IpsecPassthroughOutcome::Denied { .. }),
        "#16047: an ambiguous claimed zone without owner proof must fail \
         closed (claimed local, host-inbound denied on the deny zone), not \
         grant the claimed zone's transit DNAT"
    );
}

/// #8298 REACHABILITY: a teardrop fragment declaring `IHL = 0` reaches the LIVE
/// flowless screen path and must still be dropped.
///
/// This is the cell that decides the issue's severity, and it is deliberately
/// end-to-end rather than a `check_teardrop` unit test. The mechanism —
/// `hdr_len = ip_ihl * 4` under-counting when IHL < 5 — was already proven at
/// the unit level. What was NOT established is whether a frame can arrive at
/// screening without having passed an `ihl < 20` rejection, and that is what
/// separates defence-in-depth from a live bypass.
///
/// It can, and the fragment path is why. `parse_session_flow_from_bytes`
/// returns `None` for a non-first fragment (`frame/inspect.rs`, #2344) — a
/// FLOWLESS classification, not a drop, taken BEFORE any header-length
/// validation. The packet then reaches `stage_screen_check`'s flowless branch,
/// which calls `extract_screen_info`, whose two fail-closed checks both guard
/// the header being LONGER than the capture and so admit IHL < 5. Neither
/// `poll_descriptor/mod.rs` nor `poll_stages.rs` contains an `ihl` check at
/// all. So the frames that skip flow parsing are exactly the non-first
/// fragments teardrop exists to screen.
///
/// The fixture is the canonical teardrop the `< 8` test was written for: a
/// non-first fragment (offset 1 unit) carrying 4 bytes of payload. Its sibling
/// `flowless_teardrop_fragment_dropped_3064` — the same frame WITHOUT the IHL
/// mutation — passes today, which is the control proving this cell differs from
/// it by the IHL nibble alone and nothing else.
///
/// With `IHL = 0`, `hdr_len` computes as 0 and the payload reads as the whole
/// `total_len` of 24, clearing the `< 8` test the real 4-byte payload would
/// have failed.
#[test]
fn flowless_teardrop_fragment_with_ihl_zero_is_still_dropped_8298() {
    let mut frame = ipv4_fragment_frame(0x0001, FRAG_PROTO_UDP, 4);
    // Version 4, IHL 0. RFC 791 makes IHL >= 5 mandatory; nothing on this path
    // enforces it.
    frame[14] = 0x40;
    let meta = ipv4_fragment_meta(&frame, FRAG_PROTO_UDP);
    assert!(
        parse_session_flow_from_bytes(&frame, meta).is_none(),
        "precondition: the frame must still be classified flowless, or this \
         cell is not exercising the path the bypass runs on"
    );
    let mut screen = fragment_screen();
    let (dropped, drops) = run_stage_screen(&mut screen, &frame, meta, None);
    assert!(
        dropped && drops == 1,
        "a non-first fragment whose REAL payload is 4 bytes (< 8) must be \
         dropped as teardrop regardless of the IHL it declares. With IHL = 0 \
         `check_teardrop` computes hdr_len = 0 and reads the payload as the \
         full total_len, so the attacker selects a value that clears the < 8 \
         test. The attacker controls IHL, total_len and frag_off \
         independently, and this path never validates the header length \
         (#8298)"
    );
}

/// #8298 CONTROL: the IHL floor must not reject a LEGITIMATE fragment.
///
/// A guard that reds on the mutant only proves it has power; a control on the
/// most nearly-correct input is what proves the power is aimed right. This is
/// the minimal legal header (IHL = 5, the value RFC 791 mandates as the floor)
/// carrying a payload of exactly 8. That WAS "the first size the `< 8` teardrop
/// test admits"; since #9426 the `< 8` test applies only to a NON-LAST (MF=1)
/// fragment, and this fixture's `0x0001` frag_off is MF=0, so an 8-byte payload
/// is now admitted for two independent reasons. The control still does its job
/// — it is a legitimate fragment that must survive the IHL floor. If the floor
/// were written `< 6`, or applied before the version check, or if
/// `extract_screen_info` started failing closed on ordinary traffic, this cell
/// reds while the bypass cell above stays green.
#[test]
fn flowless_legitimate_ihl5_fragment_is_not_dropped_8298() {
    let frame = ipv4_fragment_frame(0x0001, FRAG_PROTO_UDP, 8);
    assert_eq!(
        frame[14] & 0x0F,
        5,
        "fixture must carry the minimal LEGAL header, or this control is not \
         adjacent to the boundary it guards"
    );
    let meta = ipv4_fragment_meta(&frame, FRAG_PROTO_UDP);
    assert!(
        parse_session_flow_from_bytes(&frame, meta).is_none(),
        "precondition: still the flowless path, so this control and the \
         bypass cell above differ only in the declared header length"
    );
    let mut screen = fragment_screen();
    let (dropped, drops) = run_stage_screen(&mut screen, &frame, meta, None);
    assert!(
        !dropped && drops == 0,
        "a non-first fragment with the minimal legal IHL of 5 and an 8-byte \
         payload is ordinary traffic and must pass the screen. The #8298 \
         fail-closed floor rejects IHL < 5 only; if this reds, the floor is \
         over-rejecting real fragments (#8298)"
    );
}

/// #7699/#11053: focused tests for PPTP control capture and draining.
///
/// `run_stage` models successful admission by running the real parser and then
/// the capture helper. These cells bind copy/drain behavior and the interval
/// gate, but do not model policy evaluation. `run_unadmitted_stage_with_meta`
/// verifies that parsing alone leaves the inbox empty. The real poll-descriptor
/// policy-deny boundary is exercised by
/// `poll_descriptor_policy_deny_pptp_reply_emits_rt_flow_event_11053` in
/// `tests_embedded_poll_filter.rs`.
#[cfg(test)]
mod pptp_dispatch_join_tests_7699 {
    use super::*;
    use crate::session::pptp_control::{
        CONTROL_DRAIN_INTERVAL_NS, PENDING_CONTROL_CAPACITY, PPTP_CONTROL_PORT, PptpControlInbox,
        fixtures_7699::outgoing_call_reply,
    };

    const PAC: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
    const PNS: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);

    const PAC6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7);
    const PNS6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);
    const PAC_CALL_ID: u16 = 0xAAAA;
    const PNS_CALL_ID: u16 = 0xBBBB;
    const EPHEMERAL: u16 = 49152;
    const T0: u64 = 1_000_000_000_000;

    /// An IPv4 TCP segment carrying `payload`, with the IP total length and
    /// both checksums recomputed for the longer frame.
    fn tcp_v4_frame_with_payload(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        // PSH|ACK: a data-bearing segment, which is what a control message is.
        let mut frame = tcp_v4_frame(src, dst, src_port, dst_port, 0x18, 1, 1);
        frame.extend_from_slice(payload);
        let total = (20 + 20 + payload.len()) as u16;
        frame[16..18].copy_from_slice(&total.to_be_bytes());
        frame[24..26].copy_from_slice(&[0, 0]);
        let ip_csum = checksum16(&frame[14..34]);
        frame[24..26].copy_from_slice(&ip_csum.to_be_bytes());
        recompute_l4_checksum_ipv4(&mut frame[14..], 20, PROTO_TCP, false).expect("tcp checksum");
        frame
    }

    /// IPv6 sibling of `tcp_v4_frame_with_payload`.
    fn tcp_v6_frame_with_payload(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut frame = Vec::new();
        write_eth_header(
            &mut frame,
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
            [0x00, 0x25, 0x90, 0x12, 0x34, 0x56],
            0,
            0x86dd,
        );
        let ipv6_payload_len = (20 + payload.len()) as u16;
        frame.extend_from_slice(&[
            0x60,
            0,
            0,
            0,
            (ipv6_payload_len >> 8) as u8,
            ipv6_payload_len as u8,
            PROTO_TCP,
            64,
        ]);
        frame.extend_from_slice(&src.octets());
        frame.extend_from_slice(&dst.octets());
        frame.extend_from_slice(&src_port.to_be_bytes());
        frame.extend_from_slice(&dst_port.to_be_bytes());
        frame.extend_from_slice(&1u32.to_be_bytes());
        frame.extend_from_slice(&1u32.to_be_bytes());
        frame.extend_from_slice(&[0x50, 0x18, 0x20, 0, 0, 0, 0, 0]);
        frame.extend_from_slice(payload);
        crate::afxdp::frame::recompute_l4_checksum_ipv6(&mut frame[14..], 40, PROTO_TCP)
            .expect("TCP checksum");
        frame
    }

    fn tcp_v6_meta(frame: &[u8]) -> UserspaceDpMeta {
        UserspaceDpMeta {
            magic: USERSPACE_META_MAGIC,
            version: USERSPACE_META_VERSION,
            length: std::mem::size_of::<UserspaceDpMeta>() as u16,
            ingress_ifindex: 24,
            l3_offset: 14,
            l4_offset: 54,
            payload_offset: 74,
            pkt_len: frame.len() as u16,
            addr_family: libc::AF_INET6 as u8,
            protocol: PROTO_TCP,
            tcp_flags: 0x18,
            ..UserspaceDpMeta::default()
        }
    }

    /// The Outgoing-Call-Reply as it travels on the wire: from the PAC (which
    /// LISTENS on 1723) back to the PNS. So the control port is the SOURCE
    /// port, which is the direction a dst-port-only test would miss — and this
    /// is the only message carrying both halves of the pair.
    fn call_reply_frame() -> Vec<u8> {
        tcp_v4_frame_with_payload(
            PAC,
            PNS,
            PPTP_CONTROL_PORT,
            EPHEMERAL,
            &outgoing_call_reply(PAC_CALL_ID, PNS_CALL_ID, 1),
        )
    }

    fn stage_ctx() -> &'static WorkerContext<'static> {
        let forwarding: &'static ForwardingState = Box::leak(Box::new(build_forwarding_state(
            &super::super::test_fixtures::nat_snapshot(),
        )));
        neighbor_learn_ctx(forwarding).0
    }

    /// Run the real pre-policy parsing stage without simulating admission.
    fn run_unadmitted_stage_with_meta(
        ctx: &WorkerContext<'_>,
        frame: &[u8],
        meta: UserspaceDpMeta,
    ) -> Option<SessionFlow> {
        let area = MmapArea::new(4096).expect("mmap");
        let desc = crate::xsk_ffi::XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        };
        let mut last_learned = LearnedNeighborDedup::default();
        stage_parse_flow_and_learn(
            &area,
            desc,
            frame,
            meta,
            None,
            false,
            super::super::neighbor::monotonic_nanos(),
            &mut last_learned,
            ctx,
            None,
        )
    }

    /// Model an admitted control packet: the real stage parses it, then the
    /// post-policy capture runs only on the successful forwarding path.
    fn run_stage(ctx: &WorkerContext<'_>, frame: &[u8]) {
        run_stage_with_meta(ctx, frame, tcp_v4_meta(frame, 0x18));
    }

    fn run_stage_with_meta(ctx: &WorkerContext<'_>, frame: &[u8], meta: UserspaceDpMeta) {
        let flow = run_unadmitted_stage_with_meta(ctx, frame, meta);
        if let Some(flow) = flow.as_ref()
            && crate::afxdp::poll_stages::is_pptp_control_flow(flow)
        {
            crate::afxdp::poll_stages::capture_pptp_control_segment(
                frame,
                flow,
                ctx.pptp_control,
                0,
            );
        }
    }

    fn peer_queues(n: usize) -> Vec<Arc<crate::afxdp::WorkerCommandQueue>> {
        (0..n)
            .map(|_| Arc::new(crate::afxdp::WorkerCommandQueue::new()))
            .collect()
    }

    fn call_request_frame(call_id: u16) -> Vec<u8> {
        tcp_v4_frame_with_payload(
            PNS,
            PAC,
            EPHEMERAL,
            PPTP_CONTROL_PORT,
            &crate::session::pptp_control::fixtures_7699::outgoing_call_request(call_id),
        )
    }

    /// An admitted control segment is captured, drained and replicated, so
    /// either GRE direction resolves through the resulting call association.
    #[test]
    fn admitted_control_segment_is_captured_and_drain_learns_it_7699() {
        let ctx = stage_ctx();
        let inbox: &PptpControlInbox = ctx.pptp_control;
        let req_frame = call_request_frame(PNS_CALL_ID);
        let frame = call_reply_frame();

        run_stage(ctx, &req_frame);
        run_stage(ctx, &frame);
        assert_eq!(
            inbox.pending_len(),
            2,
            "the admitted TCP/1723 segments were not copied into the control inbox"
        );

        let mut sessions = crate::session::SessionTable::new();
        let queues = peer_queues(2);
        let learned =
            crate::afxdp::worker_queue::drain_pptp_control_inbox(inbox, &mut sessions, &queues, T0);
        assert_eq!(learned, 1, "the drain did not learn the association");

        // Both directions resolve to ONE handle: a packet TO the PAC carries
        // the PAC's call id, a packet TO the PNS carries the PNS's.
        let to_pac = sessions.pptp().resolve(IpAddr::V4(PAC), PAC_CALL_ID);
        let to_pns = sessions.pptp().resolve(IpAddr::V4(PNS), PNS_CALL_ID);
        assert!(to_pac.is_some(), "no association for the PAC direction");
        assert_eq!(
            to_pac, to_pns,
            "the two directions of one call must resolve to the SAME handle — \
             that is the whole point of learning the pair from the control \
             channel (RFC 2637 §4.1 call ids are per-direction)"
        );

        // And the siblings were told: the control channel and the GRE data
        // channel are not co-located, so a local-only install teaches the wrong
        // worker.
        for (i, q) in queues.iter().enumerate() {
            let pending = q.lock().expect("queue");
            assert!(
                pending
                    .iter()
                    .any(|c| matches!(c, WorkerCommand::InstallPptpCall { .. })),
                "worker {i} was never told about the association"
            );
        }
    }

    /// The pre-policy stage must not publish call IDs. The denied-policy arm
    /// exits before the admitted forwarding commit (the only production capture
    /// site), so draining afterward installs nothing and a GRE packet remains
    /// flowless.
    #[test]
    fn unadmitted_outgoing_call_reply_cannot_associate_subsequent_gre_11053() {
        let ctx = stage_ctx();
        let inbox: &PptpControlInbox = ctx.pptp_control;
        let frame = call_reply_frame();
        let flow = run_unadmitted_stage_with_meta(ctx, &frame, tcp_v4_meta(&frame, 0x18));
        assert!(
            flow.as_ref()
                .is_some_and(crate::afxdp::poll_stages::is_pptp_control_flow),
            "fixture must parse as the PPTP control flow"
        );
        assert_eq!(
            inbox.pending_len(),
            0,
            "pre-policy parsing queued an Outgoing-Call-Reply before its verdict"
        );

        let mut sessions = crate::session::SessionTable::new();
        let queues = peer_queues(2);
        assert_eq!(
            crate::afxdp::worker_queue::drain_pptp_control_inbox(inbox, &mut sessions, &queues, T0,),
            0
        );
        assert_eq!(sessions.pptp().resolve(IpAddr::V4(PAC), PAC_CALL_ID), None);
        assert_eq!(sessions.pptp().resolve(IpAddr::V4(PNS), PNS_CALL_ID), None);

        let mut gre = vec![0u8; 20];
        gre[0] = 0x45;
        gre[9] = crate::ip_proto::PROTO_GRE;
        gre[12..16].copy_from_slice(&PNS.octets());
        gre[16..20].copy_from_slice(&PAC.octets());
        gre.extend_from_slice(&0x2001u16.to_be_bytes()); // PPTP GRE Key + version 1
        gre.extend_from_slice(&0x880Bu16.to_be_bytes()); // PPP
        gre.extend_from_slice(&0x05DCu16.to_be_bytes());
        gre.extend_from_slice(&PAC_CALL_ID.to_be_bytes());
        let total_len = gre.len() as u16;
        gre[2..4].copy_from_slice(&total_len.to_be_bytes());
        let mut meta = UserspaceDpMeta {
            addr_family: libc::AF_INET as u8,
            protocol: crate::ip_proto::PROTO_GRE,
            l3_offset: 0,
            l4_offset: 20,
            ..UserspaceDpMeta::default()
        };
        meta.flow_src_addr[..4].copy_from_slice(&PNS.octets());
        meta.flow_dst_addr[..4].copy_from_slice(&PAC.octets());
        assert!(
            crate::afxdp::gre_discriminator::pptp_data_session_flow(&gre, meta, &mut sessions, T0,)
                .is_none(),
            "GRE must remain unassociated after the denied control segment"
        );
    }

    /// FREQUENCY, at the production site. The drain is CALLED every poll
    /// iteration; it must RUN once per interval.
    ///
    /// Three steps, because the third is what makes the second mean anything —
    /// an implementation that never drains at all also does nothing in step 2.
    ///
    /// RED ON REVERT: remove the `CONTROL_DRAIN_INTERVAL_NS` gate from
    /// `PptpControlInbox::take_pending` and step 2 learns its segment
    /// immediately. Nothing about the end state distinguishes the two — which
    /// is precisely how #8399's expiry ran at poll frequency for a whole
    /// release with sound wiring and sound function cells.
    #[test]
    fn the_control_drain_runs_once_per_interval_not_per_call_7699() {
        let ctx = stage_ctx();
        let inbox: &PptpControlInbox = ctx.pptp_control;
        let mut sessions = crate::session::SessionTable::new();
        let queues = peer_queues(1);

        run_stage(ctx, &call_request_frame(PNS_CALL_ID));
        run_stage(ctx, &call_reply_frame());
        assert_eq!(
            crate::afxdp::worker_queue::drain_pptp_control_inbox(inbox, &mut sessions, &queues, T0),
            1,
            "the first drain must learn"
        );

        // A second call comes up while we are inside the interval.
        run_stage(ctx, &call_request_frame(0xDDDD));
        let second = tcp_v4_frame_with_payload(
            PAC,
            PNS,
            PPTP_CONTROL_PORT,
            EPHEMERAL,
            &outgoing_call_reply(0xCCCC, 0xDDDD, 1),
        );
        run_stage(ctx, &second);
        assert_eq!(
            crate::afxdp::worker_queue::drain_pptp_control_inbox(
                inbox,
                &mut sessions,
                &queues,
                T0 + CONTROL_DRAIN_INTERVAL_NS - 1
            ),
            0,
            "the drain ran INSIDE its interval; it is called from the poll \
             loop, which runs at packet rate, so this is per-packet work"
        );
        assert_eq!(inbox.pending_len(), 2, "the segments must still be buffered");
        assert_eq!(
            sessions.pptp().resolve(IpAddr::V4(PAC), 0xCCCC),
            None,
            "the second association must not be learned yet"
        );

        // Past the interval it drains — proving step 2 was the gate and not a
        // drain that never fires.
        assert_eq!(
            crate::afxdp::worker_queue::drain_pptp_control_inbox(
                inbox,
                &mut sessions,
                &queues,
                T0 + CONTROL_DRAIN_INTERVAL_NS
            ),
            1,
            "the drain never fires at all"
        );
        assert!(sessions.pptp().resolve(IpAddr::V4(PAC), 0xCCCC).is_some());
    }

    /// ACCEPT-SIDE CONTROL for the recognition test: an ordinary TCP flow on a
    /// nearby port is NOT captured. A capture that fired on everything would
    /// satisfy the join cell above while filling the inbox from the data path.
    #[test]
    fn an_ordinary_tcp_segment_is_not_captured_7699() {
        let ctx = stage_ctx();
        let inbox: &PptpControlInbox = ctx.pptp_control;
        // 1722 and 1724 bracket the control port, so an off-by-one in the
        // comparison is caught rather than a wholly unrelated port passing.
        for port in [1722u16, 1724, 443] {
            let frame = tcp_v4_frame_with_payload(PAC, PNS, port, EPHEMERAL, &[0u8; 32]);
            run_stage(ctx, &frame);
        }
        assert_eq!(
            inbox.pending_len(),
            0,
            "a non-control TCP segment was copied into the control inbox"
        );
    }

    /// A payload-less segment (a bare ACK) is not buffered: it cannot be a
    /// control message, and buffering it spends a capacity slot a real message
    /// then loses.
    #[test]
    fn a_payloadless_segment_is_not_buffered_7699() {
        let ctx = stage_ctx();
        let inbox: &PptpControlInbox = ctx.pptp_control;
        let frame = tcp_v4_frame(PAC, PNS, PPTP_CONTROL_PORT, EPHEMERAL, 0x10, 1, 1);
        run_stage(ctx, &frame);
        assert_eq!(inbox.pending_len(), 0, "a bare ACK was buffered");
    }

    /// A segment whose control message does not name a CONNECTED call teaches
    /// nothing — and, critically, the drain still consumes it rather than
    /// leaving it to be re-parsed forever.
    #[test]
    fn a_failed_call_is_consumed_and_teaches_nothing_7699() {
        let ctx = stage_ctx();
        let inbox: &PptpControlInbox = ctx.pptp_control;
        let frame = tcp_v4_frame_with_payload(
            PAC,
            PNS,
            PPTP_CONTROL_PORT,
            EPHEMERAL,
            // Result Code 2 — the call did NOT come up.
            &outgoing_call_reply(PAC_CALL_ID, PNS_CALL_ID, 2),
        );
        run_stage(ctx, &frame);
        assert_eq!(inbox.pending_len(), 1, "precondition: it was captured");

        let mut sessions = crate::session::SessionTable::new();
        let queues = peer_queues(1);
        assert_eq!(
            crate::afxdp::worker_queue::drain_pptp_control_inbox(inbox, &mut sessions, &queues, T0),
            0,
            "a failed call must not become an association"
        );
        assert_eq!(inbox.pending_len(), 0, "the segment was left in the inbox");
        assert_eq!(sessions.pptp().len(), 0);
    }

    /// A FULL inbox drops and counts; it never stalls the data path. The
    /// consequence is the unassociated path — the same designed degradation as
    /// a data packet arriving before its control exchange.
    #[test]
    fn a_full_control_inbox_drops_and_counts_7699() {
        let ctx = stage_ctx();
        let inbox: &PptpControlInbox = ctx.pptp_control;
        let frame = call_reply_frame();
        for _ in 0..PENDING_CONTROL_CAPACITY {
            run_stage(ctx, &frame);
        }
        assert_eq!(inbox.pending_len(), PENDING_CONTROL_CAPACITY);
        assert_eq!(inbox.dropped_count(), 0, "nothing dropped while it fit");

        run_stage(ctx, &frame);
        assert_eq!(
            inbox.pending_len(),
            PENDING_CONTROL_CAPACITY,
            "the inbox grew past its capacity — the data path can now be made \
             to allocate without bound by a control-port flood"
        );
        assert_eq!(inbox.dropped_count(), 1, "the drop was not counted");
    }

    /// Capture slack must not complete a control reply that the IPv4 datagram
    /// itself does not contain (#10663). The old `offset..` copy buffered the
    /// out-of-datagram suffix, letting the drain learn a call from those bytes.
    #[test]
    fn trailing_capture_slack_cannot_complete_pptp_call_reply_10663() {
        let ctx = stage_ctx();
        let inbox: &PptpControlInbox = ctx.pptp_control;
        let mut frame = call_reply_frame();
        let captured_payload_len = 16; // includes both call IDs, not the full 32-byte reply
        let declared_ip_len = 20 + 20 + captured_payload_len;
        frame[16..18].copy_from_slice(&(declared_ip_len as u16).to_be_bytes());
        frame[24..26].fill(0);
        let ip_checksum = checksum16(&frame[14..34]);
        frame[24..26].copy_from_slice(&ip_checksum.to_be_bytes());
        crate::afxdp::frame::recompute_l4_checksum_ipv4(
            &mut frame[14..14 + declared_ip_len],
            20,
            PROTO_TCP,
            false,
        )
        .expect("checksum over declared TCP segment");
        let payload_offset = 14 + 20 + 20;
        let declared_end = 14 + declared_ip_len;
        assert!(
            frame.len() > declared_end,
            "fixture must carry capture slack"
        );
        assert_eq!(
            declared_end - payload_offset,
            captured_payload_len,
            "fixture must declare only a reply prefix"
        );

        run_stage(ctx, &frame);
        assert_eq!(
            inbox.pending_len(),
            1,
            "the in-datagram prefix was not captured"
        );

        let mut sessions = crate::session::SessionTable::new();
        let queues = peer_queues(1);
        assert_eq!(
            crate::afxdp::worker_queue::drain_pptp_control_inbox(inbox, &mut sessions, &queues, T0,),
            0,
            "bytes beyond the IPv4 datagram completed an Outgoing-Call-Reply"
        );
        assert_eq!(
            inbox.pending_len(),
            0,
            "the truncated segment was not consumed"
        );
        assert_eq!(
            sessions.pptp().resolve(IpAddr::V4(PAC), PAC_CALL_ID),
            None,
            "the association must not be learned from capture slack"
        );
    }

    /// The IPv6 payload-length field, not capture length, bounds PPTP capture.
    #[test]
    fn ipv6_capture_slack_cannot_complete_pptp_call_reply_10663() {
        let ctx = stage_ctx();
        let inbox: &PptpControlInbox = ctx.pptp_control;
        let mut frame = tcp_v6_frame_with_payload(
            PAC6,
            PNS6,
            PPTP_CONTROL_PORT,
            EPHEMERAL,
            &outgoing_call_reply(PAC_CALL_ID, PNS_CALL_ID, 1),
        );
        let captured_payload_len = 16;
        let declared_ipv6_payload_len = 20 + captured_payload_len;
        frame[18..20].copy_from_slice(&(declared_ipv6_payload_len as u16).to_be_bytes());
        let declared_end = 14 + 40 + declared_ipv6_payload_len;
        crate::afxdp::frame::recompute_l4_checksum_ipv6(
            &mut frame[14..declared_end],
            40,
            PROTO_TCP,
        )
        .expect("checksum over declared TCP segment");
        assert!(
            frame.len() > declared_end,
            "fixture must carry capture slack"
        );

        let meta = tcp_v6_meta(&frame);
        run_stage_with_meta(ctx, &frame, meta);
        assert_eq!(
            inbox.pending_len(),
            1,
            "the in-datagram IPv6 prefix was not captured"
        );

        let mut sessions = crate::session::SessionTable::new();
        let queues = peer_queues(1);
        assert_eq!(
            crate::afxdp::worker_queue::drain_pptp_control_inbox(inbox, &mut sessions, &queues, T0,),
            0,
            "bytes beyond IPv6 payload_len completed an Outgoing-Call-Reply"
        );
        assert_eq!(
            inbox.pending_len(),
            0,
            "the truncated IPv6 segment was not consumed"
        );
        assert_eq!(
            sessions.pptp().resolve(IpAddr::V6(PAC6), PAC_CALL_ID),
            None,
            "the IPv6 association must not be learned from capture slack"
        );
    }

    /// #19304: bulk non-PPTP TCP/1723 payloads (and non-handled PPTP message
    /// types such as Echo-Request) must be rejected BEFORE allocation or inbox
    /// mutex acquisition so they cannot starve the 64-slot control inbox.
    #[test]
    fn non_pptp_port_1723_flood_does_not_starve_pptp_control_inbox_19304() {
        let ctx = stage_ctx();
        let inbox: &PptpControlInbox = ctx.pptp_control;
        let locks_before = inbox.lock_acquisition_count();

        // Bulk HTTP / random / zero payloads on port 1723.
        let bulk_payload = b"GET /bulk-stream HTTP/1.1\r\nHost: 198.51.100.7\r\n\r\n";
        let bulk_frame = tcp_v4_frame_with_payload(
            PNS,
            PAC,
            EPHEMERAL,
            PPTP_CONTROL_PORT,
            bulk_payload,
        );
        for _ in 0..(PENDING_CONTROL_CAPACITY * 2) {
            run_stage(ctx, &bulk_frame);
        }

        // PPTP Echo-Request (type 5, len 16) carries the magic cookie but is
        // not a call-setup or teardown message; it must not starve the inbox.
        let mut echo_req = vec![0u8; 16];
        echo_req[0..2].copy_from_slice(&16u16.to_be_bytes());
        echo_req[2..4].copy_from_slice(&1u16.to_be_bytes());
        echo_req[4..8].copy_from_slice(&0x1A2B_3C4Du32.to_be_bytes());
        echo_req[8..10].copy_from_slice(&5u16.to_be_bytes());
        let echo_frame = tcp_v4_frame_with_payload(
            PNS,
            PAC,
            EPHEMERAL,
            PPTP_CONTROL_PORT,
            &echo_req,
        );
        for _ in 0..PENDING_CONTROL_CAPACITY {
            run_stage(ctx, &echo_frame);
        }

        assert_eq!(
            inbox.lock_acquisition_count(),
            locks_before,
            "non-PPTP and keepalive port-1723 payloads must never lock the control inbox (#19304)"
        );
        assert_eq!(
            inbox.pending_len(),
            0,
            "non-PPTP port-1723 flood must consume zero inbox slots (#19304)"
        );
        assert_eq!(
            inbox.dropped_count(),
            0,
            "pre-filtered non-PPTP flood must not trigger inbox overflow drops (#19304)"
        );

        // A genuine Outgoing-Call-Request + Outgoing-Call-Reply immediately
        // after the flood must enter cleanly and learn the call.
        let req_frame = tcp_v4_frame_with_payload(
            PNS,
            PAC,
            EPHEMERAL,
            PPTP_CONTROL_PORT,
            &crate::session::pptp_control::fixtures_7699::outgoing_call_request(PNS_CALL_ID),
        );
        run_stage(ctx, &req_frame);
        run_stage(ctx, &call_reply_frame());
        assert_eq!(inbox.pending_len(), 2);

        let mut sessions = crate::session::SessionTable::new();
        let queues = peer_queues(1);
        assert_eq!(
            crate::afxdp::worker_queue::drain_pptp_control_inbox(inbox, &mut sessions, &queues, T0),
            1,
            "genuine PPTP call after non-PPTP port-1723 flood must learn cleanly (#19304)"
        );
        assert!(sessions.pptp().resolve(IpAddr::V4(PAC), PAC_CALL_ID).is_some());
    }
}

// ---------------------------------------------------------------------------
// #9115: a neighbour entry must never be learned FOR a group or all-zero MAC.
// ---------------------------------------------------------------------------

/// #9115: the ARP-reply learn arm must REFUSE a broadcast, multicast or
/// all-zero sender hardware address.
///
/// Both `poll_stages.rs` learn arms gated on the IP alone
/// (`neighbor_ip_is_learnable` + `!owns_configured_ip`) and then inserted
/// whatever MAC the frame carried into `dynamic_neighbors` AND programmed it
/// into the kernel. The sibling RX-learn arm in `neighbor_dispatch.rs` has
/// always refused exactly these; these two never did.
///
/// A neighbour entry programmed with a group address is a cache-poisoning
/// primitive rather than merely a wrong entry: traffic for the victim IP is
/// then addressed to a group and reaches every station on the segment, and the
/// firewall's own switch port can be MAC-flapped or err-disabled.
#[test]
fn arp_reply_learn_refuses_group_and_zero_macs_9115() {
    let forwarding: &'static ForwardingState = Box::leak(Box::new(build_forwarding_state(
        &super::super::test_fixtures::nat_snapshot(),
    )));
    let (ctx, neighbors) = neighbor_learn_ctx(forwarding);

    for (label, ip, mac) in [
        (
            "broadcast",
            Ipv4Addr::new(172, 16, 80, 71),
            [0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
        (
            "ipv4 multicast",
            Ipv4Addr::new(172, 16, 80, 72),
            [0x01, 0x00, 0x5e, 0x01, 0x02, 0x03],
        ),
        (
            "all-zero",
            Ipv4Addr::new(172, 16, 80, 73),
            [0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        ),
    ] {
        let _ = classify(&arp_reply_frame(ip, mac), link_layer_meta(11, 80), ctx);
        assert_eq!(
            neighbors.get(&(12, IpAddr::V4(ip))).map(|e| e.mac),
            None,
            "an ARP reply carrying a {label} sender MAC must NOT be learned — a \
             neighbour entry on a group address is a cache-poisoning primitive \
             (#9115)"
        );
    }
}

/// CONTROL: an ordinary UNICAST sender MAC is still learned.
///
/// Without this row a guard that refused every ARP reply would satisfy the
/// assertions above while disabling neighbour learning entirely — which breaks
/// forwarding, a strictly worse outcome than the defect.
#[test]
fn arp_reply_learn_still_accepts_unicast_mac_9115() {
    let forwarding: &'static ForwardingState = Box::leak(Box::new(build_forwarding_state(
        &super::super::test_fixtures::nat_snapshot(),
    )));
    let (ctx, neighbors) = neighbor_learn_ctx(forwarding);

    let ip = Ipv4Addr::new(172, 16, 80, 74);
    let mac = [0x02, 0x00, 0x00, 0x00, 0x62, 0x74];
    assert_eq!(mac[0] & 0x01, 0, "fixture precondition: unicast MAC");
    let _ = classify(&arp_reply_frame(ip, mac), link_layer_meta(11, 80), ctx);
    assert_eq!(
        neighbors.get(&(12, IpAddr::V4(ip))).map(|e| e.mac),
        Some(mac),
        "an ordinary unicast ARP reply must still be learned — the #9115 guard is \
         on the MAC's group/zero shape, not on ARP replies as such"
    );
}

/// #9115 direct predicate coverage, mirroring the #2790 cell that covers the
/// IP-side predicate next to it.
#[test]
fn neighbor_mac_is_learnable_rejects_group_and_zero_9115() {
    use crate::afxdp::frame::neighbor_mac_is_learnable;
    assert!(!neighbor_mac_is_learnable([0, 0, 0, 0, 0, 0]), "all-zero");
    assert!(
        !neighbor_mac_is_learnable([0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
        "broadcast"
    );
    assert!(
        !neighbor_mac_is_learnable([0x01, 0x00, 0x5e, 0, 0, 1]),
        "IPv4 multicast"
    );
    assert!(
        !neighbor_mac_is_learnable([0x33, 0x33, 0, 0, 0, 1]),
        "IPv6 multicast"
    );
    // The I/G bit is the low bit of the FIRST octet — an odd byte anywhere else
    // must not be mistaken for it.
    assert!(
        neighbor_mac_is_learnable([0x02, 0x01, 0x01, 0x01, 0x01, 0x01]),
        "unicast with odd bytes after the first octet is still unicast"
    );
    assert!(
        neighbor_mac_is_learnable([0x02, 0, 0, 0, 0, 1]),
        "ordinary unicast"
    );
}

/// #9115: the NDP-NA learn arm must refuse a group / all-zero target
/// link-layer address, exactly as the ARP arm does.
///
/// This cell exists because the ARP cells alone do NOT bind it: mutating the
/// NDP arm's guard away while leaving the ARP arm's in place compiled and
/// survived the ENTIRE suite. Two learn arms need two bindings.
///
/// The NA's TLLA option carries the address that gets programmed, so it is
/// rewritten in place here rather than by a new frame builder — byte 6 of the
/// TLLA option is where `ndp_na_frame_with_target` writes `target_mac`.
#[test]
fn ndp_na_learn_refuses_group_and_zero_macs_9115() {
    let forwarding: &'static ForwardingState = Box::leak(Box::new(build_forwarding_state(
        &super::super::test_fixtures::nat_snapshot(),
    )));
    let (ctx, neighbors) = neighbor_learn_ctx(forwarding);

    for (label, last_octet, bad_mac) in [
        ("broadcast", 0x91u8, [0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
        ("ipv6 multicast", 0x92, [0x33, 0x33, 0x00, 0x00, 0x00, 0x01]),
        ("all-zero", 0x93, [0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    ] {
        let mut target = [0u8; 16];
        target[0] = 0x20;
        target[1] = 0x01;
        target[15] = last_octet;
        let (frame, ip, mac) = ndp_na_frame_with_target_and_mac(target, bad_mac);
        assert_eq!(mac, bad_mac, "fixture builds the NA with the bad TLLA");
        // The frame must still PARSE — otherwise this cell would pass because
        // the NA was malformed rather than because the guard refused it.
        assert!(
            crate::afxdp::parser::parse_ndp_neighbor_advert(&frame).is_some(),
            "fixture precondition: the NA must parse (a post-hoc byte edit breaks \
             the ICMPv6 checksum and makes this cell vacuous)"
        );

        let _ = classify(&frame, link_layer_meta(11, 80), ctx);
        assert_eq!(
            neighbors.get(&(12, ip)).map(|e| e.mac),
            None,
            "an NDP NA carrying a {label} target link-layer address must NOT be \
             learned (#9115)"
        );
    }
}

/// CONTROL for the NDP arm: an ordinary unicast TLLA is still learned.
#[test]
fn ndp_na_learn_still_accepts_unicast_mac_9115() {
    let forwarding: &'static ForwardingState = Box::leak(Box::new(build_forwarding_state(
        &super::super::test_fixtures::nat_snapshot(),
    )));
    let (ctx, neighbors) = neighbor_learn_ctx(forwarding);

    let (frame, ip, mac) = ndp_na_frame();
    assert_eq!(mac[0] & 0x01, 0, "fixture precondition: unicast TLLA");
    let _ = classify(&frame, link_layer_meta(11, 80), ctx);
    assert_eq!(
        neighbors.get(&(12, ip)).map(|e| e.mac),
        Some(mac),
        "an ordinary unicast NA must still be learned — the #9115 guard is on the \
         MAC's group/zero shape, not on NAs as such"
    );
}

/// #9425 member 1, END TO END through the real verdict consumer.
///
/// `ScreenState::alarm_without_drop` returning true is only half a claim — a
/// guard whose name is in the file can be unreachable, and a source-level or
/// state-level assertion cannot tell. This drives the actual `stage_screen_*`
/// consumers with an INERT zone in audit mode and asserts the packet is
/// FORWARDED with a log-only alarm counted, on BOTH the flow path and the
/// flowless path — the two separate `None` branches that route into
/// `missing_profile_verdict`.
///
/// Each leg carries its own baseline in the same run (the identical zone
/// WITHOUT the modifier), because "audit mode forwarded it" and "the
/// substitution never produced a verdict to suppress" otherwise read the same:
/// a cell that only asserts `!dropped` is satisfied by a substitution that
/// silently passes, which is the #7888 fail-open this must NOT reintroduce.
///
/// FAIL-ON-REVERT: drop the `inert_profile_refs` fallback from
/// `ScreenState::alarm_without_drop` and the audit legs go back to dropping.
#[test]
fn inert_zone_audit_mode_forwards_the_substituted_default_9425() {
    fn inert_screen(audit: bool) -> ScreenState {
        let mut screen = ScreenState::new();
        let mut inert = FxHashMap::default();
        inert.insert(
            "lan".to_string(),
            crate::screen::UnresolvedProfileRef {
                profile: "audit-only".to_string(),
                alarm_without_drop: audit,
            },
        );
        screen.update_inert_profiles(inert);
        screen
    }

    // (1) Flowless: a teardrop-shaped fragment, which conservative_default()
    //     enables and which #7888 hard-drops for an inert zone.
    // #9426: MF=1 so the trigger is still a teardrop. This cell is about the
    // inert zone's audit disposition, not about the teardrop boundary.
    let frag = ipv4_fragment_frame(0x2001, FRAG_PROTO_UDP, 4);
    let frag_meta = ipv4_fragment_meta(&frag, FRAG_PROTO_UDP);
    let mut base = inert_screen(false);
    let (d0, n0) = run_stage_screen(&mut base, &frag, frag_meta, None);
    assert!(
        d0 && n0 == 1,
        "BASELINE: an inert zone with no audit modifier must still hard-drop the \
         substituted default (#7888). Without this the audit leg below could be \
         satisfied by a substitution that produced no verdict at all"
    );
    assert_eq!(base.substituted_default_drops(), 1);

    let mut audit = inert_screen(true);
    let (d1, n1) = run_stage_screen(&mut audit, &frag, frag_meta, None);
    assert!(
        !d1 && n1 == 0,
        "an INERT zone whose DEFINED profile carries alarm-without-drop must FORWARD \
         the substituted-default trip on the flowless path (#9425)"
    );
    assert_eq!(
        audit.alarm_without_drop_events(),
        1,
        "and raise exactly one log-only alarm — audit mode ALARMS, it does not go quiet"
    );
    assert_eq!(
        audit.substituted_default_drops(),
        1,
        "the substituted check still RAN and still counted; only the disposition changed"
    );

    // (2) Flow path: LAND (src == dst), also in conservative_default().
    let land = tcp_v4_frame(
        Ipv4Addr::new(203, 0, 113, 7),
        Ipv4Addr::new(203, 0, 113, 7),
        40000,
        443,
        TCP_FLAG_SYN,
        1,
        0,
    );
    let land_meta = tcp_v4_meta(&land, TCP_FLAG_SYN);
    let land_flow = parse_session_flow_from_bytes(&land, land_meta)
        .expect("non-fragmented TCP yields a session flow (flow path)");
    let mut base2 = inert_screen(false);
    let (d2, n2) = run_stage_screen(&mut base2, &land, land_meta, Some(&land_flow));
    assert!(d2 && n2 == 1, "BASELINE: inert zone LAND must hard-drop");

    let mut audit2 = inert_screen(true);
    let (d3, n3) = run_stage_screen(&mut audit2, &land, land_meta, Some(&land_flow));
    assert!(
        !d3 && n3 == 0,
        "an INERT zone in audit mode must FORWARD the substituted-default LAND trip on \
         the flow path too — fixing one consumer leaves half the packets dropping"
    );
    assert_eq!(audit2.alarm_without_drop_events(), 1);
}

/// #9426 END TO END on the live flowless path.
///
/// A non-first fragment is exactly the frame that `parse_session_flow_from_bytes`
/// classifies flowless (#2344), so the flowless screen branch IS the production
/// path for this defect — a unit test on `check_teardrop` cannot say whether the
/// legal tail actually survives to forwarding.
///
/// The two legs differ in ONE bit, the MF flag, and nothing else: same offset,
/// same 4-byte payload, same profile, same stage. The MF=1 leg is the positive
/// control that proves the teardrop check is still armed and still firing, so
/// the MF=0 leg's PASS is a real admission rather than a screen that stopped
/// running.
#[test]
fn flowless_legal_last_fragment_tiny_payload_is_forwarded_9426() {
    // MF=1, offset 1 unit, 4 bytes — a genuinely malformed non-last fragment.
    let bad = ipv4_fragment_frame(0x2001, FRAG_PROTO_UDP, 4);
    let bad_meta = ipv4_fragment_meta(&bad, FRAG_PROTO_UDP);
    assert!(
        parse_session_flow_from_bytes(&bad, bad_meta).is_none(),
        "precondition: a non-first fragment is flowless (#2344)"
    );
    let mut screen = fragment_screen();
    let (dropped, drops) = run_stage_screen(&mut screen, &bad, bad_meta, None);
    assert!(
        dropped && drops == 1,
        "POSITIVE CONTROL: a NON-LAST fragment with 4 bytes must still be dropped, or \
         the PASS below only proves the screen stopped running"
    );

    // MF=0, otherwise identical — a LEGAL last fragment.
    let good = ipv4_fragment_frame(0x0001, FRAG_PROTO_UDP, 4);
    assert_eq!(
        bad.len(),
        good.len(),
        "the two legs must differ only in the MF bit"
    );
    let good_meta = ipv4_fragment_meta(&good, FRAG_PROTO_UDP);
    let mut screen2 = fragment_screen();
    let (dropped2, drops2) = run_stage_screen(&mut screen2, &good, good_meta, None);
    assert!(
        !dropped2 && drops2 == 0,
        "a LAST fragment carrying 4 bytes is legal RFC 791 and must be FORWARDED; \
         dropping it loses the whole datagram when the receiver's reassembly times out \
         (#9426)"
    );
}

// ---------------------------------------------------------------------------
// #9893 — stage-level pins: a fragmented or bad-source NA must transit the
// firewall (Continue) but learn NOTHING. The parser cells prove the None +
// counter; these prove the None propagates to no neighbor write end-to-end.
// ---------------------------------------------------------------------------

/// Build an untagged NA behind a single IPv6 Fragment header for the stage
/// path. Target/macs mirror `ndp_na_frame` (fe80::abcd:ef01:0:42, learnable
/// non-own) so the ONLY reason to refuse is the fragment.
fn ndp_na_fragmented_frame_9893() -> (Vec<u8>, IpAddr, [u8; 6]) {
    const NEXT_HEADER_ICMPV6: u8 = 58;
    const ICMPV6_TYPE_NA: u8 = 136;
    const NDP_OPT_TARGET_LL: u8 = 2;
    let target_bytes = [
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0xab, 0xcd, 0xef, 0x01, 0x00, 0x00, 0x00, 0x42,
    ];
    let target_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    let mut f = Vec::new();
    f.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    f.extend_from_slice(&target_mac);
    f.extend_from_slice(&[0x86, 0xdd]);
    let l3_start = 14usize;
    let payload_len = 40u16; // frag(8) + NA(24) + TLLA(8)
    f.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    f.extend_from_slice(&payload_len.to_be_bytes());
    f.push(44);
    f.push(255);
    f.extend_from_slice(&[
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0xab, 0xcd, 0xef, 0x01, 0x00, 0x00, 0x00, 0x01,
    ]);
    f.extend_from_slice(&[0xff; 16]);
    f.push(NEXT_HEADER_ICMPV6);
    f.push(0);
    f.extend_from_slice(&0x0008u16.to_be_bytes()); // non-first
    f.extend_from_slice(&[0x12, 0x34, 0x56, 0x78]);
    let l4_start = l3_start + 40 + 8;
    f.push(ICMPV6_TYPE_NA);
    f.push(0);
    f.extend_from_slice(&[0x00, 0x00]);
    f.extend_from_slice(&[0; 4]);
    f.extend_from_slice(&target_bytes);
    f.push(NDP_OPT_TARGET_LL);
    f.push(1);
    f.extend_from_slice(&target_mac);
    let packet_end = l3_start + 40 + payload_len as usize;
    super::super::test_fixtures::stamp_icmpv6_checksum(&mut f, l3_start, l4_start, packet_end);
    (f, IpAddr::V6(Ipv6Addr::from(target_bytes)), target_mac)
}

#[test]
fn ndp_na_fragmented_frame_transits_but_learns_nothing_9893() {
    // Produces a `NDP_NA_FRAG_REFUSED` bump via classify — hold the parser
    // counter lock so a parallel parser sampling test cannot observe this
    // bump inside its before/after window (same isolation scheme).
    let _counter_guard = parser::ndp_na_refusal_counter_test_lock();
    let forwarding: &'static ForwardingState = Box::leak(Box::new(build_forwarding_state(
        &super::super::test_fixtures::nat_snapshot(),
    )));
    let (ctx, neighbors) = neighbor_learn_ctx(forwarding);
    let meta = link_layer_meta(24, 0);
    let (frame, target, _) = ndp_na_fragmented_frame_9893();
    assert!(!forwarding.owns_configured_ip(target));
    assert!(neighbors.get(&(24, target)).is_none());
    let outcome = classify(&frame, meta, ctx);
    assert!(
        matches!(outcome, StageOutcome::Continue(())),
        "a fragmented NA must still transit (refusal is learn-only)"
    );
    assert!(
        neighbors.get(&(24, target)).is_none(),
        "a fragmented NA must NOT install a neighbor entry (RFC 6980)"
    );
}

#[test]
fn ndp_na_bad_source_transits_but_learns_nothing_9893() {
    // Produces a `NDP_NA_BAD_SOURCE_REFUSED` bump via classify — same lock
    // discipline as the fragmented sibling above.
    let _counter_guard = parser::ndp_na_refusal_counter_test_lock();
    let forwarding: &'static ForwardingState = Box::leak(Box::new(build_forwarding_state(
        &super::super::test_fixtures::nat_snapshot(),
    )));
    let (ctx, neighbors) = neighbor_learn_ctx(forwarding);
    let meta = link_layer_meta(24, 0);
    // Unspecified source; loopback/multicast are pinned at the parser.
    let (mut frame, target, _) = ndp_na_frame();
    frame[14 + 8..14 + 24].copy_from_slice(&[0u8; 16]);
    super::super::test_fixtures::stamp_icmpv6_checksum(&mut frame, 14, 54, 86);
    assert!(!forwarding.owns_configured_ip(target));
    let outcome = classify(&frame, meta, ctx);
    assert!(
        matches!(outcome, StageOutcome::Continue(())),
        "a bad-source NA must still transit (refusal is learn-only)"
    );
    assert!(
        neighbors.get(&(24, target)).is_none(),
        "an NA with unspecified source must NOT install a neighbor entry"
    );
}

#[test]
fn ndp_na_refusals_leave_dynamic_neighbor_cap_drops_unchanged_10097() {
    // #10097 round-2: poll_stages-level cap-isolation pin for BOTH #9893
    // refusal classes. The parser-level sibling
    // (`parse_ndp_na_9893_refusal_leaves_dynamic_neighbor_cap_drops_unchanged`)
    // proves the parser cannot touch the map by signature; this proves the
    // property that could actually regress — a future stage/caller edit
    // accounting refused NAs against the #5673 cap (the exact conflation
    // docs/feature-coverage.md forbids) would bump `learn_cap_drops()` here.
    // Both refusal paths bump process-wide parser counters via classify, so
    // hold the counter lock like the #9893 siblings above.
    let _counter_guard = parser::ndp_na_refusal_counter_test_lock();
    let forwarding: &'static ForwardingState = Box::leak(Box::new(build_forwarding_state(
        &super::super::test_fixtures::nat_snapshot(),
    )));
    let (ctx, neighbors) = neighbor_learn_ctx(forwarding);
    let meta = link_layer_meta(24, 0);
    let (frag_frame, frag_target, _) = ndp_na_fragmented_frame_9893();
    // Bad-source leg: same builder/target as `ndp_na_frame`, unspecified
    // source (loopback/multicast pinned at the parser) — mirrors the
    // `ndp_na_bad_source_transits_but_learns_nothing_9893` sibling.
    let (mut src_frame, src_target, _) = ndp_na_frame();
    src_frame[14 + 8..14 + 24].copy_from_slice(&[0u8; 16]);
    super::super::test_fixtures::stamp_icmpv6_checksum(&mut src_frame, 14, 54, 86);
    assert_eq!(
        frag_target, src_target,
        "both refusal legs must share one target so one seeded shard covers both"
    );
    assert!(!forwarding.owns_configured_ip(frag_target));
    // Seed the target's shard full on the SAME shared map the ctx learns
    // into, then create one genuine cap refusal so this is not a vacuous
    // "0 stayed 0" assertion. Seeding the NA's own shard (not an arbitrary
    // one) keeps the pin strong: a future bug routing refusals through the
    // insert path would land in a full shard and bump the counter.
    let target_shard = ShardedNeighborMap::shard_index(&(24, frag_target));
    let cap = crate::afxdp::sharded_neighbor::MAX_DYNAMIC_NEIGHBORS_PER_SHARD;
    let mut candidate = 0u32;
    let mut seeded = 0usize;
    while seeded < cap {
        let key = (
            24,
            IpAddr::V4(Ipv4Addr::from(0x0A00_0000u32.wrapping_add(candidate))),
        );
        candidate = candidate
            .checked_add(1)
            .expect("exhausted the v4 space seeding one neighbor shard");
        if ShardedNeighborMap::shard_index(&key) != target_shard {
            continue;
        }
        assert!(
            neighbors.insert_if_changed(key, NeighborEntry { mac: [0x11; 6] }),
            "each seed key must be admitted below the shard cap"
        );
        seeded += 1;
    }
    let drop_key = loop {
        let key = (
            24,
            IpAddr::V4(Ipv4Addr::from(0x0A00_0000u32.wrapping_add(candidate))),
        );
        candidate = candidate
            .checked_add(1)
            .expect("exhausted the v4 space finding a cap-refused key");
        if ShardedNeighborMap::shard_index(&key) == target_shard {
            break key;
        }
    };
    assert!(
        !neighbors.insert_if_changed(drop_key, NeighborEntry { mac: [0x22; 6] }),
        "a new key in a full shard must be refused"
    );
    let drops_before_refusal = neighbors.learn_cap_drops();
    assert!(
        drops_before_refusal > 0,
        "the seeded map must expose the genuine cap refusal before the NDP probes"
    );
    // Leg 1: fragment-refused NA through classify().
    let outcome = classify(&frag_frame, meta, ctx);
    assert!(
        matches!(outcome, StageOutcome::Continue(())),
        "a fragmented NA must still transit (refusal is learn-only)"
    );
    assert_eq!(
        neighbors.learn_cap_drops(),
        drops_before_refusal,
        "a fragment-refused NA must not increment the dynamic-neighbor cap series"
    );
    assert!(
        neighbors.get(&(24, frag_target)).is_none(),
        "a fragmented NA must NOT install a neighbor entry (RFC 6980)"
    );
    // Leg 2: bad-source-refused NA through classify().
    let outcome = classify(&src_frame, meta, ctx);
    assert!(
        matches!(outcome, StageOutcome::Continue(())),
        "a bad-source NA must still transit (refusal is learn-only)"
    );
    assert_eq!(
        neighbors.learn_cap_drops(),
        drops_before_refusal,
        "a bad-source-refused NA must not increment the dynamic-neighbor cap series"
    );
    assert!(
        neighbors.get(&(24, src_target)).is_none(),
        "an NA with unspecified source must NOT install a neighbor entry"
    );
}

#[test]
fn ndp_na_override0_cas_preserves_live_entry_end_to_end_9893() {
    // #9893 SEQUENTIAL end-to-end preservation pin through the CAS path:
    // pre-seed a live differing LLA, drive an Override=0 NA, assert preserved
    // AND still transiting. (The #4475 cell owns the pre-CAS behavior; this
    // owns the post-CAS call site. Atomicity itself — no interleave between
    // check and write — is pinned by the barrier concurrency cells in
    // sharded_neighbor_tests, which a sequential test cannot observe.)
    let forwarding: &'static ForwardingState = Box::leak(Box::new(build_forwarding_state(
        &super::super::test_fixtures::nat_snapshot(),
    )));
    let (ctx, neighbors) = neighbor_learn_ctx(forwarding);
    let meta = link_layer_meta(24, 0);
    let (frame, target, na_mac) = ndp_na_frame();
    assert!(
        !parser::parse_ndp_neighbor_advert(&frame)
            .expect("NA parses")
            .override_flag
    );
    let live_mac = [0x02, 0x00, 0x00, 0x00, 0x0b, 0x0b];
    assert_ne!(live_mac, na_mac);
    neighbors.insert((24, target), NeighborEntry { mac: live_mac });
    let outcome = classify(&frame, meta, ctx);
    assert!(matches!(outcome, StageOutcome::Continue(())));
    assert_eq!(
        neighbors.get(&(24, target)).map(|e| e.mac),
        Some(live_mac),
        "the atomic CAS must preserve a live differing LLA on Override=0"
    );
}

/// #14238: stage 9 (`stage_classify_fabric_ingress`) is the sole production
/// setter of `meta.fabric_ingress_ifindex`, and the BA trust lookup
/// (`ba_ingress_trust_for_packet`) prefers that field — so the fail-closed
/// property "only a validated V2 stamp populates it" must be pinned at the
/// stage itself, not just at the selection functions (the #13967 regression
/// hand-constructs the field, so a stage that stopped populating it — or
/// populated it from an unvalidated stamp — would leave every merged test
/// green while peer BA parity silently reverted). Drive a producer-minted
/// V2 stamp (`resolve_fabric_redirect_for_ingress_identity`, the same helper
/// the peer punt path uses) through the stage and assert the scoped
/// identity's logical ifindex lands in the meta; V1 `Valid`, `Absent`, and
/// `Invalid` stamps must all leave it 0.
#[test]
fn stage9_fabric_ingress_populates_scoped_ifindex_only_from_validated_v2_stamp_14238() {
    // nat_snapshot: lan = reth1.0 (ifindex 24, RG 2), wan = reth0.80
    // (ifindex 12, RG 1); the fabric parent is ifindex 21, overlay 101.
    let forwarding =
        build_forwarding_state(&super::super::test_fixtures::nat_snapshot_with_fabric());
    // Preconditions: the V2 scope identity for the peer's LAN ingress
    // (reth1.0) must exist and resolve to its logical ifindex, otherwise
    // the positive cell below is vacuous.
    let scoped_ifindex = 24;
    let scope_id = forwarding
        .ifindex_to_fabric_nat_scope_id
        .get(&scoped_ifindex)
        .copied()
        .expect("14238 precondition: LAN ingress must carry a V2 NAT-scope id");
    let identity = forwarding
        .fabric_nat_scope_id_to_identity
        .get(&scope_id)
        .copied()
        .expect("14238 precondition: scope id must resolve to an identity");
    assert_eq!(identity.zone_id, TEST_LAN_ZONE_ID);
    assert_eq!(identity.ifindex, scoped_ifindex);

    // Producer-minted V2 stamp: the exact source MAC the peer's redirect
    // path emits for a LAN-ingress punt.
    let redirect = crate::afxdp::forwarding::resolve_fabric_redirect_for_ingress_identity(
        &forwarding,
        Some(TEST_LAN_ZONE_ID),
        Some(scoped_ifindex),
    )
    .expect("14238: producer must mint a V2 stamp for the LAN ingress identity");
    let v2_src_mac = redirect.src_mac.expect("V2 fabric source stamp");
    assert_eq!(&v2_src_mac[..3], &FABRIC_NAT_SCOPE_MAC_PREFIX);

    let dst_mac = [0x02, 0xbf, 0x72, 0xff, 0x00, 0x01]; // our fabric link MAC (V1a)
    let frame_with_src = |src_mac: [u8; 6]| -> Vec<u8> {
        let mut frame = vec![0u8; 64];
        frame[..6].copy_from_slice(&dst_mac);
        frame[6..12].copy_from_slice(&src_mac);
        frame
    };
    // V1 stamp for the same zone: valid zone claim, no scoped identity.
    let [_, _, hi, lo] = TEST_LAN_ZONE_ID.to_be_bytes();
    let v1_src_mac = [0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, hi, lo];

    with_neighbor_learn_ctx(&forwarding, |ctx, _neighbors| {
        // ha_state is empty in this ctx: no RG is locally forwarding-active,
        // so the claimed zone's RG is peer-owned and both stamps validate.
        let run_stage = |frame: &[u8]| -> (UserspaceDpMeta, FabricIngressOutcome) {
            let mut meta = UserspaceDpMeta {
                ingress_ifindex: 21,
                ..Default::default()
            };
            let outcome = stage_classify_fabric_ingress(frame, &mut meta, TEST_NOW_SECS, ctx);
            (meta, outcome)
        };

        // Validated V2: stage 9 must publish the scope identity's logical
        // ifindex into the meta the BA trust lookup reads.
        let (meta, outcome) = run_stage(&frame_with_src(v2_src_mac));
        assert_eq!(
            meta.fabric_ingress_ifindex, scoped_ifindex as u32,
            "14238: a validated V2 stamp must populate fabric_ingress_ifindex \
             with the scope identity's logical ifindex (RED if stage 9 stops \
             populating it or populates it from the physical ingress)"
        );
        assert_eq!(outcome.ingress_zone_override, Some(TEST_LAN_ZONE_ID));
        assert_eq!(outcome.ingress_nat_scope_ifindex, Some(scoped_ifindex));
        assert!(!outcome.invalid_zone_stamp);
        assert!(outcome.packet_fabric_ingress);
        assert_ne!(
            meta.meta_flags & crate::afxdp::icmp::FABRIC_INGRESS_FLAG,
            0,
            "14238: a validated V2 stamp must mark the packet fabric-ingress"
        );

        // V1 Valid: zone override only — the scoped field stays 0 so BA
        // classification keeps the documented zone-only fallback.
        let (meta, outcome) = run_stage(&frame_with_src(v1_src_mac));
        assert_eq!(
            meta.fabric_ingress_ifindex, 0,
            "14238: a V1 (Valid, unscoped) stamp must leave fabric_ingress_ifindex 0"
        );
        assert_eq!(outcome.ingress_zone_override, Some(TEST_LAN_ZONE_ID));
        assert_eq!(outcome.ingress_nat_scope_ifindex, None);
        assert!(!outcome.invalid_zone_stamp);

        // Absent: an ordinary (unstamped) source MAC on the fabric link.
        let (meta, outcome) = run_stage(&frame_with_src([0x00, 0x25, 0x90, 0x12, 0x34, 0x56]));
        assert_eq!(
            meta.fabric_ingress_ifindex, 0,
            "14238: an unstamped fabric frame must leave fabric_ingress_ifindex 0"
        );
        assert_eq!(outcome.ingress_zone_override, None);
        assert_eq!(outcome.ingress_nat_scope_ifindex, None);
        assert!(!outcome.invalid_zone_stamp);

        // Invalid: a V2 marker carrying an unknown scope id must fail
        // closed — flagged invalid and never trusted into the field.
        let mut forged = v2_src_mac;
        forged[3..6].copy_from_slice(&[0xff, 0xff, 0xff]);
        let (meta, outcome) = run_stage(&frame_with_src(forged));
        assert_eq!(
            meta.fabric_ingress_ifindex, 0,
            "14238: an invalid V2 stamp must leave fabric_ingress_ifindex 0 \
             (fail-closed: unvalidated trust must never be admitted)"
        );
        assert_eq!(outcome.ingress_zone_override, None);
        assert_eq!(outcome.ingress_nat_scope_ifindex, None);
        assert!(
            outcome.invalid_zone_stamp,
            "14238: an unknown-scope V2 stamp must be reported Invalid"
        );
    });
}

/// #15925 B3: an ambiguous claimed zone must be promoted for IKE
/// host-inbound only by the destination address's local owner RG.
/// The claimed `lan` zone denies IKE (ping only) while the fabric
/// physical ingress is unzoned (zone 0 admit-all), so evaluating the
/// packet under the fabric zone would fail open. With the target
/// address's RG locally active, the claimed deny zone governs; with
/// no local owner, it degrades to the fabric zone as before.
#[test]
fn ambiguous_ike_stamp_is_judged_under_claimed_zone_15925() {
    let mut snapshot = super::super::test_fixtures::nat_snapshot_with_fabric();
    // wan is the locally-owned destination zone/RG1 and admits IKE;
    // lan is the claimed ingress zone/RG2 and denies IKE.
    for zone in &mut snapshot.zones {
        if zone.name == "lan" {
            zone.host_inbound_system_services = vec!["ping".to_string()];
        }
        if zone.name == "wan" {
            zone.host_inbound_system_services = vec!["ike".to_string()];
        }
    }
    // Give the destination interface (reth0.80/wan/RG1) its local
    // address ownership; nat fixture already does. Claimed lan/RG2 is
    // also locally active, making the stamp ambiguous.
    let forwarding = build_forwarding_state(&snapshot);
    let now_secs = TEST_NOW_SECS;
    let active = |rg| {
        (
            rg,
            HAGroupRuntime {
                active: true,
                watchdog_timestamp: now_secs,
                lease: HAForwardingLease::ActiveUntil(now_secs + 60),
            },
        )
    };
    let ha_state = BTreeMap::from([active(1), active(2)]);
    let frame = ike_v4_frame(false, true);
    let flow = ipsec_flow_to(
        libc::AF_INET,
        PROTO_UDP,
        500,
        IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8)),
    );
    with_neighbor_learn_ctx_ha(&forwarding, ha_state, |ctx, _neighbors| {
        let live = BindingLiveState::new();
        let outcome = stage_ipsec_passthrough_check(
            Some(&flow),
            &frame,
            ike_v4_meta(&frame, 21),
            None,
            Some(TEST_LAN_ZONE_ID),
            None,
            &live,
            ctx,
            TEST_NOW_NS,
            now_secs,
        );
        assert!(
            matches!(outcome, IpsecPassthroughOutcome::Denied { .. }),
            "ambiguous IKE must be denied under claimed lan zone, got a non-denied Stage 11 outcome"
        );
    });
    // Control: no locally-active destination owner -> no promotion;
    // the unzoned fabric ingress admits, matching the backup posture.
    with_neighbor_learn_ctx(&forwarding, |ctx, _neighbors| {
        let live = BindingLiveState::new();
        let outcome = stage_ipsec_passthrough_check(
            Some(&flow),
            &frame,
            ike_v4_meta(&frame, 21),
            None,
            Some(TEST_LAN_ZONE_ID),
            None,
            &live,
            ctx,
            TEST_NOW_NS,
            now_secs,
        );
        assert!(
            matches!(outcome, IpsecPassthroughOutcome::Passthrough),
            "unpromoted ambiguous IKE must retain fabric-zone posture"
        );
    });
}

/// #16047 production-scope parity (fold): for ambiguous fabric arrivals the
/// discriminator must consume the SAME still-unpromoted scope production
/// pre-routing DNAT consumes. Production passes Stage 9's
/// `(ingress_zone_override=None, ingress_nat_scope_ifindex=None)` to
/// `prerouting_ingress_scope`, so the local fabric/logical identity answers;
/// owner promotion happens only later. Test is in poll_stages_tests (child
/// of poll_descriptor's parent) — `prerouting_ingress_scope` is
/// `pub(super)` to poll_descriptor, so the test replicates its exact
/// argument selection inline below and asserts it agrees with Stage 11.
#[test]
fn stage_ipsec_ambiguous_scope_parity_16047() {
    // Fabric fixture: parent 21 (ge-0/0/0, unzoned), lan reth1.0/24 RG2,
    // wan reth0.80/12 RG1 with VIP 172.16.80.8. Add a named `fabric` zone
    // on the fabric parent so the production (unpromoted) zone is a real
    // non-empty scope distinct from both lan and wan.
    let mut snap = super::super::test_fixtures::nat_snapshot_with_fabric();
    snap.zones.push(crate::ZoneSnapshot {
        name: "fabric".to_string(),
        id: crate::test_zone_ids::TEST_FABRIC_ZONE_ID,
        host_inbound_configured: true,
        host_inbound_system_services: vec!["ike".to_string()],
        ..Default::default()
    });
    for iface in &mut snap.interfaces {
        if iface.ifindex == 21 {
            iface.zone = "fabric".to_string();
        }
        if iface.name == "reth0.80" {
            // VIP owner RG1 must be locally active for gated_override.
            iface.redundancy_group = 1;
        }
    }
    // Case A: fabric-scoped transit DNAT, no lan rule.
    // Case B is built by swapping from_zone below.
    let vip = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8));
    let mk_forwarding = |from_zone: &str| {
        let mut s = snap.clone();
        s.destination_nat_rules = vec![crate::DestinationNATRuleSnapshot {
            name: "parity-ike".to_string(),
            from_zone: from_zone.to_string(),
            destination_address: "172.16.80.8".to_string(),
            destination_port: 500,
            protocol: "udp".to_string(),
            pool_address: "10.0.61.102".to_string(),
            pool_port: 500,
            ..Default::default()
        }];
        // Competing local-target rule in the claimed zone (lan): if the
        // discriminator wrongly promoted, this DNAT-to-self would hide the
        // scope decision behind a local verdict in Case B's mirror.
        build_forwarding_state(&s)
    };
    let frame = ike_v4_frame(false, true);
    let flow = ipsec_flow_to(libc::AF_INET, PROTO_UDP, 500, vip);
    let now_secs = TEST_NOW_SECS;
    let active = |rg: i32| {
        (
            rg,
            HAGroupRuntime {
                active: true,
                watchdog_timestamp: now_secs,
                lease: HAForwardingLease::ActiveUntil(now_secs + 60),
            },
        )
    };
    let ha_both = BTreeMap::from([active(1), active(2)]);

    // Production pre-routing scope for an ambiguous arrival: Stage 9 gives
    // (None, None). Replicated exactly (prerouting_ingress_scope is
    // pub(super) to poll_descriptor and unreachable from this module).
    let production_scope = |forwarding: &ForwardingState| -> (String, String, String) {
        let logical = resolve_ingress_logical_ifindex(forwarding, 21, 0).unwrap_or(21);
        let zone = forwarding
            .ifindex_to_zone_id
            .get(&logical)
            .and_then(|id| forwarding.zone_id_to_name.get(id))
            .map(|s| s.to_string())
            .unwrap_or_default();
        let ifname = forwarding
            .ifindex_to_config_name
            .get(&logical)
            .map(|s| s.to_string())
            .unwrap_or_default();
        let ri = forwarding
            .ifindex_to_routing_instance
            .get(&logical)
            .map(|s| s.to_string())
            .unwrap_or_default();
        (zone, ifname, ri)
    };
    let production_transit = |forwarding: &ForwardingState| -> bool {
        let (zone, ifname, ri) = production_scope(forwarding);
        match forwarding.dnat_table.lookup_with_counter_scoped(
            PROTO_UDP,
            flow.src_ip,
            flow.dst_ip,
            flow.forward_key.src_port,
            500,
            &zone,
            &ifname,
            &ri,
            None,
        ) {
            Some((d, _)) => match d.rewrite_dst {
                Some(IpAddr::V4(t)) => !forwarding.configured_iface_v4.contains(&t),
                Some(IpAddr::V6(t)) => !forwarding.configured_iface_v6.contains(&t),
                None => false,
            },
            None => false,
        }
    };

    // V1 + V2 ambiguous shapes both arrive at Stage 11 as
    // (override=None, ambiguous=Some(lan), scope withheld). V2 additionally
    // carries Some(24); the discriminator must ignore it either way.
    for (label, amb_scope) in [("V1", None), ("V2", Some(24))] {
        // Case A: fabric-scoped transit DNAT. Production selects transit;
        // Stage 11 must agree (NotClaimed), not capture locally.
        let fwd_a = mk_forwarding("fabric");
        assert!(
            production_transit(&fwd_a),
            "FIXTURE {label} A: production scope must select the fabric DNAT"
        );
        with_neighbor_learn_ctx_ha(&fwd_a, ha_both.clone(), |ctx, _n| {
            let live = BindingLiveState::new();
            let out = stage_ipsec_passthrough_check_with_scope(
                Some(&flow),
                &frame,
                ike_v4_meta(&frame, 21),
                None,
                Some(TEST_LAN_ZONE_ID),
                amb_scope,
                None,
                &live,
                ctx,
                TEST_NOW_NS,
                now_secs,
            );
            assert!(
                matches!(out, IpsecPassthroughOutcome::NotClaimed),
                "#16047 {label} A: fabric-scoped transit DNAT production \
                 selects must not be captured locally by a promoted claim"
            );
        });
        // Case B: claimed-zone (lan) transit DNAT only. Production (fabric
        // scope) cannot select it; Stage 11 must NOT release it as transit.
        // It stays claimed-local; host-inbound under the promoted claimed
        // zone (lan, any-service in fixture) admits -> Passthrough. The
        // decisive point is NOT NotClaimed.
        let fwd_b = mk_forwarding("lan");
        assert!(
            !production_transit(&fwd_b),
            "FIXTURE {label} B: production scope must miss the lan-only DNAT"
        );
        with_neighbor_learn_ctx_ha(&fwd_b, ha_both.clone(), |ctx, _n| {
            let live = BindingLiveState::new();
            let out = stage_ipsec_passthrough_check_with_scope(
                Some(&flow),
                &frame,
                ike_v4_meta(&frame, 21),
                None,
                Some(TEST_LAN_ZONE_ID),
                amb_scope,
                None,
                &live,
                ctx,
                TEST_NOW_NS,
                now_secs,
            );
            assert!(
                !matches!(out, IpsecPassthroughOutcome::NotClaimed),
                "#16047 {label} B: claimed-zone-only DNAT production cannot \
                 select must not be released as transit by Stage 11"
            );
        });
    }
    // Stage-9 precondition: real stamped frames classify Ambiguous.
    let fwd = mk_forwarding("fabric");
    let [_, _, hi, lo] = TEST_LAN_ZONE_ID.to_be_bytes();
    let mut stamped = vec![0u8; 64];
    stamped[..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0xff, 0x00, 0x01]);
    stamped[6..12].copy_from_slice(&[0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, hi, lo]);
    assert!(
        matches!(
            parse_zone_encoded_fabric_ingress_from_frame(
                &stamped,
                ike_v4_meta(&frame, 21),
                &fwd,
                &ha_both,
                now_secs,
            ),
            ZoneEncodedFabricStamp::Ambiguous {
                zone_id: TEST_LAN_ZONE_ID,
                ifindex: None
            }
        ),
        "FIXTURE: V1 co-moved stamp must classify Ambiguous"
    );
}

/// #16007 decisive regression: an 8-byte first fragment (MF=1, offset=0,
/// declared L4 = 8B so the TCP flags byte at L4+13 is outside the
/// declared datagram, with a SYN hiding in capture slack). It carries a
/// real flow (ports inside the declared end), so it takes the FLOW
/// screen path — where before the fix flags=0 was read as proven:
/// syn-frag could not fire. Now the extractor fails closed and the live
/// stage drops it. The offset-1 second fragment is flowless and legal,
/// so it passes the same syn-frag-only profile.
fn tiny_first_fragment_frame_16007() -> Vec<u8> {
    let mut frame = ipv4_fragment_frame(0x2000, PROTO_TCP, 8);
    let l4 = 14 + 20;
    frame[l4..l4 + 2].copy_from_slice(&12345u16.to_be_bytes());
    frame[l4 + 2..l4 + 4].copy_from_slice(&443u16.to_be_bytes());
    frame.resize(frame.len() + 12, 0);
    frame[l4 + 12] = 0x50;
    frame[l4 + 13] = 0x02; // SYN in capture slack only
    frame
}

#[test]
fn tiny_first_fragment_dropped_by_live_screen_stage_16007() {
    let frame = tiny_first_fragment_frame_16007();
    let mut meta = ipv4_fragment_meta(&frame, PROTO_TCP);
    meta.tcp_flags_unknown = 1;
    let flow = SessionFlow {
        src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        forward_key: crate::session::SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            src_port: 12345,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    };
    let mut profiles = FxHashMap::default();
    profiles.insert(
        "lan".to_string(),
        ScreenProfile {
            syn_frag: true,
            ..ScreenProfile::default()
        },
    );
    let mut screen = ScreenState::new();
    screen.update_profiles(profiles);
    let (dropped, drops) = run_stage_screen(&mut screen, &frame, meta, Some(&flow));
    assert!(
        dropped && drops == 1,
        "#16007: tiny first fragment must drop at live screen stage"
    );
    // Control: legal offset-1 second fragment passes syn-frag-only profile.
    let frame2 = ipv4_fragment_frame(0x2001, PROTO_TCP, 8);
    let meta2 = ipv4_fragment_meta(&frame2, PROTO_TCP);
    let mut profiles2 = FxHashMap::default();
    profiles2.insert(
        "lan".to_string(),
        ScreenProfile {
            syn_frag: true,
            ..ScreenProfile::default()
        },
    );
    let mut screen2 = ScreenState::new();
    screen2.update_profiles(profiles2);
    let (dropped2, drops2) = run_stage_screen(&mut screen2, &frame2, meta2, None);
    assert!(
        !dropped2 && drops2 == 0,
        "#16007 control: legal second fragment passes syn-frag-only profile"
    );
}

// ===================================================================
// #16051 fold — positional screen roles must not collapse.
// ===================================================================

/// Build the smallest WorkerContext needed by the screen stages over
/// `forwarding`, with an event stream whose payloads the caller drains
/// through the returned receiver.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn screen_test_ctx<'a>(
    forwarding: &'a ForwardingState,
    ident: &'a BindingIdentity,
    binding_lookup: &'a WorkerBindingLookup,
    mirror_targets: &'a MirrorTargetMap,
    ha_state: &'a BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &'a Arc<ShardedNeighborMap>,
    shared_sessions: &'a Arc<crate::afxdp::ShardedSharedSessions>,
    shared_nat_sessions: &'a Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: &'a Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &'a SharedSessionOwnerRgIndexes,
    ike_exchanges: &'a Arc<crate::afxdp::forwarding::IkeExchangeTable>,
    local_tunnel_deliveries: &'a Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
    recent_exceptions: &'a Arc<Mutex<ExceptionEventRing>>,
    last_resolution: &'a Arc<Mutex<Option<ResolutionEvent>>>,
    peer_worker_commands: &'a [Arc<crate::afxdp::WorkerCommandQueue>],
    rg_epochs: &'a [AtomicU32; MAX_RG_EPOCHS],
    pptp_control: &'a Arc<crate::session::pptp_control::PptpControlInbox>,
    event_handle: &'a crate::event_stream::EventStreamWorkerHandle,
) -> WorkerContext<'a> {
    WorkerContext {
        pptp_control,
        ident,
        binding_lookup,
        mirror_targets,
        forwarding,
        ha_state,
        dynamic_neighbors,
        neighbor_resolver: None,
        shared_sessions,
        shared_nat_sessions,
        shared_forward_wire_sessions,
        shared_owner_rg_indexes,
        ike_exchanges,
        slow_path: None,
        event_stream: Some(event_handle),
        local_tunnel_deliveries,
        recent_exceptions,
        last_resolution,
        peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs,
        cold_path_sample_mask: 0xff,
        forwarding_active_rgs: &*EMPTY_FWD_ACTIVE_RGS_16217,
    }
}

struct ScreenTestRig {
    forwarding: ForwardingState,
    ident: BindingIdentity,
    binding_lookup: WorkerBindingLookup,
    mirror_targets: MirrorTargetMap,
    ha_state: BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: Arc<ShardedNeighborMap>,
    shared_sessions: Arc<crate::afxdp::ShardedSharedSessions>,
    shared_nat_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: SharedSessionOwnerRgIndexes,
    ike_exchanges: Arc<crate::afxdp::forwarding::IkeExchangeTable>,
    local_tunnel_deliveries: Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
    recent_exceptions: Arc<Mutex<ExceptionEventRing>>,
    last_resolution: Arc<Mutex<Option<ResolutionEvent>>>,
    peer_worker_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>>,
    rg_epochs: [AtomicU32; MAX_RG_EPOCHS],
    pptp_control: Arc<crate::session::pptp_control::PptpControlInbox>,
    event_handle: crate::event_stream::EventStreamWorkerHandle,
    event_rx: std::sync::mpsc::Receiver<crate::event_stream::codec::EventFrame>,
}

impl ScreenTestRig {
    fn new(forwarding: ForwardingState) -> Self {
        let (event_handle, event_rx) = crate::event_stream::test_worker_handle(
            16,
            DataplaneEventRateLimitConfig {
                events_per_second: 0,
                burst: 0,
                session_close_events_per_second: 0,
                session_close_burst: 0,
                session_create_events_per_second: 0,
                session_create_burst: 0,
            },
        );
        Self {
            forwarding,
            ident: BindingIdentity {
                slot: 0,
                queue_id: 0,
                worker_id: 0,
                interface: Arc::<str>::from("reth1.0"),
                ifindex: 24,
            },
            binding_lookup: WorkerBindingLookup::default(),
            mirror_targets: MirrorTargetMap::default(),
            ha_state: BTreeMap::new(),
            dynamic_neighbors: Arc::new(ShardedNeighborMap::default()),
            shared_sessions: std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new()),
            shared_nat_sessions: Arc::new(Mutex::new(FastMap::default())),
            shared_forward_wire_sessions: Arc::new(Mutex::new(FastMap::default())),
            shared_owner_rg_indexes: SharedSessionOwnerRgIndexes::default(),
            ike_exchanges: Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new()),
            local_tunnel_deliveries: Arc::new(ArcSwap::from_pointee(BTreeMap::new())),
            recent_exceptions: Arc::new(Mutex::new(ExceptionEventRing::new())),
            last_resolution: Arc::new(Mutex::new(None)),
            peer_worker_commands: Vec::new(),
            rg_epochs: std::array::from_fn(|_| AtomicU32::new(0)),
            pptp_control: Arc::new(crate::session::pptp_control::PptpControlInbox::default()),
            event_handle,
            event_rx,
        }
    }

    fn ctx(&self) -> WorkerContext<'_> {
        screen_test_ctx(
            &self.forwarding,
            &self.ident,
            &self.binding_lookup,
            &self.mirror_targets,
            &self.ha_state,
            &self.dynamic_neighbors,
            &self.shared_sessions,
            &self.shared_nat_sessions,
            &self.shared_forward_wire_sessions,
            &self.shared_owner_rg_indexes,
            &self.ike_exchanges,
            &self.local_tunnel_deliveries,
            &self.recent_exceptions,
            &self.last_resolution,
            &self.peer_worker_commands,
            &self.rg_epochs,
            &self.pptp_control,
            &self.event_handle,
        )
    }

    fn drain_events(&self) -> Vec<crate::event_stream::codec::DataplaneEventPayload> {
        std::iter::from_fn(|| {
            self.event_rx
                .try_recv()
                .ok()
                .map(|frame| frame.decode_dataplane_event())
        })
        .flatten()
        .collect()
    }
}

/// #16051 fold fail-on-revert: disposition is per-role. Raw `lan`
/// (ifindex 24) trips syn-fin in audit mode; claimed `wan` trips the
/// same screen enforcing. The enforcing claimed veto must recycle even
/// though the raw verdict is a Drop that raw audit mode would convert
/// to Pass. Reverting the claimed block to `if !matches!(verdict, Drop)`
/// suppression turns this Pass and fails RED.
#[test]
fn raw_audit_drop_does_not_suppress_enforcing_claimed_veto_16051() {
    use crate::test_zone_ids::TEST_WAN_ZONE_ID;

    let forwarding = build_forwarding_state(&super::super::test_fixtures::nat_snapshot());
    let rig = ScreenTestRig::new(forwarding);
    let ctx = rig.ctx();

    let mut profiles = FxHashMap::default();
    profiles.insert(
        "lan".to_string(),
        ScreenProfile {
            syn_fin: true,
            alarm_without_drop: true,
            ..ScreenProfile::default()
        },
    );
    profiles.insert(
        "wan".to_string(),
        ScreenProfile {
            syn_fin: true,
            ..ScreenProfile::default()
        },
    );
    let mut screen = ScreenState::new();
    screen.update_profiles(profiles);

    let frame = tcp_v4_frame(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(198, 51, 100, 20),
        49152,
        443,
        TCP_FLAG_SYN | 0x01,
        1,
        0,
    );
    let meta = tcp_v4_meta(&frame, TCP_FLAG_SYN | 0x01);
    let flow = parse_session_flow_from_bytes(&frame, meta).expect("session flow from SYN|FIN");
    let mut counters = BatchCounters::default();
    let outcome = stage_screen_check_with_ambiguous(
        Some(&flow),
        &frame,
        meta,
        None,
        Some(TEST_WAN_ZONE_ID),
        TEST_NOW_NS,
        TEST_NOW_SECS,
        &mut screen,
        &mut counters,
        &ctx,
    );

    assert!(
        matches!(outcome, StageOutcome::RecycleAndContinue),
        "enforcing claimed veto must recycle despite raw audit-only Drop"
    );
    assert_eq!(counters.screen_drops, 1);
    assert_eq!(
        screen.alarm_without_drop_events(),
        0,
        "only the raw audit alarm is suppressed by claimed-first disposition; claimed itself enforces"
    );
    let events = rig.drain_events();
    assert_eq!(events.len(), 1, "claimed drop emits exactly one event");
    assert_eq!(events[0].ingress_zone_id, TEST_WAN_ZONE_ID as u16);
    assert_eq!(events[0].action, 0, "screen drop event action is DENY (0)");
}

/// #16051 fold fail-on-revert: claimed-only ACK validation must stay
/// NotApplicable/Pass. The raw ingress (lan) has no profile; claimed
/// `wan` alone carries an active SYN-cookie profile and a cookie minted
/// under `wan`. Calling the stage with claimed in the full slot would
/// validate/recycle or count it; positional handling must do neither.
/// The raw-lan Validated control proves the same ACK/cookie machinery
/// is live and would have validated had the zone been raw.
#[test]
fn claimed_only_cookie_ack_is_not_validated_16051() {
    use crate::test_zone_ids::TEST_WAN_ZONE_ID;

    // Mint a wan cookie directly against the ScreenState.
    let mut wan_profiles = FxHashMap::default();
    wan_profiles.insert(
        "wan".to_string(),
        ScreenProfile {
            syn_flood_threshold: 1,
            syn_cookie: true,
            ..ScreenProfile::default()
        },
    );
    let mut screen = ScreenState::new();
    screen.update_profiles(wan_profiles);
    screen.update_syn_cookie_master_key(Some([0x42; 16]));

    let client = Ipv4Addr::new(192, 0, 2, 10);
    let server = Ipv4Addr::new(198, 51, 100, 20);
    let syn_frame = tcp_v4_frame(client, server, 49152, 443, TCP_FLAG_SYN, 1, 0);
    let syn_meta = tcp_v4_meta(&syn_frame, TCP_FLAG_SYN);
    let syn_flow =
        parse_session_flow_from_bytes(&syn_frame, syn_meta).expect("session flow from SYN");
    let syn_info = extract_screen_info(
        &syn_frame,
        syn_meta.addr_family,
        syn_meta.protocol,
        syn_meta.tcp_flags,
        syn_meta.pkt_len,
        syn_flow.src_ip,
        syn_flow.dst_ip,
        syn_flow.forward_key.src_port,
        syn_flow.forward_key.dst_port,
        syn_meta.l3_offset as usize,
    )
    .expect("valid SYN frame parses");
    assert_eq!(
        screen.check_packet_with_zone_id("wan", TEST_WAN_ZONE_ID, &syn_info, TEST_NOW_SECS),
        ScreenVerdict::Pass
    );
    let challenge =
        match screen.check_packet_with_zone_id("wan", TEST_WAN_ZONE_ID, &syn_info, TEST_NOW_SECS) {
        ScreenVerdict::SynCookieChallenge(challenge) => challenge,
        other => panic!("expected wan SYN-cookie challenge, got {other:?}"),
    };

    let ack_frame = tcp_v4_frame(
        client,
        server,
        49152,
        443,
        TCP_FLAG_ACK,
        2,
        challenge.cookie_isn.wrapping_add(1),
    );
    let ack_meta = tcp_v4_meta(&ack_frame, TCP_FLAG_ACK);
    let ack_flow =
        parse_session_flow_from_bytes(&ack_frame, ack_meta).expect("session flow from ACK");

    let forwarding = build_forwarding_state(&super::super::test_fixtures::nat_snapshot());
    let rig = ScreenTestRig::new(forwarding);
    let ctx = rig.ctx();

    // Claimed-only: ingress ifindex 24 is lan (raw, unprofiled); wan is
    // passed only as the ambiguous claimed zone.
    let mut claimed_counters = BatchCounters::default();
    let claimed_outcome = stage_screen_syn_cookie_ack_on_session_miss_with_ambiguous(
        Some(&ack_flow),
        &ack_frame,
        ack_meta,
        None,
        Some(TEST_WAN_ZONE_ID),
        TEST_NOW_NS,
        TEST_NOW_SECS,
        &mut screen,
        &mut claimed_counters,
        &ctx,
    );
    assert!(
        matches!(
            claimed_outcome,
            StageOutcome::Continue(SynCookieAckOutcome::Pass)
        ),
        "claimed-only cookie ACK must Pass without validation"
    );
    assert_eq!(claimed_counters.syn_cookie_ack_valid, 0);
    assert_eq!(claimed_counters.syn_cookie_ack_invalid, 0);
    assert_eq!(claimed_counters.screen_drops, 0);
    assert!(
        rig.drain_events().is_empty(),
        "claimed-only ACK validation must not emit validation events"
    );

    // Control: the identical ACK under raw wan validates. This proves
    // the cookie was live, so the claimed-only Pass above is positional,
    // not a dead-cookie artifact. Use a fresh ScreenState minted the
    // same way so the control does not inherit claimed-call state.
    let mut control_screen = ScreenState::new();
    let mut control_profiles = FxHashMap::default();
    control_profiles.insert(
        "wan".to_string(),
        ScreenProfile {
            syn_flood_threshold: 1,
            syn_cookie: true,
            ..ScreenProfile::default()
        },
    );
    control_screen.update_profiles(control_profiles);
    control_screen.update_syn_cookie_master_key(Some([0x42; 16]));
    assert_eq!(
        control_screen.check_packet_with_zone_id("wan", TEST_WAN_ZONE_ID, &syn_info, TEST_NOW_SECS),
        ScreenVerdict::Pass
    );
    let control_challenge = match control_screen.check_packet_with_zone_id(
        "wan",
        TEST_WAN_ZONE_ID,
        &syn_info,
        TEST_NOW_SECS,
    ) {
        ScreenVerdict::SynCookieChallenge(challenge) => challenge,
        other => panic!("expected control wan challenge, got {other:?}"),
    };
    let control_ack = tcp_v4_frame(
        client,
        server,
        49152,
        443,
        TCP_FLAG_ACK,
        2,
        control_challenge.cookie_isn.wrapping_add(1),
    );
    let control_meta = tcp_v4_meta(&control_ack, TCP_FLAG_ACK);
    let control_flow =
        parse_session_flow_from_bytes(&control_ack, control_meta).expect("control ACK flow");
    // Raw wan via override: the stage's raw slot is the validated zone.
    let mut control_counters = BatchCounters::default();
    let control_outcome = stage_screen_syn_cookie_ack_on_session_miss_with_ambiguous(
        Some(&control_flow),
        &control_ack,
        control_meta,
        Some(TEST_WAN_ZONE_ID),
        None,
        TEST_NOW_NS,
        TEST_NOW_SECS,
        &mut control_screen,
        &mut control_counters,
        &ctx,
    );
    assert!(
        matches!(
            control_outcome,
            StageOutcome::Continue(SynCookieAckOutcome::Validated)
        ),
        "raw wan control ACK must validate"
    );
    assert_eq!(control_counters.syn_cookie_ack_valid, 1);
}

/// #16051 fold: claimed-only parse errors stay FAIL-CLOSED (#2146:
/// Err => DROP), attributed to the actual claimed screened zone —
/// never sentinel 0 and never a fail-open Pass. The frame carries
/// complete IP/L4 headers but a malformed IPv4 option TLV (IHL 6,
/// first length-prefixed option declares len 1 < 2 at
/// extract.rs:304-305), so extraction Errs while the flow parser
/// still yields a flow — a SYN|FIN must not evade the claimed
/// syn-fin screen via the parse error. Both branches are exercised:
/// flow-present (flow supplied) and flowless (flow withheld; the
/// same frame parses flow-present, so flowless is forced by passing
/// None, exercising the flowless Err arm on identical bytes).
/// Fail-on-revert: restoring the claimed-only Pass arm (or zone-0
/// attribution) turns the Recycle/zone assertions RED.
#[test]
fn claimed_only_parse_error_drops_under_claimed_zone_16051() {
    use crate::test_zone_ids::TEST_WAN_ZONE_ID;

    // Complete headers, malformed options: IHL 6 (4 option bytes),
    // option kind 0x80 (length-prefixed, not LSRR/SSRR) with len 1.
    let mut frame = tcp_v4_frame(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(198, 51, 100, 20),
        49152,
        443,
        TCP_FLAG_SYN | 0x01,
        1,
        0,
    );
    // Rebuild with IHL 6: insert 4 option bytes after the 20-byte IP
    // header, fix IHL/total-len/checksums. tcp_v4_frame lays out
    // eth(14) + ip(20) + tcp(20); splice options at offset 34.
    let mut ihl6 = Vec::with_capacity(frame.len() + 4);
    ihl6.extend_from_slice(&frame[..34]);
    ihl6.extend_from_slice(&[0x80, 0x01, 0x00, 0x00]); // kind, len=1 (malformed), pad
    ihl6.extend_from_slice(&frame[34..]);
    ihl6[14] = 0x46; // version 4, IHL 6
    let total = (ihl6.len() - 14) as u16;
    ihl6[16..18].copy_from_slice(&total.to_be_bytes());
    ihl6[24..26].copy_from_slice(&[0, 0]);
    let csum = checksum16(&ihl6[14..38]);
    ihl6[24..26].copy_from_slice(&csum.to_be_bytes());
    frame = ihl6;
    crate::afxdp::frame::recompute_l4_checksum_ipv4(&mut frame[14..], 24, PROTO_TCP, false)
        .expect("tcp checksum with options");

    let meta = tcp_v4_meta(&frame, TCP_FLAG_SYN | 0x01);
    let flow = parse_session_flow_from_bytes(&frame, meta)
        .expect("complete headers still yield a flow despite malformed options");

    for (label, flow_arg) in [("flow", Some(&flow)), ("flowless", None)] {
        let forwarding = build_forwarding_state(&super::super::test_fixtures::nat_snapshot());
        let rig = ScreenTestRig::new(forwarding);
        let ctx = rig.ctx();
        let mut profiles = FxHashMap::default();
        profiles.insert(
            "wan".to_string(),
            ScreenProfile {
                syn_fin: true,
                ..ScreenProfile::default()
            },
        );
        let mut screen = ScreenState::new();
        screen.update_profiles(profiles);

        let mut counters = BatchCounters::default();
        let outcome = stage_screen_check_with_ambiguous(
            flow_arg,
            &frame,
            meta,
            None,
            Some(TEST_WAN_ZONE_ID),
            TEST_NOW_NS,
            TEST_NOW_SECS,
            &mut screen,
            &mut counters,
            &ctx,
        );
        assert!(
            matches!(outcome, StageOutcome::RecycleAndContinue),
            "{label}: claimed-only parse error must DROP fail-closed, not Pass"
        );
        assert_eq!(
            counters.screen_drops, 1,
            "{label}: parse drop must be counted"
        );
        let events = rig.drain_events();
        assert_eq!(events.len(), 1, "{label}: exactly one parse-drop event");
        assert_eq!(
            events[0].ingress_zone_id, TEST_WAN_ZONE_ID as u16,
            "{label}: parse drop must attribute to the claimed zone, never zone 0"
        );
        assert_eq!(
            events[0].action, 0,
            "{label}: parse drop action is DENY (0)"
        );
    }
}
