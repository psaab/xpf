// #4983 PRODUCER binding: end-to-end fail-on-revert coverage for the
// session ingress-interface STAMP, driven through the REAL
// `poll_binding_process_descriptor` control flow.
//
// The feature is a chain of three links and the other two were already
// pinned: `bpf_map_tests.rs` binds the MIRROR (build_conntrack_value_v4/v6
// copy `metadata.ingress_*` onto the on-map row) with a hand-set
// `SessionMetadata`, and `pkg/cli/session_filter_ingress_identity_4983_test.go`
// binds the CONSUMER with a hand-built `dataplane.SessionValue`. Neither can
// see the PRODUCER — the handful of lines inside the 5000-line poll body that
// are the only place a REAL packet's binding ever reaches `SessionMetadata`.
// Replacing those with `0` left the whole Rust suite green, and the
// observable effect would be silent: every session would carry
// `ingress_ifindex 0`, the Go filter would fall back to the zone for all of
// them, and `show/clear security flow session interface X` would revert to
// exact pre-#4983 behaviour with CI green and no counter or log to notice.
//
// The fixture puts the ingress on a VLAN unit of a TRUNK NIC whose PARENT
// carries a DIFFERENT zone, and whose SIBLING unit on that same parent is the
// egress. That is the project's own loss-cluster wiring (reth0.50 / reth0.80
// share the physical WAN NIC) and it is the case the two halves of the stamp
// have to separate: the ifindex alone names the parent — shared by both units
// — so only the {ifindex, VLAN} PAIR names the unit the flow arrived on.
//
// THREE production stamp sites reach this file, plus the deliberate zero on
// the fourth:
//   - the TRANSIT forward install (`poll_descriptor` ForwardFlow arm), covered
//     TWICE — once on the chassis-cluster fixture and once on a STANDALONE
//     (redundancy-group 0) one. The second arm is not redundancy: with only
//     the cluster fixture, gating the stamp on `owner_rg_id > 0` leaves every
//     test here green while silently dropping the identity on every
//     non-clustered firewall;
//   - the HOST-INBOUND install (`poll_descriptor` LocalMiss arm) — the flows
//     addressed to the firewall itself (management, BGP, syslog), driven on a
//     THIRD binding whose numbers are disjoint from the transit fixture's, so
//     no single constant satisfies both;
//   - the MISSING-NEIGHBOR seed (`session_glue::forward_session_metadata`);
//   - and the REVERSE companion, whose 0 is asserted as an over-reach guard.
//
// SCOPE. The #4983 tests here bind what the poll body STAMPS onto the installed
// session. Whether that stamp reaches the operator-visible BPF conntrack map is
// a SEPARATE property, and it used to be one this file could not assert for a
// transit flow: the transit install did not publish to the mirror at all (it
// called only `publish_live_session_entry`, which writes shim steering KEYS
// into a different map, plus `publish_shared_session`), so there was no call to
// omit. That gap predated #4983 — it dated to `fab9230c5`, the commit that
// first added the conntrack mirror and wired only the LocalMiss,
// missing-neighbor-seed and reverse-companion sites — and it was #6965.
//
// #6965 is closed, and the `*_6965` tests below bind the second property for
// the transit population: the install PUBLISHES a mirror row, it is the
// FORWARD one only, and it carries the {parent ifindex, VLAN} pair, the zones
// and the stable session id. They assert the publish call's ARGUMENTS rather
// than a count, because a count of 1 is also what a publish of the WRONG row
// produces. Read the two families together as "the stamp is correct" AND "the
// operator can see it".
//
// Sibling `#[path]` test module loaded from afxdp/mod.rs, mirroring the #4840
// split; helpers come from afxdp/tests_support.rs.
#![allow(unused_imports)]

use super::test_fixtures::*;
use super::tests_support::*;
use super::*;
use crate::test_zone_ids::*;
use crate::{InterfaceAddressSnapshot, NeighborSnapshot, PolicyRuleSnapshot, ZoneSnapshot};

/// The ingress unit under test: `reth0.50`, VLAN 50 on the physical trunk
/// `ge-0-0-0` (parent ifindex 11), in zone `lan`. Its SIBLING unit on the
/// same parent is `nat_snapshot`'s `reth0.80` (VLAN 80, ifindex 12, zone
/// `wan`) — the egress of the flow driven below.
const INGRESS_PARENT_IFINDEX: i32 = 11;
const INGRESS_VLAN_ID: u16 = 50;
const INGRESS_LOGICAL_IFINDEX: i32 = 13;

/// `nat_snapshot()` (lan -> wan permit, interface-mode SNAT, default route via
/// a REACHABLE 172.16.80.1 gateway on reth0.80) plus a second LAN interface:
/// `reth0.50`, a VLAN unit riding the SAME physical parent as the WAN egress
/// unit reth0.80.
///
/// Two properties make this fixture bind rather than pass for free:
///   - zone `lan` now holds TWO interfaces (reth1.0 ifindex 24 and reth0.50),
///     so "the session's ingress zone" no longer identifies an interface —
///     which is the entire premise of #4983;
///   - the ingress parent ifindex 11 is SHARED with the egress unit and
///     resolves to `wan` on its own (reth0.80 is its first sub-interface), so
///     an implementation that stamped only the parent, or re-derived from the
///     zone, produces a visibly different answer.
fn ingress_identity_snapshot() -> crate::ConfigSnapshot {
    let mut snapshot = nat_snapshot();
    snapshot.interfaces.push(crate::InterfaceSnapshot {
        name: "reth0.50".to_string(),
        zone: "lan".to_string(),
        linux_name: "ge-0-0-0.50".to_string(),
        ifindex: INGRESS_LOGICAL_IFINDEX,
        parent_ifindex: INGRESS_PARENT_IFINDEX,
        vlan_id: INGRESS_VLAN_ID as i32,
        // RG 1, matching `nat_snapshot`'s reth0.80 — its SIBLING unit on this
        // same parent. It must match: RG is a BASE-interface property, and the
        // snapshot builder resolves it once per base and stamps that one value
        // onto every unit (`pkg/dataplane/userspace/interfaces.go:214-218`
        // resolves `rg`, `:302` writes it into each unit). Two units of one
        // parent with DIFFERENT RGs is therefore a shape production cannot
        // emit. An earlier revision used RG 2 here and justified it as "same
        // RG as the fixture's other LAN interface" — true of reth1.0, but
        // reth1.0 is a different base; the unit that constrains this one is
        // reth0.80 (#6928 review, Codex #9). Behaviour is unchanged either way:
        // ownership derives from the EGRESS resolution (reth0.80, RG 1) at
        // `forwarding/ha.rs`, not from the ingress unit's RG, and RG 1 is
        // forwarding-active in the shared `txn_ha_state()`.
        redundancy_group: 1,
        hardware_addr: "02:bf:72:00:50:08".to_string(),
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".to_string(),
            address: "10.0.62.1/24".to_string(),
            scope: 0,
        ..Default::default()
    }],
        ..Default::default()
    });
    snapshot
}

/// Push ONE LAN -> WAN TCP SYN through the real poll body, ingressing on
/// `reth0.50` ({parent 11, VLAN 50}) and egressing on its sibling reth0.80
/// toward the reachable default gateway. Returns the session table the poll
/// installed into.
///
/// Asserts the fixture is live before returning: the ingress must resolve to
/// the LAN logical unit (not the parent's wan zone) and the poll must have
/// installed BOTH halves of the flow. Without those, a fixture that quietly
/// stopped admitting the flow would make every metadata assertion below
/// vacuous instead of RED.
fn run_ingress_identity_flow() -> SessionTable {
    run_ingress_identity_flow_on(&ingress_identity_snapshot(), &txn_ha_state())
}

/// `run_ingress_identity_flow` against a CALLER-SUPPLIED snapshot and HA
/// runtime state, so the same driven flow can be replayed on a topology that
/// differs in exactly one dimension (see the standalone arm at the bottom of
/// this file). The fixture-liveness assertions travel with the driver, so every
/// caller gets them.
///
/// The two travel TOGETHER on purpose: `enforce_ha_resolution_snapshot`
/// (forwarding/ha.rs) turns a resolution whose `owner_rg_id <= 0` into
/// `HAInactive` when `ha_state` is NON-empty — that combination means "a
/// cluster node whose snapshot predates the RETH RG propagation fix", and it
/// installs nothing. A genuine standalone box has neither, so a caller wanting
/// the RG-0 case must clear both or it gets an empty session table and a
/// vacuous test.
fn run_ingress_identity_flow_on(
    snapshot: &crate::ConfigSnapshot,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
) -> SessionTable {
    let forwarding = build_forwarding_state(snapshot);
    assert_eq!(
        crate::afxdp::forwarding::resolve_ingress_logical_ifindex(
            &forwarding,
            INGRESS_PARENT_IFINDEX,
            INGRESS_VLAN_ID
        ),
        Some(INGRESS_LOGICAL_IFINDEX),
        "fixture must map parent 11 / VLAN 50 -> the reth0.50 logical unit"
    );
    assert_eq!(
        forwarding
            .ifindex_to_zone_id
            .get(&INGRESS_LOGICAL_IFINDEX)
            .copied(),
        Some(TEST_LAN_ZONE_ID),
        "reth0.50 is in zone lan"
    );
    // #7509 RETARGET, and it makes this precondition STRONGER rather than
    // weaker. It used to assert the shared parent resolved to `wan` — the first
    // sub-interface's zone, inherited by an arbitrary walk-order pick — so that
    // stamping the parent instead of the packet's binding would be observable.
    //
    // A contested parent now carries NO zone at all, so the observability this
    // precondition exists to guarantee is stronger than before: stamping the
    // parent would yield 0, which is distinguishable from `lan` AND from every
    // other real zone, where previously it only had to differ from `lan`.
    //
    // The control keeps it non-vacuous. "Parent is unzoned" is satisfied by a
    // state with no zones at all, so the logical unit must still resolve — that
    // is asserted just above (ifindex 13 -> lan) and is what makes the 0 here
    // specific to the contested parent.
    assert_eq!(
        forwarding
            .ifindex_to_zone_id
            .get(&INGRESS_PARENT_IFINDEX)
            .copied()
            .unwrap_or(0),
        0,
        "the SHARED physical parent carries units in DIFFERENT zones, so it \
         resolves to no zone at all (#7509) -- stamping the parent's zone \
         instead of the packet's binding stays observable, and is now \
         distinguishable from every real zone rather than only from lan"
    );

    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 62, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_VLAN50_MAC,
    );
    // The shim strips the 802.1Q tag and conveys the VID out of band in
    // `meta.ingress_vlan_id`, so the frame stays untagged and l3 is at 14 —
    // the same shape the #3021/#3022 VLAN pins use.
    let mut meta = txn_meta_v4(
        INGRESS_PARENT_IFINDEX as u32,
        TCP_FLAG_SYN,
        frame.len() as u16,
    );
    meta.ingress_vlan_id = INGRESS_VLAN_ID;

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, INGRESS_PARENT_IFINDEX, 0);
    binding.interface = Arc::<str>::from("ge-0-0-0");
    let mut sessions = SessionTable::new();
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        ha_state,
        &frame,
        meta,
        true,
    );

    assert_eq!(
        sessions.len(),
        2,
        "the permitted lan -> wan SYN must install the forward session and its \
         reverse companion; without both, the metadata assertions are vacuous"
    );
    sessions
}

/// Every session-table entry's metadata, split into (forward, reverse) by the
/// `is_reverse` flag. Reading through `iter_with_origin` avoids reconstructing
/// the SNAT-translated reverse key by hand — a hand-built key that missed
/// would silently return an EMPTY set and make an assertion pass for free.
fn split_forward_reverse(sessions: &SessionTable) -> (Vec<SessionMetadata>, Vec<SessionMetadata>) {
    let mut forward = Vec::new();
    let mut reverse = Vec::new();
    sessions.iter_with_origin(|_key, _decision, metadata, _origin| {
        if metadata.is_reverse {
            reverse.push(metadata.clone());
        } else {
            forward.push(metadata.clone());
        }
    });
    (forward, reverse)
}

/// #6965 PRODUCER fail-on-revert: a TRANSIT forward install must publish a row
/// into the BPF conntrack map — the map `show security flow session`
/// enumerates.
///
/// This is the assertion the header of this file used to say could not be
/// written, because the transit install had no conntrack publication to omit.
/// It has one now, and this is the test that keeps it.
///
/// **The trap this fixture is built to avoid.** A test that merely proves
/// `show security flow session` prints rows proves nothing here: it printed
/// rows BEFORE #6965, because the host-inbound and missing-neighbor-seed
/// installs were always mirrored. The subject has to be a TRANSIT session
/// specifically, and `run_ingress_identity_flow` is exactly that — a permitted
/// lan -> wan SYN, `ForwardingDisposition::ForwardCandidate`, resolved
/// neighbor, so it reaches NONE of the three pre-existing publish sites. A
/// record therefore can only have come from the new call.
///
/// **What it binds and what it does not.** The unit-test driver passes `-1`
/// for both conntrack fds (`tests_support::txn_run_descriptor`), so no row is
/// written to any map and there is nothing to read back. That is the right
/// scope: the #6965 defect IS a missing call site, so the property is the CALL
/// and the arguments it carries. The value SHAPE those arguments produce is a
/// separate property already owned by `bpf_map_tests.rs`
/// (`build_conntrack_value_v4/v6` copying `metadata.ingress_*` onto the row),
/// and this test deliberately does not restate it — the two together are the
/// chain.
///
/// Asserting the ARGUMENTS rather than a count is what keeps it non-vacuous: a
/// count of 1 is also what a publish of the WRONG row produces.
#[test]
fn transit_forward_install_publishes_a_conntrack_row_6965() {
    let _guard = crate::afxdp::bpf_map::take_conntrack_publish_guard();
    let sessions = run_ingress_identity_flow();
    assert_eq!(
        sessions.len(),
        2,
        "fixture liveness: the transit forward + reverse companion must both \
         install, or the publish assertions below are about nothing"
    );
    let published = crate::afxdp::bpf_map::conntrack_publishes();
    assert_eq!(
        published.len(),
        1,
        "a transit forward install must publish EXACTLY ONE conntrack row \
         (got {published:?}). Zero means the #6965 gap is back: the session is \
         installed and forwarding, but `show security flow session` enumerates \
         the conntrack map and there is no row for it — not a row with a zeroed \
         identity, no row at all"
    );
    let row = &published[0];
    assert!(
        !row.is_reverse,
        "the published row must be the FORWARD one; every show/clear call site \
         skips `IsReverse != 0` before filtering, so a reverse row costs a \
         syscall per connection and can never surface a flow"
    );
    // The recorded identity is the {PARENT ifindex, VLAN} PAIR, not a
    // pre-resolved logical unit. That is #4983's contract, not an accident:
    // `poll_descriptor` stamps `meta.ingress_ifindex` (the binding the frame
    // was received on) and the 802.1Q tag, and the Go side resolves the pair
    // through the same `{parent, VLAN}` map the EGRESS side uses
    // (`pkg/cli/session_filter.go` `resolveIngressIfaces`). An earlier draft of
    // this test asserted the LOGICAL ifindex 13 and reddened on correct code —
    // recorded here so the next reader does not "fix" it in that direction.
    // `poll_descriptor_transit_install_stamps_ingress_binding_4983` above pins
    // the same pair on the in-memory entry; this pins that the MIRROR carries
    // it, which is the half #6965 was missing.
    assert_eq!(
        row.ingress_ifindex, INGRESS_PARENT_IFINDEX as u32,
        "the mirrored row must carry the ifindex of the binding the SYN \
         arrived on — reverting the stamp to 0 makes the Go filter fall back \
         to the zone for every transit session, which is the approximation \
         #4983 removed"
    );
    assert_eq!(
        row.ingress_vlan_id, INGRESS_VLAN_ID,
        "…and its VLAN: the parent alone is SHARED with the egress unit \
         reth0.80 and resolves to zone wan on its own, so only the pair names \
         the interface the flow arrived on"
    );
    assert_eq!(
        row.ingress_zone, TEST_LAN_ZONE_ID,
        "ingress zone lan"
    );
    assert_eq!(
        row.egress_zone, TEST_WAN_ZONE_ID,
        "egress zone wan"
    );
    assert_ne!(
        row.session_id, 0,
        "#5213: the mirrored row must carry the STABLE session id resolved \
         from the just-installed live entry, so `show security flow session` \
         reports the same id RT_FLOW emits. A 0 here means the id was resolved \
         before the install, or from the wrong key"
    );
}

/// #6965 over-reach guard: the reverse companion must NOT get a conntrack row.
///
/// Paired with the test above, this is what makes "exactly one" a decision
/// rather than an accident. Publishing the reverse companion is the obvious
/// over-correction — it is installed two dozen lines later, in the same arm,
/// with the same fds in scope — and it would cost a `bpf_map_update_elem` per
/// connection for a row that every `show`/`clear` call site discards before it
/// filters (`val.IsReverse != 0` precedes the filter at
/// `pkg/cli/cli_show_flow.go`, `pkg/grpcapi/server_sessions.go`,
/// `pkg/api/sessions.go`, and the natshow sources). The forward row already
/// carries BOTH directions' counters (#2501), so nothing is lost.
#[test]
fn transit_reverse_companion_gets_no_conntrack_row_6965() {
    let _guard = crate::afxdp::bpf_map::take_conntrack_publish_guard();
    let sessions = run_ingress_identity_flow();
    let (forward, reverse) = split_forward_reverse(&sessions);
    assert_eq!(
        (forward.len(), reverse.len()),
        (1, 1),
        "fixture liveness: the flow must install one forward and one reverse \
         entry, or 'no reverse row was published' is true for free"
    );
    let published = crate::afxdp::bpf_map::conntrack_publishes();
    assert!(
        published.iter().all(|r| !r.is_reverse),
        "no reverse-companion conntrack row may be published on the install \
         path (got {published:?})"
    );
}

/// #6965 recorder control: the pre-existing HOST-INBOUND publish site is still
/// seen by the same recorder.
///
/// Without this, `transit_forward_install_publishes_a_conntrack_row_6965`
/// could not distinguish "the transit publish landed" from "the recorder
/// works". Reverting ONLY the transit call leaves this test green and reds the
/// transit one, which is the pair that localises the change.
#[test]
fn local_miss_install_still_publishes_a_conntrack_row_6965() {
    let _guard = crate::afxdp::bpf_map::take_conntrack_publish_guard();
    let sessions = run_local_miss_identity_flow();
    assert!(
        sessions.len() >= 1,
        "fixture liveness: the host-inbound miss must install a session"
    );
    let published = crate::afxdp::bpf_map::conntrack_publishes();
    assert!(
        published.iter().any(|r| !r.is_reverse),
        "the host-inbound LocalMiss install has published a forward conntrack \
         row since fab9230c5; if this is empty the recorder is broken and the \
         transit assertion above proves nothing (got {published:?})"
    );
}

/// #4983 PRODUCER fail-on-revert (transit forward install). The FORWARD
/// session the poll installs must carry the {ifindex, VLAN} of the binding
/// the SYN actually arrived on — parent 11, VLAN 50 — not 0, not the parent
/// alone, and not anything re-derived from a zone.
///
/// RED on reverting `poll_descriptor/mod.rs` transit install to
/// `ingress_ifindex: 0` / `ingress_vlan_id: 0`.
///
/// WHAT THIS DOES NOT ASSERT, and why there is no assertion to add: it stays
/// GREEN if you "omit the full conntrack publication" for this install,
/// because the transit install HAS no conntrack publication to omit (#6965).
/// It writes the shim steering table (`publish_live_session_entry`) and the
/// shared maps, never `publish_bpf_conntrack_entry`. An assertion that this
/// stamp reaches the operator-visible map would be asserting a call that does
/// not exist on this path — it would fail today and would be testing #6965's
/// fix, not #4983's. This test binds the STAMP; the mirror is #6965's to bind.
/// The sibling `..._without_an_rg_4983` covers the other scope hole (a stamp
/// conditioned on `owner_rg_id`), which IS real and IS closed here.
#[test]
fn poll_descriptor_transit_install_stamps_ingress_binding_4983() {
    let sessions = run_ingress_identity_flow();
    let (forward, _reverse) = split_forward_reverse(&sessions);
    assert_eq!(
        forward.len(),
        1,
        "exactly one forward session for the driven flow"
    );
    let metadata = &forward[0];
    assert_eq!(
        metadata.ingress_ifindex, INGRESS_PARENT_IFINDEX as u32,
        "the forward session must record the ifindex of the binding its first \
         packet arrived on (RED on revert: the transit install stamps 0 and the \
         Go filter falls back to the zone for every session)"
    );
    assert_eq!(
        metadata.ingress_vlan_id, INGRESS_VLAN_ID,
        "the forward session must record the ingress 802.1Q VID (RED on revert: \
         stamping 0 aliases reth0.50 onto its trunk-sibling reth0.80, which is \
         the cross-interface match #4983 removes)"
    );
    // The ingress ZONE is unchanged by this PR. Pinned here so a future change
    // that "fixed" the ifindex by rewriting the zone stamp is not mistaken for
    // this one.
    assert_eq!(
        metadata.ingress_zone, TEST_LAN_ZONE_ID,
        "the ingress zone still resolves from the LOGICAL unit (#3021)"
    );
}

/// #4983 OVER-REACH guard, forward/reverse arm separation. The REVERSE
/// companion installed by the SAME poll call must keep carrying NO ingress
/// identity: its own ingress has not been OBSERVED yet. The forward flow's
/// egress is resolved by then (`resolution.egress_ifindex`), so this is not an
/// availability problem — that value predicts where the reply will arrive
/// rather than recording where it did, and routing may be asymmetric, so
/// stamping it (or the forward frame's own ingress) would name a binding
/// nothing observed.
///
/// This is what makes the pair a distinguishing fixture rather than a
/// restatement: 11/50 on one entry and 0/0 on the other cannot both be
/// satisfied by any single constant. It stays GREEN under the revert that
/// turns the sibling test RED, and goes RED if the reverse install starts
/// copying `meta.ingress_*`.
#[test]
fn poll_descriptor_reverse_companion_carries_no_ingress_identity_4983() {
    let sessions = run_ingress_identity_flow();
    let (_forward, reverse) = split_forward_reverse(&sessions);
    assert_eq!(
        reverse.len(),
        1,
        "exactly one reverse companion for the driven flow"
    );
    let metadata = &reverse[0];
    assert_eq!(
        metadata.ingress_ifindex, 0,
        "the reverse companion must carry NO ingress ifindex — stamping the \
         forward frame's binding here would name the flow's client side as the \
         reverse entry's ingress"
    );
    assert_eq!(
        metadata.ingress_vlan_id, 0,
        "the reverse companion must carry NO ingress VLAN for the same reason"
    );
    // The reverse companion's zone pair IS inverted (that is pre-existing and
    // deliberate); pinning it here keeps "carries no identity" from being read
    // as "carries nothing".
    assert_eq!(
        metadata.ingress_zone, TEST_WAN_ZONE_ID,
        "the reverse companion's ingress zone is the forward flow's egress zone"
    );
}

/// The same LAN -> WAN flow, but with the gateway neighbor UNRESOLVED, so the
/// poll takes the missing-neighbor branch and installs a
/// `MissingNeighborSeed` forward session instead.
fn run_missing_neighbor_seed_flow() -> SessionTable {
    run_missing_neighbor_seed_flow_capturing_shared(0).0
}

/// `run_missing_neighbor_seed_flow`, with the table in worker `worker`'s session-id
/// namespace (0 leaves it unset, exactly as before), also returning what the seed
/// published into the shared session map (#9582).
fn run_missing_neighbor_seed_flow_capturing_shared(worker: u32) -> (SessionTable, Vec<SyncedSessionEntry>) {
    let mut snapshot = ingress_identity_snapshot();
    // Drop the reachable 172.16.80.1 entry: the default route's next hop no
    // longer resolves, which is the ordinary cold-start case (first packet of
    // a flow racing ARP/NDP on a busy LAN).
    snapshot.neighbors.clear();
    let forwarding = build_forwarding_state(&snapshot);

    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 62, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_VLAN50_MAC,
    );
    let mut meta = txn_meta_v4(
        INGRESS_PARENT_IFINDEX as u32,
        TCP_FLAG_SYN,
        frame.len() as u16,
    );
    meta.ingress_vlan_id = INGRESS_VLAN_ID;

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, INGRESS_PARENT_IFINDEX, 0);
    binding.interface = Arc::<str>::from("ge-0-0-0");
    let ha_state = txn_ha_state();
    let mut sessions = SessionTable::new();
    if worker != 0 {
        sessions.set_session_id_namespace(0, worker);
    }
    let (_batch, _dbg, published) = txn_run_descriptor_capturing_shared(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
    );
    (sessions, published)
}

/// #9582 WIRING: a missing-neighbor seed publishes its STABLE session id into the
/// shared map, so the replicas cloned from it adopt that id.
#[test]
fn poll_descriptor_missing_neighbor_seed_publishes_its_session_id_9582() {
    let (sessions, published) = run_missing_neighbor_seed_flow_capturing_shared(5);
    let seeds: Vec<_> = published
        .iter()
        .filter(|e| e.origin == SessionOrigin::MissingNeighborSeed)
        .collect();
    assert_eq!(seeds.len(), 1, "FIXTURE: the seed must publish exactly one shared entry");
    let installed_id = sessions.session_id_for(&seeds[0].key);
    assert!(
        installed_id != 0 && installed_id >> 48 == 5,
        "FIXTURE: the seed must install under this worker's namespace, got {installed_id:#x}"
    );
    assert_eq!(
        seeds[0].session_id, installed_id,
        "#9582: the missing-neighbor seed published session id {:#x}, not its own {installed_id:#x}",
        seeds[0].session_id
    );
}

/// #4983 PRODUCER fail-on-revert (missing-neighbor seed install). A flow whose
/// FIRST packet arrives while the next-hop ARP/NDP is still unresolved installs
/// a seed session so the reply finds the forward NAT match. That seed is a
/// forward session with an ordinary lifetime — the pending-neighbor retry
/// sweep replays the buffered FRAME but never re-installs the SESSION (it
/// takes no `&mut SessionTable`), and the seed is published to the BPF
/// conntrack map at install. So whatever it is stamped with is what the flow
/// carries for its whole life.
///
/// RED on reverting the shared `forward_session_metadata` stamp to 0
/// while the two other FRAME-DRIVEN install sites stay stamped. ("Frame-driven",
/// not "policy-admitted": the transit install is policy-admitted, but the
/// LocalDelivery install also runs for a `JunosHostLocalPolicy::NoMatch`
/// host-bound flow that the zone's host-inbound set admits with no junos-host
/// policy matching at all — #6928 review.)
#[test]
fn poll_descriptor_missing_neighbor_seed_stamps_ingress_binding_4983() {
    let sessions = run_missing_neighbor_seed_flow();
    let mut seeds = Vec::new();
    sessions.iter_with_origin(|_key, _decision, metadata, origin| {
        if origin == SessionOrigin::MissingNeighborSeed {
            seeds.push(metadata.clone());
        }
    });
    assert_eq!(
        seeds.len(),
        1,
        "an unresolved next hop must install exactly one missing-neighbor seed \
         (if it installs none, this test proves nothing)"
    );
    let metadata = &seeds[0];
    assert!(
        !metadata.is_reverse,
        "the missing-neighbor seed is a FORWARD session"
    );
    assert_eq!(
        metadata.ingress_ifindex, INGRESS_PARENT_IFINDEX as u32,
        "the missing-neighbor seed must record the ingress binding of the frame \
         that created it (RED on revert: every flow whose first packet raced an \
         unresolved neighbor keeps the zone approximation for its whole life)"
    );
    assert_eq!(
        metadata.ingress_vlan_id, INGRESS_VLAN_ID,
        "the missing-neighbor seed must record the ingress 802.1Q VID too"
    );
}

/// The HOST-INBOUND ingress unit under test: `reth2.70`, VLAN 80 on the
/// physical trunk `ge-0-0-3` (parent ifindex 7), in zone `lan`, owning
/// 10.0.70.1. A TCP SYN addressed to that address resolves `LocalDelivery`
/// through `ingress_interface_local_resolution_on_session_miss` and installs a
/// `SessionOrigin::LocalMiss` session.
///
/// Every one of these three numbers is DISTINCT from every other number the
/// stamp could plausibly have been copied from, so the assertions below can
/// tell "stamped from the frame's binding" apart from "stamped from something
/// else that happened to be in scope":
///   - 7 is not 0 and not 1 (no zero/one default can satisfy it);
///   - 7 != 80, so a transposition of the ifindex and VLAN halves is RED;
///   - 7 != 17, so stamping the RESOLVED LOGICAL unit instead of the binding
///     the frame arrived on is RED;
///   - {7, 80} is neither of the transit fixture's {11, 50} (ingress) or
///     {11, 80} (egress sibling), so no single constant satisfies this test
///     and `poll_descriptor_transit_install_stamps_ingress_binding_4983`
///     at once;
///   - 7 is not `TEST_LAN_ZONE_ID` (1) or `TEST_WAN_ZONE_ID` (2), so a zone
///     re-derivation is RED.
const LOCAL_PARENT_IFINDEX: i32 = 7;
const LOCAL_VLAN_ID: u16 = 80;
const LOCAL_LOGICAL_IFINDEX: i32 = 17;

/// `ingress_identity_snapshot()` plus a THIRD LAN interface — `reth2.70`, a
/// VLAN unit on its own physical trunk (parent ifindex 7) — that owns a host
/// address of its own. Adding it to the same zone keeps the #4983 premise
/// intact (zone `lan` now holds THREE interfaces, so the ingress zone
/// identifies no single interface) while giving the host-inbound flow a
/// binding that is distinct from both transit units.
///
/// Note the VLAN id 80 is deliberately the SAME as the fixture's WAN egress
/// unit reth0.80 while the parent differs: the ingress map is keyed by the
/// `{parent ifindex, VLAN}` PAIR, so this proves the stamp records the pair
/// this frame arrived on and not "whichever unit carries VLAN 80".
fn local_miss_identity_snapshot() -> crate::ConfigSnapshot {
    let mut snapshot = ingress_identity_snapshot();
    snapshot.interfaces.push(crate::InterfaceSnapshot {
        name: "reth2.70".to_string(),
        zone: "lan".to_string(),
        linux_name: "ge-0-0-3.80".to_string(),
        ifindex: LOCAL_LOGICAL_IFINDEX,
        parent_ifindex: LOCAL_PARENT_IFINDEX,
        vlan_id: LOCAL_VLAN_ID as i32,
        // RG 2 is producible here BECAUSE this unit is the only one on its
        // parent (ifindex 7): with no sibling unit there is no base-RG conflict
        // to create. See the reth0.50 note above for why a differing RG on a
        // SHARED parent would not be. RG 2 is forwarding-active in the shared
        // `txn_ha_state()`, so the local node owns this ingress.
        redundancy_group: 2,
        hardware_addr: "02:bf:72:00:70:07".to_string(),
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".to_string(),
            address: "10.0.70.1/24".to_string(),
            scope: 0,
        ..Default::default()
    }],
        ..Default::default()
    });
    snapshot
}

/// Push ONE TCP SYN addressed to the firewall's OWN 10.0.70.1 through the real
/// poll body, ingressing on `reth2.70` ({parent 7, VLAN 80}). The dst is that
/// unit's own primary address, so the session-miss resolution is
/// `LocalDelivery` and the poll takes the host-inbound install arm
/// (`install_helper_local_session_on_miss` -> `publish_bpf_conntrack_entry`).
/// Returns the session table the poll installed into.
///
/// Asserts the fixture is live before returning — the binding must resolve to
/// the LAN logical unit, the packet must actually take the LocalDelivery arm
/// (`dbg.local`), and exactly one session must be installed. Without those a
/// fixture that quietly stopped admitting the flow, or that started taking the
/// transit arm, would make the metadata assertion vacuous instead of RED.
fn run_local_miss_identity_flow() -> SessionTable {
    let forwarding = build_forwarding_state(&local_miss_identity_snapshot());
    assert_eq!(
        crate::afxdp::forwarding::resolve_ingress_logical_ifindex(
            &forwarding,
            LOCAL_PARENT_IFINDEX,
            LOCAL_VLAN_ID
        ),
        Some(LOCAL_LOGICAL_IFINDEX),
        "fixture must map parent 7 / VLAN 80 -> the reth2.70 logical unit"
    );
    assert_eq!(
        forwarding
            .ifindex_to_zone_id
            .get(&LOCAL_LOGICAL_IFINDEX)
            .copied(),
        Some(TEST_LAN_ZONE_ID),
        "reth2.70 is in zone lan"
    );
    assert_ne!(
        LOCAL_PARENT_IFINDEX, LOCAL_LOGICAL_IFINDEX,
        "the binding the frame arrives on must differ from the resolved \
         logical unit, or 'stamped the binding' and 'stamped the logical \
         unit' produce the same number and the assertion cannot separate them"
    );

    // Host-bound: dst is reth2.70's OWN address, so the miss-path resolution is
    // LocalDelivery. Port 179 matches the other host-inbound pins; the fixture
    // zone carries `host-inbound-traffic system-services any-service`, so
    // admission is not the thing under test here.
    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 70, 102),
        Ipv4Addr::new(10, 0, 70, 1),
        12345,
        179,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_VLAN70_MAC,
    );
    // As in the transit flow: the shim strips the 802.1Q tag and conveys the
    // VID out of band in `meta.ingress_vlan_id`, so the frame stays untagged.
    let mut meta = txn_meta_v4(
        LOCAL_PARENT_IFINDEX as u32,
        TCP_FLAG_SYN,
        frame.len() as u16,
    );
    meta.ingress_vlan_id = LOCAL_VLAN_ID;

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, LOCAL_PARENT_IFINDEX, 0);
    binding.interface = Arc::<str>::from("ge-0-0-3");
    let ha_state = txn_ha_state();
    let mut sessions = SessionTable::new();
    let (_batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );

    assert_eq!(
        dbg.local, 1,
        "the host-bound SYN must take the LocalDelivery arm; if it took a \
         transit arm instead this test would be re-pinning the already-bound \
         forward install"
    );
    assert_eq!(
        sessions.len(),
        1,
        "the admitted host-bound SYN must install exactly one host-local \
         session (no reverse companion on this path); without it the metadata \
         assertions below are vacuous"
    );
    sessions
}

/// #4983 PRODUCER fail-on-revert (HOST-INBOUND LocalMiss install). The
/// host-local session the poll installs must carry the {ifindex, VLAN} of the
/// binding the SYN actually arrived on — parent 7, VLAN 80.
///
/// This is the fourth and last session-metadata construction site that reaches
/// the conntrack map, and it was the only one no test drove: reverting its
/// stamp to 0 left the whole Rust suite green while the transit and
/// neighbor-seed reverts both went RED. A host-local session is exactly the
/// population an operator reaches for when a management/BGP/syslog flow to the
/// firewall itself misbehaves, and on a multi-interface zone the zone fallback
/// answers with every sibling.
///
/// RED on reverting `poll_descriptor/mod.rs`'s `local_metadata` to
/// `ingress_ifindex: 0` / `ingress_vlan_id: 0`.
#[test]
fn poll_descriptor_local_miss_install_stamps_ingress_binding_4983() {
    let sessions = run_local_miss_identity_flow();
    let mut host_local = Vec::new();
    sessions.iter_with_origin(|_key, _decision, metadata, origin| {
        if origin == SessionOrigin::LocalMiss {
            host_local.push(metadata.clone());
        }
    });
    assert_eq!(
        host_local.len(),
        1,
        "the host-bound SYN must install exactly one LocalMiss session (if it \
         installs none, this test proves nothing)"
    );
    let metadata = &host_local[0];
    assert!(
        !metadata.is_reverse,
        "the host-local install is a FORWARD session"
    );
    assert_eq!(
        metadata.ingress_ifindex, LOCAL_PARENT_IFINDEX as u32,
        "the host-local session must record the ifindex of the binding its \
         first packet arrived on (RED on revert: every firewall-bound session \
         stamps 0 and `show/clear security flow session interface <name>` \
         falls back to the zone, matching every sibling interface of a \
         multi-interface zone)"
    );
    assert_eq!(
        metadata.ingress_vlan_id, LOCAL_VLAN_ID,
        "the host-local session must record the ingress 802.1Q VID (RED on \
         revert: stamping 0 loses the unit half of the identity, so two units \
         of one trunk NIC alias onto the parent)"
    );
    // The ingress ZONE is unchanged by this PR. Pinned here so a future change
    // that "fixed" the ifindex by rewriting the zone stamp is not mistaken for
    // this one.
    assert_eq!(
        metadata.ingress_zone, TEST_LAN_ZONE_ID,
        "the host-local session's ingress zone still resolves from the LOGICAL \
         unit (#3021)"
    );
}

/// `ingress_identity_snapshot()` with every interface moved OUT of a redundancy
/// group — the STANDALONE (non-chassis-cluster) topology, which is the majority
/// deployment and the one where `owner_rg_for_resolution` returns 0. Driven
/// with an EMPTY `ha_state`, the other half of "this box is not clustered";
/// see `run_ingress_identity_flow_on` for why both are required.
fn standalone_ingress_identity_snapshot() -> crate::ConfigSnapshot {
    let mut snapshot = ingress_identity_snapshot();
    for iface in snapshot.interfaces.iter_mut() {
        iface.redundancy_group = 0;
    }
    snapshot
}

/// #4983 SCOPE guard for the transit stamp: the identity must be recorded
/// UNCONDITIONALLY, not only for sessions that happen to be owned by a
/// redundancy group.
///
/// `poll_descriptor_transit_install_stamps_ingress_binding_4983` cannot see
/// this on its own. Its fixture is a chassis-cluster topology, so the installed
/// session's `owner_rg_id` is non-zero, and a stamp rewritten as
/// `if owner_rg_id > 0 { meta.ingress_ifindex } else { 0 }` leaves it — and
/// every other test in this module — GREEN. That mutation is not hypothetical
/// book-keeping: it is exactly the shape a future HA-scoping change would take,
/// and it would silently drop the identity on every STANDALONE firewall while
/// CI stayed green.
///
/// This arm differs from the sibling in exactly one property (redundancy group
/// 0 instead of 1/2), and asserts that property as a precondition — without the
/// `owner_rg_id == 0` assertion the fixture could quietly acquire an RG and
/// become a duplicate of the sibling rather than a second data point.
///
/// RED on gating either half of the transit stamp on `owner_rg_id`.
#[test]
fn poll_descriptor_transit_install_stamps_ingress_binding_without_an_rg_4983() {
    let sessions =
        run_ingress_identity_flow_on(&standalone_ingress_identity_snapshot(), &BTreeMap::new());
    let (forward, _reverse) = split_forward_reverse(&sessions);
    assert_eq!(
        forward.len(),
        1,
        "exactly one forward session for the driven standalone flow"
    );
    let metadata = &forward[0];
    assert_eq!(
        metadata.owner_rg_id, 0,
        "PRECONDITION: this arm exists to cover the RG-less case, so the \
         installed session must actually carry owner_rg_id 0; if the fixture \
         acquires an RG this test silently becomes a copy of the sibling"
    );
    assert_eq!(
        metadata.ingress_ifindex, INGRESS_PARENT_IFINDEX as u32,
        "a standalone firewall's transit session must record its ingress \
         binding too (RED on gating the stamp behind owner_rg_id > 0, which \
         the chassis-cluster sibling cannot detect)"
    );
    assert_eq!(
        metadata.ingress_vlan_id, INGRESS_VLAN_ID,
        "the ingress 802.1Q VID is likewise unconditional"
    );
}

/// #12086 R1-F3: drive a flow-backed session miss on a native-RI ingress,
/// where the destination is an interface-NAT address owned only by the
/// default table. The selected `red.inet.0` table must gate the interface-NAT
/// arm before the FIB falls through to NoRoute.
#[test]
fn flow_miss_interface_nat_uses_native_route_table_12086() {
    let (domain, check) = crate::session::install_table_identity("red");
    let mut snapshot = nat_snapshot();
    let lan = snapshot
        .interfaces
        .iter_mut()
        .find(|iface| iface.ifindex == 24)
        .expect("LAN ingress");
    lan.routing_instance = "red".to_string();
    lan.routing_domain = domain;
    let mut forwarding = build_forwarding_state(&snapshot);
    forwarding.install_tables.insert(
        domain,
        crate::afxdp::types::InstallTables {
            v4: Some("red.inet.0".to_string()),
            v6: Some("red.inet6.0".to_string()),
            h2: check,
        },
    );
    let target = Ipv4Addr::new(172, 16, 80, 8);
    assert!(
        forwarding
            .interface_nat_tables_v4
            .get(&target)
            .is_some_and(|tables| tables.contains("inet.0")),
        "fixture destination must be interface-NAT-owned in inet.0",
    );
    assert!(
        !forwarding
            .interface_nat_tables_v4
            .get(&target)
            .is_some_and(|tables| tables.contains("red.inet.0")),
        "fixture destination must not be owned by red.inet.0",
    );
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    assert_eq!(
        crate::afxdp::forwarding::lookup_forwarding_resolution_in_table_with_dynamic(
            &forwarding,
            &dynamic_neighbors,
            IpAddr::V4(target),
            Some("red.inet.0"),
        )
        .resolution.disposition,
        ForwardingDisposition::NoRoute,
        "red's FIB must not inherit inet.0's connected WAN route",
    );

    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        target,
        12345,
        179,
        TCP_FLAG_SYN,
        TEST_LAN_MAC,
    );
    let meta = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let (batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &txn_ha_state(),
        &frame,
        meta,
        true,
    );
    assert_eq!(dbg.rx, 1, "the SYN must reach the poll body");
    assert_eq!(batch.validated_packets, 1, "the SYN must be validated");
    assert_eq!(
        dbg.local, 0,
        "a flow-backed miss in red must not take LocalDelivery for the \
         default-owned interface-NAT destination",
    );
}

/// #12086 R1-F3: the flow-backed miss tunnel guard must receive the selected
/// PBR table. `sfmix` owns this tunnel interface-NAT address; the gate blocks
/// it before the local-delivery arm. Forcing the guard's table to `None`
/// misses the block, and the following table-scoped arm takes LocalDelivery.
#[test]
fn flow_miss_tunnel_interface_nat_block_uses_selected_table_12086() {
    let mut snapshot = native_gre_pbr_snapshot(true);
    snapshot.source_nat_rules = vec![crate::SourceNATRuleSnapshot {
        name: "lan-to-sfmix".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "sfmix".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        interface_mode: true,
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snapshot);
    let target = IpAddr::V4(Ipv4Addr::new(10, 255, 192, 42));
    assert!(
        crate::afxdp::forwarding::should_block_tunnel_interface_nat_session_miss(
            &forwarding,
            target,
            PROTO_TCP,
            Some("sfmix.inet.0"),
        ),
        "the selected sfmix table owns the tunnel interface-NAT address",
    );
    let lan_mac = [0x02, 0xbf, 0x72, 0x01, 0x00, 0x00];
    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(10, 255, 192, 42),
        12345,
        179,
        TCP_FLAG_SYN,
        lan_mac,
    );
    let meta = txn_meta_v4(5, TCP_FLAG_SYN, frame.len() as u16);
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 5, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let (batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &txn_ha_state(),
        &frame,
        meta,
        true,
    );
    assert_eq!(dbg.rx, 1, "the SYN must reach the poll body");
    assert_eq!(batch.validated_packets, 1, "the SYN must be validated");
    assert_eq!(
        dbg.local, 0,
        "the tunnel interface-NAT block must win before LocalDelivery",
    );
}

/// #17021 parity: the SAME SNAT'd tuple installed once through
/// ForwardCandidate (neighbor present) and once through MissingNeighbor
/// (neighbor absent, local arrival) must carry equal forward
/// `SessionMetadata` and equal shared-entry wire fields, with exactly
/// one replicated/shared forward entry each. Before the consolidation
/// the seed hand-copied the transit construction and diverged on
/// `nat_scope_ifindex` (None for local arrivals, #15948), the stamped
/// ingress identity on fabric arrivals, and `pptp_call_ids`.
#[test]
fn forward_and_missing_neighbor_seed_metadata_parity_17021() {
    let transit_sessions = run_ingress_identity_flow();
    let (transit_forward, _rev) = split_forward_reverse(&transit_sessions);
    assert_eq!(transit_forward.len(), 1, "transit fixture must install one forward");
    let (seed_sessions, seed_published) = run_missing_neighbor_seed_flow_capturing_shared(0);
    let mut seed_meta = Vec::new();
    seed_sessions.iter_with_origin(|_key, _decision, metadata, origin| {
        if origin == SessionOrigin::MissingNeighborSeed {
            seed_meta.push(metadata.clone());
        }
    });
    assert_eq!(seed_meta.len(), 1, "seed fixture must install one seed");
    assert_eq!(
        seed_meta[0], transit_forward[0],
        "MissingNeighbor seed metadata must equal the ForwardCandidate metadata for the same tuple"
    );
    assert_eq!(
        seed_meta[0].nat_scope_ifindex,
        Some(INGRESS_LOGICAL_IFINDEX),
        "local-arrival seed must record the resolved logical NAT scope, not None (#15948)"
    );
    let seeds: Vec<_> = seed_published
        .iter()
        .filter(|e| e.origin == SessionOrigin::MissingNeighborSeed)
        .collect();
    assert_eq!(seeds.len(), 1, "seed must publish exactly one shared entry");
    assert_eq!(seeds[0].metadata, transit_forward[0]);
    assert_eq!(seeds[0].pptp_call_ids, 0, "non-PPTP tuple carries absent call ids");
    assert_eq!(seeds[0].rev_packets, 0, "fresh seed has no reverse packets");
}

/// #17021 structure guard: the hand-copied seed builder is gone and the
/// poll body contains no direct TCP-epilogue seeding (it all routes
/// through `seed_forward_tcp_epilogue`).
#[test]
fn forward_commit_single_source_structure_17021() {
    let poll = include_str!("poll_descriptor/mod.rs");
    assert!(
        !poll.contains("build_missing_neighbor_session_metadata"),
        "poll body must not reference the deleted hand-copied seed builder"
    );
    assert!(
        !poll.contains("sessions.seed_tcp_isn("),
        "poll body must route the TCP epilogue through seed_forward_tcp_epilogue"
    );
    assert!(
        !poll.contains("sessions.seed_tcp_window_scale("),
        "poll body must route the TCP epilogue through seed_forward_tcp_epilogue"
    );
    let neighbor = include_str!("neighbor_dispatch.rs");
    assert!(
        !neighbor.contains("fn build_missing_neighbor_session_metadata"),
        "the hand-copied seed builder must stay deleted"
    );
}

/// #17021 fold F1 (builder fallback): a fabric arrival through the
/// shared builder stamps NO ingress identity `(0,0)` (#7096) AND
/// passes the gated peer scope through verbatim. The pre-fold fabric
/// cell passed `ingress_nat_scope_ifindex: None`, so a ternary that
/// dropped the fabric scope (or a stamp that kept the local fabric
/// member 11/50) stayed green. RED on either revert.
#[test]
fn forward_session_metadata_fabric_scope_passthrough_17021() {
    let forwarding = build_forwarding_state(&ingress_identity_snapshot());
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::MissingNeighbor,
            ..crate::afxdp::testfx::test_resolution()
        },
        nat: crate::nat::NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let peer_scope = 24;
    let metadata = crate::afxdp::session_glue::forward_session_metadata(
        crate::afxdp::session_glue::ForwardMetaInput {
            forwarding: &forwarding,
            ingress_zone: TEST_LAN_ZONE_ID,
            egress_zone: TEST_WAN_ZONE_ID,
            ingress_ifindex: INGRESS_PARENT_IFINDEX as u32,
            ingress_vlan_id: INGRESS_VLAN_ID,
            ingress_nat_scope_ifindex: Some(peer_scope),
            logical_ingress_ifindex: None,
            fabric_ingress: true,
            decision,
            policy_result: None,
            nat64_reverse: None,
            owner_rg_id: None,
        },
    );
    assert!(metadata.fabric_ingress);
    assert_eq!(
        (metadata.ingress_ifindex, metadata.ingress_vlan_id),
        (0, 0),
        "fabric arrival must stamp (0,0) ingress identity, not the local fabric member (#7096)"
    );
    assert_eq!(
        metadata.nat_scope_ifindex,
        Some(peer_scope),
        "fabric arrival must pass the gated peer NAT scope through, not resolve the local logical unit"
    );
}

/// #17021 fold F1 (poll wiring): a fabric punt whose WAN gateway is
/// unresolved must seed through `txn_run_descriptor` with the poll
/// wiring's `fabric_ingress: packet_fabric_ingress` and gated scope.
/// Fixture: `nat_snapshot_with_fabric` (fab0 parent 21, LAN reth1.0
/// RG2, WAN reth0.80 RG1) with the WAN neighbors dropped, a V2 stamp
/// claiming `lan` via reth1.0, split placement (RG1 local, RG2 peer).
/// The local resolution for 8.8.8.8 is MissingNeighbor; the stamp is
/// a proved peer punt, owner-gated to the locally-owned WAN egress.
/// Asserts the seed's `(0,0)` identity and gated scope passthrough.
/// Reverting the poll call-site to `fabric_ingress: false` (or the
/// raw local identity/scope) reds this cell while the builder cell
/// stays green.
#[test]
fn missing_neighbor_seed_fabric_arrival_poll_wiring_17021() {
    let mut snapshot = nat_snapshot_with_fabric();
    snapshot.neighbors.retain(|n| n.ip == "10.99.13.2");
    let mut forwarding = build_forwarding_state(&snapshot);
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha_state = BTreeMap::from([(
        1,
        HAGroupRuntime {
            active: true,
            watchdog_timestamp: now_secs,
            lease: HAGroupRuntime::active_lease_until(now_secs, now_secs),
        },
    )]);
    let redirect = crate::afxdp::forwarding::resolve_fabric_redirect_for_ingress_identity(
        &mut forwarding,
        Some(TEST_LAN_ZONE_ID),
        Some(24),
    )
    .expect("V2 producer must mint a scoped stamp for the LAN ingress");
    let src_mac = redirect.src_mac.expect("V2 source stamp");
    let mut frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_FABRIC_MAC,
    );
    frame[0..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0xff, 0x00, 0x01]);
    frame[6..12].copy_from_slice(&src_mac);
    let meta = txn_meta_v4(21, TCP_FLAG_SYN, frame.len() as u16);
    assert!(
        matches!(
            parse_zone_encoded_fabric_ingress_from_frame(
                &frame,
                meta,
                &forwarding,
                &ha_state,
                now_secs,
            ),
            ZoneEncodedFabricStamp::ValidScoped {
                zone_id: TEST_LAN_ZONE_ID,
                ifindex: 24
            }
        ),
        "precondition: split-placement V2 stamp must validate scoped (lan, 24)"
    );
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 21, 0);
    binding.interface = Arc::<str>::from("ge-0-0-0");
    let mut sessions = SessionTable::new();
    let (_batch, _dbg, published) = txn_run_descriptor_capturing_shared(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
    );
    let mut seeds = Vec::new();
    sessions.iter_with_origin(|_key, _decision, metadata, origin| {
        if origin == SessionOrigin::MissingNeighborSeed {
            seeds.push(metadata.clone());
        }
    });
    assert_eq!(
        seeds.len(),
        1,
        "fabric punt with unresolved WAN gateway must install exactly one MissingNeighbor seed"
    );
    let seed = &seeds[0];
    assert!(seed.fabric_ingress, "seed must record the fabric arrival");
    assert_eq!(
        (seed.ingress_ifindex, seed.ingress_vlan_id),
        (0, 0),
        "fabric-arrival seed must stamp (0,0), not the local fabric member (#7096)"
    );
    assert_eq!(
        seed.nat_scope_ifindex,
        Some(24),
        "fabric-arrival seed must carry the gated peer scope (reth1.0), not the local logical resolution"
    );
    let shared: Vec<_> = published
        .iter()
        .filter(|e| e.origin == SessionOrigin::MissingNeighborSeed)
        .collect();
    assert_eq!(
        shared.len(),
        1,
        "seed must publish exactly one shared entry"
    );
    assert_eq!(shared[0].metadata, *seed);
}

/// #17021 fold F2: `forward_synced_entry` must carry the LIVE PPTP
/// wire call-id pair for a `Pptp(handle)` key whose call pair is
/// registered in the table — not the seed's former hardcoded 0.
/// RED on reverting `forward_synced_entry` to `pptp_call_ids: 0`.
#[test]
fn forward_synced_entry_carries_live_pptp_call_ids_17021() {
    let src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    let dst = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
    let call = crate::session::pptp::PptpCall::new(src, 0x1111, dst, 0x2222);
    let expected = call.to_wire_call_ids();
    assert_ne!(expected, 0, "fixture call pair must encode non-zero");
    let mut sessions = SessionTable::new();
    let handle = sessions
        .pptp_mut()
        .install_synced_association(call, 1_000)
        .expect("register the PPTP call pair");
    assert_eq!(handle, call.handle());
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: crate::ip_proto::PROTO_GRE,
        src_ip: src,
        dst_ip: dst,
        src_port: 0,
        dst_port: 0,
        discriminator: crate::session::TunnelDiscriminator::Pptp(handle),
        routing_domain: 0,
    };
    let decision = SessionDecision {
        resolution: crate::afxdp::testfx::test_resolution(),
        nat: crate::nat::NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let entry = crate::afxdp::session_glue::forward_synced_entry(
        &sessions,
        key,
        decision,
        crate::afxdp::testfx::test_metadata(),
        None,
        None,
        SessionOrigin::MissingNeighborSeed,
        crate::ip_proto::PROTO_GRE,
        0,
        42,
        0,
    );
    assert_eq!(
        entry.pptp_call_ids, expected,
        "forward_synced_entry must read the live registered PPTP pair, not 0"
    );
    assert_ne!(entry.pptp_call_ids, 0);
}

/// #17021 fold F3: pin the single-source counts the acceptance
/// criteria name — exactly one `SyncedSessionEntry {` literal in the
/// poll body (the reverse companion), and both forward arms routing
/// through the shared builders.
#[test]
fn forward_commit_structure_counts_17021() {
    let poll = include_str!("poll_descriptor/mod.rs");
    assert_eq!(
        poll.matches("SyncedSessionEntry {").count(),
        1,
        "poll body must contain exactly one SyncedSessionEntry literal (the reverse companion)"
    );
    assert_eq!(
        poll.matches("forward_synced_entry(").count(),
        2,
        "both forward arms (transit + MissingNeighbor seed) must route through forward_synced_entry"
    );
    assert_eq!(
        poll.matches("forward_session_metadata(").count(),
        2,
        "both forward arms must route through forward_session_metadata"
    );
}
