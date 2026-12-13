// Public-facing session data types extracted from session/mod.rs (#1047 P2 step 2).
// Pure relocation — bodies are byte-for-byte identical; visibility is
// unchanged (everything was already pub(crate)).
//
// SessionEntry (the internal storage type) stays in mod.rs because its
// fields are file-private and accessed directly by SessionTable's impl.

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SessionDecision {
    pub(crate) resolution: ForwardingResolution,
    pub(crate) nat: NatDecision,
    /// #9752: the installing route table's stable domain id
    /// (`routingInstanceDomain` semantics: 0 = default table, else
    /// `StableRoutingInstanceTableID` of the PBR target instance). Stamped
    /// once at install from the miss `route_table_override` (or the HA sync
    /// wire on import); every re-resolve runs in this table. `Copy` is
    /// preserved deliberately: no heap, no atomics on the per-packet copy.
    pub(crate) install_table_domain: u32,
    /// #9752: owner check for `install_table_domain`: high 32 of the same
    /// FNV-1a/64 whose fold is the domain. The registry verifies the pair,
    /// so a successive-config collision (removed A, added B under one
    /// number) fails verification and terminals instead of resolving in
    /// B under A's retained decision. 0 iff the domain is 0 (default has
    /// no name to check); a named owner whose H2 is genuinely 0 is valid.
    pub(crate) install_table_check: u32,
}

/// #919: zone names dropped from the fast path. `ingress_zone` and
/// `egress_zone` are now `u32` IDs that index into
/// `forwarding.zone_id_to_name` for slow-path consumers (logging,
/// gRPC export, status). `0` means "unknown / unset" (matches the
/// existing `UserspaceDpMeta.ingress_zone` default at afxdp/types/mod.rs:64).
/// Removing the `Arc<str>` saves 28 bytes per `SessionMetadata` and
/// eliminates the `LOCK XADD` atomic on every `metadata.clone()`.
/// #7096: the `{ingress_ifindex, ingress_vlan_id}` pair a session should be
/// STAMPED with, given whether its first packet arrived over the HA fabric.
///
/// For a fabric-redirected packet the two halves of the ingress record come from
/// different places and name different interfaces. The ZONE is overridden to the
/// peer-encoded ORIGINAL ingress zone (`stage_classify_fabric_ingress` →
/// `zone_pair_ids_for_flow_with_override`), which is correct: the flow logically
/// arrived on the peer's WAN. But `meta.ingress_ifindex` is whatever the XDP shim
/// stamped from `ctx->ingress_ifindex`, and NOTHING in production rewrites it —
/// verified by sweep: every `meta.ingress_ifindex = ...` assignment in the tree
/// is in a `#[cfg(test)]` fixture. So it is the LOCAL fabric member's netdev.
///
/// The peer's real ingress interface is NOT KNOWABLE here, and that is structural
/// rather than an omission: the fabric stamp carries a u32 zone id and nothing
/// else — two bytes big-endian in the synthetic fabric MAC
/// (`parse_zone_encoded_fabric_ingress_from_frame`, #3075). There is no interface
/// identity on the wire to recover.
///
/// So the honest stamp is NONE. Zero means "no ingress identity recorded" and the
/// Go consumers fall back to the #4792 zone approximation — which is exactly what
/// they already do for a peer-imported session, and what they do TODAY for this
/// case by accident. Naming the local fabric member instead would be a
/// confidently WRONG answer: `show security flow session interface ge-0-0-0`
/// would select flows that arrived on the peer's WAN, and `interface reth0.50`
/// would stop selecting them. Being a `clear` filter too, that is a wrong-session
/// deletion (#6975 / #6987 family).
///
/// Why this was latent rather than live, and why that is not a reason to leave
/// it: `buildSessionEgressIfaces` only keys an interface that has at least one
/// UNIT, and the shipped wiring gives the fabric member none — it appears only
/// inside `fab0 { fabric-options { member-interfaces { ge-0/0/0; } } }`. So the
/// lookup misses and the CLI falls back. The trigger is one config line
/// (`set interfaces ge-0/0/0 unit 0 ...`). The inertness rested on an operator
/// not writing it, and nothing in the tree bound that.
pub(crate) fn stamped_ingress_identity(
    ingress_ifindex: u32,
    ingress_vlan_id: u16,
    fabric_ingress: bool,
) -> (u32, u16) {
    if fabric_ingress {
        return (0, 0);
    }
    (ingress_ifindex, ingress_vlan_id)
}
/// #10620: FNV-1a/64 over a zone name — the exact iteration Go's `hash/fnv`
/// `New64a` performs (offset basis `0xcbf29ce484222325`, prime
/// `0x100000001b3`, wrapping multiply), mirroring
/// `session/routing_domain_wire.rs` (which pins agreement vectors against
/// Go-computed literals). Duplicated rather than shared so this vintage
/// stamp has no cross-module coupling; the vectors test below pins the
/// same published FNV-1a/64 outputs.
fn fnv1a64(name: &str) -> u64 {
    const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;
    let mut hash = FNV_OFFSET_BASIS;
    for byte in name.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// #10620: vintage check for a zone NAME: high 32 of the FNV-1a/64 above —
/// the same derivation as #9752's `install_table_check` (high 32 of the
/// FNV-64 whose fold is the numeric id). The zone id alone cannot
/// distinguish a stale generation (zone A, id 3) from a live reuse (zone
/// B, id 3); this check binds an entry to the NAME its id was bound to
/// when stamped, so a same-id/different-name rotation fails the fence
/// instead of installing under the new zone's live id.
///
/// Never returns 0 for a real name (`filter/compiler.rs` applies the same
/// `0 -> 1` reservation): 0 is reserved for "unknown/legacy" (unstamped
/// rows, id-0 legs, nameless peer imports), which the fence fails OPEN
/// on, falling back to the #10612 stateless arms.
pub(crate) fn zone_identity_check(name: &str) -> u32 {
    let check = (fnv1a64(name) >> 32) as u32;
    if check == 0 { 1 } else { check }
}

/// #10620: the vintage stamp for one zone-id leg at install time: the
/// CURRENT name's check, or 0 when the id has no binding (id 0, or an id
/// absent from the map). Called at every production install site with the
/// installing view's map, so the entry carries the vintage it was stamped
/// under; the fence later compares this against the then-current name for
/// the same id.
pub(crate) fn zone_vintage_check_for_id(
    zone_id_to_name: &rustc_hash::FxHashMap<u32, String>,
    zone_id: u32,
) -> u32 {
    if zone_id == 0 {
        return 0;
    }
    zone_id_to_name
        .get(&zone_id)
        .map(|name| zone_identity_check(name))
        .unwrap_or(0)
}

#[derive(Clone, Debug)]
pub(crate) struct SessionMetadata {
    pub(crate) ingress_zone: u32,
    pub(crate) egress_zone: u32,
    /// #10620: vintage check binding `ingress_zone` to the NAME its id was
    /// bound to when this entry was stamped (`zone_identity_check` of the
    /// then-current `zone_id_to_name` entry). A same-id/different-name
    /// rotation (zone A removed, zone B reusing id 3) changes the CURRENT
    /// check while the stale entry keeps A's: the fence drops it instead
    /// of installing A's dead session under B's live id. 0 =
    /// unknown/legacy (unstamped row, id-0 leg, nameless peer import):
    /// the fence fails open on that leg to the #10612 stateless arms.
    /// Excluded from `PartialEq` (derived enforcement state, #3322
    /// pattern): equality is flow identity, not stamp vintage.
    pub(crate) ingress_zone_check: u32,
    /// #10620: vintage check for `egress_zone` (see `ingress_zone_check`).
    pub(crate) egress_zone_check: u32,
    /// #4983: the ifindex of the binding this session's FIRST packet arrived
    /// on — the session's TRUE ingress-interface identity. Stamped ONCE at
    /// install from `UserspaceDpMeta::ingress_ifindex` (the binding the frame
    /// was actually received on) and never re-derived from `ingress_zone`
    /// afterwards; re-deriving is precisely the approximation this field
    /// exists to remove. For the sessions that are mirrored, `publish_conntrack`
    /// copies it into the conntrack map as `session_value.ingress_ifindex`,
    /// which is how the IN-DAEMON CLI's `show security flow session interface
    /// <name>` and the matching `clear` stop matching a session on interface X
    /// against a filter for a SIBLING interface Y of the same multi-interface
    /// zone (#4792 widened that CLI to consider every interface bound to the
    /// zone, which is as good as the approximation gets without this datum).
    /// The gRPC surface the REMOTE `cli` binary uses (`pkg/grpcapi`) and the
    /// REST surface (`pkg/api`) read the same identity since #6960; before
    /// that they answered an interface filter from the zone, so a remote
    /// `clear ... interface <name>` tore down sibling-interface sessions —
    /// see `session/README.md` "Which surfaces this applies to".
    ///
    /// SCOPE (#6965, CLOSED): `publish_bpf_conntrack_entry` is called from four
    /// sites in `afxdp/poll_descriptor` — the TRANSIT forward install, the
    /// host-inbound (LocalMiss) install, the missing-neighbor-seed install, and
    /// the reverse-companion repair. The transit site is #6965; before it,
    /// "for the sessions that are mirrored" excluded the dominant population
    /// outright — a transit session had no conntrack row at all, so this stamp,
    /// though correct on the in-memory entry, was not operator-visible for it.
    /// The gap predated #4983. What reaches the mirror is the {parent ifindex,
    /// VLAN} PAIR stamped below, resolved to a unit on the Go side.
    ///
    /// `0` means "no ingress identity carried" and is NEVER a valid ifindex.
    /// These populations legitimately carry `0`:
    ///   - the REVERSE companion — the reply's own ingress has not been
    ///     OBSERVED yet, and routing may be asymmetric, so there is nothing
    ///     truthful to stamp. (The CLI never interface-matches a reverse row
    ///     anyway: every show/clear call site skips `IsReverse != 0` first.)
    ///
    ///     An earlier revision gave the reason as "the forward flow's egress
    ///     interface is not resolved at install time". That is FALSE and was
    ///     retracted in the #6928 review: the decision installed alongside
    ///     this metadata already carries `resolution.egress_ifindex`, filled
    ///     in by the FIB / local-delivery / fabric resolvers. The forward
    ///     egress is available — it is simply the wrong datum, being a
    ///     PREDICTION of where the reply will arrive rather than an
    ///     OBSERVATION of where it did. Stamping it would put a confident
    ///     value on an unobserved binding, which is the failure mode `0`
    ///     exists to avoid.
    ///   - a PEER-SYNCED session — an ifindex is NODE-LOCAL, so the peer's
    ///     number names a different NIC here. Carrying it across the cluster
    ///     wire would produce a confidently WRONG interface name, strictly
    ///     worse than approximating, so it is deliberately not synced;
    ///   - the HOST-OUTBOUND GRE encapsulation path (`afxdp/tunnel.rs`) —
    ///     firewall-self-originated traffic read off the TUN device has no
    ///     ingress binding to record, so `0` is the correct answer there;
    ///   - the flow-cache descriptor seed, which is replay state for an
    ///     already-installed session and is never published as one.
    /// There is deliberately NO "pre-#4983 helper" population: `sessions` /
    /// `sessions_v6` are in the shim ABI pre-flight's checked set and a
    /// `ValueSize` mismatch against the live pin is a hard refusal
    /// (`validateUserspaceShimLivePins`), so a new daemon never reads an old
    /// helper's 136/184-byte rows. The targeted recovery is to unlink the ONE
    /// named pin (`docs/operations/userspace-shim-pin-recovery.md`), after
    /// which the next load recreates it at the new size.
    /// Whether a plain restart suffices is MODE-DEPENDENT, and this note
    /// asserted the wrong categorical until #6928. A bpffs pin does outlive the
    /// process that made it, so a HITLESS shutdown (`Manager.Close`, which
    /// preserves the pins on purpose) leaves the old-size pin in place and the
    /// pre-flight refuses again — but a NON-hitless HA shutdown calls
    /// `Manager.Teardown`, which `os.RemoveAll`s the pin path, so THERE a plain
    /// restart is already enough. "NOT a restart" was as wrong as the "a
    /// reload" it replaced. `xpfd cleanup` also clears it but is far broader
    /// (every pinned dataplane map, plus the FRR managed routes).
    /// The conclusion holds in every mode: either the pin is gone and the new
    /// map is empty, or the pre-flight refuses and the new daemon never reads
    /// the map. See `pkg/dataplane/types.go` for the canonical wording and
    /// `TestCleanupProductionCallersMatchRemediation_6928` for the binding.
    /// The MISSING-NEIGHBOR seed is NOT among them — it is a published forward
    /// session that outlives the neighbor resolution, so it is stamped from the
    /// frame's `meta` like the two other forward install sites. (Those two are
    /// not both "policy-admitted": the transit install is, but the LocalDelivery
    /// one also runs for a `JunosHostLocalPolicy::NoMatch` host-bound flow —
    /// admitted by the zone's host-inbound set with no junos-host policy
    /// matching at all. #6928 review.)
    /// The Go consumer falls back to the zone approximation for every zero
    /// (never "matches nothing", never "matches everything").
    ///
    /// FABRIC INGRESS is the one population where this field and
    /// `ingress_zone` name DIFFERENT interfaces, and the enumeration above is
    /// not exhaustive without it. A frame arriving over the fabric carries a
    /// zone-encoded override, so `ingress_zone` is the ORIGINATING chassis's
    /// zone (`poll_stages.rs` `parse_zone_encoded_fabric_ingress_from_frame`,
    /// given precedence over the ifindex->zone map in `forwarding/mod.rs`),
    /// while this stamp is unconditional and records the LOCAL fabric NIC the
    /// frame physically arrived on. Both are correct answers to different
    /// questions; they simply disagree.
    ///
    /// Operator consequence, if the fabric member is ever given a config
    /// unit: on node B, `show security flow session interface reth0.50` used
    /// to match a cross-chassis flow through the wan zone and would stop
    /// doing so, because the exact identity names the fabric NIC instead —
    /// and the matching `clear` would leave it behind.
    ///
    /// It is INERT today: the fabric member is declared only under
    /// `fab0 { fabric-options { member-interfaces { ... } } }` with no unit
    /// (`docs/ha-cluster-userspace.conf`), and `buildSessionEgressIfaces`
    /// keys on `{parent ifindex, unit VLAN}`, so a unit-less interface
    /// produces no map entry, the lookup misses, and the CLI falls back to
    /// the zone exactly as before. That is also why no test and no smoke
    /// would surface it — the path is unreachable from the shipped topology,
    /// not merely uncovered.
    pub(crate) ingress_ifindex: u32,
    /// #4983: the 802.1Q VLAN id this session's FIRST packet arrived with
    /// (`UserspaceDpMeta::ingress_vlan_id`). 0 means "no VLAN id recorded",
    /// which is USUALLY untagged but is not synonymous with it: a
    /// priority-tagged frame carries VID 0 with the tag present
    /// (`afxdp/frame/prop_tests/inspect.rs` covers exactly that shape), so a
    /// consumer must not infer "no tag" from a zero here (#6928 review). Stamped at install
    /// alongside `ingress_ifindex` and meaningful only with it: the PAIR is
    /// the logical ingress unit, and it is deliberately the same
    /// `{parent ifindex, vlan}` identity the Go side already resolves the
    /// EGRESS interface name by (`fib_ifindex`/`fib_vlan_id` →
    /// `buildSessionEgressIfaces`). Without the VLAN half, two units of one
    /// trunk NIC — e.g. `reth0.50` and `reth0.80` in the same zone — would
    /// alias onto the parent and reproduce the very cross-interface match
    /// this issue removes.
    pub(crate) ingress_vlan_id: u16,
    /// Forward packet's ingress VLAN retained on a synthesized reverse row.
    pub(crate) forward_ingress_vlan_id: Option<u16>,
    /// #15176: the validated NAT-scope logical ingress ifindex at admission
    /// (the V2 fabric scope identity, or the locally resolved logical unit),
    /// recorded so session-hit NAT revalidation rebuilds the SAME
    /// interface/routing-instance scope admission used instead of an empty
    /// one. `None` = no scope recorded (legacy peer, V1/unstamped fabric,
    /// identity-less import): revalidation declines to revoke on scope
    /// grounds rather than evaluate an empty scope. Excluded from
    /// `PartialEq` (derived enforcement state, #10620 pattern) and from the
    /// per-packet clone cost concern — it is `Copy`.
    pub(crate) nat_scope_ifindex: Option<i32>,
    /// #19187: validated local logical egress ifindex reported by the HA peer
    /// (or recorded from the pre-demotion local resolution when demoting a
    /// locally-owned forward row to `SyncImport`). Consulted ONLY by SNAT
    /// revalidation when this node's FIB diverges from the peer's egress due
    /// to per-node FRR/kernel-learned route asymmetry (Arm 1: non-owner
    /// decline; Arm 2: post-activation pre-FRR-relearn reverse validation).
    /// Retained across `SharedPromote` (and `WorkerLocalImport` replicas) while
    /// the forward resolution diverges from `peer_egress_ifindex` or local FIB
    /// has not yet converged, and cleared once local FIB converges onto
    /// `peer_egress_ifindex`. Excluded from `PartialEq`
    /// (derived enforcement state, #10620 pattern); 4-byte niche-optimized
    /// `Option<NonZeroI32>` fits inside existing padding so `SessionEntry`
    /// stays 648 B (`SESSION_ENTRY_SIZE_18722`).
    pub(crate) peer_egress_ifindex: Option<std::num::NonZeroI32>,
    pub(crate) owner_rg_id: i32,
    pub(crate) fabric_ingress: bool,
    pub(crate) is_reverse: bool,
    /// #18927: the originating forward row was the extra forward-wire alias
    /// emitted for a fabric-redirect sync. This import-provenance bit is
    /// propagated to the synthesized reverse so alias replies can return to
    /// the peer; locally observed rows always leave it false. It is derived
    /// enforcement state, not flow identity, and is excluded from PartialEq.
    pub(crate) forward_wire_alias_origin: bool,
    /// For NAT64 sessions: stores original IPv6 addresses so reverse IPv4
    /// replies can be translated back.
    pub(crate) nat64_reverse: Option<Nat64ReverseInfo>,
    /// #2508: the admitting policy's per-policy RT_FLOW SYSLOG log
    /// selection (`then log session-init`/`session-close`). Stamped at
    /// install so the close-time delta (which no longer has the policy in
    /// hand) and the open-time delta can gate the per-policy RT_FLOW
    /// SYSLOG records. Independent of the global NetFlow/IPFIX close
    /// exporter (#2460), which observes every close regardless.
    pub(crate) log_session_init: bool,
    pub(crate) log_session_close: bool,
    /// #3056: the admitting policy's ID, in the same namespace Go assigns in
    /// `pkg/dataplane/userspace/policies.go` and pushes in the policy snapshot
    /// (mirrored back as `PolicyEvaluationResult.policy_id`). Stamped at install
    /// from the matched policy so the live-session BPF-compat publish
    /// (`show security flow session` rows) and the SESSION_CREATE RT_FLOW record
    /// reference the policy that admitted the flow instead of the `0` sentinel,
    /// which the Go side renders as the FIRST configured policy (policyID 0) — a
    /// wrong attribution. `0` remains the legitimate value for non-policy-
    /// forwarded sessions (firewall-local / neighbor-seed / fabric / tunnel).
    /// `SessionMetadata` carries no serde, so this rides the shared-session map
    /// and sibling-worker replicas automatically. #3301 also carries it across
    /// the cross-node HA session-sync wire (the SESSION_OPEN delta's trailing
    /// policy_id u32 + `SessionSyncRequest.policy_id`), so a peer-PROMOTED
    /// session resolves the admitting policy on its rows/close records after
    /// failover instead of `0`. An old peer omits the additive field
    /// (`serde(default)` 0), bit-identical to pre-#3301 (#1961 both-sides
    /// discipline; rolling-upgrade safe).
    pub(crate) policy_id: u32,
    /// #3227: the admitting application term's per-application inactivity (idle)
    /// timeout in NANOSECONDS, stamped at install from the matched policy's
    /// `PolicyEvaluationResult.inactivity_timeout` (seconds → ns). `None` means
    /// "use the global per-protocol `SessionTimeouts`" — the historical
    /// behavior, byte-identical for every flow whose application has no custom
    /// `inactivity-timeout`. When `Some`, `session_timeout_ns` uses it as the
    /// ESTABLISHED/idle expiry for the session, so the helper's expiry ages the
    /// session out on the app's value instead of the global timeout (closing the
    /// legacy-eBPF `appTimeout` parity regression). It does NOT override the
    /// short TCP closing/RST reap windows, matching Junos (inactivity-timeout is
    /// the idle timeout of an established session). Like `policy_id`, this rides
    /// the shared-session map and worker replicas; #3301 also carries it across
    /// the cross-node HA session-sync wire (the SESSION_OPEN delta + the
    /// `SessionSyncRequest.inactivity_timeout` SECONDS field, re-applied here via
    /// `app_inactivity_timeout_ns`), so a peer-promoted short-timeout session
    /// ages out on the app's value after failover without a real-traffic
    /// refresh. An old peer omits the field (0 → `None` → global timeout),
    /// rolling-upgrade safe.
    pub(crate) inactivity_timeout_ns: Option<u64>,
    /// #3073: a stable 1-based handle to the admitting policy rule's per-rule
    /// hit counter (`PolicyState::rules[idx-1].hit_counter`, resolved via
    /// `PolicyState::hit_counter_by_idx`). Stamped at install from the matched
    /// policy's `PolicyEvaluationResult.policy_counter_idx`. The established
    /// fast path (`poll_descriptor` session-hit and the flow-cache hit replay)
    /// uses it to increment the admitting policy's packet/byte counters on
    /// EVERY packet, so `show security policies hit-count` reflects the traffic
    /// the rule actually carries instead of only the first frame of each flow
    /// (the pre-#3073 cold-path-only count). `0` is reserved for "no counter":
    /// every non-policy-forwarded session (firewall-local / neighbor-seed /
    /// fabric / tunnel), which the fast path then leaves uncounted. The
    /// implicit default-policy is NOT `0`: #3363 stamps the reserved
    /// `DEFAULT_POLICY_COUNTER_IDX` (`u32::MAX`) sentinel, which
    /// `hit_counter_by_idx` resolves to `PolicyState::default_counter`, so a
    /// default-PERMIT session re-counts every packet on the fast path. The
    /// cold path counts packet 1 in `apply_frag_deny_override_and_count`,
    /// giving exactly one count per packet. Like
    /// `policy_id` (#3056), this rides the shared-session map and sibling-worker
    /// replicas; #3301 also carries it across the cross-node HA session-sync
    /// wire (the SESSION_OPEN delta + `SessionSyncRequest.policy_counter_idx`).
    /// HA requires identical config on both nodes, so the same idx resolves the
    /// same rule on the peer; a peer-promoted session therefore increments the
    /// correct policy counter on every forwarded packet after failover. An old
    /// peer omits the field (`serde(default)` 0 → no per-rule counter),
    /// rolling-upgrade safe.
    pub(crate) policy_counter_idx: u32,
    /// #3322: a reorder-stable, BOUND handle to the admitting rule's shared
    /// hit counter, resolved ONCE from `policy_counter_idx` at session install
    /// (`poll_descriptor` new-flow path) — when the index still points at the
    /// admitting rule — and carried for the life of the session. The
    /// established fast path prefers this Arc over re-resolving the positional
    /// `policy_counter_idx` against the CURRENT rule table
    /// (`PolicyState::resolve_session_hit_counter`), so a live policy
    /// insert/reorder that renumbers the rule table can no longer re-point an
    /// in-flight session's count at whatever rule now sits at the old index
    /// (#3322). The bound `Arc<PolicyRuleCounter>` is the same instance the
    /// persistent `PolicyCounterStore` keys by stable `rule_id`, so it stays
    /// valid across snapshot rebuilds (the store re-hands the same Arc for a
    /// surviving rule_id); when the admitting rule is DELETED the bound Arc is
    /// simply no longer read by `counter_snapshots` (its count goes nowhere),
    /// never a misattribution. `None` means "not bound" — the implicit
    /// default-policy / non-policy-forwarded sessions (idx 0), and peer-synced
    /// sessions materialized from the HA wire, which carry only the positional
    /// `policy_counter_idx` and fall back to idx resolution (pre-#3322
    /// behavior; HA requires identical config so the idx resolves the same
    /// rule at sync time). NOT serialized — `SessionMetadata` carries no serde
    /// and the binding is local, derived state re-resolved per node.
    pub(crate) policy_counter: Option<std::sync::Arc<crate::policy::PolicyRuleCounter>>,
}

// #3322: equality ignores `policy_counter`. It is a BOUND, derived handle to
// the admitting rule's shared counter (resolved from `policy_counter_idx`), not
// part of the session's wire/identity — two metadatas that agree on every wire
// field are equal whether or not the counter Arc has been resolved yet (e.g. a
// peer-synced entry before binding vs. a locally-installed one).
// #10620: equality likewise ignores the zone vintage checks. They are derived
// enforcement state (a pure function of the ambient zone map at stamp time),
// not flow identity: stale-vintage and current-vintage copies of one row
// are the same flow. The imported alias-origin marker and #19187
// `peer_egress_ifindex` likewise control handling without changing session
// identity, so both are excluded too.
// `#[derive(PartialEq, Eq)]`.
impl PartialEq for SessionMetadata {
    fn eq(&self, other: &Self) -> bool {
        self.ingress_zone == other.ingress_zone
            && self.egress_zone == other.egress_zone
            && self.ingress_ifindex == other.ingress_ifindex
            && self.ingress_vlan_id == other.ingress_vlan_id
            && self.forward_ingress_vlan_id == other.forward_ingress_vlan_id
            && self.owner_rg_id == other.owner_rg_id
            && self.fabric_ingress == other.fabric_ingress
            && self.is_reverse == other.is_reverse
            && self.nat64_reverse == other.nat64_reverse
            && self.log_session_init == other.log_session_init
            && self.log_session_close == other.log_session_close
            && self.policy_id == other.policy_id
            && self.inactivity_timeout_ns == other.inactivity_timeout_ns
            && self.policy_counter_idx == other.policy_counter_idx
    }
}

impl Eq for SessionMetadata {}

impl SessionMetadata {
    /// #5445: clone every field EXCEPT the bound `policy_counter` `Arc`, which
    /// is left `None`. Used by the per-packet established-session lookup return
    /// (`SessionLookup`, produced in `lookup_with_origin`) so the packet-
    /// forwarding hot path no longer bumps the SHARED `Arc<PolicyRuleCounter>`
    /// refcount — an atomic `LOCK XADD` on a cacheline every established-session
    /// lookup contends across workers, the #919 hot-path-atomic problem the
    /// plain `#[derive(Clone)]` reintroduced.
    ///
    /// The bound counter is still owned by the session-table `SessionEntry`
    /// (unchanged) and is re-sourced BY BORROW via
    /// `SessionTable::bound_policy_counter_for` for the per-packet policy
    /// hit-count and cloned at most once per flow into the flow-cache entry —
    /// so #3322 reorder-stable attribution is preserved with no per-packet
    /// atomic. Every other field is `Copy`, so this clone allocates nothing and
    /// touches no refcount. The explicit field list is deliberate: adding a new
    /// `SessionMetadata` field forces a compile error here (struct-literal
    /// exhaustiveness), so a future field cannot silently regress the hot path.
    #[inline]
    pub(crate) fn clone_without_policy_counter(&self) -> Self {
        Self {
            ingress_zone: self.ingress_zone,
            egress_zone: self.egress_zone,
            ingress_zone_check: self.ingress_zone_check,
            egress_zone_check: self.egress_zone_check,
            ingress_ifindex: self.ingress_ifindex,
            ingress_vlan_id: self.ingress_vlan_id,
            forward_ingress_vlan_id: self.forward_ingress_vlan_id,
            nat_scope_ifindex: self.nat_scope_ifindex,
            peer_egress_ifindex: self.peer_egress_ifindex,
            owner_rg_id: self.owner_rg_id,
            fabric_ingress: self.fabric_ingress,
            is_reverse: self.is_reverse,
            forward_wire_alias_origin: self.forward_wire_alias_origin,
            nat64_reverse: self.nat64_reverse,
            log_session_init: self.log_session_init,
            log_session_close: self.log_session_close,
            policy_id: self.policy_id,
            inactivity_timeout_ns: self.inactivity_timeout_ns,
            policy_counter_idx: self.policy_counter_idx,
            // #5445: the SHARED Arc is deliberately dropped from the per-packet
            // lookup return — see the method doc.
            policy_counter: None,
        }
    }
}

/// The per-packet result of an established-session lookup.
///
/// #5445: `metadata.policy_counter` is ALWAYS `None` on the value returned by
/// the primary/alias `SessionTable::lookup`(`_with_origin`) — the bound
/// `Arc<PolicyRuleCounter>` is intentionally NOT cloned onto the hot path (that
/// clone was a per-packet `LOCK XADD` on the shared refcount). Consumers that
/// need the bound counter borrow it from the owning `SessionEntry` via
/// `SessionTable::bound_policy_counter_for`. (Note: `ForwardSessionMatch`
/// returned by the once-per-flow `find_forward_*_match` finders still carries
/// the `Arc` — those feed reverse-companion install, an owner handoff, not the
/// per-packet fast path.)
/// The FIB/configuration generations under which a session's resolution was
/// last derived. Node-local; never serialized with the session decision.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ForwardingGenerationStamp {
    pub(crate) config_generation: u64,
    pub(crate) fib_generation: u32,
    /// #16109: helper-LOCAL neighbor-set generation. Deliberately NOT
    /// the FIB generation: that counter is owned by the Go manager
    /// (absolute values, rollback-fenced), so locally advancing it
    /// desyncs the shim/userspace_ctrl stamp from helper validation
    /// and every packet reads generation-mismatched. This component
    /// lives only inside the helper: it advances exactly when the
    /// effective neighbor set changes, making MissingNeighbor-era
    /// resolutions stale so hits re-resolve, and never crosses a
    /// process boundary.
    pub(crate) neighbor_generation: u64,
    /// Peer-imported/shared lookups carry no local forwarding provenance.
    pub(crate) valid: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SessionInstallInfo {
    pub(crate) session_id: u64,
    pub(crate) source_nat_static: Option<bool>,
    pub(crate) timeout_secs: u32,
    pub(crate) handshake_state_wire: u8,
    pub(crate) conntrack_state: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SessionLookupAux {
    pub(crate) session_id: u64,
    pub(crate) source_nat_static: Option<bool>,
    pub(crate) leak_incarnation: u64,
}

impl SessionLookupAux {
    /// #17080: the deliberate "no matched entry" aux for synthesizers
    /// that have no local record to snapshot (synced reverse synthesis,
    /// embedded-ICMP fallback). NOT a `Default`: lookup/finder results
    /// must come from `SessionTable::lookup_snapshot_from` /
    /// `forward_match_from`, so zeroing a real entry's provenance is a
    /// visible choice, never the silent default.
    pub(crate) fn unknown() -> Self {
        Self {
            session_id: 0,
            source_nat_static: None,
            leak_incarnation: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionLookup {
    pub(crate) decision: SessionDecision,
    pub(crate) metadata: SessionMetadata,
    pub(crate) forwarding_generation: ForwardingGenerationStamp,
    pub(crate) aux: SessionLookupAux,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ForwardSessionMatch {
    pub(crate) key: SessionKey,
    pub(crate) decision: SessionDecision,
    pub(crate) metadata: SessionMetadata,
    pub(crate) forwarding_generation: ForwardingGenerationStamp,
    pub(crate) aux: SessionLookupAux,
    /// #16217: explicit provenance for reverse synthesis. `true` ONLY
    /// when this match was constructed synthetically from a synced
    /// (`SyncedSessionEntry`) forward row by
    /// `synthesized_synced_reverse_entry_in_table` — there is no local
    /// forward observation, so the reverse companion's owner must be
    /// derived from this node's own reply resolution. Every locally
    /// observed forward lookup (worker table or shared map) carries
    /// `false`, so the companion stamps the forward row's stored
    /// owner. Never inferred from `aux.session_id`: a local table
    /// match for a row with no stable id carries id 0, while
    /// shared-map matches carry the peer's nonzero id — keying on the
    /// id inverted the two populations.
    pub(crate) synced_synthesis: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ForwardNatQuoteLookup {
    NoMatch,
    Ambiguous,
    Unique(ForwardSessionMatch),
}

/// #13078 (D5-05): single-probe expiry classification per index map.
/// `IdleCrossed` keeps a stale local record fail-closed (its shared replica
/// must not resurrect it); `Absent` means the index row does not exist.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum SessionExpiryProbe<T> {
    Live(T),
    IdleCrossed,
    Absent,
}

/// #18656: the fused flow-cache hit probe's verdict
/// (`SessionTable::probe_hit_inner`). The two refusals are distinct
/// eviction arms on the hit path (`post_hit_session_dead_no_record`,
/// `post_hit_session_dead_idle_crossed`): before the split one
/// `post_hit_session_dead` count could not say whether the serving worker
/// had no record for the packet key or held a stale one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeHitVerdict {
    /// The backing session is live; the probe refreshed and accounted it.
    Live,
    /// The packet key resolved no record on this table.
    NoRecord,
    /// The record was idle-crossed and no companion proved progress.
    IdleCrossed,
    /// #19173: the key resolved a record, but not the incarnation the cache
    /// entry was seeded from: its `install_epoch` differs from the entry's
    /// `backing_install_epoch`. A same-key replacement (`UpsertSynced`,
    /// `UpsertLocal`, a local reinstall, delete then reinstall) stamps a new
    /// epoch, and the replacement may carry a decision input the hit path
    /// does not re-derive (the installing-table stamp). Refused before any
    /// keepalive, accounting or undo work.
    Replaced,
}

/// #19173: the `expected_install_epoch` that skips the incarnation check in
/// the fused cache-hit probe. `next_epoch` pre-increments a counter that
/// starts at 0, so no record ever carries epoch 0. A cache entry that was
/// never bound to a backing row (an entry built directly in a test, or a
/// deny entry, which never reaches the probe) carries this value.
pub(crate) const PROBE_ANY_INCARNATION: u64 = 0;

/// #19173: the `backing_install_epoch` a forwarding seed records when the
/// seed's key resolved no record (`backing_install_epoch_for_cache_hit`
/// returned `None`). It matches no record, so a row installed after such a
/// seed is refused as `Replaced` rather than served the decision the seed
/// computed without it. `epoch_counter` is a per-table `u64` incremented once
/// per install, so it never reaches this value.
pub(crate) const PROBE_NO_BACKING_ROW: u64 = u64::MAX;

impl ProbeHitVerdict {
    #[inline]
    pub fn is_live(self) -> bool {
        matches!(self, Self::Live)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum ForwardNatExpiryProbe {
    Live(ForwardSessionMatch),
    IdleCrossed,
    Absent,
    /// #16014: a second distinct candidate passed — terminal ambiguity,
    /// distinct from `Absent` so callers never fall through to a shared
    /// fallback. Kept separate from `Absent` for expiry classification.
    Ambiguous,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionOrigin {
    ForwardFlow,
    ReverseFlow,
    LocalMiss,
    MissingNeighborSeed,
    /// #7770: a PUNT SEED. This node is about to redirect a new flow across
    /// the fabric because the peer owns its egress RG, and it has adjudicated
    /// the flow against its OWN zone policy on the way past. The seed exists so
    /// the peer's RETURN — which arrives fabric-ingress in the reply direction,
    /// where policy can never permit it by design — is a session HIT instead of
    /// a `wan -> lan` default deny.
    ///
    /// Transient-local like `MissingNeighborSeed`: never HA-exported, never
    /// Open-delta'd. The AUTHORITATIVE session for the flow is the one the peer
    /// creates when it evaluates the punted packet; this is a local record of
    /// "I punted this and my own policy permitted it", and two nodes both
    /// claiming authority for one flow is what #518/#5007 exist to prevent.
    FabricPuntSeed,
    SyncImport,
    /// Import-only marker: this sync frame carries fresh primary liveness.
    /// `upsert_synced_with_origin` consumes it and stores `SyncImport`.
    SyncLiveness,

    SharedMaterialize,
    SharedPromote,
    // enum variant for completeness
    WorkerLocalImport,
    /// #10038 (parent-review item 5): firewall-SELF-originated via a local
    /// TUN publisher (WG `tun_origin.rs`, GRE `tunnel.rs`). POSITIVE
    /// provenance — stamped ONLY by those two publishers — so the
    /// TUN-origin discriminator keys on THIS, never on the absence of
    /// accounting metadata (a legacy-peer transit import defaults
    /// `policy_counter_idx` to 0 and would otherwise alias).
    ///
    /// Node-local, never crosses HA: excluded from bulk export, live-Open,
    /// Close, and Update-announce (see `is_local_tun_origin` callers), so a
    /// peer can never hold TUN-derived state. NOT peer-synced: demotion
    /// preserves this provenance while the demotion marker fences export, and
    /// reactivation does not retag it. NOT promotable (promotion would re-tag
    /// the marker away; a TUN forward HIT keeps its origin). Materialize/replica
    /// preserve it.
    TunOrigin,
}

impl SessionOrigin {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::ForwardFlow => "forward_flow",
            Self::ReverseFlow => "reverse_flow",
            Self::LocalMiss => "local_miss",
            Self::MissingNeighborSeed => "missing_neighbor_seed",
            Self::FabricPuntSeed => "fabric_punt_seed",
            Self::SyncImport => "sync_import",
            Self::SyncLiveness => "sync_liveness",

            Self::SharedMaterialize => "shared_materialize",
            Self::SharedPromote => "shared_promote",
            Self::WorkerLocalImport => "worker_local_import",
            Self::TunOrigin => "tun_origin",
        }
    }

    /// #10038 item 5: node-local TUN provenance — the per-entry predicate
    /// every HA-crossing gate calls (bulk export, live-Open, Close,
    /// Update-announce). Shared so the set cannot drift apart.
    pub(crate) fn is_local_tun_origin(self) -> bool {
        matches!(self, Self::TunOrigin)
    }

    /// Returns true for origins that represent peer-synced sessions.
    /// These are sessions that arrived from the HA peer rather than
    /// being created by local traffic.
    pub(crate) fn is_peer_synced(self) -> bool {
        matches!(
            self,
            Self::SyncImport
                | Self::SyncLiveness
                | Self::SharedMaterialize
                | Self::WorkerLocalImport
        )
    }

    /// Returns true only for origins whose authoritative row arrived from the
    /// HA peer. `WorkerLocalImport` is a local worker replica of a locally
    /// authored session; it participates in peer-synced control gates but must
    /// not be stamped as peer-originated in the BPF row.
    pub(crate) fn is_cluster_synced_origin(self) -> bool {
        matches!(
            self,
            Self::SyncImport | Self::SyncLiveness | Self::SharedMaterialize
        )
    }

    pub(crate) fn is_promotable_synced(self) -> bool {
        matches!(
            self,
            Self::SyncImport | Self::SyncLiveness | Self::SharedMaterialize
        )
    }

    /// #19030: returns true for durable locally-owned origins whose worker
    /// authority is lost when workers respawn and replay them as
    /// `WorkerLocalImport` (`ForwardFlow`, `ReverseFlow`, `LocalMiss`,
    /// `SharedPromote`). Excludes peer-synced origins (which replay as
    /// `SyncImport` and use the ordinary promotable-synced path), `TunOrigin`
    /// (which survives replay as `TunOrigin` and never emits HA closes), and
    /// transient local seeds (`MissingNeighborSeed`, `FabricPuntSeed`, which
    /// must never be laundered into HA-exportable `SharedPromote`).
    pub(crate) fn is_reearnable_local_authority(self) -> bool {
        matches!(
            self,
            Self::ForwardFlow | Self::ReverseFlow | Self::LocalMiss | Self::SharedPromote
        )
    }

    pub(crate) fn worker_replica_origin(self) -> Self {
        // #10038 item 5: TUN provenance survives replication (a replica of a
        // TUN-origin entry is TUN-origin); anything else keeps the old map.
        if self.is_local_tun_origin() {
            return Self::TunOrigin;
        }
        if self.is_promotable_synced() {
            Self::SyncImport
        } else {
            Self::WorkerLocalImport
        }
    }

    pub(crate) fn materialized_shared_hit_origin(self) -> Self {
        // #10038 item 5: a materialized TUN-origin hit keeps TUN-origin (else
        // the first reply would re-tag the marker away and the exemption
        // would die on its own success path).
        if self.is_local_tun_origin() {
            return Self::TunOrigin;
        }
        if self.is_promotable_synced() {
            Self::SharedMaterialize
        } else {
            Self::WorkerLocalImport
        }
    }

    /// Transient LOCAL seeds: never exported as authoritative session state.
    /// FabricPuntSeed emits no deltas; MissingNeighborSeed emits a local Open
    /// and Close solely so RT_FLOW/flow-export consumers can observe a real
    /// policy-admitted flow. `flush_session_deltas` suppresses its HA
    /// event-stream leg, and owner-RG bulk export excludes both seed origins.
    /// The Go stream filter is a second HA belt, not the local telemetry path.
    /// #7770 adds `FabricPuntSeed` because it is a local record of a decision
    /// this node made, not authority over the peer's flow.
    pub(crate) fn is_transient_local_seed(self) -> bool {
        matches!(self, Self::MissingNeighborSeed | Self::FabricPuntSeed)
    }

    /// #18620: whether a peer import or a peer delete of the same key may
    /// replace this worker's row, whatever the local RG state. Peer-synced
    /// rows, as before. Also a `FabricPuntSeed`: it records a flow the peer
    /// adjudicated and translated, so the peer's row for that key is the
    /// authority the seed was only standing in for. Refusing the peer in
    /// favour of a seed (the #9048/#9714 local-owned guards keyed on
    /// `!is_peer_synced()`) kept a NAT-free fabric redirect in place of the
    /// flow's real session. Authored rows (ForwardFlow, LocalMiss,
    /// SharedPromote, ...) and the owner-minted MissingNeighborSeed stay
    /// protected: on the owner they ARE the authority.
    pub(crate) fn yields_to_peer(self) -> bool {
        self.is_peer_synced() || matches!(self, Self::FabricPuntSeed)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionDeltaKind {
    Open,
    Close,
    /// #9412: a live session's TCP close class changed on the node that owns
    /// it. It carries the same record as an Open, plus `tcp_close_class`, so
    /// the peer re-upserts its copy with the close state.
    ///
    /// It is NOT an Open. The RT_FLOW SESSION_CREATE export and the close
    /// teardown both key on the exact kind, so neither fires for it.
    Update,
}

/// The export operation that produced a delta. Session origin describes who
/// owns a flow; this separate marker describes why the same flow is emitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExportProvenance {
    Incremental,
    LossResync,
    CommandExport(u64),
}
/// HA wire values for ordinary source-NAT provenance. Zero preserves legacy
/// peers that cannot state whether a translated source came from a static rule.
pub(crate) const SOURCE_NAT_PROVENANCE_UNKNOWN: u8 = 0;
pub(crate) const SOURCE_NAT_PROVENANCE_DYNAMIC: u8 = 1;
pub(crate) const SOURCE_NAT_PROVENANCE_STATIC: u8 = 2;

pub(crate) fn source_nat_provenance_to_wire(source_nat_static: Option<bool>) -> u8 {
    match source_nat_static {
        None => SOURCE_NAT_PROVENANCE_UNKNOWN,
        Some(false) => SOURCE_NAT_PROVENANCE_DYNAMIC,
        Some(true) => SOURCE_NAT_PROVENANCE_STATIC,
    }
}

/// Decode known provenance values; unknown future codes conservatively mean
/// unknown.
pub(crate) fn source_nat_static_from_provenance(value: u8) -> Option<bool> {
    match value {
        SOURCE_NAT_PROVENANCE_UNKNOWN => None,
        SOURCE_NAT_PROVENANCE_DYNAMIC => Some(false),
        SOURCE_NAT_PROVENANCE_STATIC => Some(true),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionDelta {
    pub(crate) kind: SessionDeltaKind,
    pub(crate) key: SessionKey,
    pub(crate) decision: SessionDecision,
    pub(crate) metadata: SessionMetadata,
    /// Ordinary source-NAT origin: `Some(true)` static, `Some(false)` dynamic,
    /// or `None` when absent/unknown on a legacy peer.
    pub(crate) source_nat_static: Option<bool>,
    /// Generation under which `metadata.policy_id` was resolved for an Open
    /// delta. Close records instead stamp the generation of their re-resolved
    /// current policy ID at the event-stream boundary.
    pub(crate) policy_generation: u64,
    pub(crate) origin: SessionOrigin,
    pub(crate) fabric_redirect_sync: bool,
    pub(crate) provenance: ExportProvenance,
    /// #2465: monotonic (`CLOCK_MONOTONIC`) nanosecond timestamp at which the
    /// session was first installed, copied from the `SessionEntry.created_ns`.
    /// Carried so the RT_FLOW SESSION_CLOSE frame can report a real flow
    /// StartTime instead of the packet-count heuristic. `0` means "unknown"
    /// (e.g. an HA-synced delta or an explicit close with no local entry
    /// snapshot) — the exporter falls back to `estimateSessionDuration`.
    pub(crate) created_ns: u64,
    /// #2465: monotonic nanosecond timestamp of the session's last activity
    /// (`SessionEntry.last_seen_ns`) at close time. Used together with
    /// `created_ns` to convert the monotonic creation instant to an absolute
    /// wall-clock StartTime at emit time without depending on a wall-clock
    /// reading taken inside the GC pass. `0` means "unknown".
    pub(crate) last_seen_ns: u64,
    /// #2501: the session's per-direction byte/packet counters at the moment
    /// this delta was produced. Snapshotted from `SessionEntry.counters` so
    /// the SESSION_CLOSE RT_FLOW frame (#2460) reports real NetFlow/IPFIX
    /// volume in its already-reserved wire slots. Meaningful on a Close delta
    /// with a local-entry snapshot; an Open delta and a synthesized Close
    /// without such a snapshot carry the `Default` (all-zero) value.
    pub(crate) counters: SessionCounters,
    /// #2749: the IP ToS byte (DSCP in the high 6 bits, ECN cleared) observed
    /// on the forward direction of the session, snapshotted from
    /// `SessionEntry.observed_tos` when this delta is produced. Drives the
    /// re-introduced NetFlow v9 `srcTos` (IE 5) / IPFIX `ipClassOfService`
    /// close-record field. Meaningful on a Close with a local-entry snapshot;
    /// Open / synced / synthesized-close deltas without one carry 0.
    pub(crate) observed_tos: u8,
    /// #2749: the OR of every TCP control-flag byte seen over the flow's
    /// lifetime (`SessionEntry.observed_tcp_flags`). Drives the re-introduced
    /// NetFlow v9 `tcpFlags` (IE 6) / IPFIX `tcpControlBits` close-record
    /// field. 0 for non-TCP flows and for deltas without a local entry snapshot.
    pub(crate) observed_tcp_flags: u8,
    /// #4915: the dataplane's STABLE session id, copied from
    /// `SessionEntry.session_id`. Carried on BOTH the Open and Close delta so the
    /// RT_FLOW SESSION_CREATE / SESSION_CLOSE frames (#2508/#2460) can stamp the
    /// additive [152:160] wire slot with a value that (a) is identical across a
    /// session's create and close records and (b) disambiguates a reused 5-tuple
    /// — the per-event ordinal the Go side stamped before could do neither. `0`
    /// means "unknown" (a synthesized delta with no backing entry) and keeps the
    /// legacy "session id absent" rendering on the wire.
    pub(crate) session_id: u64,
    /// #8593: this delta is part of a BULK OWNER-RG EXPORT, not an incremental
    /// state change — the loss-of-sync resync re-announcing a live session so a
    /// peer can re-derive a complete snapshot.
    ///
    /// It exists so a DROP of this delta does not arm the loss-of-sync latch,
    /// because that latch triggers the very export that produced it. The export
    /// publishes through `flush_session_deltas` into the per-binding RPC-fallback
    /// buffer, which the export's own chunked drain does not empty and which the
    /// Go side polls on the ~5 s `DrainSessionDeltas` cadence — so the export
    /// overflows it, re-arms, and exports again. Measured on
    /// `loss:xpf-userspace-fw0`: 92% of 25.26M deltas dropped from 125,780 real
    /// session creates, still running ~149k deltas/s with zero traffic and zero
    /// active flows, ending only as the owned sessions aged out.
    ///
    /// Carried on the DELTA rather than passed at the flush call site
    /// deliberately. The call-site form was written first and is a worse shape:
    /// a new drain call site that passes the wrong flag SUPPRESSES a genuine
    /// arm, silently. Here the producer sets it, there is exactly one producer
    /// (`SessionTable::emit_open_delta_with_origin`, whose only production
    /// caller is the worker loop's chunked export), and a new call site cannot
    /// get it wrong because it does not choose.
    pub(crate) bulk_resync: bool,
    /// #15126: this Open is a FRESH LOCAL ADMISSION (the install Open at
    /// `install.rs`), not a re-announcement of an already-created session.
    /// Only an admission may emit the RT_FLOW SESSION_CREATE frame
    /// (#2508): a LossResync owner-RG re-export (`open_export_delta`,
    /// `bulk_resync: true`) and a peer-synced -> local promote
    /// (`update_session`) re-announce a session that was already created
    /// and logged, so they carry `false` and the flush suppresses the
    /// duplicate CREATE while still delivering the HA sync frame.
    ///
    /// Carried on the DELTA like `bulk_resync`, for the same reason: the
    /// producer decides, and no drain call site can get it wrong because
    /// none chooses. Exactly one producer sets it (`true`): the install
    /// Open in `install_with_protocol_with_origin_and_source_nat`.
    pub(crate) is_admission: bool,
    /// #9412: the session's TCP close class at delta production.
    /// `0` means no class is carried; otherwise the value is
    /// `TcpCloseClass::to_wire`.
    ///
    /// Open and Update deltas take it from the live entry. That lets the #2442
    /// loss-of-sync resync, which is an Open re-export, also restore a dropped
    /// Update. A Close delta carries the class harvested from its local entry
    /// snapshot, or `0` when no local entry was available; expiry and explicit
    /// closes both capture that state before removing the entry.
    pub(crate) tcp_close_class: u8,
    /// #10888: TCP handshake state at delta production. 0 is absent/legacy
    /// (established behavior); nonzero values use `TcpHandshakeState::to_wire`.
    pub(crate) tcp_handshake_state: u8,
    /// #9752: this Close retires exactly `key` — the drain must neither
    /// derive the reverse half nor replicate sibling deletes for it.
    ///
    /// The purge already decided the pair: the forward was fenced-removed
    /// (shared authority checked under the removal lock against the LATEST
    /// registry), the companion was either linked-removed or deliberately
    /// preserved (ambiguous backlink), and siblings got the CONDITIONAL
    /// delete (recipient re-checks). An ordinary Close here would bypass all
    /// three: the drain derives the reverse key unconditionally and fans out
    /// repairing (unconditional) deletes for both halves. The HA/event-stream
    /// legs still fire — but they carry the marker (binary close tail,
    /// JSON key, cluster-delete tail), because downstream retraction DOES
    /// derive: the Go mirror deletes stored companions and the peer helper
    /// applies each delete it is sent. Every downstream consumer honors the
    /// marker by acting forward-only; flowexport needs the close record
    /// either way.
    ///
    /// Carried on the DELTA like `bulk_resync`, for the same reason: the
    /// producer (`InstallTablePurge` teardown, the only setter) decides, and
    /// no drain call site can get it wrong because none chooses.
    pub(crate) purge_retirement: bool,
    /// #13965: the PPTP call-id pair for a `Pptp(handle)` key, retrieved from
    /// the live association table at delta construction; ABSENT (0) otherwise.
    pub(crate) pptp_call_ids: u64,
    /// #19583: L7 DPI-resolved application ID (`u16`), propagated on Open and
    /// Update HA session deltas so standby peers preserve L7 classification
    /// across failover without re-inspecting mid-stream TCP/TLS flows.
    pub(crate) app_id: u16,
}

/// A session that went away with its close identity harvested.
///
/// Returned by the expiry walk for BPF reap AND recorded by `remove_entry`
/// (the sole removal sink) into the per-table tombstone log the owner-RG
/// export drains: a session deleted after the kick but before the cursor
/// reaches it would otherwise leave the peer holding a zombie. The
/// incremental Close (still emitted at every deletion site) is the
/// backstop; the tombstone is the export-window repair. `session_id` is
/// the canonical dedupe key (distinct across reinstall incarnations);
/// `close_class` restores close state; `install_epoch` lets the export
/// suppress post-kick incarnations (whose incremental open+close pair
/// converges the peer on its own — pushing a tombstone for them would
/// risk a close-before-open inversion).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ExpiredSession {
    pub(crate) key: SessionKey,
    pub(crate) decision: SessionDecision,
    pub(crate) metadata: SessionMetadata,
    /// #16615/#17683: exact persistent lease hold recorded on the removed entry.
    pub(crate) persistent_lease_hold: Option<crate::nat::PersistentLeaseHold>,
    pub(crate) origin: SessionOrigin,
    /// Stable session id harvested pre-removal (`0` if none).
    pub(crate) session_id: u64,
    /// Close class on the HA wire at removal (`0` if open).
    pub(crate) close_class: u8,
    /// Write-once install epoch of the removed incarnation.
    pub(crate) install_epoch: u64,
    /// #10309: the exact expiry Close that did not fit in the bounded
    /// incremental ring. The expiry pass returns it to the worker, which
    /// flushes it in fixed-size chunks in the same GC iteration. `None`
    /// means the Close was accepted by the ring (or this is a tombstone from
    /// a removal path that does not emit an expiry Close).
    pub(crate) overflow_close: Option<SessionDelta>,
}

#[cfg(test)]
mod zone_vintage_10620_tests {
    use super::{zone_identity_check, zone_vintage_check_for_id};

    #[test]
    fn identity_check_matches_published_fnv_vectors_10620() {
        // Pinned FNV-1a/64 outputs (same vectors as
        // `protocol/session_delta_schema.rs`); the check is the high 32.
        // foobar: 0x85944171f73967e8 -> 0x85944171.
        assert_eq!(zone_identity_check("foobar"), 0x8594_4171);
        // Empty name: offset basis -> high 32 of 0xcbf29ce484222325.
        assert_eq!(zone_identity_check(""), 0xcbf2_9ce4);
        // Distinct names check distinctly (the property the fence relies on).
        assert_ne!(zone_identity_check("lan"), zone_identity_check("dmz"));
    }

    #[test]
    fn identity_check_never_returns_zero_10620() {
        // 0 is reserved for unknown/legacy; a real name must never stamp it.
        for name in ["lan", "wan", "dmz", "trust", "untrust", "junos-host", ""] {
            assert_ne!(
                zone_identity_check(name),
                0,
                "name {name:?} must not check to 0"
            );
        }
    }

    #[test]
    fn vintage_lookup_falls_back_to_zero_10620() {
        let map = rustc_hash::FxHashMap::from_iter([
            (1u32, "lan".to_string()),
            (2u32, "wan".to_string()),
        ]);
        assert_eq!(
            zone_vintage_check_for_id(&map, 1),
            zone_identity_check("lan")
        );
        assert_eq!(
            zone_vintage_check_for_id(&map, 2),
            zone_identity_check("wan")
        );
        assert_eq!(
            zone_vintage_check_for_id(&map, 0),
            0,
            "id 0 is unset, never stamped"
        );
        assert_eq!(
            zone_vintage_check_for_id(&map, 9),
            0,
            "an unmapped id stamps unknown"
        );
    }
}
