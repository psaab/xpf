use crate::afxdp::*;

/// The outcome of a helper-side synced delete (#9714 review round 2, finding 7).
///
/// This replaces a `bool` in which a stale-generation REJECTION and a successful
/// APPLY were the SAME value, `false`; only the peer refusal was distinguishable.
/// Peer deletes currently carry generation 0, so the collision is latent — but it is
/// latent in the direction that matters. A rejected delete reported as applied
/// licenses the caller to destroy the mirror and DNAT rows of a session the helper
/// still holds, and the mirror cannot be rebuilt afterwards: the refresh path writes
/// with `BPF_EXIST` precisely so it will not recreate a deleted entry. The moment a
/// generation-aware helper-originated delete exists, the conflation goes live.
///
/// Per-variant contract (`shared removed` = on the shared conditional-remove
/// path this call removed the forward shared row — i.e. the predicate’s
/// classification, not a guarantee that every path reporting the variant
/// itself removed anything; in particular the generation-marked path can
/// report `Applied` or strict-mirror `RefusedMirrorDelete` for a
/// concurrently-absent entry it removed nothing from, where the caller’s
/// mirror and stale-row cleanup still runs; `Go keeps rows` =
/// [`Self::keeps_caller_rows`], i.e. a peer delete so reported makes the
/// handler answer `synced-delete-refused:peer-delete-local-owned` and Go
/// keeps its mirror and DNAT rows; `wire token` = the token this variant
/// surfaces as on the wire — the peer-delete token above for row-keeping
/// peer deletes, the bare `mirror-write-failed` error for a failed
/// strict-mirror delete, the per-match `mirror_delete_policy_batch` token,
/// or no dedicated token):
///
/// | Variant | Shared removed (conditional-remove path) | Go keeps rows | Wire token |
/// | --- | --- | --- | --- |
/// | `Applied` | yes | no | none (success) |
/// | `RefusedLocalOwned` | no | yes | `synced-delete-refused:peer-delete-local-owned` |
/// | `RefusedConcurrentLocalOwned` | no | yes | `synced-delete-refused:peer-delete-local-owned` |
/// | `RefusedStaleGeneration` | no | no | none |
/// | `RefusedGateBusy` | no | yes | `synced-delete-refused:peer-delete-local-owned` |
/// | `RefusedMirrorDelete` | yes | yes | `mirror-write-failed` |
/// | `RefusedIdentity` | no | yes | `synced-delete-refused:peer-delete-local-owned`; `refused_identity` (policy batch) |
/// | `StaleForward` | no | no | `stale_forward` (policy batch only) |
/// | `PartialCompanion` | yes (forward only) | no | `partial_companion` (policy batch only) |
///
/// On the shared conditional-remove path, `Applied`, `PartialCompanion`,
/// and `RefusedMirrorDelete` are the outcomes whose call removed the
/// shared forward row ([`Self::shared_removed`]); for `RefusedMirrorDelete`
/// the mirror delete then failed, so the caller must keep its rows and the
/// helper surfaces `mirror-write-failed` instead.
#[must_use = "a refused synced delete must not be treated as applied"]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SyncedDeleteOutcome {
    /// The entry named by the key was removed.
    Applied,
    /// Refused: a PEER delete named a live LOCAL session whose owner redundancy
    /// group is locally forwarding-active — a dual-primary split.
    RefusedLocalOwned,
    /// Refused: the entry changed to a live LOCAL session between the caller's
    /// initial snapshot and the shared-map removal lock. The shared authority
    /// and every derived teardown row remain intact.
    RefusedConcurrentLocalOwned,
    /// Refused: the stored entry's install generation is strictly NEWER than the
    /// delete's, so this is a stale delete arriving after a same-key replacement
    /// the helper has already mirrored (#2170).
    RefusedStaleGeneration,
    /// Refused because tuple admission could not be acquired before timeout.
    RefusedGateBusy,
    /// On the shared conditional-remove path the shared entry was removed,
    /// but the strict mirror (BPF) delete then failed, so the caller keeps
    /// its mirror and DNAT rows and the handler surfaces
    /// `mirror-write-failed`. (The generation-marked path can also report
    /// this for a concurrently-absent entry it removed nothing from.)
    RefusedMirrorDelete,
    /// Refused because the captured session incarnation or its companion changed.
    RefusedIdentity,
    /// Refused because the captured forward incarnation is absent or changed.
    StaleForward,
    /// The forward was removed, but a changed companion was preserved. A
    /// missing expected companion is NOT this — idempotent absent converges
    /// silently (Applied); only a LIVE different incarnation reports partial.
    PartialCompanion,
}

impl SyncedDeleteOutcome {
    /// Every variant, for the contract-table guard test. Adding a variant
    /// without a row in the table above and in
    /// `synced_delete_outcome_contract_table_17138` fails that test.
    pub(crate) const ALL: [Self; 9] = [
        Self::Applied,
        Self::RefusedLocalOwned,
        Self::RefusedConcurrentLocalOwned,
        Self::RefusedStaleGeneration,
        Self::RefusedGateBusy,
        Self::RefusedMirrorDelete,
        Self::RefusedIdentity,
        Self::StaleForward,
        Self::PartialCompanion,
    ];

    /// Whether the helper refused a PEER delete while the caller must keep its
    /// mirror and DNAT rows. A stale-generation refusal is NOT this: it means
    /// the helper already holds something newer, so the Go side has nothing to
    /// keep for the named incarnation.
    pub(crate) fn keeps_caller_rows(self) -> bool {
        matches!(
            self,
            Self::RefusedLocalOwned
                | Self::RefusedConcurrentLocalOwned
                | Self::RefusedGateBusy
                | Self::RefusedMirrorDelete
                | Self::RefusedIdentity
        )
    }

    /// On the shared conditional-remove path, whether this call removed the
    /// shared forward row: `Applied`, the forward half of
    /// `PartialCompanion`, and `RefusedMirrorDelete` (whose shared removal
    /// landed before the mirror delete failed). This is the predicate’s
    /// classification on that path only; it does not assert that every
    /// caller path reporting these variants itself removed a row — the
    /// generation-marked path also reports them for a concurrently-absent
    /// entry.
    pub(crate) fn shared_removed(self) -> bool {
        matches!(
            self,
            Self::Applied | Self::PartialCompanion | Self::RefusedMirrorDelete
        )
    }

    pub(crate) fn mirror_delete_failed(self) -> bool {
        matches!(self, Self::RefusedMirrorDelete)
    }
}

/// #17133: the ONE (peer x strict-mirror x scoped) selection for a synced
/// delete. Built once — in the sync handler from the wire request — and
/// threaded unchanged through both the exact delete and the tunnel-variant
/// purge, so the two paths can never again choose different modes.
///
/// #12886 was a divergence between two hand-written dispatch ladders over
/// six bool-forwarding wrappers: the variant ladder lacked the handler's
/// strict arm (and never gained its scoped arm), so a tunnel-variant purge
/// dropped `strict_mirror` — and dropped `expected_id` too. Named consts
/// below replace the wrapper set for test callers; production callers build
/// the mode from the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SyncedDeleteMode {
    /// The delete was sent on behalf of the peer: refuse a live LOCAL
    /// session whose owner RG is locally forwarding-active (#9714).
    pub peer: bool,
    /// Mirror-strict: a gate/mirror-write failure surfaces as
    /// `RefusedMirrorDelete` instead of `Applied`.
    pub strict_mirror: bool,
    /// #10512 scoped identity: only the captured incarnation may go.
    /// `None` is an unconditional (legacy) delete; `Some(0)` is never
    /// constructed — the handler fails zero as identity-missing first.
    pub expected_id: Option<std::num::NonZeroU64>,
}

impl SyncedDeleteMode {
    /// Authoritative helper-local delete (tunnel-remap purge, GC, tests).
    pub const LOCAL: Self = Self {
        peer: false,
        strict_mirror: false,
        expected_id: None,
    };
    /// Authoritative mirror-strict delete.
    pub const LOCAL_MIRROR: Self = Self {
        peer: false,
        strict_mirror: true,
        expected_id: None,
    };
    /// Peer delete (#9714), not mirror-strict.
    pub const PEER: Self = Self {
        peer: true,
        strict_mirror: false,
        expected_id: None,
    };
    /// Peer mirror-strict delete.
    pub const PEER_MIRROR: Self = Self {
        peer: true,
        strict_mirror: true,
        expected_id: None,
    };

    /// #10512 scoped peer mirror delete naming exactly one incarnation.
    /// Zero is identity-missing and yields `None` (the caller fails closed).
    pub fn peer_mirror_scoped(expected_id: u64) -> Option<Self> {
        std::num::NonZeroU64::new(expected_id).map(|id| Self {
            peer: true,
            strict_mirror: true,
            expected_id: Some(id),
        })
    }

    fn expected_id_u64(self) -> u64 {
        self.expected_id.map_or(0, std::num::NonZeroU64::get)
    }
}

// Test-only seam for the #9960 race. The hook fires after the initial clone and

// #9714 early checks, but immediately before the under-lock removal decision. A
// test can rendezvous a publisher here and install a replacement deterministically
// instead of relying on scheduler timing. Thread-local storage keeps concurrent
// tests isolated and adds no release-build state or call.

#[cfg(test)]
thread_local! {
    static SYNCED_DELETE_AFTER_CLONE_HOOK:
        std::cell::RefCell<
            Option<Box<dyn FnOnce(&crate::afxdp::ha::SessionDomain, &SessionKey)>>,
        > = std::cell::RefCell::new(None);
}
// Test-only seam for #17682: report the next clear deletion outcome
// without mutating shared state, exercising count-based progress handling
// without an unbounded test loop.
#[cfg(test)]
thread_local! {
    static SYNCED_DELETE_OUTCOME_OVERRIDE_ONCE:
        std::cell::Cell<Option<crate::afxdp::ha::SyncedDeleteOutcome>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) struct SyncedDeleteOutcomeOverrideGuard;

#[cfg(test)]
impl Drop for SyncedDeleteOutcomeOverrideGuard {
    fn drop(&mut self) {
        SYNCED_DELETE_OUTCOME_OVERRIDE_ONCE.with(|slot| slot.set(None));
    }
}
// Test-only seam for the #13709 race. The hook fires after the candidate
// previous-entry snapshot, before the tuple lease is acquired. A test can
// publish an intervening replacement deterministically instead of relying on
// scheduler timing. Thread-local storage isolates concurrent tests and adds
// no release-build state or call.
#[cfg(test)]
thread_local! {
    static SYNCED_UPSERT_AFTER_SNAPSHOT_HOOK:
        std::cell::RefCell<
            Option<Box<dyn FnOnce(&crate::afxdp::ha::SessionDomain, &SessionKey)>>,
        > = std::cell::RefCell::new(None);
}

/// The outcome of an HA synced-session import (#6785).
///
/// `upsert_synced_session` used to return `()`. It has three SEMANTIC refusal
/// paths — a stale generation (#2170), the aggregate import cap (#5674), and a
/// translated-tuple reservation refusal (#6600) — and each one `return`ed
/// silently after bumping a counter. The control handler therefore answered
/// `ok = true`, so Go's `SetClusterSyncedSessionV4`/`V6` reported success and
/// LEFT its BPF mirror row in place for a session the helper had refused. That
/// is exactly the split truth #5305's transactional install exists to prevent —
/// its rollback machinery was already built and simply never reached, because
/// the only failure it could observe was an IPC error.
///
/// Reporting the refusal is therefore the whole fix on the helper side: the Go
/// compensation already exists.
///
/// The distinction among `Applied`, `AppliedRepair*`, `Rejected*`, and an
/// IPC/transport failure matters on the Go side. `AppliedRepair*` means shared
/// authority was committed but worker-local convergence is incomplete; it must
/// remain a non-success result without rolling shared authority back.
/// `Rejected*` means the helper did not take the import, while a transport
/// failure means the session socket is unhealthy and gates takeover-readiness
/// (#5247). Go discriminates the non-applied outcomes by their stable response
/// token below.
#[must_use = "a refused synced import must not be treated as applied"]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncedImportOutcome {
    /// Shared authority and every live worker accepted the entry.
    Applied,
    /// Shared authority accepted the entry, but at least one worker queue
    /// refused it and the latest-intent repair is latched out of band.
    AppliedRepairPending,
    /// Shared authority accepted the entry, but a full per-worker repair latch
    /// refused another distinct key. The control response escalates this rather
    /// than claiming that all worker tables converged.
    AppliedRepairOverflow,
    /// #2170: a strictly-older generation than the stored entry.
    RejectedStaleGeneration,
    /// #10612: the entry names a zone absent from the current validated
    /// forwarding snapshot and is refused before shared publication.
    RejectedStaleZone,
    /// #5674/#18687: the aggregate N-local + 2N-imported entry ceiling is full.
    RejectedCapacity,
    /// #6600: the translated NAT tuple could not be reserved for this import.
    RejectedReserve,
    /// #8015: the request carried `is_reverse=true` with no forward of its own.
    ///
    /// A reverse entry is DERIVED state, never standalone authority. Every
    /// legitimate reverse companion in this map is produced HERE, by
    /// `synthesized_synced_reverse_entry` riding with the forward it was
    /// derived from — so an entry arriving pre-flagged is either a redundant
    /// duplicate of one this node will build better (it resolves egress/FIB,
    /// fabric/tunnel and owner-RG against live node-local state, #5698) or, if
    /// its forward was refused, a permit with nothing to anchor it.
    ///
    /// The unanchored case is the reason this refuses rather than deduplicates.
    /// `delete_synced_session_gen` derives the companion to remove from the
    /// STORED FORWARD; with no stored forward, a later delete of that forward
    /// finds nothing and the reverse survives it, idling out only when
    /// `reap_expired_sessions` collects it. Refusing at the door is what makes
    /// that state unreachable instead of merely counted.
    ///
    /// No shipped daemon can produce this: #8015 also removed the one sender
    /// (`mirrorSessionPairV4`/`V6`'s explicit companion pre-install), and the
    /// peer path never reached here — Go's `SetClusterSyncedSessionV4`/`V6`
    /// early-return on a reverse and write only the BPF mirror. So the refusal
    /// gets no counter of its own: a metric that can only ever read zero says
    /// nothing, and the typed outcome already reaches the caller as
    /// `synced-import-refused:standalone-reverse`.
    RejectedStandaloneReverse,
    /// #10512: the tuple admission fence was busy or clear was in progress.
    RejectedGateBusy,
    RejectedMirrorPublish,
    /// #7160 (#2387): this node runs routing instances, and the request named
    /// no ingress identity to resolve the session's routing DOMAIN from.
    ///
    /// Refused rather than imported at domain 0, which is NOT a neutral
    /// default here: domain 0 is the DEFAULT ROUTING INSTANCE, so importing a
    /// tenant's session under it files that session in another tenant's
    /// identity space. The reverse-match path then reaches it — a reply that
    /// resolved its own domain falls back to the domain-agnostic probe
    /// (`lookup_shared_forward_nat_match`) and can match a session that was
    /// only keyed at 0 because its domain was unknown. That is the HA half of
    /// the very collision #7160 closes, and no single-instance test can see
    /// it, because there every key is legitimately 0.
    ///
    /// The cost of refusing is bounded and visible: the session is not taken
    /// over, so after a failover its flow re-adjudicates through policy
    /// instead of being adopted under a domain nothing verified.
    RejectedUnknownRoutingDomain,
    /// #18531: a peer-synced forward-wire ALIAS (the flow keyed by its
    /// translated tuple) arrived while this node holds the flow's canonical
    /// (original-tuple) row. The canonical row already serves the alias's
    /// key through the forward-wire index, and taking the alias would
    /// replace the canonical reverse with the alias's self-targeting one.
    /// The daemon sends the canonical row first, so on a healthy split
    /// cluster this fires at the redirected-flow rate. It is a designed
    /// refusal, not a reservation failure, so it has its own reason and
    /// does not count in `import_reserve_refused`, whose metric reads
    /// growth as flows that will not survive a failover. Go still rolls
    /// back the alias's mirror row and counts it as a helper refusal, as it
    /// did when the same arrival failed the reservation (before #18531).
    RejectedSupersededAlias,
}

/// Machine-readable prefix for terminal semantic import refusals. Repair
/// outcomes use a distinct prefix: older Go readers map this prefix to a
/// rollback-class refusal, while repair means shared authority is already live.
pub const SYNCED_IMPORT_REFUSED_PREFIX: &str = "synced-import-refused:";

/// Machine-readable prefix for committed imports whose worker-local
/// convergence is pending or could not be latched. Kept separate from the
/// refusal prefix so older readers fail closed as an unknown error rather
/// than rolling back the already-published shared/BPF row.
pub const SYNCED_IMPORT_REPAIR_PREFIX: &str = "synced-import-repair:";

/// #8636: the refusal prefix for a DELETE the helper cannot disambiguate.
///
/// Deliberately distinct from `SYNCED_IMPORT_REFUSED_PREFIX`. An import refusal
/// means "this node declined to take a session"; a delete refusal means "this
/// node kept one it was asked to remove". They need different operator
/// responses and different alert thresholds, and folding them onto one token
/// would make a cross-tenant guard firing look like an import problem.
pub const SYNCED_DELETE_REFUSED_PREFIX: &str = "synced-delete-refused:";

impl SyncedImportOutcome {
    /// Every variant exactly once, in declaration order. The shared
    /// Go/Rust wire fixture is keyed by variant name, and `wire_error`
    /// below matches exhaustively, so adding a variant fails to compile
    /// until it has a wire class here and a fixture row there (#17116).
    pub const ALL: [Self; 12] = [
        Self::Applied,
        Self::AppliedRepairPending,
        Self::AppliedRepairOverflow,
        Self::RejectedStaleGeneration,
        Self::RejectedStaleZone,
        Self::RejectedCapacity,
        Self::RejectedReserve,
        Self::RejectedStandaloneReverse,
        Self::RejectedGateBusy,
        Self::RejectedMirrorPublish,
        Self::RejectedUnknownRoutingDomain,
        Self::RejectedSupersededAlias,
    ];

    /// Stable name used as the shared-fixture row key. Must match the
    /// `variant` strings in `synced_import_wire.json`.
    pub fn variant_name(self) -> &'static str {
        match self {
            Self::Applied => "Applied",
            Self::AppliedRepairPending => "AppliedRepairPending",
            Self::AppliedRepairOverflow => "AppliedRepairOverflow",
            Self::RejectedStaleGeneration => "RejectedStaleGeneration",
            Self::RejectedStaleZone => "RejectedStaleZone",
            Self::RejectedCapacity => "RejectedCapacity",
            Self::RejectedReserve => "RejectedReserve",
            Self::RejectedStandaloneReverse => "RejectedStandaloneReverse",
            Self::RejectedGateBusy => "RejectedGateBusy",
            Self::RejectedMirrorPublish => "RejectedMirrorPublish",
            Self::RejectedUnknownRoutingDomain => "RejectedUnknownRoutingDomain",
            Self::RejectedSupersededAlias => "RejectedSupersededAlias",
        }
    }

    /// Stable terminal-refusal reason, or `None` for Applied, repair, and
    /// the bare mirror-publish states. Internal to the encoder; external
    /// callers consume `wire_error` / `repair_reason` instead.
    pub(crate) fn refusal_reason(self) -> Option<&'static str> {
        match self {
            Self::Applied
            | Self::AppliedRepairPending
            | Self::AppliedRepairOverflow
            | Self::RejectedMirrorPublish => None,
            Self::RejectedStaleGeneration => Some("stale-generation"),
            Self::RejectedStaleZone => Some("stale-zone"),
            Self::RejectedCapacity => Some("capacity"),
            Self::RejectedReserve => Some("reserve"),
            Self::RejectedStandaloneReverse => Some("standalone-reverse"),
            Self::RejectedUnknownRoutingDomain => Some("unknown-routing-domain"),
            Self::RejectedGateBusy => Some("gate-busy"),
            Self::RejectedSupersededAlias => Some("superseded-alias"),
        }
    }

    /// Stable repair-status reason, or `None` for Applied and refusals.
    pub fn repair_reason(self) -> Option<&'static str> {
        match self {
            Self::AppliedRepairPending => Some("worker-repair-pending"),
            Self::AppliedRepairOverflow => Some("worker-repair-overflow"),
            _ => None,
        }
    }

    /// The single `ControlResponse.error` encoder for a non-Applied
    /// outcome, or `None` for `Applied` (#17116). Every wire class is
    /// decided inside this exhaustive match, next to the variant:
    ///
    ///   * `Ok` (`Applied`): no error.
    ///   * `Repair`: committed, but worker convergence is pending or its
    ///     latch overflowed — `SYNCED_IMPORT_REPAIR_PREFIX` + repair
    ///     reason, so older readers fail closed without rolling back.
    ///   * `TerminalRefusal`: healthy-helper semantic refusal under
    ///     `SYNCED_IMPORT_REFUSED_PREFIX` — Go maps it to its
    ///     rollback-class refusal.
    ///   * `RetryableRefusal` (`RejectedGateBusy`): deliberately under
    ///     the SAME refusal prefix today (the shipped bytes Go keys its
    ///     retryable gate-busy class on); the class, not the prefix,
    ///     records that Go must retry it rather than treat it terminal.
    ///   * `Bare` (`RejectedMirrorPublish`): the bare
    ///     `mirror-write-failed` token with NO prefix — a helper-health
    ///     failure, which Go keeps retryable and latches mirror health
    ///     on, distinct from every semantic refusal above.
    ///
    /// The shared fixture `synced_import_wire.json` pins these exact
    /// bytes per variant; a Rust rename of the prefix or of `gate-busy`
    /// reds the Go classifier test that drives the same rows.
    pub fn wire_error(self) -> Option<String> {
        match self {
            Self::Applied => None,
            Self::AppliedRepairPending | Self::AppliedRepairOverflow => Some(format!(
                "{SYNCED_IMPORT_REPAIR_PREFIX}{}",
                self.repair_reason()
                    .expect("repair outcomes always carry a repair reason")
            )),
            Self::RejectedStaleGeneration
            | Self::RejectedStaleZone
            | Self::RejectedCapacity
            | Self::RejectedReserve
            | Self::RejectedStandaloneReverse
            | Self::RejectedUnknownRoutingDomain
            | Self::RejectedSupersededAlias
            | Self::RejectedGateBusy => Some(format!(
                "{SYNCED_IMPORT_REFUSED_PREFIX}{}",
                self.refusal_reason()
                    .expect("refusals always carry a refusal reason")
            )),
            Self::RejectedMirrorPublish => Some("mirror-write-failed".to_string()),
        }
    }
}

fn strict_mirror_publish_failed(result: crate::afxdp::bpf_map::ConntrackPublishResult) -> bool {
    matches!(
        result,
        crate::afxdp::bpf_map::ConntrackPublishResult::KernelError
            | crate::afxdp::bpf_map::ConntrackPublishResult::GateBusy
            | crate::afxdp::bpf_map::ConntrackPublishResult::NoMap
    )
}

// #7209: this whole block moved from `impl Coordinator` to the SESSION DOMAIN
// handle. Nothing in it needed the coordinator — the reference set is exactly
// `sessions`, `forwarding`, `bpf_maps`, `workers`, `ha.rg_runtime` and
// `dynamic_neighbors_ref`, every one of which is already shared state — and the
// type system had already proved the subgraph `&self`-only, since
// `upsert_synced_session(&self)` compiled.
//
// The one substantive change is the FORWARDING source: these reads were
// `Coordinator::forwarding`, the owned field, and are now the PUBLISHED
// `RuntimeView` — the same state the packet workers hold. See
// `session_domain.rs` for why that is the more correct source rather than a
// concession, and why the two cannot diverge in production.
#[derive(Default)]
struct AllocatorHolderSnapshot {
    source_nat: Option<crate::nat::SourceNatReservationSnapshot>,
    nat64: Option<crate::nat::Nat64HolderSnapshot>,
}
impl crate::afxdp::ha::SessionDomain {
    /// Install a one-shot #9960/#13712 test hook at the candidate-to-lease seam.
    ///
    /// The hook runs on the calling thread after the initial snapshot and early
    /// refusals, before tuple-lease acquisition. A test can publish an intervening
    /// replacement deterministically; the under-lock decision remains authoritative.
    /// It is intentionally thread-local so concurrent tests stay isolated.
    #[cfg(test)]
    pub(crate) fn set_synced_delete_after_clone_hook_for_test<F>(&self, hook: F)
    where
        F: FnOnce(&Self, &SessionKey) + 'static,
    {
        SYNCED_DELETE_AFTER_CLONE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(hook));
        });
    }

    #[cfg(test)]
    fn run_synced_delete_after_clone_hook(&self, key: &SessionKey) {
        let hook = SYNCED_DELETE_AFTER_CLONE_HOOK.with(|slot| slot.borrow_mut().take());
        if let Some(hook) = hook {
            hook(self, key);
        }
    }
    #[cfg(test)]
    pub(crate) fn override_next_synced_delete_for_test(
        &self,
        outcome: crate::afxdp::ha::SyncedDeleteOutcome,
    ) -> SyncedDeleteOutcomeOverrideGuard {
        SYNCED_DELETE_OUTCOME_OVERRIDE_ONCE.with(|slot| slot.set(Some(outcome)));
        SyncedDeleteOutcomeOverrideGuard
    }
    #[cfg(test)]
    pub(crate) fn set_synced_upsert_after_snapshot_hook_for_test<F>(&self, hook: F)
    where
        F: FnOnce(&Self, &SessionKey) + 'static,
    {
        SYNCED_UPSERT_AFTER_SNAPSHOT_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(hook));
        });
    }

    #[cfg(test)]
    fn run_synced_upsert_after_snapshot_hook(&self, key: &SessionKey) {
        let hook = SYNCED_UPSERT_AFTER_SNAPSHOT_HOOK.with(|slot| slot.borrow_mut().take());
        if let Some(hook) = hook {
            hook(self, key);
        }
    }

    /// #5674/#18687: cap the shared synced-session map in ENTRY units. Worker
    /// tables are full replicas, so their count does not multiply the node
    /// ceiling. `REPLICATED_NODE_SESSION_CEILING` is the per-table local
    /// admission ceiling N. Local rows already occupy the shared map; a full
    /// local table plus one full peer's forward imports and synthesized reverse
    /// companions needs N + 2N entries, so the aggregate map cap is 3N.
    ///
    /// This bound is unconditional: worker registration controls fan-out, not
    /// admission. Early-boot imports remain bounded in shared authority and are
    /// available for replay when workers register. The test seam substitutes a
    /// small per-table ceiling but follows the same 3x aggregate conversion.
    pub(in crate::afxdp) fn synced_import_cap_for(&self) -> usize {
        #[cfg(test)]
        let override_ceiling = self
            .synced_import_cap_override
            .load(std::sync::atomic::Ordering::Relaxed);
        #[cfg(test)]
        let per_table_ceiling = if override_ceiling != 0 {
            override_ceiling
        } else {
            crate::session::REPLICATED_NODE_SESSION_CEILING
        };
        #[cfg(not(test))]
        let per_table_ceiling = crate::session::REPLICATED_NODE_SESSION_CEILING;

        per_table_ceiling.saturating_mul(3)
    }

    /// #6600: take this node's reservation on a peer-synced forward entry's
    /// translated NAT identity. Returns false when the node cannot own it.
    ///
    /// The zone pair is resolved through the SAME helper the worker-side upsert
    /// uses, so the coordinator and the workers cannot land on different
    /// allocators — a coordinator that reserved elsewhere would report success
    /// while the port the session actually names stayed free.
    ///
    /// The NAT64 twin is taken second and ROLLED BACK on failure of neither
    /// half being enough on its own: a NAT64 decision carries both a v4 pool
    /// source (source-NAT allocator) and a translated `(pool v4, port)` (the
    /// per-prefix allocator), so a session can be admissible to one and not the
    /// other. Leaving a half-taken reservation behind would be a leak no worker
    /// ever releases, because no session gets published to reap.
    fn reserve_synced_translation(
        &self,
        entry: &mut SyncedSessionEntry,
        capture_holder_snapshot: bool,
        existing_hold: Option<crate::nat::PersistentLeaseHold>,
    ) -> Result<
        (
            AllocatorHolderSnapshot,
            Option<crate::nat::PersistentLeaseHold>,
        ),
        (),
    > {
        let needs_snat_reserve = !entry.metadata.is_reverse
            && !entry.decision.nat.nat64
            && entry.decision.nat.rewrite_src.is_some();
        let needs_nat64_reserve = !entry.metadata.is_reverse && entry.decision.nat.nat64;
        let needs_persistent_inbound = existing_hold.is_some()
            || (!entry.metadata.is_reverse
                && !entry.decision.nat.nat64
                && !entry.decision.nat.nptv6
                && entry.decision.nat.rewrite_dst.is_some());
        if !needs_snat_reserve && !needs_nat64_reserve && !needs_persistent_inbound {
            entry.persistent_lease_hold = None;
            return Ok((
                AllocatorHolderSnapshot {
                    source_nat: None,
                    nat64: None,
                },
                None,
            ));
        }
        let now_ns = monotonic_nanos();
        // #7209: ONE load of the published view, bound for the whole call. Two
        // loads inside one import can straddle a publish and resolve the
        // session's zones against one generation and its NAT against another —
        // the pairing defect #6592 closed, reintroduced at a different layer.
        let view = self.runtime_view();
        let forwarding = view.forwarding();
        let (source_nat_reserved, source_nat_holders, selected_hold, displaced_hold) =
            if needs_snat_reserve || needs_persistent_inbound {
                // #15191 / #19247: borrow the memoized non-pool domains from
                // this same generation with zero allocation and zero Arc
                // refcount bounce.
                let domains = crate::nat::SyncedSourceNatDomains {
                    source_nat_static: entry.source_nat_static,
                    static_externals: forwarding.static_nat.external_identities(),
                    nptv6_externals: Some(forwarding.nptv6.externals_slice()),
                };

                let zones = crate::afxdp::session_glue::synced_source_nat_zone_pair(
                    forwarding,
                    &entry.metadata,
                );
                // #7209: count the degraded path. Bumped HERE, on the
                // coordinator's once-per-import pre-publish reservation, and
                // deliberately NOT at the worker-side twin in
                // `commands/upsert_synced.rs`: that one runs on EVERY worker
                // for the same entry (the command is fanned out to each queue),
                // so counting there would multiply one degraded import by the
                // worker count and make the metric a function of `--workers`
                // rather than of what happened.
                //
                // Counted only when the unresolved pair actually COST something.
                // The reservation early-returns for a reverse session and for
                // one with no source-NAT rewrite, so for those the zone pair is
                // never consulted and nothing is degraded.
                if zones.is_none() && needs_snat_reserve {
                    self.sessions
                        .synced_import_zone_unresolved
                        .fetch_add(1, Ordering::Relaxed);
                }
                if capture_holder_snapshot {
                    let (reserved, holders, selection) =
                        crate::nat::reserve_synced_source_nat_allocation_shared_authority_with_holder_snapshot_and_hold(
                            &forwarding.iface_nat_allocators,
                            &forwarding.source_nat_rules,
                            &entry.key,
                            entry.decision.nat,
                            entry.metadata.is_reverse,
                            zones,
                            now_ns,
                            domains,
                            existing_hold,
                        );
                    (reserved, holders, selection.hold, selection.displaced_hold)
                } else {
                    let (reserved, selection) =
                        crate::nat::reserve_synced_source_nat_allocation_shared_authority_with_hold(
                            &forwarding.iface_nat_allocators,
                            &forwarding.source_nat_rules,
                            &entry.key,
                            entry.decision.nat,
                            entry.metadata.is_reverse,
                            zones,
                            now_ns,
                            domains,
                            existing_hold,
                        );
                    (reserved, None, selection.hold, selection.displaced_hold)
                }
            } else {
                (true, None, None, None)
            };
        entry.persistent_lease_hold = selected_hold;
        if !source_nat_reserved {
            return Err(());
        }
        let (nat64_reserved, nat64_holders) = if !needs_nat64_reserve {
            (true, None)
        } else if capture_holder_snapshot {
            crate::nat64::reserve_synced_nat64_allocation_shared_authority_with_holder_snapshot(
                &forwarding.nat64,
                &entry.key,
                entry.decision.nat,
                entry.metadata.is_reverse,
                now_ns,
            )
        } else {
            (
                crate::nat64::reserve_synced_nat64_allocation_shared_authority(
                    &forwarding.nat64,
                    &entry.key,
                    entry.decision.nat,
                    entry.metadata.is_reverse,
                    now_ns,
                ),
                None,
            )
        };
        if !nat64_reserved {
            let hold_changed = selected_hold != existing_hold;
            crate::nat::rollback_synced_source_nat_allocation_shared_authority_preserving_persistent_hold(
                &forwarding.iface_nat_allocators,
                &forwarding.source_nat_rules,
                &entry.key,
                entry.decision.nat,
                entry.metadata.is_reverse,
                now_ns,
            );
            if hold_changed && let Some(candidate_hold) = selected_hold {
                crate::nat::release_recorded_persistent_inbound_hold(
                    &forwarding.source_nat_rules,
                    candidate_hold,
                    now_ns,
                );
            }
            return Err(());
        }
        Ok((
            AllocatorHolderSnapshot {
                source_nat: source_nat_holders,
                nat64: nat64_holders,
            },
            displaced_hold,
        ))
    }

    fn rollback_rejected_mirror_import(
        &self,
        forwarding: &ForwardingState,
        entry: &SyncedSessionEntry,
        previous_entry: Option<&SyncedSessionEntry>,
        translation_reserved: bool,
        holder_snapshot: AllocatorHolderSnapshot,
    ) {
        self.sessions
            .synced_import_mirror_refused
            .fetch_add(1, Ordering::Relaxed);
        if !translation_reserved {
            debug_log!(
                "xpf-ha: strict mirror import refused key={:?} previous_present={} \
                 translation_reserved=false",
                entry.key,
                previous_entry.is_some()
            );
            return;
        }
        let now_ns = monotonic_nanos();
        // Reserve order is SNAT then NAT64; roll back in reverse order so an
        // unaccepted import's coordinator-only reservations unwind LIFO.
        let _current_nat64_rolled_back =
            crate::nat64::rollback_synced_nat64_allocation_shared_authority(
                &forwarding.nat64,
                &entry.key,
                entry.decision.nat,
                entry.metadata.is_reverse,
                now_ns,
            );
        let incumbent_hold = previous_entry.and_then(|previous| previous.persistent_lease_hold);
        let candidate_hold = entry.persistent_lease_hold;
        let hold_changed = incumbent_hold != candidate_hold;
        let _current_snat_released =
            crate::nat::rollback_synced_source_nat_allocation_shared_authority_preserving_persistent_hold(
                &forwarding.iface_nat_allocators,
                &forwarding.source_nat_rules,
                &entry.key,
                entry.decision.nat,
                entry.metadata.is_reverse,
                now_ns,
            );
        // The incumbent reference remains counted throughout the tentative
        // replacement. Rollback discards only a newly acquired candidate;
        // reacquiring the incumbent is invalid after operator clear revokes it.
        if hold_changed && let Some(candidate_hold) = candidate_hold {
            crate::nat::release_recorded_persistent_inbound_hold(
                &forwarding.source_nat_rules,
                candidate_hold,
                now_ns,
            );
        }
        // A same-key replacement can have retired its previous allocator
        // tuple while reserving the import. Restore that reservation when the
        // mirror refuses, so the unaccepted replacement does not displace the
        // still-authoritative entry. A failed restore is observable; refusal
        // handling remains best-effort and never changes its outcome.
        let mut previous_snat_restored = None;
        let mut previous_nat64_restored = None;
        if let Some(previous) = previous_entry
            && !previous.metadata.is_reverse
        {
            let previous_needs_snat =
                !previous.decision.nat.nat64 && previous.decision.nat.rewrite_src.is_some();
            let snat_restored = if previous_needs_snat {
                let zones = crate::afxdp::session_glue::synced_source_nat_zone_pair(
                    forwarding,
                    &previous.metadata,
                );
                // #15191 / #19247: borrow the memoized non-pool domains from
                // this same generation with zero allocation and zero Arc
                // refcount bounce.
                let prev_domains = crate::nat::SyncedSourceNatDomains {
                    source_nat_static: previous.source_nat_static,
                    static_externals: forwarding.static_nat.external_identities(),
                    nptv6_externals: Some(forwarding.nptv6.externals_slice()),
                };
                let (restore_shared, mask) = match holder_snapshot.source_nat.as_ref() {
                    Some(snapshot) => (snapshot.shared_held(), snapshot.holder_mask()),
                    None => (previous.origin.is_peer_synced(), 0u128),
                };
                let mut restored = if restore_shared {
                    crate::nat::reserve_synced_source_nat_allocation_shared_authority_preserving_persistent_hold(
                        &forwarding.iface_nat_allocators,
                        &forwarding.source_nat_rules,
                        &previous.key,
                        previous.decision.nat,
                        false,
                        zones,
                        now_ns,
                        prev_domains,
                    )
                } else if mask == 0 {
                    crate::nat::reserve_synced_source_nat_allocation_untracked_preserving_persistent_hold(
                        &forwarding.iface_nat_allocators,
                        &forwarding.source_nat_rules,
                        &previous.key,
                        previous.decision.nat,
                        false,
                        zones,
                        now_ns,
                        prev_domains,
                    )
                } else {
                    true
                };
                if restored {
                    for worker_id in 0u32..128 {
                        if mask & (1u128 << worker_id) != 0
                            && !crate::nat::reserve_synced_source_nat_allocation_for_worker_preserving_persistent_hold(
                                &forwarding.iface_nat_allocators,
                                &forwarding.source_nat_rules,
                                &previous.key,
                                previous.decision.nat,
                                false,
                                zones,
                                now_ns,
                                worker_id,
                                prev_domains,
                            )
                        {
                            restored = false;
                        }
                    }
                    if restored
                        && let Some(snapshot) = holder_snapshot.source_nat.as_ref()
                        && !snapshot.restore_metadata()
                    {
                        restored = false;
                    }
                }
                restored
            } else if let Some(snapshot) = holder_snapshot.source_nat.as_ref() {
                snapshot.restore_metadata()
            } else {
                true
            };
            let nat64_restored = if previous.decision.nat.nat64 {
                let (restore_shared, mask) = match holder_snapshot.nat64 {
                    Some(snap) => (snap.shared_held, snap.workers),
                    None => (previous.origin.is_peer_synced(), 0u128),
                };
                let mut restored = if restore_shared {
                    crate::nat64::reserve_synced_nat64_allocation_shared_authority(
                        &forwarding.nat64,
                        &previous.key,
                        previous.decision.nat,
                        false,
                        now_ns,
                    )
                } else if mask == 0 {
                    crate::nat64::reserve_synced_nat64_allocation(
                        &forwarding.nat64,
                        &previous.key,
                        previous.decision.nat,
                        false,
                        now_ns,
                    )
                } else {
                    true
                };
                if restored {
                    for worker_id in 0u32..128 {
                        if mask & (1u128 << worker_id) != 0
                            && !crate::nat64::reserve_synced_nat64_allocation_for_worker(
                                &forwarding.nat64,
                                &previous.key,
                                previous.decision.nat,
                                false,
                                now_ns,
                                worker_id,
                            )
                        {
                            restored = false;
                        }
                    }
                }
                restored
            } else {
                true
            };
            previous_snat_restored = Some(snat_restored);
            previous_nat64_restored = Some(nat64_restored);
            if !snat_restored {
                self.sessions
                    .mirror_restore_failed
                    .fetch_add(1, Ordering::Relaxed);
            }
            if !nat64_restored {
                self.sessions
                    .mirror_restore_failed
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        debug_log!(
            "xpf-ha: strict mirror import refused key={:?} previous_present={} \
             current_nat64_rolled_back={} current_snat_released={} \
             previous_snat_restored={:?} previous_nat64_restored={:?}",
            entry.key,
            previous_entry.is_some(),
            _current_nat64_rolled_back,
            _current_snat_released,
            previous_snat_restored,
            previous_nat64_restored
        );
        // `debug_log!` expands away in non-debug builds.
        let _ = (&previous_snat_restored, &previous_nat64_restored);
    }

    fn restore_rejected_forward_mirror(
        &self,
        maps: &crate::afxdp::coordinator::BpfMaps,
        entry: &SyncedSessionEntry,
        snapshot: Option<&crate::afxdp::bpf_map::ConntrackEntrySnapshot>,
    ) {
        let v4_fd = maps.conntrack_v4_fd.as_ref().map_or(-1, |fd| fd.fd);
        let v6_fd = maps.conntrack_v6_fd.as_ref().map_or(-1, |fd| fd.fd);
        if let Some(snapshot) = snapshot {
            if crate::afxdp::bpf_map::restore_bpf_conntrack_entry_under_gate(v4_fd, v6_fd, snapshot)
            {
                self.sessions
                    .mirror_restore_republished
                    .fetch_add(1, Ordering::Relaxed);
                debug_log!(
                    "xpf-ha: restored forward mirror key={:?} outcome=snapshot-restored",
                    entry.key
                );
                return;
            }
            self.sessions
                .mirror_restore_failed
                .fetch_add(1, Ordering::Relaxed);
            debug_log!(
                "xpf-ha: restored forward mirror key={:?} outcome=snapshot-restore-failed",
                entry.key
            );
        }
        let deleted =
            crate::afxdp::bpf_map::delete_bpf_conntrack_entry_under_gate(v4_fd, v6_fd, &entry.key);
        if deleted {
            self.sessions
                .mirror_restore_deleted
                .fetch_add(1, Ordering::Relaxed);
            debug_log!(
                "xpf-ha: restored forward mirror key={:?} outcome=deleted",
                entry.key
            );
        } else {
            self.sessions
                .mirror_restore_failed
                .fetch_add(1, Ordering::Relaxed);
            debug_log!(
                "xpf-ha: restored forward mirror key={:?} outcome=delete-failed",
                entry.key
            );
        }
    }

    /// Publish one synced session row to the kernel session map, or record that
    /// there was no map to publish into (#7209).
    ///
    /// This exists to split a conjunction that conflated two very different
    /// reasons for not publishing. The call sites read
    ///
    /// ```ignore
    /// if synced_entry_allows_local_replace(..) && let Some(fd) = ..session_map_fd
    /// ```
    ///
    /// where the FIRST operand failing is a deliberate ownership decision — THIS
    /// node is forwarding-active for the owner RG, or the owner RG is 0 and any
    /// RG is forwarding-active here (#18550 corrected an earlier "the peer owns
    /// the RG" reading, which is the opposite), so the coordinator
    /// leaves the steering publish to the workers, which publish only after
    /// their own local-replace guard admits the entry — while the SECOND failing
    /// is a gap: the entry is recorded in the shared map and answered to Go as
    /// installed, but no kernel row exists. Counting "did not publish" across
    /// both would fire on every active-owner import the workers publish and
    /// report nothing; only the second is reportable, and it is only separable
    /// once the `&&` is split.
    ///
    /// WHEN THE MAP IS ABSENT. `bpf_maps.session_map_fd` is `None` before the
    /// first successful reconcile and again between `Coordinator::stop_inner`
    /// (which sets it to `None`) and `reconcile::bringup` (which re-sets it). An
    /// HA standby that receives bulk session sync before its first snapshot
    /// apply — the ordinary failover-preparation sequence — lands here for every
    /// session in the batch.
    ///
    /// THIS IS NOT A LOSS TODAY, and the counter is not an alarm. Every
    /// `reconcile` replays the shared synced map once the new map is up, so an
    /// entry recorded while the fd was absent is published by the next
    /// reconcile.
    ///
    /// CORRECTED (#8157 / PR #8171). This paragraph used to say `teardown::tear_down`
    /// captures the whole map via `snapshot_shared_session_entries()` before
    /// the teardown, and that the remaining capture-to-replay window is closed
    /// by the snapshot-wide `ServerState` mutex. That was true when written and
    /// is not now: `replay_preserved_sessions` (`reconcile/bringup.rs`, which cites
    /// #8157) derives
    /// the replay set from the LIVE shared map at replay time — after every
    /// arrival the reconcile could race — so the window is closed by
    /// construction rather than by the lock. The historical shape is recorded
    /// because the mutex-based reasoning it supported still appears elsewhere,
    /// and because #7209 PROPOSES to remove that mutex for `sync_session` —
    /// which has not happened: `sync_session` still dispatches under it.
    ///
    /// Why this counter landed FIRST, in the past tense the correction above
    /// requires: BEFORE #8157/#8171, an import arriving in the capture-to-replay
    /// window would have been recorded, acked to Go as installed, never
    /// published and never replayed, with no signal anywhere. The replay now
    /// reads the live map, so that particular loss is closed by construction.
    /// The counter remains worth having because the absent-fd publish skip is
    /// still reachable on its own (a standby taking bulk sync before its first
    /// apply), and it makes those benign occurrences visible rather than
    pub(crate) fn publish_mirror_only(
        &self,
        entry: &SyncedSessionEntry,
    ) -> crate::afxdp::bpf_map::ConntrackPublishResult {
        let maps = self.bpf_maps.load();
        self.publish_mirror_only_with_maps(entry, &maps)
    }

    fn publish_mirror_only_with_snapshot(
        &self,
        entry: &SyncedSessionEntry,
    ) -> Result<
        (
            crate::afxdp::bpf_map::ConntrackPublishResult,
            Option<crate::afxdp::bpf_map::ConntrackEntrySnapshot>,
            Arc<crate::afxdp::coordinator::BpfMaps>,
        ),
        (),
    > {
        let maps = self.bpf_maps.load();
        let v4_fd = maps.conntrack_v4_fd.as_ref().map_or(-1, |fd| fd.fd);
        let v6_fd = maps.conntrack_v6_fd.as_ref().map_or(-1, |fd| fd.fd);
        let snapshot = crate::afxdp::bpf_map::snapshot_bpf_conntrack_entry_under_gate(
            v4_fd, v6_fd, &entry.key,
        )?;
        let result = self.publish_mirror_only_with_maps(entry, &maps);
        Ok((result, snapshot, Arc::clone(&*maps)))
    }

    /// #19583: record a peer-synced L7 DPI `app_id` ONLY AFTER the synced
    /// session upsert or mirror publish has succeeded: populates the 64-way
    /// sharded synced `app_id` table (for split-RSS lazy materialization),
    /// restamps the standby BPF conntrack mirror, and updates the HA-seed counter.
    pub(crate) fn record_synced_dpi_app_id(&self, key: &SessionKey, app_id: u16) {
        if app_id == 0 {
            return;
        }
        self.sessions.synced.set_synced_app_id(key, app_id);
        let maps = self.bpf_maps.load();
        let v4_fd = maps.conntrack_v4_fd.as_ref().map_or(-1, |fd| fd.fd);
        let v6_fd = maps.conntrack_v6_fd.as_ref().map_or(-1, |fd| fd.fd);
        let _ = crate::afxdp::bpf_map::restamp_bpf_conntrack_app_id(v4_fd, v6_fd, key, app_id);
        crate::dpi::worker::note_ha_synced_dpi_seed();
    }

    fn publish_mirror_only_with_maps(
        &self,
        entry: &SyncedSessionEntry,
        maps: &crate::afxdp::coordinator::BpfMaps,
    ) -> crate::afxdp::bpf_map::ConntrackPublishResult {
        let v4_fd = maps.conntrack_v4_fd.as_ref().map_or(-1, |fd| fd.fd);
        let v6_fd = maps.conntrack_v6_fd.as_ref().map_or(-1, |fd| fd.fd);
        let app_id = self
            .sessions
            .synced
            .synced_app_id_for_session(&entry.key, entry.session_id);
        crate::afxdp::bpf_map::publish_bpf_conntrack_entry_under_gate_with_source_nat(
            v4_fd,
            v6_fd,
            &entry.key,
            entry.decision,
            &entry.metadata,
            0,
            app_id,
            entry.session_id,
            0,
            entry.origin,
            entry.source_nat_static,
            entry.conntrack_state(),
        )
    }

    /// Bounded batch for one round of the paged clear (#16649): each
    /// round materialises at most this many keys, so the transient key
    /// Vec stays bounded (≈ batch × ~72B ≈ 18MB at the production
    /// batch) no matter how large the shared table is. This is a
    /// per-round batch bound, NOT a table-size cap: `clear_mirror`
    /// loops rounds until the table is empty, so a table of any size
    /// (including 2× or more of the old single-shot cap) clears in
    /// full. The name keeps the old constant's value so the per-round
    /// memory bound is unchanged.
    pub(crate) const CLEAR_MIRROR_KEY_CAP: usize = 262_144;

    pub(crate) fn clear_mirror(&self) -> Result<(usize, usize), &'static str> {
        self.clear_mirror_with_batch(Self::CLEAR_MIRROR_KEY_CAP)
    }

    /// Paged clear (#16649): page the clear inside the helper under
    /// ONE clear fence, in bounded key batches, until the shared
    /// table is empty.
    ///
    /// Why paging under one fence, not one shot or many fences:
    /// - One shot materialised the whole key set before deleting
    ///   anything, so the old cap had to refuse tables above
    ///   262,144 entries outright (`clear-cap-exceeded`, #16649) —
    ///   exactly the incident-time table sizes clear-all exists for.
    /// - Re-acquiring the fence per batch would open windows where
    ///   new publishes land between batches and survive a clear the
    ///   operator believes was complete; holding the fence across
    ///   all rounds keeps every publish/delete gated for the whole
    ///   clear (the fence blocks tuple admission, it does not hold
    ///   the shared-map lock, so no new row can appear mid-clear).
    ///
    /// Fail-closed ordering per round is preserved: the BPF sweep
    /// runs FIRST and only once (before the first batch); if it
    /// fails, no authority is touched and the caller may retry.
    /// After the sweep, per-key deletes are normally unconditional
    /// (`delete_gen=0, expected_id=0`), but a decline or concurrent
    /// re-publish must not let the loop repeat without shrinking the
    /// shared table. Each round captures the synced-row count with its
    /// key batch and requires the count to strictly decrease; otherwise
    /// it returns `clear-no-progress` and releases the fence for retry.
    ///
    /// `batch == 0` is refused (`clear-batch-zero`) without touching
    /// anything and without sweeping BPF: a zero batch would loop
    /// forever on a non-empty table, so it is a programming error,
    /// not a clear.
    pub(crate) fn clear_mirror_with_batch(
        &self,
        batch: usize,
    ) -> Result<(usize, usize), &'static str> {
        if batch == 0 {
            return Err("clear-batch-zero");
        }
        let fence = crate::afxdp::bpf_map::global_tuple_gate().begin_clear()?;
        // BPF sweep FIRST (P3): on failure nothing is touched
        // (fail-closed, retryable) — authority clears only after the
        // kernel sweep lands. Exactly one sweep for the whole clear:
        // `clear_bpf_conntrack_maps` empties both maps outright, so
        // no per-round sweep is needed (or correct — later rounds
        // would recount an already-empty map).
        let maps = self.bpf_maps.load();
        let v4_fd = maps.conntrack_v4_fd.as_ref().map_or(-1, |fd| fd.fd);
        let v6_fd = maps.conntrack_v6_fd.as_ref().map_or(-1, |fd| fd.fd);
        let counts = crate::afxdp::bpf_map::clear_bpf_conntrack_maps(v4_fd, v6_fd)?;
        #[cfg(test)]
        {
            if let Some(tx) = self
                .clear_mirror_entered
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take()
            {
                let _ = tx.send(());
            }
            if let Some(rx) = self
                .clear_mirror_proceed
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take()
            {
                let _ = rx.recv();
            }
        }
        loop {
            let round_start_size = self.sessions.synced.len();
            let keys = self.sessions.synced.take_keys(batch);
            if keys.is_empty() {
                break;
            }
            for key in keys {
                // Clear fence held: admission is closed, so RefusedGateBusy is
                // unreachable; progress is verified by the round size check below (#17144).
                let _ = self.delete_synced_session_gen_marked(
                    key,
                    0,
                    false,
                    false,
                    Some(&fence),
                    false,
                    0,
                    None,
                    None,
                    false,
                );
            }
            let round_end_size = self.sessions.synced.len();
            if round_end_size >= round_start_size {
                return Err("clear-no-progress");
            }
        }
        lock_shared_recover(&self.sessions.nat).clear();
        self.sessions
            .owner_rg_indexes
            .clear(&self.sessions.synced, &self.sessions.forward_wire);
        // #20173: clear standby LB DNAT bindings when clearing the HA session mirror.
        if let Some(lb) = self.runtime_view().forwarding().lb.as_ref() {
            lb.clear_dnat_store();
        }
        drop(fence);
        Ok(counts)
    }

    /// Publish one synced session row to the kernel session map, or record that
    /// there was no map to publish into (#7209 / #18550 / #18792).
    fn publish_synced_entry_or_note_unpublished(
        &self,
        forwarding: &ForwardingState,
        key: &SessionKey,
        decision: SessionDecision,
        metadata: &SessionMetadata,
        origin: SessionOrigin,
        allow_replace_local: bool,
    ) {
        // #7209: the loaded set is bound to `maps` for the whole publish, so the
        // descriptor cannot be closed between this check and the write below.
        // The `Arc` is the lifetime guarantee; re-loading per read would not be.
        let maps = self.bpf_maps.load();
        let Some(session_map_fd) = maps.session_map_fd.as_ref() else {
            self.sessions
                .synced_import_unpublished
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        // #13675 / #18550 / #18792: publish through `publish_worker_session_map_entry`
        // under the Coordinator holder so BOTH standby (`allow_replace_local == true`)
        // and late active-RG (`allow_replace_local == false`) imports publish exact
        // BPF steering without eager worker `UpsertSynced` fan-out, while preserving
        // `#13675` `LocalDelivery -> PASS_TO_KERNEL` on active RGs and `#1789`
        // `SESSION_PUBLISH_ERRORS_SHARED` accounting.
        publish_worker_session_map_entry(
            SteeringMap {
                fd: session_map_fd.fd,
                owners: &self.steering_owners,
                holder: crate::afxdp::bpf_map::SteeringHolder::Coordinator,
            },
            forwarding,
            key,
            decision,
            metadata,
            origin,
            allow_replace_local,
        );
    }

    pub fn upsert_synced_session(&self, entry: SyncedSessionEntry) -> SyncedImportOutcome {
        self.upsert_synced_session_with_pptp(entry, None)
    }

    pub(crate) fn upsert_synced_session_with_pptp(
        &self,
        entry: SyncedSessionEntry,
        pptp_call: Option<crate::session::pptp::PptpCall>,
    ) -> SyncedImportOutcome {
        self.upsert_synced_session_with_policy(entry, false, pptp_call)
    }

    pub(crate) fn upsert_synced_session_mirror(
        &self,
        entry: SyncedSessionEntry,
    ) -> SyncedImportOutcome {
        self.upsert_synced_session_with_policy(entry, true, None)
    }

    /// #18531: the canonical (original-tuple) row of a flow and its
    /// forward-wire alias (the same value keyed by the translated tuple, which
    /// the daemon synthesizes for every fabric-redirect delta) used to compete
    /// for ONE translated-tuple reservation, and the import kept whichever
    /// arrived first. When the alias won, this node held the flow only as the
    /// alias: its reverse (synthesized from the alias) cannot un-NAT, and once
    /// the LAN side moved here the original-tuple packets missed and the flow
    /// died (diag6/diag7b: exactly the alias-only flows). Now the canonical row
    /// wins over a peer-synced alias:
    /// - an alias never books the translation (the canonical row, here or on
    ///   the peer, owns it), so it cannot refuse a later canonical import.
    ///   Nor does a local promotion of one (`SharedPromote`, the worker twin
    ///   in `handle_upsert_synced`): it keeps whatever booking the row it
    ///   re-tags held, which for a peer alias is none;
    /// - an alias is refused (`RejectedSupersededAlias`) while its canonical
    ///   row is held, so it can never replace the canonical row's reverse
    ///   with its own self-targeting one;
    /// - a canonical import retires a peer-synced alias of the same flow
    ///   (forward key only: the reverse key is the canonical row's now). It
    ///   retires through the PEER-delete path, so the removal re-checks the
    ///   row under the shared-map lock and keeps a row a worker promoted in
    ///   the meantime (the #9714 locally-owned guard), the workers apply the
    ///   same guard, and no CLEAR close is harvested for a row whose flow
    ///   lives on. A promoted alias is this node's live authority and stays
    ///   beside the canonical row (the shared store already treats that pair
    ///   as one session under two keys); it books nothing, so it never
    ///   refuses the canonical row.
    ///
    /// Identity translations can have the same key/NAT fixed-point shape as
    /// aliases. The Go producer therefore marks only its additional
    /// forward-wire row on the sync wire. Booking and supersession below
    /// classify by that shape alone, so an absent marker (an older peer)
    /// still books nothing; the marker is retained only as handoff
    /// provenance for a forward cluster import whose key/NAT really is
    /// self-keyed.
    fn upsert_synced_session_with_policy(
        &self,
        mut entry: SyncedSessionEntry,
        strict_mirror: bool,
        pptp_call: Option<crate::session::pptp::PptpCall>,
    ) -> SyncedImportOutcome {
        // Booking and supersession key on the alias SHAPE alone, as at
        // base: an unmarked alias from an older peer must not reserve
        // the translation or refuse its canonical sibling. The
        // producer marker is retained separately, only as handoff
        // provenance for the reverse predicate.
        let is_alias = !entry.metadata.is_reverse
            && entry.origin.is_cluster_synced_origin()
            && crate::session::is_forward_wire_alias(&entry.key, entry.decision.nat);
        entry.metadata.forward_wire_alias_origin = entry.metadata.forward_wire_alias_origin
            && is_alias;
        if is_alias
            && crate::afxdp::shared_ops::lookup_shared_forward_wire_match(
                &self.sessions.forward_wire,
                &self.sessions.owner_rg_indexes,
                &entry.key,
            )
            .is_some_and(|canonical| canonical.key != entry.key)
        {
            return SyncedImportOutcome::RejectedSupersededAlias;
        }
        let superseded_alias = (!entry.metadata.is_reverse && !is_alias)
            .then(|| crate::session::forward_wire_key(&entry.key, entry.decision.nat))
            .filter(|wire| *wire != entry.key)
            .filter(|wire| {
                self.sessions.synced.with_entry(wire, |opt| {
                    opt.is_some_and(|alias| {
                        alias.origin.is_cluster_synced_origin()
                            && !alias.metadata.is_reverse
                            && alias.decision.nat == entry.decision.nat
                    })
                })
            });
        let canonical_key = entry.key.clone();
        let outcome = self.upsert_synced_session_with_policy_inner(
            entry,
            strict_mirror,
            pptp_call,
            is_alias,
        );
        if outcome == SyncedImportOutcome::Applied
            && let Some(alias_key) = superseded_alias
            && self.sessions.synced.contains_key(&canonical_key)
        {
            let _ = self.delete_synced_session_gen_marked(
                alias_key, 0, true, true, None, false, 0, None, None, false,
            );
        }
        outcome
    }

    fn upsert_synced_session_with_policy_inner(
        &self,
        mut entry: SyncedSessionEntry,
        strict_mirror: bool,
        pptp_call: Option<crate::session::pptp::PptpCall>,
        is_alias: bool,
    ) -> SyncedImportOutcome {
        // #8015: refuse a STANDALONE reverse. This runs before every other
        // decision below because none of them apply to an entry that must not
        // be imported at all — and because the cap gate deliberately skips
        // reverse keys (`!entry.metadata.is_reverse`), which is what let the
        // old lone-reverse publish past a full map as the documented "+1
        // orphan".
        //
        // The reverse companion of every forward imported here is built by
        // `synthesized_synced_reverse_entry` a few lines down and published
        // with its forward, so nothing this function admits ever needs a
        // caller-supplied reverse. See `RejectedStandaloneReverse` for why the
        // unanchored case cannot be cleaned up after the fact.
        if entry.metadata.is_reverse {
            return SyncedImportOutcome::RejectedStandaloneReverse;
        }
        // #7209: ONE load of the published view, bound for the whole call. Two
        // loads inside one import can straddle a publish and resolve the
        // session's zones against one generation and its NAT against another —
        // the pairing defect #6592 closed, reintroduced at a different layer.
        let view = self.runtime_view();
        let forwarding = view.forwarding();
        // #20173: Hydrate HA-replicated stateful LB DNAT bindings directly into
        // `LbDnatStore` ONLY when matching a configured `LbMode::Dnat` VIP and
        // known backend (never polluting ordinary session tables or standby state).
        if let Some(lb) = forwarding.lb.as_ref()
            && lb.has_vips()
            && let Some(imported) = lb.try_import_synced_dnat_session(&entry, monotonic_nanos())
        {
            return if imported {
                SyncedImportOutcome::Applied
            } else {
                SyncedImportOutcome::RejectedCapacity
            };
        }
        // #11070: a peer's positional counter index is meaningful only in its
        // policy ordering. Rebind by stable rule ID against this snapshot, and
        // fail closed to unattributed when absent or unresolved.
        if let Some(sender_counter) = entry.metadata.policy_counter.take() {
            let stable_id = sender_counter.rule_id();
            if let Some((idx, current_counter)) = forwarding
                .policy
                .hit_counter_binding_by_stable_id(stable_id)
            {
                entry.metadata.policy_counter_idx = idx;
                entry.metadata.policy_counter = Some(Arc::clone(current_counter));
            } else {
                entry.metadata.policy_counter_idx = 0;
            }
        } else {
            entry.metadata.policy_counter_idx = 0;
        }
        // #10612: refuse a stale post-purge replay before it can publish into
        // shared authority or fan out to worker queues. This is the import
        // ingress counterpart to the bring-up replay filter and worker
        // `UpsertSynced` fence. Fail-open for unvalidated/empty snapshots is
        // intentional and matches the rotation purge's legacy behavior.
        if crate::afxdp::session_glue::synced_entry_is_stale_replay(
            entry.origin,
            &entry.metadata,
            forwarding,
        ) {
            crate::afxdp::session_glue::note_stale_replay_fence_drop();
            return SyncedImportOutcome::RejectedStaleZone;
        }

        // #7209: ONE initial snapshot of the worker set for admission.
        //
        // The aggregate cap and the reservation gate must agree with the
        // worker generation observed before validation. They used to be
        // incidentally serialized by the snapshot-wide `ServerState` mutex;
        // `sync_session` now dispatches off that mutex, so this snapshot keeps
        // those two decisions paired across a reconcile's teardown.
        //
        // #9718: command fan-out deliberately reloads the set after shared
        // publication below. This covers registration-before-publication;
        // the late-bringup reconciler covers publication-before-registration.
        let now_secs = monotonic_nanos() / 1_000_000_000;
        let ha_state = self.rg_runtime.load();
        // #13709: a previous reverse-companion key is needed to prepare the
        // tuple lease, but the pre-lease entry is only a candidate. Read its
        // key through the recovery policy (#5154) so poison cannot hide an
        // existing incarnation; every refusal decision uses the authoritative
        // post-lease re-read below.
        let candidate_stale_reverse_key = self
            .sessions
            .synced
            .with_entry(&entry.key, |opt| {
                opt.and_then(|previous| {
                    if previous.metadata.is_reverse {
                        return None;
                    }
                    let old_key = reverse_session_key(&previous.key, previous.decision.nat);
                    let new_key = reverse_session_key(&entry.key, entry.decision.nat);
                    (old_key != new_key).then_some(old_key)
                })
            });
        #[cfg(test)]
        self.run_synced_upsert_after_snapshot_hook(&entry.key);
        // #2170 install-side guard (SMR C3): the post-lease check below
        // refuses a strictly-older generation so the per-key stored
        // generation never regresses (closing delayed stale installs).
        // Only acts when BOTH stored and incoming generations are non-zero;
        // local-origin entries (generation 0) and legacy peers retain the
        // existing unconditional-upsert behavior.
        // #5674/#18687: synced-import admission bound. Every worker table is a
        // full replica and locally-created sessions are capped at
        // `REPLICATED_NODE_SESSION_CEILING`; worker count does not multiply
        // that node ceiling. Local shared rows can already occupy N entries.
        // A full peer table may contribute N forward keys, each with a
        // synthesized reverse, so the aggregate shared-map cap is N local
        // entries + 2N imported entries = 3N. This admits both full
        // populations without multiplying by worker count.
        //
        // #8015 CLOSED THE "+1 ORPHAN" CORNER THIS GATE USED TO DOCUMENT. The
        // gate keys on `!entry.metadata.is_reverse`, so a lone `is_reverse=1`
        // import used to skip it and publish as a bounded orphan with no
        // matching forward whenever the map was AT the cap and its own forward
        // was cap-rejected. #6413 assessed that as self-inflicted and low-harm,
        // which it was — the tuple and the decision were the FORWARD's own, so
        // it admitted the reply direction of a flow this node had itself just
        // adjudicated — but it could OUTLIVE its forward:
        // `delete_synced_session_gen` derives the companion to remove from the
        // STORED forward, and after a refusal there is no stored forward, so a
        // later delete of that forward removed nothing and the reverse idled
        // out on its own.
        //
        // The standalone-reverse refusal at the top of this function removes
        // that shape at its root, and #8015 removed its only sender as well
        // (`mirrorSessionPairV4`/`V6`'s explicit companion pre-install). The
        // peer path never reached here in the first place: Go's
        // `SetClusterSyncedSessionV4`/`V6` early-return on
        // `!shouldMirrorUserspaceSession(val.IsReverse)` and write ONLY the BPF
        // mirror, so only FORWARD peer imports transit the helper, which then
        // synthesizes their companion locally.
        //
        // The `!entry.metadata.is_reverse` conditions in the rest of this
        // function are therefore redundant with that early return. They stay as
        // belt-and-suspenders — the same posture as the #2170 delete-side
        // generation guard, whose own comment records that nothing reaches it
        // today — so that weakening or moving the early return degrades to the
        // previous behaviour rather than to an unguarded publish.
        //
        // Drop-NEWEST: reject a NEW forward whose projected map occupancy
        // exceeds the cap, but allow replacements when their net occupancy
        // remains within the bound. A NAT-changing replacement can create a
        // new reverse key while retiring its old companion; account for that
        // retirement before refusing it.
        let mut reverse_entry = if !entry.metadata.is_reverse {
            synthesized_synced_reverse_entry(
                forwarding,
                ha_state.as_ref(),
                &self.dynamic_neighbors,
                &entry,
                now_secs,
            )
        } else {
            None
        };
        let mut gate_keys = vec![entry.key.clone()];
        if let Some(reverse) = reverse_entry.as_ref() {
            gate_keys.push(reverse.key.clone());
        }
        if let Some(old_reverse_key) = candidate_stale_reverse_key {
            gate_keys.push(old_reverse_key);
        }
        let _tuple_lease = match crate::afxdp::bpf_map::global_tuple_gate()
            .acquire_lease(gate_keys.iter().cloned())
        {
            Ok(lease) => lease,
            Err(_) => return SyncedImportOutcome::RejectedGateBusy,
        };
        // #18552 (review F3): every ownership decision below (the #9678 gate
        // and the two steering publishes) uses an HA view loaded AFTER the
        // lease, as the delete path does. The pre-lease snapshot above only
        // prepared the lease keys and synthesized the reverse companion, whose
        // key does not depend on HA state.
        //
        // Why the reload is enough: a worker promotes only on a hit it resolved
        // to `ForwardCandidate` from its own load of this same `rg_runtime`
        // (`worker/launch.rs`), so that load read the activation store. It then
        // releases its install permit under the tuple's gate mutexes, and this
        // lease took the same mutexes, after that release, before reaching
        // Held. So the worker's load happens-before the load below, and by
        // read-read coherence on the one ArcSwap this load sees the activation
        // or a later store. A later deactivation is then the current truth and
        // the #9678 gate correctly lets the peer row replace a demoted one.
        // The pre-lease view could predate the activation: with it, a
        // `SharedPromote` row (generation 0, so the #2170 check never fires)
        // read as replaceable, and the import freed the live T1.
        let now_secs = monotonic_nanos() / 1_000_000_000;
        let ha_state = self.rg_runtime.load();
        // The candidate snapshot above is only for lease-key preparation.
        // Re-read all authoritative shared state while the lease excludes
        // tuple writers; generation, capacity, ownership, and merge decisions
        // below must use this current incarnation.
        // Serialize imported-pair admission through publication and any stale
        // companion retirement so concurrent imports see one coherent count.
        let import_cap_gate = lock_shared_recover(&self.sessions.import_cap_gate);
        let (previous_entry, synced_len, reverse_present, stale_reverse_present) = {
            let previous_entry = self.sessions.synced.get_cloned(&entry.key);
            let stale_reverse_present = previous_entry.as_ref().is_some_and(|previous| {
                let old_reverse_key = reverse_session_key(&previous.key, previous.decision.nat);
                let new_reverse_key = reverse_session_key(&entry.key, entry.decision.nat);
                !previous.metadata.is_reverse
                    && old_reverse_key != new_reverse_key
                    // Subtract only the companion that stale cleanup will
                    // match by owner key, generation, and session ID.
                    && self.sessions.synced.with_entry(&old_reverse_key, |opt| {
                        opt.is_some_and(|reverse| {
                            reverse.metadata.is_reverse
                                && reverse.generation == previous.generation
                                && reverse.session_id == previous.session_id
                                && reverse_session_key(&reverse.key, reverse.decision.nat)
                                    == previous.key
                        })
                    })
            });
            (
                previous_entry,
                self.sessions.synced.len(),
                reverse_entry
                    .as_ref()
                    .is_some_and(|reverse| self.sessions.synced.contains_key(&reverse.key)),
                stale_reverse_present,
            )
        };
        if previous_entry.as_ref().is_some_and(|previous| {
            previous.generation != 0
                && entry.generation != 0
                && entry.generation < previous.generation
        }) {
            self.sessions
                .install_stale_ignored
                .fetch_add(1, Ordering::Relaxed);
            return SyncedImportOutcome::RejectedStaleGeneration;
        }
        if previous_entry.as_ref().is_some_and(|current| {
            !current.metadata.is_reverse
                && !gate_keys.contains(&reverse_session_key(&current.key, current.decision.nat))
        }) {
            // The replacement changed NAT while this call waited; its current
            // companion is not covered by the candidate lease keys. Refuse
            // safely so the peer's next retry can lease both.
            return SyncedImportOutcome::RejectedGateBusy;
        }
        let stale_reverse = previous_entry.as_ref().and_then(|previous| {
            let old_key = reverse_session_key(&previous.key, previous.decision.nat);
            let new_key = reverse_session_key(&entry.key, entry.decision.nat);
            (!previous.metadata.is_reverse && old_key != new_key)
                .then(|| (old_key, previous.clone()))
        });
        if !entry.metadata.is_reverse {
            let mut additional_entries = 0usize;
            if previous_entry.is_none() {
                additional_entries += 1;
            }
            if reverse_entry.is_some() && !reverse_present {
                additional_entries += 1;
            }
            // A NAT-changing replacement grows by its new companion but later
            // retires the old reverse. Charge only that NET map growth so an
            // otherwise in-cap replacement is not terminally refused.
            let mut projected_len = synced_len.saturating_add(additional_entries);
            if stale_reverse_present {
                projected_len = projected_len.saturating_sub(1);
            }
            let synced_cap = self.synced_import_cap_for();
            if projected_len > synced_cap {
                self.sessions
                    .import_cap_drops
                    .fetch_add(1, Ordering::Relaxed);
                return SyncedImportOutcome::RejectedCapacity;
            }
        }
        // #6600: RESERVE THE TRANSLATED NAT PORT BEFORE PUBLISHING.
        //
        // The publish below makes the entry visible on every packet-path lookup
        // surface at once (`synced`, `nat`, `forward_wire`), and the
        // shared-hit materialize (`apply_deferred_shared_materialization`,
        // its core `materialize_current_shared_under_permit`) forwards on the
        // shared row's decision — including `decision.nat` — without
        // reserving anything. The
        // reservation used to happen ONLY inside the worker-local upsert, which
        // is driven by a command enqueued AFTER this publish; a worker that
        // sampled an empty queue just before that push proceeds straight into
        // `poll_binding` with the entry already live. In that window a local
        // flow can allocate the same port, and `reserve_flow` REFUSES to steal
        // it — correctly — after which the imported session went on advertising
        // a translation this node does not own, with the refusal returned by
        // nothing and counted by nothing.
        //
        // Taking the reservation here closes the window at its source rather
        // than trying to observe it afterwards. It is also the only thing that
        // COULD make the refusal reachable by the import outcome at all: the
        // worker-side reserve runs long after the control RPC has answered, so
        // propagating from there was never possible.
        //
        // `Untracked` contributes no holder bit, so the per-worker reservations
        // that follow are absorbed rather than doubled — `reserve_flow` finds
        // the identical `(flow, translated)` already live and takes its
        // idempotent early return, OR-ing each worker's bit in — and the last
        // worker's release still empties the mask and frees the port.
        //
        // Skipped when NO worker is registered: nothing polls, so there is no
        // racing local allocation to guard against, and an `Untracked`
        // reservation that no worker ever adopts has no one to release it.
        // The shared-map admission ceiling remains active independently.
        // #9678: decide LOCAL OWNERSHIP before anything below touches the
        // allocator or the shared maps.
        //
        // The worker refuses a peer upsert that would replace a locally-owned
        // session while that session's owner RG is locally forwarding-active
        // (`upsert_synced_with_origin` + `synced_entry_allows_local_replace` in
        // `handle_upsert_synced`). The reservation below ran first, and
        // `reserve_flow` retires an incumbent `live_by_flow` record holding a
        // DIFFERENT translated tuple. So a same-flow peer upsert evicted the live
        // local allocation T1, reserved an `Untracked` T2, and the worker then
        // kept forwarding on T1 with no allocator record behind it: T1 could be
        // handed to another flow. Every refusal inside the reserve also happened
        // after that unlink, so even a `RejectedReserve` import had freed T1.
        //
        // Skipping only the reservation would still publish the peer's decision
        // into the shared maps, which is the #6600 shape: a shared entry naming a
        // port this node does not hold. So the whole import stops here, before
        // the reservation, the shared publish and the worker fan-out, using the
        // same predicate the worker applies. That mirrors the worker's refusal,
        // which is silent too, and it is why this reports `Applied` rather than
        // a new refusal the control plane would surface as a peer error. Once
        // the RG is no longer locally active, the next sync of this flow imports
        // normally.
        if entry.origin.is_peer_synced()
            && let Some(previous) = previous_entry
                .as_ref()
                .filter(|previous| !previous.origin.is_peer_synced())
        {
            // #20091: re-resolve local ownership cache-free using the same
            // predicate the worker applies in `handle_upsert_synced` (#14669),
            // instead of trusting the peer's `owner_rg_id` stamp. When the local
            // FIB assigns this flow to a locally active RG different from the
            // peer's inactive stamp, stop BEFORE touching the NAT allocator,
            // shared maps, or worker fan-out so the live incumbent translation
            // cannot be evicted.
            let effective_owner_rg = if !entry.metadata.is_reverse {
                let mut probe_decision = entry.decision;
                if probe_decision.install_table_domain == 0
                    && probe_decision.install_table_check == 0
                {
                    let stamped = previous.decision.install_table_domain != 0
                        || previous.decision.install_table_check != 0;
                    let same = entry.session_id == 0
                        || previous.session_id == 0
                        || entry.session_id == previous.session_id;
                    if stamped && same {
                        probe_decision.install_table_domain =
                            previous.decision.install_table_domain;
                        probe_decision.install_table_check = previous.decision.install_table_check;
                    }
                }
                let flow = SessionFlow {
                    src_ip: entry.key.src_ip,
                    dst_ip: entry.key.dst_ip,
                    forward_key: entry.key.clone(),
                };
                let raw_resolved =
                    crate::afxdp::session_glue::lookup_forwarding_resolution_for_session_without_cache(
                        forwarding,
                        &self.dynamic_neighbors,
                        &flow,
                        probe_decision,
                    )
                    .resolution;
                let local_owner = owner_rg_for_resolution(forwarding, raw_resolved);
                if local_owner > 0 {
                    local_owner
                } else {
                    entry.metadata.owner_rg_id
                }
            } else {
                entry.metadata.owner_rg_id
            };
            if !synced_entry_allows_local_replace(ha_state.as_ref(), effective_owner_rg, now_secs) {
                return SyncedImportOutcome::Applied;
            }
        }
        // #14084: zero-worker imports skip allocator reservation, and
        // forwarding may be empty during boot/reconcile. Reject the fixed
        // control-tuple shape before publication. With no egress snapshot, the
        // interface cannot be distinguished from a local address yet, so fail
        // closed and let a later peer sync retry after forwarding is restored.
        if entry.origin.is_peer_synced()
            && !entry.metadata.is_reverse
            && entry.decision.nat.rewrite_src.is_some_and(|translated_ip| {
                let translated_port = entry
                    .decision
                    .nat
                    .rewrite_src_port
                    .unwrap_or(entry.key.src_port);
                let control_tuple = crate::nat::conflicts_with_local_control_tuple(
                    entry.key.protocol,
                    translated_port,
                    entry
                        .decision
                        .nat
                        .rewrite_dst_port
                        .unwrap_or(entry.key.dst_port),
                );
                let egress_matches = forwarding.egress.is_empty()
                    || forwarding.egress.values().any(|egress| {
                        egress.primary_v4.map(IpAddr::V4) == Some(translated_ip)
                            || egress.primary_v6.map(IpAddr::V6) == Some(translated_ip)
                    });
                control_tuple && egress_matches
            })
        {
            self.sessions
                .import_reserve_refused
                .fetch_add(1, Ordering::Relaxed);
            return SyncedImportOutcome::RejectedReserve;
        }
        // #18714: a BPF-mirror sweep omits `source_nat_icmp` (`None`), and HA
        // sync wire materializes `rewrite_src_port = Some(key.src_port)` for
        // preserved-port interface SNAT. When overwriting a same-incarnation
        // forward row with a semantically equivalent forward NAT decision, keep
        // the local `source_nat_icmp` provenance before reservation/publish so
        // typed ICMP rule selection and revalidation never lose it.
        if !entry.metadata.is_reverse
            && entry.decision.nat.source_nat_icmp.is_none()
            && let Some(previous) = previous_entry.as_ref()
            && !previous.metadata.is_reverse
            && previous.decision.nat.source_nat_icmp.is_some()
            && entry.session_id != 0
            && previous.session_id == entry.session_id
            && previous.decision.nat.semantically_eq_forward(
                entry.decision.nat,
                entry.key.src_port,
                entry.key.dst_port,
            )
        {
            entry.decision.nat.source_nat_icmp = previous.decision.nat.source_nat_icmp;
            if let Some(reverse) = reverse_entry.as_mut()
                && reverse.decision.nat.source_nat_icmp.is_none()
            {
                reverse.decision.nat.source_nat_icmp = previous.decision.nat.source_nat_icmp;
            }
        }
        // #18531: an alias never books the translation (see
        // `upsert_synced_session_with_policy`).
        // #18792: reserve with `NatHolder::SharedAuthority` unconditionally
        // (including pre-bringup imports when no workers are registered yet) so
        // imported NAT translations are held by shared authority until
        // removed/swept, independent of worker materialization.
        let translation_reserved =
            entry.origin.is_peer_synced() && !entry.metadata.is_reverse && !is_alias;
        let (holder_snapshot, displaced_persistent_hold) = if translation_reserved {
            match self.reserve_synced_translation(
                &mut entry,
                strict_mirror,
                previous_entry
                    .as_ref()
                    .and_then(|previous| previous.persistent_lease_hold),
            ) {
                Ok((snapshot, displaced_hold)) => (snapshot, displaced_hold),
                Err(()) => {
                    self.sessions
                        .import_reserve_refused
                        .fetch_add(1, Ordering::Relaxed);
                    return SyncedImportOutcome::RejectedReserve;
                }
            }
        } else {
            (AllocatorHolderSnapshot::default(), None)
        };
        // #19372: merge monotonic same-incarnation lifecycle fields BEFORE
        // publishing the conntrack mirror (`BPF_ANY`) so HA sweeps, resends,
        // or bulk resyncs cannot regress live standby mirror state (e.g.
        // `CLOSED`/`FIN_WAIT -> ESTABLISHED`, UDP `ESTABLISHED -> NEW`, or
        // `ESTABLISHED -> SYN_SENT`). Matches `publish_shared_session_inner`:
        // handshake stage and `rev_packets` merge across same/unknown
        // `session_id`, while `tcp_close_class` requires matching nonzero
        // `session_id` + matching NAT so tuple reuse resets cleanly.
        if let Some(previous) = previous_entry.as_ref() {
            let same = entry.session_id == 0
                || previous.session_id == 0
                || entry.session_id == previous.session_id;
            let stage_rank = crate::session::TcpHandshakeState::stage_rank;
            if same
                && stage_rank(entry.tcp_handshake_state) < stage_rank(previous.tcp_handshake_state)
            {
                entry.tcp_handshake_state = previous.tcp_handshake_state;
            }
            if same && entry.rev_packets < previous.rev_packets {
                entry.rev_packets = previous.rev_packets;
            }
            let close_rank = crate::session::TcpCloseClass::wire_rank;
            if previous.key == entry.key
                && !previous.metadata.is_reverse
                && entry.session_id != 0
                && entry.session_id == previous.session_id
                && entry.decision.nat.semantically_eq_forward(
                    previous.decision.nat,
                    entry.key.src_port,
                    entry.key.dst_port,
                )
                && close_rank(entry.tcp_close_class) < close_rank(previous.tcp_close_class)
            {
                entry.tcp_close_class = previous.tcp_close_class;
            }
            if let Some(reverse) = reverse_entry.as_mut() {
                if stage_rank(reverse.tcp_handshake_state) < stage_rank(entry.tcp_handshake_state) {
                    reverse.tcp_handshake_state = entry.tcp_handshake_state;
                }
                if reverse.rev_packets < entry.rev_packets {
                    reverse.rev_packets = entry.rev_packets;
                }
                if close_rank(reverse.tcp_close_class) < close_rank(entry.tcp_close_class) {
                    reverse.tcp_close_class = entry.tcp_close_class;
                }
            }
        }
        // Strict mirror imports commit the conntrack mirror before publishing
        // shared authority or steering rows. A refusal can then roll back the
        // coordinator's untracked NAT reservation without leaving an import
        // that was reported as rejected visible to workers or lookups.
        if strict_mirror {
            let (forward_mirror, forward_snapshot, forward_maps) =
                match self.publish_mirror_only_with_snapshot(&entry) {
                    Ok(published) => published,
                    Err(()) => {
                        self.rollback_rejected_mirror_import(
                            forwarding,
                            &entry,
                            previous_entry.as_ref(),
                            translation_reserved,
                            holder_snapshot,
                        );
                        return SyncedImportOutcome::RejectedMirrorPublish;
                    }
                };
            if strict_mirror_publish_failed(forward_mirror) {
                self.rollback_rejected_mirror_import(
                    forwarding,
                    &entry,
                    previous_entry.as_ref(),
                    translation_reserved,
                    holder_snapshot,
                );
                return SyncedImportOutcome::RejectedMirrorPublish;
            }
            if let Some(reverse) = reverse_entry.as_ref() {
                let reverse_mirror =
                    self.publish_mirror_only_with_maps(reverse, &forward_maps);
                if strict_mirror_publish_failed(reverse_mirror) {
                    if forward_mirror == crate::afxdp::bpf_map::ConntrackPublishResult::Written {
                        self.restore_rejected_forward_mirror(
                            &forward_maps,
                            &entry,
                            forward_snapshot.as_ref(),
                        );
                    }
                    self.rollback_rejected_mirror_import(
                        forwarding,
                        &entry,
                        previous_entry.as_ref(),
                        translation_reserved,
                        holder_snapshot,
                    );
                    return SyncedImportOutcome::RejectedMirrorPublish;
                }
            }
        }

        // #9752 round 4 item 2: unknown-never-default AT the authoritative
        // shared install. A (0,0) import over a stamped stored entry of the
        // SAME (or unknown) incarnation is an old sender's resend — preserve
        // the stored stamp into the published entry. The Go receive memo
        // cannot cover this: a LOCALLY-originated session never entered it
        // (nothing was ever received), and it declines at capacity — after
        // demotion an old-peer's resend would otherwise overwrite shared
        // authority with zeros and materialization would forward on the
        // default table. The worker-local preserve repairs only worker
        // tables; this is the copy the shared-hit materialize
        // (`materialize_current_shared_under_permit`) installs and
        // forwards on. Same incarnation rule as the worker twin (0 =
        // unknown, never a real id — local publishes carry 0).
        if entry.decision.install_table_domain == 0 && entry.decision.install_table_check == 0 {
            if let Some(previous) = previous_entry.as_ref() {
                let stamped = previous.decision.install_table_domain != 0
                    || previous.decision.install_table_check != 0;
                let same = entry.session_id == 0
                    || previous.session_id == 0
                    || entry.session_id == previous.session_id;
                if stamped && same {
                    entry.decision.install_table_domain = previous.decision.install_table_domain;
                    entry.decision.install_table_check = previous.decision.install_table_check;
                }
            }
        }
        // #19187: capture the validated local logical egress ifindex reported
        // by the HA peer before publishing to shared authority (and before
        // worker-side local re-resolution can overwrite `decision.resolution`
        // with a split-FIB fallback line).
        entry.metadata.peer_egress_ifindex =
            crate::afxdp::session_glue::validated_peer_egress_ifindex(
                forwarding,
                entry.origin,
                entry.metadata.is_reverse,
                entry.metadata.egress_zone,
                entry.decision.resolution,
            );
        // #18792: stamp authoritative shared lifecycle metadata before
        // publishing so `list_sessions_by_policy` (`created_ns`) and
        // `SharedSessionSweeper` (`last_activity_ns`, `expires_after_ns`,
        // #18792 / #16043 / #16880 / #2120: stamp lifecycle fields matching
        // `SessionTable::upsert_synced_import` semantics:
        // - Preserve `created_ns`, `last_activity_ns`, and `first_held_ns` on
        //   same-incarnation `SyncImport` re-imports (bulk resync / reconnect)
        //   so reconnects cannot indefinitely reset idle age or standby hold!
        // - Only `SyncLiveness` refreshes `last_activity_ns` and clears
        //   `first_held_ns` on a same-incarnation peer-synced row.
        // - Leave `seen_rg_epoch = 0` on standby `SyncImport` / `SyncLiveness`
        //   (preserving any prior epoch via `publish_shared_session`), so
        //   post-takeover `SharedSessionSweeper` properly SELF-HEALS instead of
        //   immediately aging.
        let stamp_now_ns = monotonic_nanos();
        // #20074: derive shared-row expiry from the active configured
        // `forwarding.session_timeouts`, matching worker `SessionTable::set_timeouts`.
        let fwd_timeout_ns = crate::session::synced_entry_timeout_ns_with_timeouts(
            &forwarding.session_timeouts,
            entry.protocol,
            entry.tcp_flags,
            entry.metadata.inactivity_timeout_ns,
            entry.tcp_close_class,
            entry.tcp_handshake_state,
            entry.rev_packets,
        );
        let same_incarnation_as_prev = previous_entry.as_ref().is_some_and(|prev| {
            entry.session_id == 0 || prev.session_id == 0 || entry.session_id == prev.session_id
        });
        if same_incarnation_as_prev
            && let Some(prev) = previous_entry.as_ref()
            && prev.created_ns != 0
        {
            entry.created_ns = if entry.created_ns == 0 {
                prev.created_ns
            } else {
                entry.created_ns.min(prev.created_ns)
            };
        } else if entry.created_ns == 0 {
            entry.created_ns = stamp_now_ns;
        }
        if entry.origin == SessionOrigin::SyncLiveness {
            entry.last_activity_ns = entry.last_activity_ns.max(stamp_now_ns);
            entry.first_held_ns = 0;
        } else if same_incarnation_as_prev
            && entry.origin == SessionOrigin::SyncImport
            && let Some(prev) = previous_entry.as_ref()
        {
            entry.last_activity_ns = if prev.last_activity_ns != 0 {
                prev.last_activity_ns
            } else {
                entry.last_activity_ns.max(stamp_now_ns)
            };
            entry.first_held_ns = prev.first_held_ns;
        } else {
            entry.last_activity_ns = entry.last_activity_ns.max(stamp_now_ns);
        }
        entry.expires_after_ns = fwd_timeout_ns;
        if entry.origin.is_peer_synced() {
            entry.seen_rg_epoch = 0;
        } else {
            entry.seen_rg_epoch = self.rg_epochs
                [crate::afxdp::flow_cache::rg_epoch_index(entry.metadata.owner_rg_id)]
                .load(Ordering::Acquire);
        }
        if let Some(reverse) = reverse_entry.as_mut() {
            reverse.created_ns = entry.created_ns;
            reverse.last_activity_ns = entry.last_activity_ns;
            reverse.first_held_ns = entry.first_held_ns;
            reverse.expires_after_ns = fwd_timeout_ns;
            reverse.seen_rg_epoch = if reverse.origin.is_peer_synced() {
                0
            } else {
                self.rg_epochs
                    [crate::afxdp::flow_cache::rg_epoch_index(reverse.metadata.owner_rg_id)]
                    .load(Ordering::Acquire)
            };
        }
        // #18792 (failback/split-RG targeted worker update): snapshot which
        // workers ALREADY hold a materialized local copy of the previous
        // forward or reverse row BEFORE `publish_shared_session` overwrites
        // them. Pure standby imports have `target_workers_mask == 0` and still
        // enqueue ZERO worker commands; previously-materialized workers receive
        // targeted `UpsertSynced` updates so they never serve stale SNAT ports
        // or session IDs across failback!
        let prev_fwd_materialized: u128 = previous_entry
            .as_ref()
            .map_or(0, |prev| prev.materialized_workers);
        let mut prev_rev_materialized: u128 = reverse_entry
            .as_ref()
            .and_then(|rev| {
                self.sessions
                    .synced
                    .with_entry(&rev.key, |opt| opt.map(|cur| cur.materialized_workers))
            })
            .unwrap_or(0);
        if let Some(prev) = previous_entry.as_ref()
            && !prev.metadata.is_reverse
        {
            let prev_rev_key = reverse_session_key(&prev.key, prev.decision.nat);
            if reverse_entry
                .as_ref()
                .is_none_or(|rev| rev.key != prev_rev_key)
            {
                prev_rev_materialized |= self
                    .sessions
                    .synced
                    .with_entry(&prev_rev_key, |opt| opt.map(|cur| cur.materialized_workers))
                    .unwrap_or(0);
            }
        }
        let target_workers_mask: u128 = prev_fwd_materialized | prev_rev_materialized;
        // #18792 Phase 2 (Seat 2 B2): pre-stamp live targeted sibling bits onto
        // the incoming forward + reverse entries BEFORE `publish_shared_session`
        // so that if another worker promotes and closes this replacement before
        // those targeted `UpsertSynced` commands drain, Close still queues
        // `DeleteLocalSibling` behind `UpsertSynced` in FIFO order (no zombie
        // closed sessions) without stranding dead-worker bits for the sweeper.
        if target_workers_mask != 0 {
            let mut live_target_workers_mask: u128 = 0;
            let worker_records = self.workers.load();
            for (&worker_id, rec) in worker_records.iter() {
                if let Some(bit) = 1u128.checked_shl(worker_id)
                    && (target_workers_mask & bit) != 0
                    && !rec.shed_if_dead(1)
                {
                    live_target_workers_mask |= bit;
                }
            }
            if live_target_workers_mask != 0 {
                entry.materialized_workers |= live_target_workers_mask;
                if let Some(reverse) = reverse_entry.as_mut() {
                    reverse.materialized_workers |= live_target_workers_mask;
                }
            }
        }
        // #16223: the shared publish itself preserves the monotonic
        // handshake stage at its choke point (`publish_shared_session`),
        // so no import-side twin is needed here.
        publish_shared_session(
            &self.sessions.synced,
            &self.sessions.nat,
            &self.sessions.forward_wire,
            &self.sessions.owner_rg_indexes,
            &entry,
        );
        // The shared replacement is now authoritative. Only at this commit
        // point may a displaced inbound reference or superseded NAT
        // SharedAuthority (when replacement switched allocators/families) be
        // retired.
        if let Some(displaced_hold) = displaced_persistent_hold {
            crate::nat::release_recorded_persistent_inbound_hold(
                &forwarding.source_nat_rules,
                displaced_hold,
                monotonic_nanos(),
            );
        }
        if let Some(previous) = previous_entry.as_ref()
            && !previous.metadata.is_reverse
            && previous.decision.nat != entry.decision.nat
            && !crate::session::is_forward_wire_alias(&previous.key, previous.decision.nat)
        {
            let rel_now_ns = monotonic_nanos();
            // #18714: ONLY `iface_allocs` aliases `None` and `Some(key.src_port)`
            // onto one `LiveAllocation` (`address_only = true`). When `previous`
            // and `entry` are semantically equivalent non-NAT64 forward NAT:
            // - skip `iface_allocs` release so a `None -> Some(key.src_port)`
            //   round-trip never strips the `SharedAuthority` just reserved;
            // - still sweep pool allocators when `rewrite_src_port.is_none()`
            //   mode changed (Pool A address-only <-> Pool B PAT at `src_port`)
            //   or when a different incarnation (`session_id`) changed
            //   `source_nat_icmp`.
            // NAT64 keeps strict exact `previous.decision.nat != entry.decision.nat`
            // because NAT64 reserve/release are no-ops on `rewrite_src_port == None`.
            let iface_aliased = !previous.decision.nat.nat64
                && !entry.decision.nat.nat64
                && previous.decision.nat.semantically_eq_forward(
                    entry.decision.nat,
                    previous.key.src_port,
                    previous.key.dst_port,
                );
            if !iface_aliased {
                crate::nat::release_synced_source_nat_allocation_shared_authority_preserving_persistent_hold(
                    &forwarding.iface_nat_allocators,
                    &forwarding.source_nat_rules,
                    &previous.key,
                    previous.decision.nat,
                    false,
                    rel_now_ns,
                );
            } else if previous.decision.nat.rewrite_src_port.is_none()
                != entry.decision.nat.rewrite_src_port.is_none()
                || (previous.session_id != entry.session_id
                    && previous.decision.nat.source_nat_icmp != entry.decision.nat.source_nat_icmp)
            {
                crate::nat::release_synced_source_nat_pool_allocation_shared_authority_preserving_persistent_hold(
                    &forwarding.iface_nat_allocators,
                    &forwarding.source_nat_rules,
                    &previous.key,
                    previous.decision.nat,
                    false,
                    rel_now_ns,
                );
            }
            crate::nat64::release_synced_nat64_allocation_shared_authority(
                &forwarding.nat64,
                &previous.key,
                previous.decision.nat,
                false,
                rel_now_ns,
            );
        }
        // #18550 / #18792: ALWAYS publish BPF `USERSPACE_SESSIONS` steering for
        // forward + reverse after `#9678` passes and `publish_shared_session`
        // commits — including late synced imports landing while this node is
        // already active (`allow_replace_local == false`). Because P1 no longer
        // fans out `WorkerCommand::UpsertSynced`, the coordinator is the sole
        // steering publisher for imported rows; `publish_worker_session_map_entry`
        // preserves `#13675` (`LocalDelivery -> PASS_TO_KERNEL` when
        // `allow_replace_local == false`).
        let allow_replace_local = synced_entry_allows_local_replace(
            ha_state.as_ref(),
            entry.metadata.owner_rg_id,
            now_secs,
        );
        self.publish_synced_entry_or_note_unpublished(
            forwarding,
            &entry.key,
            entry.decision,
            &entry.metadata,
            entry.origin,
            allow_replace_local,
        );
        if !strict_mirror {
            self.publish_mirror_only(&entry);
        }
        refresh_reverse_prewarm_owner_rg_indexes(
            &self.sessions.owner_rg_indexes.reverse_prewarm_sessions,
            forwarding,
            &self.dynamic_neighbors,
            previous_entry.as_ref(),
            Some(&entry),
        );
        if let Some(reverse) = &reverse_entry {
            publish_shared_session(
                &self.sessions.synced,
                &self.sessions.nat,
                &self.sessions.forward_wire,
                &self.sessions.owner_rg_indexes,
                reverse,
            );
            let reverse_allow_replace_local = synced_entry_allows_local_replace(
                ha_state.as_ref(),
                reverse.metadata.owner_rg_id,
                now_secs,
            );
            // #1789 / #18550 / #18792: always publish synthesized reverse steering.
            self.publish_synced_entry_or_note_unpublished(
                forwarding,
                &reverse.key,
                reverse.decision,
                &reverse.metadata,
                reverse.origin,
                reverse_allow_replace_local,
            );
            if !strict_mirror {
                self.publish_mirror_only(reverse);
            }
        }
        // #18792 Phase 1 (P1): eager per-worker `WorkerCommand::UpsertSynced`
        // fan-out is removed; pure standby imports (`target_workers_mask == 0`)
        // enqueue ZERO `UpsertSynced` commands and workers materialize lazily
        // from `shared_sessions` on packet hit.
        // - KEEP `InstallPptpAssociation` fan-out across all live workers so
        //   PPTP control channels remain associated (#15153 B11-01).
        // - If any worker ALREADY holds a materialized local copy of the
        //   previous incarnation (`target_workers_mask != 0`, e.g., post-demote
        //   failback or split-RG replacement), send targeted `UpsertSynced`
        //   ONLY to those materialized worker(s) so they cannot serve stale
        //   SNAT ports or session IDs.
        let mut repair_pending = false;
        let mut repair_overflow = false;
        let pptp_for_fanout = pptp_call.filter(|_| forwarding.pptp_enabled());
        if pptp_for_fanout.is_some() || target_workers_mask != 0 {
            let worker_records_for_fanout = Arc::clone(&self.workers.load());
            for (&worker_id, rec) in worker_records_for_fanout.iter() {
                let worker_bit = if worker_id < crate::nat::MAX_NAT_HOLDER_WORKERS {
                    1u128 << worker_id
                } else {
                    0
                };
                let needs_targeted_upsert = (target_workers_mask & worker_bit) != 0;
                if pptp_for_fanout.is_none() && !needs_targeted_upsert {
                    continue;
                }
                if rec.shed_if_dead(1) {
                    continue;
                }
                let mut pending = worker_queue::lock_recover(&rec.handle.commands);
                let mut repair_position: Option<Option<u64>> = None;
                let mut rev_repair_position: Option<Option<u64>> = None;
                if let Some(call) = pptp_for_fanout
                    && !worker_queue::push_bounded(
                        &mut pending,
                        WorkerCommand::InstallPptpAssociation(call),
                    )
                {
                    repair_position = Some(worker_queue::session_import_repair_position(
                        worker_id,
                        pending.len(),
                    ));
                }
                if needs_targeted_upsert {
                    if !worker_queue::push_bounded(
                        &mut pending,
                        WorkerCommand::UpsertSynced(entry.clone()),
                    ) {
                        repair_position.get_or_insert_with(|| {
                            worker_queue::session_import_repair_position(worker_id, pending.len())
                        });
                    }
                    if let Some(reverse) = reverse_entry.as_ref()
                        && !worker_queue::push_bounded(
                            &mut pending,
                            WorkerCommand::UpsertSynced(reverse.clone()),
                        )
                    {
                        rev_repair_position = Some(worker_queue::session_import_repair_position(
                            worker_id,
                            pending.len(),
                        ));
                    }
                }
                if let Some(position) = repair_position {
                    if position.is_none_or(|position| {
                        !worker_queue::record_session_import_repair(
                            worker_id,
                            &entry.key,
                            position,
                        )
                    }) {
                        repair_overflow = true;
                    } else {
                        repair_pending = true;
                    }
                }
                if let Some(position) = rev_repair_position
                    && let Some(reverse) = reverse_entry.as_ref()
                {
                    if position.is_none_or(|position| {
                        !worker_queue::record_session_import_repair(
                            worker_id,
                            &reverse.key,
                            position,
                        )
                    }) {
                        repair_overflow = true;
                    } else {
                        repair_pending = true;
                    }
                }
                drop(pending);
            }
        }
        let outcome = if repair_overflow {
            SyncedImportOutcome::AppliedRepairOverflow
        } else if repair_pending {
            SyncedImportOutcome::AppliedRepairPending
        } else {
            SyncedImportOutcome::Applied
        };
        // Delete through the coordinator's ordinary mirror/shared/worker
        // teardown after the replacement publish and fan-out are ordered.
        // The helper rechecks the captured reverse incarnation under the
        // shared-map removal lock, so a concurrent re-import cannot be
        // mistaken for this stale companion.
        if let Some((old_reverse_key, previous)) = stale_reverse {
            // Stale-companion cleanup is best-effort: StaleForward means the
            // companion already changed/was retired, and the replacement
            // import above has already been ordered (#17144).
            let _ = self.delete_synced_reverse_companion(old_reverse_key, &previous, &_tuple_lease);
        }
        drop(import_cap_gate);
        outcome
    }

    /// #8636: does the shared synced map hold an entry under EXACTLY this key?
    ///
    /// The ambiguity probe for the domain-scoped delete. It exists because a
    /// delete built from a bare 5-tuple resolves routing domain 0 ("the sender
    /// did not state one"), and the handler must then decide between the
    /// domains that could hold it. Counting matches is what lets it refuse an
    /// ambiguous delete instead of deleting in every domain and tearing down
    /// another tenant's live session.
    ///
    /// Reads through `lock_shared_recover` for the same reason
    /// `delete_synced_session_gen` does (#5154): with `.lock().ok()` a poisoned
    /// mutex reads as None, and an ambiguity check that silently answers "no
    /// matches" would resolve to "delete nothing" — quiet, and indistinguishable
    /// from a clean miss.
    pub fn synced_session_contains(&self, key: &SessionKey) -> bool {
        self.sessions.synced.contains_key(key)
    }
    /// #10509: a BPF-mirror GRE delete cannot name the discriminator because
    /// that value is outside the conntrack ABI. Match every discriminator
    /// variant for the exact tuple/domain, then use the ordinary full-pair
    /// delete so NAT, shared maps, and worker replicas are all torn down.
    pub fn synced_tunnel_variant_contains(&self, key: &SessionKey) -> bool {
        self.sessions.synced.any_entry(|candidate, _| {
            candidate.addr_family == key.addr_family
                && candidate.protocol == key.protocol
                && candidate.src_ip == key.src_ip
                && candidate.dst_ip == key.dst_ip
                && candidate.src_port == key.src_port
                && candidate.dst_port == key.dst_port
                && candidate.routing_domain == key.routing_domain
        })
    }

    /// #17133: purge every discriminator variant of the tuple under the
    /// SAME `SyncedDeleteMode` the exact delete would use — there is no
    /// second selection here (#12886: the old ladder dropped
    /// `strict_mirror`; a scoped mode's `expected_id` was dropped too).
    pub fn delete_synced_tunnel_variants(
        &self,
        key: SessionKey,
        mode: SyncedDeleteMode,
        forward_only: bool,
    ) -> SyncedDeleteOutcome {
        let variants: Vec<SessionKey> = self.sessions.synced.collect_keys_where(|candidate, _| {
            candidate.addr_family == key.addr_family
                && candidate.protocol == key.protocol
                && candidate.src_ip == key.src_ip
                && candidate.dst_ip == key.dst_ip
                && candidate.src_port == key.src_port
                && candidate.dst_port == key.dst_port
                && candidate.routing_domain == key.routing_domain
        });
        let mut outcome = SyncedDeleteOutcome::Applied;
        for variant in variants {
            // #12886: never discard a local outcome — a gate-busy /
            // mirror-write refusal must surface.
            let next = self.delete_synced(variant, mode, forward_only);
            if next.keeps_caller_rows() || next.mirror_delete_failed() {
                outcome = next;
            }
        }
        outcome
    }

    /// #17133: the ONE synced-delete entry. `mode` carries the whole
    /// (peer x strict-mirror x scoped) selection; every caller — exact
    /// delete, tunnel-variant purge, helper-local purge — goes through
    /// here so a new delete qualifier is threaded in exactly one place.
    ///
    /// #9714 (peer mode): a delete sent on behalf of the PEER
    /// (`SessionSyncRequest.peer_delete`: the Go cluster-stale apply and
    /// the #6368 install rollback) is refused for a key this node holds
    /// as a LOCAL session whose owner redundancy group is locally
    /// forwarding-active: under a dual-primary split both nodes forward
    /// the flow, and the peer closing its copy must not remove this
    /// node's kernel, DNAT and shared rows or send `DeleteSynced` to the
    /// sibling replicas. This is the process-wide mirror of the worker's
    /// #9048 refusal (`handle_delete_synced`), with the same predicate,
    /// so it fires only in a dual-primary split.
    ///
    /// #10512 (scoped mode): the shared removal only proceeds when the
    /// under-lock entry still carries the expected RT_FLOW identity (a
    /// replacement installed after capture is refused, never torn down).
    /// The mode is unconstructible from a zero identity, so the legacy
    /// "0 disables the check" rule cannot leak through a scoped delete.
    ///
    /// Returns the OUTCOME. The handler answers a refusal in-band, so the
    /// Go side keeps its own mirror and DNAT rows for the flow the helper
    /// kept.
    pub fn delete_synced(
        &self,
        key: SessionKey,
        mode: SyncedDeleteMode,
        forward_only: bool,
    ) -> SyncedDeleteOutcome {
        // #18531 (review N1): resolve before the delete runs, while the
        // forward-wire index still names the canonical row.
        let alias_canonical = if mode.peer && !forward_only {
            self.canonical_for_translated_peer_delete(&key)
        } else {
            None
        };
        let outcome = self.delete_synced_session_gen_marked(
            key,
            0,
            mode.peer,
            forward_only,
            None,
            mode.strict_mirror,
            mode.expected_id_u64(),
            None,
            None,
            false,
        );
        if let Some(canonical) = alias_canonical {
            // The canonical pair goes under the same mode, so the #9714
            // locally-owned guard applies to it, and a SCOPED delete's #10512
            // identity check too. An unscoped delete carries no identity to
            // check: it removes whichever row holds the translation now.
            let canonical_outcome = self.delete_synced_session_gen_marked(
                canonical,
                0,
                mode.peer,
                false,
                None,
                mode.strict_mirror,
                mode.expected_id_u64(),
                None,
                None,
                false,
            );
            // #12886: never discard an outcome. The named key was not held,
            // so the canonical delete is the one whose refusal (gate busy,
            // mirror write, locally owned) the caller must see and retry.
            if canonical_outcome.keeps_caller_rows() || canonical_outcome.mirror_delete_failed() {
                return canonical_outcome;
            }
        }
        outcome
    }

    /// #18531 (review N1): the canonical (original-tuple) forward row that a
    /// PEER delete names by its translated tuple. A peer that holds only the
    /// forward-wire alias of a flow closes it under the translated key: its
    /// reverse was synthesized from the alias, so it cannot know the original
    /// source. This node matches deletes on the exact key, so its canonical
    /// row survived the peer's revocation and kept applying the withdrawn
    /// translation. Resolved only when this node holds NO row under the
    /// named key, so a delete of a key it holds (including Go's #6368
    /// stale-epoch rollback of an install that landed) is never widened. The
    /// forward-wire index holds only forward rows, keyed by their translated
    /// tuple, and an ambiguous index entry resolves to nothing.
    fn canonical_for_translated_peer_delete(&self, key: &SessionKey) -> Option<SessionKey> {
        if self.sessions.synced.contains_key(key) {
            return None;
        }
        crate::afxdp::shared_ops::lookup_shared_forward_wire_match(
            &self.sessions.forward_wire,
            &self.sessions.owner_rg_indexes,
            key,
        )
        .map(|canonical| canonical.key)
    }

    pub fn delete_synced_session(
        &self,
        key: SessionKey,
        forward_only: bool,
    ) -> SyncedDeleteOutcome {
        // Helper-local deletes (tunnel-remap purge, GC) are authoritative and
        // carry no peer install generation — apply unconditionally.
        self.delete_synced(key, SyncedDeleteMode::LOCAL, forward_only)
    }

    /// #10512: one micro-batch match's SHARED-store conditional remove. The
    /// batch lease (held by the caller across the whole batch) covers every
    /// BPF touch, so this takes no gate permits and performs no mirror or
    /// worker fan-out of its own: it validates the captured identities
    /// against the shared entries and removes them under the removal lock.
    /// Returns only Applied / StaleForward / PartialCompanion /
    /// RefusedIdentity — never a gate or mirror outcome.
    ///
    /// The companion derives from the REMOVED forward's NAT (authoritative
    /// for shared entries) and is validated against the captured companion
    /// key: a mismatch preserves it (partial) rather than removing by an
    /// uncertain key, exactly like the worker path.
    pub(crate) fn remove_shared_policy_item(
        &self,
        key: &SessionKey,
        expected_forward: u64,
        expected_companion: u64,
        captured_companion: Option<&SessionKey>,
        forward_only: bool,
    ) -> SyncedDeleteOutcome {
        self.remove_shared_policy_item_with_worker_applied(
            key,
            expected_forward,
            expected_companion,
            captured_companion,
            forward_only,
            false,
        )
    }

    pub(in crate::afxdp) fn remove_shared_policy_item_with_worker_applied(
        &self,
        key: &SessionKey,
        expected_forward: u64,
        expected_companion: u64,
        captured_companion: Option<&SessionKey>,
        forward_only: bool,
        worker_applied: bool,
    ) -> SyncedDeleteOutcome {
        if expected_forward == 0 {
            return SyncedDeleteOutcome::RefusedIdentity;
        }
        let view = self.runtime_view();
        let forwarding = view.forwarding();
        let candidate = self.sessions.synced.get_cloned(key);
        let Some(entry) = candidate.as_ref() else {
            return SyncedDeleteOutcome::StaleForward;
        };
        if entry.session_id != expected_forward {
            return SyncedDeleteOutcome::StaleForward;
        }
        // Validate the companion half BEFORE removing anything.
        // `companion_key` is Some exactly when the shared companion must be
        // removed under the lock below; `partial` when it must be preserved
        // despite an expectation.
        let mut companion_key: Option<SessionKey> = None;
        let mut partial = false;
        if !forward_only && !entry.metadata.is_reverse {
            let derived = reverse_session_key(key, entry.decision.nat);
            match (captured_companion, expected_companion) {
                (None, 0) => {
                    if self.sessions.synced.contains_key(&derived) {
                        return SyncedDeleteOutcome::RefusedIdentity;
                    }
                }
                (Some(captured), expected) if expected != 0 => {
                    if derived != *captured {
                        // Live derivation disagrees with the capture: preserve
                        // (partial), never remove by an uncertain key.
                        partial = true;
                    } else {
                        match self
                            .sessions
                            .synced
                            .with_entry(&derived, |opt| opt.map(|reverse| reverse.session_id))
                        {
                            // Idempotent absent (idle race won between READ and
                            // delete): converged, not partial. Only a LIVE
                            // different incarnation preserves and reports.
                            None => {}
                            Some(reverse_id) => {
                                if reverse_id != expected {
                                    partial = true;
                                } else {
                                    // Self-reversing (derived == forward key): the
                                    // forward removal below subsumes it — recording
                                    // a same-key companion would find Absent and
                                    // misreport partial.
                                    if derived != *key {
                                        companion_key = Some(derived);
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {
                    return SyncedDeleteOutcome::RefusedIdentity;
                }
            }
        }
        // Under-lock forward removal with the #9960 identity recheck: the
        // candidate above and this removal straddle the lock, so a concurrent
        // replacement must decline here rather than delete the new incarnation.
        let removal = remove_shared_session_if(
            &self.sessions.synced,
            &self.sessions.nat,
            &self.sessions.forward_wire,
            &self.sessions.owner_rg_indexes,
            key,
            |current| current.session_id == expected_forward,
        );
        let removed_forward = match removal {
            SharedRemoval::Declined | SharedRemoval::Absent => {
                // Declined: the incarnation changed under the lock. Absent: a
                // concurrent remover won. Either way nothing was removed here.
                return SyncedDeleteOutcome::StaleForward;
            }
            SharedRemoval::Removed(entry) => *entry,
        };
        let mut removed_companion: Option<SyncedSessionEntry> = None;
        if let Some(companion) = companion_key.as_ref() {
            let companion_removal = remove_shared_session_if(
                &self.sessions.synced,
                &self.sessions.nat,
                &self.sessions.forward_wire,
                &self.sessions.owner_rg_indexes,
                &companion,
                |current| expected_companion != 0 && current.session_id == expected_companion,
            );
            match companion_removal {
                SharedRemoval::Removed(entry) => removed_companion = Some(*entry),
                _ => partial = true,
            }
        }
        // #14840 policy-batch limb: this shared removal is authoritative,
        // but unlike delete_synced_session_gen_marked it performed no
        // steering teardown. The coordinator claimed the forward
        // and reverse steering rows at import (owners entry.key /
        // reverse.key); the worker phase only collects Worker-holder
        // intents for rows the workers themselves published. Release
        // both coordinator claims here, under the caller's batch lease,
        // or row(reverse) stays Remaining for the life of the process.
        // A preserved (partial) companion keeps its claim.
        {
            let maps = self.bpf_maps.load();
            if let Some(session_map_fd) = maps.session_map_fd.as_ref() {
                let steering =
                    |key: &SessionKey,
                     decision: crate::session::SessionDecision,
                     metadata: &crate::session::SessionMetadata| {
                        delete_session_map_entry_for_removed_session(
                            SteeringMap {
                                fd: session_map_fd.fd,
                                owners: &self.steering_owners,
                                holder: crate::afxdp::bpf_map::SteeringHolder::Coordinator,
                            },
                            key,
                            decision,
                            metadata,
                        );
                    };
                steering(
                    &removed_forward.key,
                    removed_forward.decision,
                    &removed_forward.metadata,
                );
                if let Some(reverse) = removed_companion.as_ref() {
                    steering(&reverse.key, reverse.decision, &reverse.metadata);
                } else if !partial && let Some(companion) = companion_key.as_ref() {
                    // Companion was already absent (converged): its
                    // coordinator claim, if any, must still go. Derive
                    // the reverse metadata from the forward incarnation.
                    let mut metadata = removed_forward.metadata.clone();
                    metadata.is_reverse = true;
                    steering(companion, removed_forward.decision, &metadata);
                }
            }
        }
        // #18792: release NatHolder::SharedAuthority (+ CoordinatorImported
        // persistent hold) for the removed shared forward row, and emit
        // RT_FLOW_CLOSE_REASON_POLICY_DELETE (8) ONLY when no worker applied
        // the removal, no worker materialized it, and this node actively
        // forwards the session's RG (standby / LocalTun / FabricPuntSeed emit 0).
        if !removed_forward.metadata.is_reverse {
            let _ = self.release_shared_authority_reservation(
                forwarding,
                &removed_forward,
                &removed_forward.key,
            );
            if !worker_applied && removed_forward.materialized_workers == 0 {
                self.emit_unmaterialized_rt_flow_close(forwarding, &removed_forward, 8);
            }
        }
        if partial {
            SyncedDeleteOutcome::PartialCompanion
        } else {
            SyncedDeleteOutcome::Applied
        }
    }

    /// #2170 delete-side guard (belt-and-suspenders for any helper-side delete
    /// that carries a peer install generation): refuse to remove a stored
    /// entry whose generation is strictly NEWER than the delete's, so a stale
    /// delete cannot kill a same-key replacement the helper already mirrored.
    /// The authoritative guard lives in the Go cluster apply layer
    /// (deleteClusterSynced*) — that short-circuits both the BPF map delete and
    /// this helper path, so the cluster-delete path never reaches here with a
    /// non-zero delete_gen today; the seam exists for future helper-originated
    /// generation-aware deletes. A `delete_gen` of 0 falls back to an
    /// unconditional delete (rolling-upgrade safe).
    ///
    /// Returns the outcome (#17144): a refusal must not be read as an apply.
    pub fn delete_synced_session_gen(
        &self,
        key: SessionKey,
        delete_gen: u64,
        forward_only: bool,
    ) -> SyncedDeleteOutcome {
        self.delete_synced_session_gen_marked(
            key,
            delete_gen,
            false,
            forward_only,
            None,
            false,
            0,
            None,
            None,
            false,
        )
    }

    /// #16575 / #18792: tunnel-purge entry point that attributes actual
    /// `SharedAuthority` port frees to `tunnel_purge_reservations_released`
    /// without inflating the counter on routine standby deletes or ClearSessions.
    pub(in crate::afxdp::ha) fn delete_synced_session_for_tunnel_purge(
        &self,
        key: SessionKey,
        forward_only: bool,
    ) -> SyncedDeleteOutcome {
        self.delete_synced_session_gen_marked(
            key,
            0,
            false,
            forward_only,
            None,
            false,
            0,
            None,
            None,
            true,
        )
    }

    /// Retire a synthesized reverse only while it still identifies the forward
    /// incarnation that derived it. Reverse entries inherit the install
    /// generation but deliberately carry session_id 0.
    fn delete_synced_reverse_companion(
        &self,
        key: SessionKey,
        owner: &SyncedSessionEntry,
        lease: &crate::afxdp::bpf_map::GateLease,
    ) -> SyncedDeleteOutcome {
        self.delete_synced_session_gen_marked(
            key,
            0,
            false,
            true,
            None,
            false,
            0,
            // #14667/#18718: the reverse companion shares the owner's full
            // forward session ID. This preserves the worker namespace so a
            // same-low-counter flow from another worker cannot match it.
            Some((owner.key.clone(), owner.generation, owner.session_id)),
            Some(lease),
            false,
        )
    }

    #[expect(clippy::too_many_arguments, reason = "#18792: threads count_tunnel_purge alongside existing delete guards")]
    fn delete_synced_session_gen_marked(
        &self,
        key: SessionKey,
        delete_gen: u64,
        peer_delete: bool,
        // #9752 round 3: retire exactly the named key — no reverse
        // derivation (which also skips the reverse shared removal and the
        // reverse `DeleteSynced` fan-out below: both key off `reverse_key`).
        forward_only: bool,
        clear_fence: Option<&crate::afxdp::bpf_map::ClearFence>,
        strict_mirror: bool,
        // #10512 scoped HA delete: only the captured incarnation may go.
        // Zero disables (legacy unconditional path).
        expected_id: u64,
        // Same-key NAT replacement cleanup: only the exact synthesized reverse
        // belonging to this forward incarnation may be retired.
        expected_reverse_owner: Option<(SessionKey, u64, u64)>,
        // Replacements reuse their existing tuple lease instead of reacquiring
        // a bounded lease during stale-companion cleanup.
        external_lease: Option<&crate::afxdp::bpf_map::GateLease>,
        // #18792: true ONLY when invoked by `purge_remapped_tunnel_sessions`.
        count_tunnel_purge: bool,
    ) -> SyncedDeleteOutcome {
        #[cfg(test)]
        if clear_fence.is_some() {
            if let Some(outcome) = SYNCED_DELETE_OUTCOME_OVERRIDE_ONCE.with(|slot| slot.take()) {
                return outcome;
            }
        }
        // #7209: ONE load of the published view, bound for the whole call. Two
        // loads inside one import can straddle a publish and resolve the
        // session's zones against one generation and its NAT against another —
        // the pairing defect #6592 closed, reintroduced at a different layer.
        let view = self.runtime_view();
        let forwarding = view.forwarding();
        // #20173: Retract replicated stateful LB DNAT binding on peer delete.
        if let Some(lb) = forwarding.lb.as_ref()
            && lb.has_vips()
            && lb.remove_synced_dnat_session(&key)
        {
            return SyncedDeleteOutcome::Applied;
        }

        // #5154: RECOVER the poison on this read (same policy as the write
        // below, which reaches the map through `remove_shared_session` ->
        // `lock_shared_recover`). With `.lock().ok()` a poisoned mutex read as
        // None, so the delete-side generation guard never evaluated — and the
        // recovering `remove_shared_session` then deleted the entry anyway.
        // That is a stale delete killing a NEWER same-key replacement the
        // helper had already mirrored: exactly the outcome this guard exists
        // to prevent, reachable via a contained worker panic.
        let candidate_entry = self.sessions.synced.get_cloned(&key);
        let _delete_reverse = !forward_only;
        if let Some(entry) = candidate_entry.as_ref()
            && entry.generation != 0
            && delete_gen != 0
            && delete_gen < entry.generation
        {
            self.sessions
                .delete_stale_ignored
                .fetch_add(1, Ordering::Relaxed);
            return SyncedDeleteOutcome::RefusedStaleGeneration;
        }
        // #10512 scoped HA delete, early (fail fast before gate/BPF; the
        // under-lock recheck below stays authoritative): without a matching
        // shared authority, idempotent cleanup must not run — BPF publishes
        // before shared maps, so "no shared entry" can mean a live session
        // mid-install whose rows cleanup would erase. Absent converges
        // silently (StaleForward, uncounted); a LIVE different incarnation
        // refuses loudly (RefusedIdentity + counter).
        if expected_id != 0 {
            match candidate_entry.as_ref() {
                None => return SyncedDeleteOutcome::StaleForward,
                Some(entry) if entry.session_id != expected_id => {
                    self.sessions
                        .delete_refused_identity
                        .fetch_add(1, Ordering::Relaxed);
                    return SyncedDeleteOutcome::RefusedIdentity;
                }
                Some(_) => {}
            }
        }
        if let Some((owner_key, generation, session_id)) = expected_reverse_owner.as_ref()
            && !candidate_entry.as_ref().is_some_and(|entry| {
                entry.metadata.is_reverse
                    && entry.generation == *generation
                    && entry.session_id == *session_id
                    && reverse_session_key(&entry.key, entry.decision.nat) == *owner_key
            })
        {
            return SyncedDeleteOutcome::StaleForward;
        }
        // #9960/#13712: the test-only seam runs after the candidate snapshot
        // and early identity refusals, before tuple-lease acquisition. Tests
        // can exercise a replacement in the snapshot-to-lease window; the
        // under-lock checks remain authoritative.
        #[cfg(test)]
        self.run_synced_delete_after_clone_hook(&key);
        let mut gate_keys = vec![key.clone()];
        if !forward_only {
            let reverse_nat = candidate_entry
                .as_ref()
                .map_or_else(NatDecision::default, |entry| entry.decision.nat);
            gate_keys.push(reverse_session_key(&key, reverse_nat));
        }
        let tuple_lease = if clear_fence.is_some() || external_lease.is_some() {
            None
        } else {
            match crate::afxdp::bpf_map::global_tuple_gate().acquire_lease(gate_keys) {
                Ok(lease) => Some(lease),
                Err(_) => return SyncedDeleteOutcome::RefusedGateBusy,
            }
        };
        let lease_to_finalize = external_lease.or(tuple_lease.as_ref());
        if let Some(lease) = lease_to_finalize
            && (!lease.covers(&key) || lease.begin_finalizing().is_err())
        {
            return SyncedDeleteOutcome::RefusedGateBusy;
        }
        // #9714: refuse a PEER delete of a live local session whose owner RG is
        // locally active, before any kernel, DNAT or shared delete and before the
        // worker fan-out. Nothing below runs, so no sibling replica is dropped.
        //
        // #9714 F4: the predicate is the INSTALL side's
        // `synced_entry_allows_local_replace`, NOT `owner_rg_is_locally_active`.
        // The latter hard-requires `owner_rg_id > 0`, so owner 0 — which means
        // UNKNOWN rather than "no RG" — fell straight through to the delete,
        // while the install side already refused to clobber such an entry
        // whenever ANY redundancy group is forwarding-active. A delete guard
        // weaker than the install guard it mirrors is the #9714 defect through a
        // second door: the peer tears down what the peer could not have
        // installed. The same fail-open sat on BOTH delete guards (here and the
        // worker's #9048 refusal in `handle_delete_synced`); both move together,
        // so the two verbs keep agreeing by construction rather than by comment.
        if peer_delete
            && let Some(entry) = candidate_entry.as_ref()
            && !entry.origin.is_peer_synced()
            && !synced_entry_allows_local_replace(
                self.rg_runtime.load().as_ref(),
                entry.metadata.owner_rg_id,
                monotonic_nanos() / 1_000_000_000,
            )
        {
            crate::afxdp::session_glue::note_peer_delete_refused_local_owned();
            return SyncedDeleteOutcome::RefusedLocalOwned;
        }
        // #9714 review round 2, finding 3: re-ask the decision UNDER THE LOCK, of
        // the entry actually being removed. The predicate's verdict and the returned
        // entry form ONE decision for the whole delete.
        let now_secs = monotonic_nanos() / 1_000_000_000;
        let rg_runtime = self.rg_runtime.load();
        let mut under_lock_outcome = None;
        let removal = remove_shared_session_if(
            &self.sessions.synced,
            &self.sessions.nat,
            &self.sessions.forward_wire,
            &self.sessions.owner_rg_indexes,
            &key,
            |current| {
                // #10512 scoped HA delete: only the captured incarnation may
                // go — a replacement installed after capture (same key, new
                // id) is refused, never torn down. Evaluated first: identity
                // is the stronger claim, and a mismatched entry belongs to a
                // different tenant incarnation entirely. Zero disables.
                // Same-key NAT replacement cleanup is conditional on the exact
                // synthesized reverse incarnation captured by the importer.
                if let Some((owner_key, generation, session_id)) = expected_reverse_owner.as_ref()
                    && (!current.metadata.is_reverse
                        || current.generation != *generation
                        || current.session_id != *session_id
                        || reverse_session_key(&current.key, current.decision.nat) != *owner_key)
                {
                    under_lock_outcome = Some(SyncedDeleteOutcome::StaleForward);
                    return false;
                }
                if expected_id != 0 && current.session_id != expected_id {
                    under_lock_outcome = Some(SyncedDeleteOutcome::RefusedIdentity);
                    return false;
                }
                // #2170: a stale delete must not remove a NEWER same-key entry.
                if current.generation != 0 && delete_gen != 0 && delete_gen < current.generation {
                    under_lock_outcome = Some(SyncedDeleteOutcome::RefusedStaleGeneration);
                    return false;
                }
                // #9714/#9960: nor may a peer delete remove a live LOCAL session
                // whose owner RG is not free to be replaced. The early check above
                // protects the original snapshot; this one protects the exact
                // incarnation held by the removal lock.
                if peer_delete
                    && !current.origin.is_peer_synced()
                    && !synced_entry_allows_local_replace(
                        rg_runtime.as_ref(),
                        current.metadata.owner_rg_id,
                        now_secs,
                    )
                {
                    under_lock_outcome = Some(SyncedDeleteOutcome::RefusedConcurrentLocalOwned);
                    return false;
                }
                // #13712: the candidate snapshot predates the tuple lease.
                // Refuse under the removal lock if a concurrent upsert changed
                // NAT so this lease does not cover the reverse tuple being torn
                // down.
                if !forward_only
                    && !current.metadata.is_reverse
                    && lease_to_finalize.is_some_and(|lease| {
                        !lease.covers(&reverse_session_key(&current.key, current.decision.nat))
                    })
                {
                    under_lock_outcome = Some(SyncedDeleteOutcome::RefusedGateBusy);
                    return false;
                }
                true
            },
        );
        let (removed_entry, removed_shared_row) = match removal {
            SharedRemoval::Declined => {
                // A decline is a whole-delete refusal: no steering, DNAT,
                // prewarm, reverse companion or worker fan-out may follow it.
                let outcome = under_lock_outcome.unwrap_or_else(|| {
                    debug_assert!(false, "a declined removal must record its reason");
                    SyncedDeleteOutcome::RefusedStaleGeneration
                });
                match outcome {
                    SyncedDeleteOutcome::RefusedConcurrentLocalOwned => {
                        crate::afxdp::session_glue::note_peer_delete_refused_local_owned();
                    }
                    SyncedDeleteOutcome::RefusedStaleGeneration => {
                        self.sessions
                            .delete_stale_ignored
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    SyncedDeleteOutcome::RefusedIdentity => {
                        self.sessions
                            .delete_refused_identity
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    SyncedDeleteOutcome::RefusedGateBusy => {}
                    SyncedDeleteOutcome::Applied
                    | SyncedDeleteOutcome::RefusedLocalOwned
                    | SyncedDeleteOutcome::RefusedMirrorDelete
                    | SyncedDeleteOutcome::StaleForward
                    | SyncedDeleteOutcome::PartialCompanion => {
                        debug_assert!(false, "an applied/early refusal cannot be under-lock");
                    }
                }
                return outcome;
            }
            SharedRemoval::Removed(entry) => (Some(*entry), true),
            // Preserve idempotent cleanup for a concurrent removal that left no
            // shared entry: the initial candidate is the only incarnation
            // available for stale kernel/worker rows, but it was NOT removed by
            // this call so SharedAuthority NAT / RT_FLOW close must NOT fire again.
            SharedRemoval::Absent => (candidate_entry, false),
        };

        let mut mirror_delete_ok = true;
        let reverse_key = if !forward_only {
            removed_entry.as_ref().and_then(|entry| {
                (!entry.metadata.is_reverse)
                    .then(|| reverse_session_key(&entry.key, entry.decision.nat))
            })
        } else {
            None
        };
        // #14840: retain the removed reverse incarnation. The forward's
        // steering publish claimed rows under owner=entry.key, but the
        // synthesized reverse was published under owner=reverse.key. The
        // shared removal alone does not release that second claim — see
        // the steering teardown below, which must name both owners.
        let mut removed_reverse_entry: Option<SyncedSessionEntry> = None;
        let reverse_teardown = if let Some(reverse) = reverse_key.as_ref() {
            let removal = remove_shared_session_if(
                &self.sessions.synced,
                &self.sessions.nat,
                &self.sessions.forward_wire,
                &self.sessions.owner_rg_indexes,
                reverse,
                |_| true,
            );
            match removal {
                SharedRemoval::Removed(entry) => {
                    removed_reverse_entry = Some(*entry);
                    true
                }
                SharedRemoval::Absent => true,
                SharedRemoval::Declined => false,
            }
        } else {
            false
        };
        // The six teardown operations below all pivot on `removed_entry`, which
        // is the exact incarnation returned by the under-lock removal. A declined
        // removal returned above, before any of them, and therefore changes
        // nothing.
        if let Some(entry) = removed_entry.as_ref() {
            let maps = self.bpf_maps.load();
            // #19217: when called from `clear_mirror_with_batch` (clear fence
            // held), `clear_bpf_conntrack_maps` has already emptied both BPF
            // conntrack maps and every remaining shared row is being removed in
            // the same operation. Running `repair_or_delete` here would both
            // issue redundant conntrack deletes and re-publish colliding-domain
            // survivors back into the already-cleared conntrack map.
            if clear_fence.is_none() {
                let v4_fd = maps.conntrack_v4_fd.as_ref().map_or(-1, |fd| fd.fd);
                let v6_fd = maps.conntrack_v6_fd.as_ref().map_or(-1, |fd| fd.fd);
                let repair_or_delete = |target: &SessionKey| {
                    let survivor = crate::afxdp::shared_ops::find_shared_bare_tuple_survivor(
                        &self.sessions.synced,
                        &self.sessions.owner_rg_indexes,
                        target,
                        Some(&entry.key),
                    );
                    if let Some(survivor) = survivor {
                        !matches!(
                            self.publish_mirror_only(&survivor),
                            crate::afxdp::bpf_map::ConntrackPublishResult::KernelError
                                | crate::afxdp::bpf_map::ConntrackPublishResult::GateBusy
                                | crate::afxdp::bpf_map::ConntrackPublishResult::NoMap
                        )
                    } else {
                        crate::afxdp::bpf_map::delete_bpf_conntrack_entry_under_gate(
                            v4_fd, v6_fd, target,
                        )
                    }
                };
                mirror_delete_ok &= repair_or_delete(&entry.key);
                if reverse_teardown && let Some(reverse) = reverse_key.as_ref() {
                    mirror_delete_ok &= repair_or_delete(reverse);
                }
            }
            if let Some(session_map_fd) = maps.session_map_fd.as_ref() {
                delete_session_map_entry_for_removed_session(
                    SteeringMap {
                        fd: session_map_fd.fd,
                        owners: &self.steering_owners,
                        holder: crate::afxdp::bpf_map::SteeringHolder::Coordinator,
                    },
                    &entry.key,
                    entry.decision,
                    &entry.metadata,
                );
                // #14840: the reverse companion was published with
                // owner=reverse.key (upsert calls
                // publish_synced_entry_or_note_unpublished(&reverse.key,
                // ..)), so the forward delete above — which releases only
                // rows held for entry.key — leaves row(reverse) claimed by
                // Coordinator (Remaining). Release it under its own owner,
                // but only when the reverse shared removal landed (or the
                // entry was already absent, converging); a declined reverse
                // removal keeps its claim.
                if reverse_teardown && let Some(reverse) = reverse_key.as_ref() {
                    let reverse_decision = removed_reverse_entry
                        .as_ref()
                        .map(|reverse_entry| reverse_entry.decision)
                        .unwrap_or(entry.decision);
                    let reverse_metadata = removed_reverse_entry
                        .as_ref()
                        .map(|reverse_entry| reverse_entry.metadata.clone())
                        .unwrap_or_else(|| {
                            let mut metadata = entry.metadata.clone();
                            metadata.is_reverse = true;
                            metadata
                        });
                    delete_session_map_entry_for_removed_session(
                        SteeringMap {
                            fd: session_map_fd.fd,
                            owners: &self.steering_owners,
                            holder: crate::afxdp::bpf_map::SteeringHolder::Coordinator,
                        },
                        reverse,
                        reverse_decision,
                        &reverse_metadata,
                    );
                }
            }
        } else if clear_fence.is_none() {
            let maps = self.bpf_maps.load();
            let v4_fd = maps.conntrack_v4_fd.as_ref().map_or(-1, |fd| fd.fd);
            let v6_fd = maps.conntrack_v6_fd.as_ref().map_or(-1, |fd| fd.fd);
            mirror_delete_ok =
                crate::afxdp::bpf_map::delete_bpf_conntrack_entry_under_gate(v4_fd, v6_fd, &key);
        }
        //
        // `push_bounded` returns false when the queue is at
        // `MAX_PENDING_WORKER_COMMANDS`, and that return was ignored. Shared
        // authority was already removed above, so the key is gone from replay
        // and no later reconcile re-delivers the command; the worker that never
        // received it keeps its holder bit set, and because that worker is
        // ALIVE neither reclaim sweep can see it — `retire_dead_worker_holders`
        // selects on the panic `dead` flag (#8069) and `retire_all_worker_holders`
        // runs only at generation teardown (#7092). The port is then held for
        // the life of the allocator.
        //
        // MEASURED, because the issue predicted otherwise. #6979's own closing
        // note expects the holder-set to bound F4 to "that worker's bit is
        // cleared". It does — for the route the finding NAMES, a worker that
        // STOPS. The unbounded route is a worker that stays ALIVE and never
        // receives the command at all. Probe at the parent of this change:
        // queue-drop delta 1, pool port still occupied, `dead` false,
        // dead-worker sweep freed 0.
        //
        // Releasing on the worker's behalf cannot OVER-release. The command was
        // dropped, so that worker will never run this teardown itself; and
        // `release_flow` no-ops unless `live_by_flow[flow].translated` equals
        // this exact tuple, so a worker whose own `UpsertSynced` is still queued
        // (no reservation taken yet) is untouched. The direction-of-error rule
        // at `PortAllocator::drop_holder_locked` is satisfied: this clears the
        // bit of a worker that provably cannot forward this flow again.
        //
        // NOT repaired here, deliberately: the same dropped command also means
        // that worker never removes its LOCAL session-table and BPF map entries
        // for the key. Shared authority governs which sessions exist and the
        // process-wide session-map delete already ran above, so the NAT
        // reservation is the part with no other owner. The wider signal is
        // `WORKER_COMMAND_QUEUE_DROPS`.
        for (worker_id, rec) in self.workers.load().iter() {
            // #9900 F-093: shed dead workers. No F4 repair here: the
            // dead-worker sweep reclaims dead bits; repair covers live drops.
            if rec.shed_if_dead(1 + reverse_key.is_some() as u64) {
                continue;
            }
            // #1790/#1807: recover-and-push instead of silently skipping a
            // poisoned queue (same policy as update_ha_state).
            let mut pending = worker_queue::lock_recover(&rec.handle.commands);
            // #10512: identified removals carry the expected session id so a
            // replacement installed during queue delay survives the drain.
            let forward_command = if expected_id != 0 {
                // #10512: the identity + coordinator-derived companion travel
                // to the worker so a replacement installed during queue delay
                // survives the drain (forward mismatch skips both).
                // #15784: name the companion incarnation captured BEFORE
                // the reverse shared entry was removed — the removed entry
                // retained at `removed_reverse_entry`. (A post-delete
                // re-read normally finds nothing and yields 0 = uncaptured,
                // which the worker now preserves rather than treating as
                // a wildcard; a surviving reverse row whose teardown was
                // declined falls back to naming its live id.)
                let companion_expected_id = match removed_reverse_entry.as_ref() {
                    Some(entry) => entry.session_id,
                    None => reverse_key
                        .as_ref()
                        .and_then(|rk| {
                            self.sessions
                                .synced
                                .with_entry(rk, |opt| opt.map(|e| e.session_id))
                        })
                        .unwrap_or(0),
                };
                WorkerCommand::DeleteSyncedConditional {
                    key: key.clone(),
                    expected_id,
                    companion: reverse_key.clone(),
                    companion_expected_id,
                }
            } else if peer_delete {
                WorkerCommand::DeleteSynced(key.clone())
            } else {
                WorkerCommand::DeleteLocalControl(key.clone())
            };
            let queued = worker_queue::push_bounded(&mut pending, forward_command);
            // #9560 round 3: the REVERSE half's result was discarded. Both halves carry
            // the same consequence for the worker that misses one — its local session
            // entry, its flow-cache slots and its steering claims for that key all stay
            // — so both are checked, and either drop raises that worker's out-of-band
            // delete epoch below.
            // Scoped deletes carry their companion INSIDE the conditional
            // command (torn down only after a forward match) — no
            // standalone reverse, which would fire even when the forward
            // declines and kill a replacement's reverse.
            let reverse_queued = match &reverse_key {
                Some(reverse_key) if expected_id == 0 => worker_queue::push_bounded(
                    &mut pending,
                    if peer_delete {
                        WorkerCommand::DeleteSynced(reverse_key.clone())
                    } else {
                        WorkerCommand::DeleteLocalSibling(reverse_key.clone())
                    },
                ),
                _ => true,
            };
            // Release the command queue before touching allocator mutexes: the
            // two are unrelated locks and holding both would invent an ordering.
            drop(pending);
            // Only the FORWARD key carries a NAT reservation. The reverse
            // companion's teardown is a no-op by contract —
            // `release_source_nat_allocation_with_mode` returns immediately on
            // `is_reverse` — so repairing its drop would call a function that
            // does nothing and count a repair that did not happen. Measured:
            // repairing both made the counter read 2 for one stranded
            // reservation, which is exactly the kind of number an operator
            // would later have to explain.
            if let Some(entry) = removed_entry.as_ref()
                && !queued
            {
                self.release_dropped_delete_for_worker(entry, &key, *worker_id);
            }
            // #9560 round 3: tell the worker that missed EITHER half to reconcile.
            // Shared authority is already gone, so nothing re-delivers the command;
            // without this the worker keeps forwarding a revoked entry and keeps its
            // steering claims, and the claims are what suppress a later alias delete.
            // The sweep this arms (`delete_drop_sweep`) is the only thing that can
            // reach that worker's own table and registry holdings.
            if !queued || !reverse_queued {
                if let Some(epoch) =
                    crate::afxdp::session_glue::SESSION_DELETE_DROP_EPOCH.get(*worker_id as usize)
                {
                    epoch.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        // #16575 / #18792: release the coordinator's `NatHolder::SharedAuthority`
        // reservation (plus `CoordinatorImported` persistent hold) ONLY when
        // this call actually removed the shared row (`removed_shared_row == true`).
        // A concurrent `SharedRemoval::Absent` must never double-release NAT or
        // double-emit `RT_FLOW_CLOSE_REASON_CLEAR`.
        if removed_shared_row && let Some(entry) = removed_entry.as_ref() {
            let freed = self.release_shared_authority_reservation(forwarding, entry, &key);
            if count_tunnel_purge && freed {
                // #16575: count an actual free ONLY when invoked by tunnel
                // purge so routine standby deletes / ClearSessions never
                // inflate `tunnel_purge_reservations_released`.
                self.sessions
                    .tunnel_purge_reservations_released
                    .fetch_add(1, Ordering::Relaxed);
            }
            // #18792: ClearSessions on an active-RG un-materialized forward row
            // (`materialized_workers == 0`) emits `RT_FLOW_CLOSE_REASON_CLEAR`
            // (`tcp_close_class = 7`) since no worker will emit it on delete.
            if clear_fence.is_some()
                && !entry.metadata.is_reverse
                && entry.materialized_workers == 0
            {
                self.emit_unmaterialized_rt_flow_close(forwarding, entry, 7);
            }
        }
        if strict_mirror && !mirror_delete_ok {
            SyncedDeleteOutcome::RefusedMirrorDelete
        } else {
            SyncedDeleteOutcome::Applied
        }
    }
    /// #14961 (D26-05): repair the worker-specific ordinary reservation
    /// holders with that worker's id. Both allocator families are released:
    /// before this fix only the source-NAT leg ran, so a dropped `DeleteSynced`
    /// for a NAT64 session stranded its translated `(pool v4, port)` (and
    /// its local SNAT port, when the decision also carried one) for the
    /// life of the allocator — the worker is ALIVE, so neither the
    /// dead-worker sweep nor generation teardown can see its bit.
    /// Do not consume `entry.persistent_lease_hold` here: the worker's
    /// delete-drop sweep owns and releases that recorded inbound reference.
    fn release_dropped_delete_for_worker(
        &self,
        entry: &SyncedSessionEntry,
        key: &SessionKey,
        worker_id: u32,
    ) {
        // #7209: ONE load of the published view, bound for the whole call. Two
        // loads inside one import can straddle a publish and resolve the
        // session's zones against one generation and its NAT against another —
        // the pairing defect #6592 closed, reintroduced at a different layer.
        let view = self.runtime_view();
        let forwarding = view.forwarding();
        self.sessions
            .delete_dropped_released
            .fetch_add(1, Ordering::Relaxed);
        let now_ns = crate::afxdp::wg::counters::monotonic_now_ns();
        crate::nat::release_source_nat_allocation_for_worker_preserving_persistent_hold(
            &forwarding.iface_nat_allocators,
            &forwarding.source_nat_rules,
            key,
            entry.decision.nat,
            entry.metadata.is_reverse,
            now_ns,
            worker_id,
        );
        crate::nat64::release_nat64_allocation_for_worker(
            &forwarding.nat64,
            key,
            entry.decision.nat,
            entry.metadata.is_reverse,
            now_ns,
            worker_id,
        );
    }

    /// #16575: release the coordinator's import-time `Untracked`
    /// reservation for a forward entry whose shared authority this delete
    /// just removed. Returns whether either family actually freed.
    ///
    /// The import fan-out can be refused per worker (repair debt) while
    /// this delete's push is then accepted before the worker reaches the
    /// repair boundary. The worker drains a `DeleteSynced` for a session
    /// it never adopted: its local table has no entry, so
    /// `handle_delete_synced`'s alias-gated release never runs, and the
    /// repair boundary's shared-miss arm hits the same absent-local-entry
    /// shape. Without this call the `holders == 0` record survives for
    /// the life of the allocator — no sweep touches `Untracked`
    /// records, and the per-worker dropped-delete repair runs only when
    /// THIS delete's push is refused.
    ///
    /// Over-release-safe by construction: an `Untracked` release frees
    /// only a record with `holders == 0` (`drop_holder_locked` keeps any
    /// record a worker has adopted, to be freed by that worker's own
    /// teardown). The persistent inbound reference is separate: release a
    /// recorded hold only when its owner is `CoordinatorImported`. A
    /// `LocalWorker` token is still released by the worker's teardown, so
    /// its path must use the ordinary-reservation-only variant below.
    /// Each family is self-gated (SNAT on `rewrite_src`, NAT64 on
    /// `nat.nat64`), so calling both mirrors the reserve twin in
    /// `reserve_synced_translation`.
    /// #16575 / #18792: release the coordinator's `NatHolder::SharedAuthority`
    /// reservation (and `CoordinatorImported` persistent hold, if owned) for a
    /// forward entry whose shared authority was removed. Returns whether either
    /// family actually freed the underlying port. Over-release-safe: if any
    /// worker bit (`holders != 0`) remains set, clearing `shared_held` keeps
    /// the allocation alive until the last worker releases its bit.
    pub(in crate::afxdp::ha) fn release_shared_authority_reservation(
        &self,
        forwarding: &ForwardingState,
        entry: &SyncedSessionEntry,
        _key: &SessionKey,
    ) -> bool {
        crate::afxdp::shared_ops::release_removed_shared_forward_authority(
            forwarding,
            entry,
            crate::afxdp::wg::counters::monotonic_now_ns(),
        )
    }

    /// #4054 test seam: install a qualifying LOCAL forward session (owner-RG 0
    /// so the RG-active gate is bypassed, `ForwardCandidate` disposition, local
    /// `ForwardFlow` origin so it is not skipped as peer-synced) so a dispatcher
    /// test can drive a non-empty bulk export against a backpressured event
    /// stream. `idx` gives each call a distinct 5-tuple.
    #[cfg(test)]
    pub(crate) fn test_install_local_forward_session(&self, idx: u16) {
        use std::net::{IpAddr, Ipv4Addr};
        let key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
            src_port: 40000 + idx,
            dst_port: 5201,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        let resolution = ForwardingResolution {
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
        };
        let metadata = SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: 1,
        egress_zone: 3,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: 0,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id: 0,
        fabric_ingress: false,
        is_reverse: false,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 0,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        nat_scope_ifindex: None, };
        let _ = self.upsert_synced_session(SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
            sibling_last_seen_ns: 0, last_served_ns: 0,
            key,
        decision: SessionDecision {
            resolution,
            nat: NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        },
        metadata,
        leak_incarnation: 0,
        origin: SessionOrigin::ForwardFlow,
        protocol: PROTO_TCP,
        tcp_flags: 0,
        generation: 0,
        session_id: 0,
            tcp_close_class: 0,
            tcp_handshake_state: 0,
            rev_packets: 0u64,
            fwd_packets: 0,
            pptp_call_ids: 0,
            persistent_lease_hold: None,
            source_nat_static: None,
        });
    }
}

#[cfg(test)]
mod rejected_mirror_reservation_10790_tests {
    #![allow(unused_must_use)] // #17144: fixture setup discards; dedicated cells assert outcomes.
    use super::*;
    use std::sync::atomic::AtomicU64;

    fn worker_handle(commands: Arc<crate::afxdp::WorkerCommandQueue>) -> WorkerHandle {
        WorkerHandle {
            stop: Arc::new(crate::afxdp::CachePaddedAtomicBool::new(false)),
            heartbeat: Arc::new(crate::afxdp::CachePaddedAtomicU64::new(0)),
            commands,
            session_export_ack: Arc::new(AtomicU64::new(0)),
            cos_status: std::sync::Arc::new(crate::afxdp::WorkerCoSStatusSlot::new()),
            runtime_atomics: Arc::new(crate::afxdp::worker_runtime::WorkerRuntimeAtomics::new()),
            cold_path_atomics: Arc::new(crate::afxdp::cold_path_hist::WorkerColdPathAtomics::new()),
        }
    }
    fn nat64_forwarding() -> ForwardingState {
        let mut forwarding = ForwardingState::default();
        forwarding.source_nat_rules =
            crate::nat::parse_source_nat_rules(&[crate::SourceNATRuleSnapshot {
                name: "pool-snat".to_string(),
                from_zone: "lan".to_string(),
                to_zone: "wan".to_string(),
                source_addresses: vec!["0.0.0.0/0".to_string()],
                pool_name: "p".to_string(),
                pool_addresses: vec!["203.0.113.2/32".to_string()],
                port_low: 1024,
                port_high: 65535,
                ..crate::SourceNATRuleSnapshot::default()
            }]);
        forwarding.nat64 = crate::nat64::Nat64State::from_snapshots(&[crate::NAT64RuleSnapshot {
            name: "nat64-wkp".to_string(),
            prefix: "64:ff9b::/96".to_string(),
            pool_addresses: vec!["203.0.113.2".to_string()],
            ..Default::default()
        }]);
        forwarding.zone_name_to_id.insert("lan".to_string(), 1);
        forwarding.zone_name_to_id.insert("wan".to_string(), 2);
        forwarding
    }

    fn worker_registered_coordinator(
        forwarding: ForwardingState,
    ) -> (Coordinator, Arc<crate::afxdp::WorkerCommandQueue>) {
        let mut coordinator = Coordinator::new();
        coordinator.set_forwarding_for_test(forwarding);
        let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
        coordinator.workers.register(
            0,
            WorkerRuntimeRecord::for_test(worker_handle(commands.clone())),
            None,
        );
        (coordinator, commands)
    }

    fn install_test_conntrack_map(coordinator: &Coordinator) {
        use crate::afxdp::bpf_map::{
            CONNTRACK_TEST_MAP_FD, OwnedFd, clear_conntrack_rows_for_test,
        };

        clear_conntrack_rows_for_test();
        coordinator
            .bpf_maps
            .store(Arc::new(crate::afxdp::coordinator::BpfMaps {
                conntrack_v4_fd: Some(OwnedFd {
                    fd: CONNTRACK_TEST_MAP_FD,
                }),
                conntrack_v6_fd: Some(OwnedFd {
                    fd: CONNTRACK_TEST_MAP_FD,
                }),
                ..Default::default()
            }));
    }

    fn nat64_key() -> SessionKey {
        SessionKey {
            addr_family: libc::AF_INET6 as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V6("2001:db8::1".parse().expect("v6 source")),
            dst_ip: IpAddr::V6("64:ff9b::c633:6401".parse().expect("v6 destination")),
            src_port: 41_090,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        }
    }

    fn translated_nat64(port: u16) -> NatDecision {
        NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2))),
            rewrite_dst: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            rewrite_src_port: Some(port),
            nat64: true,
            ..NatDecision::default()
        }
    }

    fn synced_entry(
        key: SessionKey,
        nat: NatDecision,
        generation: u64,
        session_id: u64,
    ) -> SyncedSessionEntry {
        SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
            sibling_last_seen_ns: 0, last_served_ns: 0,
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
                src_mac: None,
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
        metadata: SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: 1,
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
        nat_scope_ifindex: None, },
        leak_incarnation: 0,
        origin: SessionOrigin::SyncImport,
        protocol: PROTO_TCP,
        tcp_flags: 0x10,
        generation,
        session_id,
            tcp_close_class: 0,
            tcp_handshake_state: 0,
            rev_packets: 0u64,
            fwd_packets: 0,
            pptp_call_ids: 0,
            persistent_lease_hold: None,
            source_nat_static: None,
        }
    }

    fn reserve_nat64_translation(coordinator: &Coordinator, entry: &SyncedSessionEntry) {
        assert!(crate::nat::reserve_synced_source_nat_allocation_untracked(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &entry.key,
            entry.decision.nat,
            entry.metadata.is_reverse,
            None,
            1_000,
        crate::nat::SyncedSourceNatDomains::default(),
    ));
        assert!(crate::nat64::reserve_synced_nat64_allocation(
            &coordinator.forwarding.nat64,
            &entry.key,
            entry.decision.nat,
            entry.metadata.is_reverse,
            1_000,
        ));
    }

    fn publish_seeded_shared_entry(coordinator: &Coordinator, entry: &SyncedSessionEntry) {
        publish_shared_session(
            &coordinator.session_domain.sessions.synced,
            &coordinator.session_domain.sessions.nat,
            &coordinator.session_domain.sessions.forward_wire,
            &coordinator.session_domain.sessions.owner_rg_indexes,
            entry,
        );
    }

    fn v4_key() -> SessionKey {
        SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            src_port: 41_091,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        }
    }

    #[test]
    fn mirror_refusal_rolls_back_nat_reservation_and_unpublished_authority_10790() {
        let mut coordinator = Coordinator::new();
        let mut forwarding = ForwardingState::default();
        forwarding.source_nat_rules =
            crate::nat::parse_source_nat_rules(&[crate::SourceNATRuleSnapshot {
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
        coordinator.set_forwarding_for_test(forwarding);

        let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
        coordinator.workers.register(
            0,
            WorkerRuntimeRecord::for_test(worker_handle(commands.clone())),
            None,
        );

        let key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            src_port: 41_090,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        let pool_port = 23_090;
        let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
            sibling_last_seen_ns: 0, last_served_ns: 0,
            key: key.clone(),
        decision: SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex: 12,
                tx_ifindex: 12,
                tunnel_endpoint_id: 0,
                next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 50, 1))),
                neighbor_mac: Some([0, 1, 2, 3, 4, 5]),
                src_mac: None,
                tx_vlan_id: 0,
                source_ifindex: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: NatDecision {
                rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
                rewrite_src_port: Some(pool_port),
                ..NatDecision::default()
            },
            install_table_domain: 0,
            install_table_check: 0,
        },
        metadata: SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: 1,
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
        nat_scope_ifindex: None, },
        leak_incarnation: 0,
        origin: SessionOrigin::SyncImport,
        protocol: PROTO_TCP,
        tcp_flags: 0,
        generation: 0,
        session_id: 0,
            tcp_close_class: 0,
            tcp_handshake_state: 0,
            rev_packets: 0u64,
            fwd_packets: 0,
            pptp_call_ids: 0,
            persistent_lease_hold: None,
            source_nat_static: None,
        };
        let allocator = &coordinator.forwarding.source_nat_rules[0].pool_allocator;
        assert!(
            !allocator.debug_is_port_occupied(0, pool_port),
            "fixture port must start unreserved"
        );

        assert_eq!(
            coordinator
                .session_domain
                .upsert_synced_session_mirror(entry),
            SyncedImportOutcome::RejectedMirrorPublish,
            "the absent conntrack map must exercise the strict mirror refusal"
        );
        assert!(
            !allocator.debug_is_port_occupied(0, pool_port),
            "a refused NAT import must not strand its pool port"
        );
        assert!(
            (coordinator.session_domain.sessions.synced).lock_recover_for_test().is_empty(),
            "strict refusal must leave no shared session authority"
        );
        assert!(
            lock_shared_recover(&coordinator.session_domain.sessions.nat).is_empty(),
            "strict refusal must leave no reverse-NAT shared row"
        );
        assert!(
            lock_shared_recover(&coordinator.session_domain.sessions.forward_wire).is_empty(),
            "strict refusal must leave no forward-wire shared row"
        );
        assert!(
            worker_queue::lock_recover(&commands).is_empty(),
            "a refused import must not fan out to registered workers"
        );
    }
    #[test]
    fn strict_mirror_refusal_releases_nat64_reservation_10788() {
        let (coordinator, commands) = worker_registered_coordinator(nat64_forwarding());
        let entry = synced_entry(nat64_key(), translated_nat64(51_000), 1, 101);
        let nat64_allocator = &coordinator.forwarding.nat64.prefixes[0].port_allocator;

        assert_eq!(
            coordinator
                .session_domain
                .upsert_synced_session_mirror(entry),
            SyncedImportOutcome::RejectedMirrorPublish,
            "an absent conntrack map must exercise the strict mirror refusal"
        );
        assert!(
            !nat64_allocator.debug_is_port_occupied(0, 51_000),
            "a refused import must release the translated NAT64 port"
        );
        assert!(
            (coordinator.session_domain.sessions.synced).lock_recover_for_test().is_empty(),
            "strict refusal must leave no shared session authority"
        );
        assert!(
            lock_shared_recover(&coordinator.session_domain.sessions.nat).is_empty(),
            "strict refusal must leave no reverse-NAT shared row"
        );
        assert!(
            lock_shared_recover(&coordinator.session_domain.sessions.forward_wire).is_empty(),
            "strict refusal must leave no forward-wire shared row"
        );
        assert!(
            worker_queue::lock_recover(&commands).is_empty(),
            "a refused import must not fan out to registered workers"
        );
        assert_eq!(coordinator.synced_import_mirror_refused_total(), 1);
    }

    #[test]
    fn same_key_nat64_mirror_refusal_restores_previous_tuple_10788() {
        let (coordinator, commands) = worker_registered_coordinator(nat64_forwarding());
        let key = nat64_key();
        let previous = synced_entry(key.clone(), translated_nat64(51_001), 5, 505);
        let nat64_allocator = &coordinator.forwarding.nat64.prefixes[0].port_allocator;
        for worker_id in [0, 1] {
            assert!(crate::nat64::reserve_synced_nat64_allocation_for_worker(
                &coordinator.forwarding.nat64,
                &previous.key,
                previous.decision.nat,
                false,
                1_000,
                worker_id,
            ));
        }
        assert!(nat64_allocator.debug_is_port_occupied(0, 51_001));
        publish_seeded_shared_entry(&coordinator, &previous);
        let current = synced_entry(key.clone(), translated_nat64(51_001), 6, 606);

        assert_eq!(
            coordinator
                .session_domain
                .upsert_synced_session_mirror(current),
            SyncedImportOutcome::RejectedMirrorPublish
        );
        assert!(nat64_allocator.debug_is_port_occupied(0, 51_001));
        assert!(!nat64_allocator.debug_is_port_occupied(0, 51_002));
        let stored = (coordinator.session_domain.sessions.synced).lock_recover_for_test()
            .get(&key)
            .cloned()
            .expect("the pre-existing authority must survive refusal");
        assert_eq!(stored.generation, 5);
        assert_eq!(stored.decision.nat, previous.decision.nat);
        assert!(worker_queue::lock_recover(&commands).is_empty());

        crate::nat64::release_nat64_allocation_for_worker(
            &coordinator.forwarding.nat64,
            &previous.key,
            previous.decision.nat,
            false,
            2_000,
            0,
        );
        assert!(
            nat64_allocator.debug_is_port_occupied(0, 51_001),
            "worker 0 release must preserve worker 1's restored reservation"
        );
        crate::nat64::release_nat64_allocation_for_worker(
            &coordinator.forwarding.nat64,
            &previous.key,
            previous.decision.nat,
            false,
            2_000,
            1,
        );
        assert!(
            nat64_allocator.debug_is_port_occupied(0, 51_001),
            "the final active release leaves the idle BIB mapping reserved"
        );
    }

    #[test]
    fn same_key_snat_mirror_refusal_restores_previous_tuple_10788() {
        let (coordinator, commands) = worker_registered_coordinator(nat64_forwarding());
        let key = v4_key();
        let previous_nat = NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2))),
            rewrite_src_port: Some(51_010),
            ..NatDecision::default()
        };
        let current_nat = NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2))),
            rewrite_src_port: Some(51_011),
            ..NatDecision::default()
        };
        let previous = synced_entry(key.clone(), previous_nat, 5, 510);
        let source_allocator = &coordinator.forwarding.source_nat_rules[0].pool_allocator;
        for worker_id in [0, 1] {
            assert!(crate::nat::reserve_synced_source_nat_allocation_for_worker(
                &coordinator.forwarding.iface_nat_allocators,
                &coordinator.forwarding.source_nat_rules,
                &previous.key,
                previous_nat,
                false,
                None,
                1_000,
                worker_id,
        crate::nat::SyncedSourceNatDomains::default(),
    ));
        }
        assert!(source_allocator.debug_is_port_occupied(0, 51_010));
        publish_seeded_shared_entry(&coordinator, &previous);

        assert_eq!(
            coordinator
                .session_domain
                .upsert_synced_session_mirror(synced_entry(key.clone(), current_nat, 6, 511,)),
            SyncedImportOutcome::RejectedMirrorPublish
        );
        assert!(source_allocator.debug_is_port_occupied(0, 51_010));
        assert!(!source_allocator.debug_is_port_occupied(0, 51_011));
        let stored = (coordinator.session_domain.sessions.synced).lock_recover_for_test()
            .get(&key)
            .cloned()
            .expect("the pre-existing authority must survive refusal");
        assert_eq!(stored.decision.nat, previous_nat);
        assert!(worker_queue::lock_recover(&commands).is_empty());

        crate::nat::release_source_nat_allocation_for_worker(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &previous.key,
            previous_nat,
            false,
            2_000,
            0,
        );
        assert!(
            source_allocator.debug_is_port_occupied(0, 51_010),
            "worker 0 release must preserve worker 1's restored reservation"
        );
        crate::nat::release_source_nat_allocation_for_worker(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &previous.key,
            previous_nat,
            false,
            2_000,
            1,
        );
        assert!(
            !source_allocator.debug_is_port_occupied(0, 51_010),
            "the last worker release must free the restored reservation"
        );
    }

    fn persistent_snat_forwarding(address_only: bool) -> ForwardingState {
        let mut forwarding = ForwardingState::default();
        let pool_addresses = vec!["203.0.113.2/32".to_string(), "203.0.113.3/32".to_string()];
        forwarding.source_nat_rules = crate::nat::parse_source_nat_rules(&[
            crate::SourceNATRuleSnapshot {
                name: "persistent-snat".to_string(),
                from_zone: "lan".to_string(),
                to_zone: "wan".to_string(),
                source_addresses: vec!["0.0.0.0/0".to_string()],
                pool_name: "p".to_string(),
                pool_addresses: pool_addresses.clone(),
                port_low: 1024,
                port_high: 65535,
                pool_no_translation: address_only,
                persistent_nat: true,
                persistent_nat_permit_any_remote_host: true,
                persistent_nat_inactivity_timeout: 300,
                ..crate::SourceNATRuleSnapshot::default()
            },
            crate::SourceNATRuleSnapshot {
                name: "replacement-snat".to_string(),
                from_zone: "guest".to_string(),
                to_zone: "wan".to_string(),
                source_addresses: vec!["0.0.0.0/0".to_string()],
                pool_name: "p".to_string(),
                pool_addresses,
                port_low: 1024,
                port_high: 65535,
                pool_no_translation: address_only,
                ..crate::SourceNATRuleSnapshot::default()
            },
        ]);
        forwarding.zone_name_to_id.insert("lan".to_string(), 1);
        forwarding.zone_name_to_id.insert("wan".to_string(), 2);
        forwarding.zone_name_to_id.insert("guest".to_string(), 3);
        forwarding.zone_id_to_name.insert(1, "lan".to_string());
        forwarding.zone_id_to_name.insert(2, "wan".to_string());
        forwarding.zone_id_to_name.insert(3, "guest".to_string());
        forwarding
    }

    fn reserve_local_with_holder(
        coordinator: &Coordinator,
        key: &SessionKey,
        holder: crate::nat::NatHolder,
        now_ns: u64,
    ) -> NatDecision {
        let mut counter = None;
        match crate::nat::match_source_nat_result_for_tuple(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &crate::nat::NatScopeCtx::default(),
            "lan",
            "wan",
            key.src_ip,
            key.dst_ip,
            Some(key.protocol),
            key.src_port,
            key.dst_port,
            None,
            None,
            now_ns,
            false,
            false,
            holder,
            &mut counter,
        ) {
            crate::nat::SourceNatLookup::Matched(decision) => decision,
            _ => panic!("local persistent source-NAT flow must match"),
        }
    }

    fn source_nat_flow(key: &SessionKey, nat: NatDecision) -> crate::nat::SourceNatFlowKey {
        crate::nat::SourceNatFlowKey {
            protocol: key.protocol,
            src_ip: key.src_ip,
            dst_ip: nat.rewrite_dst.unwrap_or(key.dst_ip),
            src_port: key.src_port,
            dst_port: nat.rewrite_dst_port.unwrap_or(key.dst_port),
            routing_scope: key.routing_domain,
        }
    }

    #[test]
    fn coordinator_refresh_reuses_and_migrates_recorded_inbound_hold_17683() {
        use crate::afxdp::bpf_map::{
            ConntrackPublishResult, override_conntrack_publish_results_for_test,
            take_conntrack_publish_guard,
        };

        let (mut coordinator, _commands) =
            worker_registered_coordinator(persistent_snat_forwarding(false));
        coordinator
            .forwarding
            .source_nat_rules
            .extend(crate::nat::parse_source_nat_rules(&[
                crate::SourceNATRuleSnapshot {
                    name: "remote-snat".to_string(),
                    from_zone: "lan".to_string(),
                    to_zone: "wan".to_string(),
                    source_addresses: vec!["0.0.0.0/0".to_string()],
                    pool_name: "remote-snat".to_string(),
                    pool_addresses: vec!["198.51.100.1/32".to_string()],
                    port_low: 50_000,
                    port_high: 50_000,
                    ..crate::SourceNATRuleSnapshot::default()
                },
            ]));

        let now_ns = monotonic_nanos();
        let private_key = v4_key();
        let local_nat = reserve_local_with_holder(
            &coordinator,
            &private_key,
            crate::nat::NatHolder::Untracked,
            now_ns,
        );
        let public_ip = local_nat
            .rewrite_src
            .expect("fixture allocates a public address");
        let public_port = local_nat
            .rewrite_src_port
            .expect("fixture allocates a public port");
        crate::nat::release_source_nat_allocation(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &private_key,
            local_nat,
            false,
            now_ns + 1,
        );
        let lease_flow = crate::nat::SourceNatFlowKey {
            protocol: private_key.protocol,
            src_ip: private_key.src_ip,
            dst_ip: private_key.dst_ip,
            src_port: private_key.src_port,
            dst_port: private_key.dst_port,
            routing_scope: private_key.routing_domain,
        };
        let allocator_a = coordinator.forwarding.source_nat_rules[0]
            .pool_allocator
            .clone();
        let permit = crate::nat::PersistentNatPermit::AnyRemoteHost;
        assert_eq!(
            allocator_a
                .debug_persistent_lease_for_flow(&lease_flow, permit)
                .map(|lease| lease.inbound_flows),
            Some(0),
            "fixture starts with an idle internal-host lease"
        );

        let secondary_rules = crate::nat::parse_source_nat_rules(&[crate::SourceNATRuleSnapshot {
                name: "persistent-snat-b".to_string(),
                from_zone: "lan".to_string(),
                to_zone: "wan".to_string(),
                source_addresses: vec!["0.0.0.0/0".to_string()],
                pool_name: "persistent-snat-b".to_string(),
                pool_addresses: vec![format!("{public_ip}/32")],
                port_low: public_port,
                port_high: public_port,
                persistent_nat: true,
                persistent_nat_permit_any_remote_host: true,
                persistent_nat_inactivity_timeout: 300,
                ..crate::SourceNATRuleSnapshot::default()
            }]);
        let mut secondary_counter = None;
        let secondary_nat = match crate::nat::match_source_nat_result_for_tuple(
            &coordinator.forwarding.iface_nat_allocators,
            &secondary_rules,
            &crate::nat::NatScopeCtx::default(),
            "lan",
            "wan",
            private_key.src_ip,
            private_key.dst_ip,
            Some(private_key.protocol),
            private_key.src_port,
            private_key.dst_port,
            None,
            None,
            now_ns + 2,
            false,
            false,
            crate::nat::NatHolder::Untracked,
            &mut secondary_counter,
        ) {
            crate::nat::SourceNatLookup::Matched(nat) => nat,
            other => panic!("second allocator must mint the same lease: {other:?}"),
        };
        assert_eq!(secondary_nat.rewrite_src, Some(public_ip));
        assert_eq!(secondary_nat.rewrite_src_port, Some(public_port));
        crate::nat::release_source_nat_allocation(
            &coordinator.forwarding.iface_nat_allocators,
            &secondary_rules,
            &private_key,
            secondary_nat,
            false,
            now_ns + 3,
        );
        let allocator_b = secondary_rules[0].pool_allocator.clone();
        assert_ne!(
            allocator_a.debug_shared_identity(),
            allocator_b.debug_shared_identity()
        );
        coordinator
            .forwarding
            .source_nat_rules
            .push(secondary_rules[0].clone());
        coordinator
            .forwarding
            .source_nat_rules
            .extend(crate::nat::parse_source_nat_rules(&[
            crate::SourceNATRuleSnapshot {
                name: "remote-snat-reply".to_string(),
                from_zone: "lan".to_string(),
                to_zone: "wan".to_string(),
                source_addresses: vec!["0.0.0.0/0".to_string()],
                pool_name: "remote-snat-reply".to_string(),
                pool_addresses: vec!["198.51.100.2/32".to_string()],
                port_low: 50_001,
                port_high: 50_257,
                ..crate::SourceNATRuleSnapshot::default()
            },
        ]));
        coordinator.publish_runtime_view();

        let inbound_key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            dst_ip: public_ip,
            src_port: 443,
            dst_port: public_port,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        let inbound_nat = NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))),
            rewrite_src_port: Some(50_001),
            rewrite_dst: Some(private_key.src_ip),
            rewrite_dst_port: Some(private_key.src_port),
            ..NatDecision::default()
        };
        let mut entry = synced_entry(inbound_key.clone(), inbound_nat, 1, 701);
        entry.metadata.ingress_zone = 1;
        entry.metadata.egress_zone = 2;
        install_test_conntrack_map(&coordinator);
        assert_eq!(
            coordinator
                .session_domain
                .upsert_synced_session_mirror(entry.clone()),
            SyncedImportOutcome::Applied
        );
        let stored_hold = |coordinator: &Coordinator| {
            (coordinator.session_domain.sessions.synced).lock_recover_for_test()
                .get(&inbound_key)
                .and_then(|stored| stored.persistent_lease_hold)
        };
        let hold_a =
            stored_hold(&coordinator).expect("first coordinator import records allocator A's hold");
        let inbound_flows = |allocator: &crate::nat::PortAllocator| {
            allocator
                .debug_persistent_lease_for_flow(&lease_flow, permit)
                .map(|lease| lease.inbound_flows)
        };
        assert_eq!(inbound_flows(&allocator_a), Some(1));
        assert_eq!(inbound_flows(&allocator_b), Some(0));

        entry.generation = 2;
        entry.session_id = 702;
        assert_eq!(
            coordinator
                .session_domain
                .upsert_synced_session_mirror(entry.clone()),
            SyncedImportOutcome::Applied
        );
        assert_eq!(stored_hold(&coordinator), Some(hold_a));
        assert_eq!(
            inbound_flows(&allocator_a),
            Some(1),
            "same-owner coordinator refresh keeps one inbound reference"
        );

        {
            let _record_guard = take_conntrack_publish_guard();
            let _override_guard = override_conntrack_publish_results_for_test(&[
                ConntrackPublishResult::Written,
                ConntrackPublishResult::KernelError,
            ]);
            entry.generation = 3;
            entry.session_id = 703;
            assert_eq!(
                coordinator
                    .session_domain
                    .upsert_synced_session_mirror(entry.clone()),
                SyncedImportOutcome::RejectedMirrorPublish
            );
        }
        assert_eq!(stored_hold(&coordinator), Some(hold_a));
        assert_eq!(
            inbound_flows(&allocator_a),
            Some(1),
            "strict-mirror rollback must preserve the incumbent hold"
        );
        let secondary_rule_index = coordinator
            .forwarding
            .source_nat_rules
            .iter()
            .position(|rule| {
                rule.pool_allocator.debug_shared_identity() == allocator_b.debug_shared_identity()
            })
            .expect("secondary pool rule remains present");
        coordinator
            .forwarding
            .source_nat_rules
            .swap(0, secondary_rule_index);
        coordinator.publish_runtime_view();
        {
            let _record_guard = take_conntrack_publish_guard();
            let _override_guard = override_conntrack_publish_results_for_test(&[
                ConntrackPublishResult::Written,
                ConntrackPublishResult::KernelError,
            ]);
            assert_eq!(
                coordinator
                    .session_domain
                    .upsert_synced_session_mirror(entry.clone()),
                SyncedImportOutcome::RejectedMirrorPublish
            );
        }
        assert_eq!(
            stored_hold(&coordinator),
            Some(hold_a),
            "failed owner migration keeps the incumbent owner"
        );
        assert_eq!(inbound_flows(&allocator_a), Some(1));
        assert_eq!(inbound_flows(&allocator_b), Some(0));

        assert_eq!(
            coordinator
                .session_domain
                .upsert_synced_session_mirror(entry.clone()),
            SyncedImportOutcome::Applied
        );
        let hold_b = stored_hold(&coordinator)
            .expect("successful owner migration records allocator B's hold");
        assert_ne!(hold_a, hold_b);
        assert_eq!(inbound_flows(&allocator_a), Some(0));
        assert_eq!(inbound_flows(&allocator_b), Some(1));

        entry.generation = 4;
        entry.session_id = 704;
        assert_eq!(
            coordinator
                .session_domain
                .upsert_synced_session_mirror(entry),
            SyncedImportOutcome::Applied
        );
        assert_eq!(stored_hold(&coordinator), Some(hold_b));
        assert_eq!(
            inbound_flows(&allocator_b),
            Some(1),
            "same-owner refresh after migration stays balanced"
        );

        coordinator
            .session_domain
            .delete_synced_session(inbound_key, false);
        assert_eq!(
            inbound_flows(&allocator_b),
            Some(0),
            "final coordinator delete releases the migrated hold once"
        );
    }

    #[test]
    fn local_publication_demotion_and_peer_refresh_own_distinct_holds_17683() {
        assert_local_publication_demotion_distinct_holds_17683(true);
    }

    #[test]
    fn local_publication_demotion_delete_without_refresh_keeps_worker_hold_17683() {
        assert_local_publication_demotion_distinct_holds_17683(false);
    }

    fn assert_local_publication_demotion_distinct_holds_17683(peer_refresh: bool) {
        let (coordinator, _commands) =
            worker_registered_coordinator(persistent_snat_forwarding(false));
        let now_ns = monotonic_nanos();
        let private_key = v4_key();
        let local_nat = reserve_local_with_holder(
            &coordinator,
            &private_key,
            crate::nat::NatHolder::Untracked,
            now_ns,
        );
        let public_ip = local_nat
            .rewrite_src
            .expect("fixture allocates a public address");
        let public_port = local_nat
            .rewrite_src_port
            .expect("fixture allocates a public port");
        crate::nat::release_source_nat_allocation(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &private_key,
            local_nat,
            false,
            now_ns + 1,
        );

        let inbound_key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: private_key.dst_ip,
            dst_ip: public_ip,
            src_port: private_key.dst_port,
            dst_port: public_port,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        let inbound_nat = NatDecision {
            rewrite_dst: Some(private_key.src_ip),
            rewrite_dst_port: Some(private_key.src_port),
            ..NatDecision::default()
        };
        let rules = &coordinator.forwarding.source_nat_rules;
        let worker_hold = crate::nat::acquire_persistent_inbound_for_synced(
            rules,
            &inbound_key,
            inbound_nat,
            false,
            now_ns + 2,
        )
        .expect("local worker owns the initial inbound reference");
        let lease_flow = source_nat_flow(&private_key, local_nat);
        let allocator = &rules[0].pool_allocator;
        let inbound_flows = || {
            allocator
                .debug_persistent_lease_for_flow(
                    &lease_flow,
                    crate::nat::PersistentNatPermit::AnyRemoteHost,
                )
                .map(|lease| lease.inbound_flows)
        };

        let mut local_entry = synced_entry(inbound_key.clone(), inbound_nat, 0, 17_683);
        local_entry.origin = crate::session::SessionOrigin::ForwardFlow;
        local_entry.persistent_lease_hold = Some(worker_hold);
        let mut worker_sessions = crate::session::SessionTable::new();
        assert!(
            worker_sessions.upsert_synced_with_origin(
            local_entry.clone().into_session_install(now_ns + 3),
            true,
            )
        );
        local_entry.persistent_lease_hold = worker_sessions.persistent_lease_hold_for(&inbound_key);
        assert_eq!(local_entry.persistent_lease_hold, Some(worker_hold));

        let unrelated_hold = crate::nat::acquire_persistent_inbound_for_synced(
            rules,
            &inbound_key,
            inbound_nat,
            false,
            now_ns + 4,
        )
        .expect("unrelated live session shares the persistent lease");
        let mut unrelated_key = inbound_key.clone();
        unrelated_key.src_ip = IpAddr::V4(Ipv4Addr::new(172, 16, 99, 10));
        unrelated_key.src_port = 54_321;
        let mut unrelated_entry = synced_entry(unrelated_key.clone(), inbound_nat, 0, 17_684);
        unrelated_entry.origin = crate::session::SessionOrigin::ForwardFlow;
        unrelated_entry.persistent_lease_hold = Some(unrelated_hold);
        let mut unrelated_sessions = crate::session::SessionTable::new();
        assert!(
            unrelated_sessions
                .upsert_synced_with_origin(unrelated_entry.into_session_install(now_ns + 5), true,)
        );
        assert_eq!(inbound_flows(), Some(2));

        // Local publication copies the worker's token. RG demotion only
        // changes shared origin; it must not turn that copied token into a
        // coordinator-owned reference.
        publish_seeded_shared_entry(&coordinator, &local_entry);
        crate::afxdp::shared_ops::demote_shared_owner_rgs(
            &coordinator.session_domain.sessions.synced,
            &coordinator.session_domain.sessions.nat,
            &coordinator.session_domain.sessions.forward_wire,
            &coordinator.session_domain.sessions.owner_rg_indexes,
            &coordinator.forwarding,
            &coordinator.session_domain.dynamic_neighbors,
            &[1],
        );
        let demoted = (coordinator.session_domain.sessions.synced).lock_recover_for_test()
            .get(&inbound_key)
            .cloned()
            .expect("demotion preserves shared authority");
        assert_eq!(demoted.origin, crate::session::SessionOrigin::SyncImport);
        assert_eq!(demoted.persistent_lease_hold, Some(worker_hold));
        assert_eq!(
            demoted.persistent_lease_hold.expect("local hold").owner,
            crate::nat::PersistentLeaseOwner::LocalWorker
        );

        if peer_refresh {
            let mut peer_refresh = demoted;
            peer_refresh.generation = 1;
            peer_refresh.session_id = 17_685;
            assert_eq!(
                coordinator
                    .session_domain
                    .upsert_synced_session(peer_refresh),
                SyncedImportOutcome::Applied
            );
            let imported = (coordinator.session_domain.sessions.synced).lock_recover_for_test()
                .get(&inbound_key)
                .cloned()
                .expect("peer refresh remains shared authority");
            let coordinator_hold = imported
                .persistent_lease_hold
                .expect("coordinator acquired its independent reference");
            assert_eq!(
                coordinator_hold.owner,
                crate::nat::PersistentLeaseOwner::CoordinatorImported
            );
            assert_eq!(inbound_flows(), Some(3));
        } else {
            assert_eq!(
                inbound_flows(),
                Some(2),
                "without peer refresh only the worker and unrelated holds exist"
            );
        }

        coordinator
            .session_domain
            .delete_synced_session(inbound_key.clone(), false);
        assert_eq!(
            inbound_flows(),
            Some(2),
            "coordinator delete must not consume the worker-owned hold"
        );
        assert_eq!(
            worker_sessions.persistent_lease_hold_for(&inbound_key),
            Some(worker_hold),
            "the worker still owns its published local reference"
        );

        worker_sessions.delete(&inbound_key);
        assert!(crate::nat::release_recorded_persistent_inbound_hold(
            rules,
            worker_hold,
            now_ns + 6,
        ));
        assert_eq!(
            inbound_flows(),
            Some(1),
            "worker teardown leaves the unrelated live session's reference"
        );
        assert_eq!(
            unrelated_sessions.persistent_lease_hold_for(&unrelated_key),
            Some(unrelated_hold)
        );
        unrelated_sessions.delete(&unrelated_key);
        assert!(crate::nat::release_recorded_persistent_inbound_hold(
            rules,
            unrelated_hold,
            now_ns + 7,
        ));
        assert_eq!(inbound_flows(), Some(0));
    }

    #[test]
    fn rejected_replacement_keeps_revoked_incumbent_inbound_hold_17683() {
        use crate::afxdp::bpf_map::{
            ConntrackPublishResult, override_conntrack_publish_results_for_test,
            take_conntrack_publish_guard,
        };

        let (coordinator, _commands) =
            worker_registered_coordinator(persistent_snat_forwarding(false));
        let now_ns = monotonic_nanos();
        let private_key = v4_key();
        let local_nat = reserve_local_with_holder(
            &coordinator,
            &private_key,
            crate::nat::NatHolder::Untracked,
            now_ns,
        );
        let public_ip = local_nat
            .rewrite_src
            .expect("fixture allocates a public address");
        let public_port = local_nat
            .rewrite_src_port
            .expect("fixture allocates a public port");
        crate::nat::release_source_nat_allocation(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &private_key,
            local_nat,
            false,
            now_ns + 1,
        );

        let lease_flow = source_nat_flow(&private_key, local_nat);
        let allocator = &coordinator.forwarding.source_nat_rules[0].pool_allocator;
        let inbound_key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: private_key.dst_ip,
            dst_ip: public_ip,
            src_port: private_key.dst_port,
            dst_port: public_port,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        let inbound_nat = NatDecision {
            rewrite_dst: Some(private_key.src_ip),
            rewrite_dst_port: Some(private_key.src_port),
            ..NatDecision::default()
        };
        let mut incumbent = synced_entry(inbound_key.clone(), inbound_nat, 1, 17_683);
        incumbent.metadata.ingress_zone = 1;
        incumbent.metadata.egress_zone = 2;
        install_test_conntrack_map(&coordinator);
        assert_eq!(
            coordinator
                .session_domain
                .upsert_synced_session_mirror(incumbent),
            SyncedImportOutcome::Applied
        );
        let inbound_flows = || {
            allocator
                .debug_persistent_lease_for_flow(
                    &lease_flow,
                    crate::nat::PersistentNatPermit::AnyRemoteHost,
                )
                .map(|lease| lease.inbound_flows)
        };
        assert_eq!(inbound_flows(), Some(1));
        let incumbent_hold = (coordinator.session_domain.sessions.synced).lock_recover_for_test()
            .get(&inbound_key)
            .and_then(|stored| stored.persistent_lease_hold)
            .expect("import records the incumbent's exact lease hold");

        assert_eq!(allocator.clear_persistent_leases(now_ns + 2), 1);
        assert_eq!(inbound_flows(), Some(1), "clear retains the active hold");

        let mut replacement = synced_entry(inbound_key.clone(), NatDecision::default(), 2, 17_684);
        replacement.metadata.ingress_zone = 1;
        replacement.metadata.egress_zone = 2;
        {
            let _record_guard = take_conntrack_publish_guard();
            let _override_guard = override_conntrack_publish_results_for_test(&[
                ConntrackPublishResult::Written,
                ConntrackPublishResult::KernelError,
            ]);
            assert_eq!(
                coordinator
                    .session_domain
                    .upsert_synced_session_mirror(replacement),
                SyncedImportOutcome::RejectedMirrorPublish
            );
        }
        let stored = (coordinator.session_domain.sessions.synced).lock_recover_for_test()
            .get(&inbound_key)
            .cloned()
            .expect("rejected replacement leaves the incumbent authoritative");
        assert_eq!(stored.session_id, 17_683);
        assert_eq!(stored.persistent_lease_hold, Some(incumbent_hold));
        assert_eq!(
            inbound_flows(),
            Some(1),
            "rollback must not reacquire the revoked incumbent or lose its reference"
        );

        coordinator
            .session_domain
            .delete_synced_session(inbound_key, false);
        assert_eq!(
            inbound_flows(),
            Some(0),
            "the authoritative incumbent's teardown consumes its own reference"
        );
    }

    fn assert_strict_mirror_replay_restores_imported_lease(address_only: bool) {
        const PEER_REMAINING_NS: u64 = 45_000_000_000;
        const PEER_TIMEOUT_NS: u64 = 60_000_000_000;
        const LOCAL_TIMEOUT_NS: u64 = 300_000_000_000;
        const PEER_PORT: u16 = 51_010;
        const REPLACEMENT_PORT: u16 = 52_010;
        let peer_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2));
        let replacement_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 3));
        let imported_at_ns = monotonic_nanos();

        let (coordinator, commands) =
            worker_registered_coordinator(persistent_snat_forwarding(address_only));
        let key = v4_key();
        assert!(
            coordinator.forwarding.source_nat_rules[0]
                .pool_allocator
                .same_allocator(&coordinator.forwarding.source_nat_rules[1].pool_allocator),
            "both zone rules must share the allocator to displace the incumbent"
        );
        let peer_port = if address_only {
            key.src_port
        } else {
            PEER_PORT
        };
        assert_eq!(
            coordinator
                .import_idle_persistent_leases(
                    &[crate::afxdp::PoolIdleLease {
                        pool: crate::afxdp::LeasePoolId::Source("p".to_string()),
                        pool_name: "p".to_string(),
                        lease: crate::nat::IdleLeaseRecord {
                            protocol: key.protocol,
                            src_ip: key.src_ip,
                            src_port: key.src_port,
                            routing_scope: key.routing_domain,
                            egress_scope: 0,
                            mint_from_zone: None,
                            remote: None,
                            permit_any_remote: false,
                            permitted_remotes: Vec::new(),
                            translated_ip: peer_ip,
                            translated_port: peer_port,
                            address_only,
                            deterministic: false,
                            deterministic_identity: None,
                            remaining_ns: PEER_REMAINING_NS,
                            timeout_ns: PEER_TIMEOUT_NS,
                        },
                    }],
                    imported_at_ns,
                )
                .installed,
            1
        );

        // Adopt the peer lease locally, with both worker holders. A same-key
        // peer replacement matches a second, non-persistent rule over the same
        // pool and chooses a distinct accepted tuple, forcing actual incumbent
        // displacement before strict-mirror publication refuses it.
        let first_local_reserve_ns = imported_at_ns + 1_000;
        let local_nat = reserve_local_with_holder(
            &coordinator,
            &key,
            crate::nat::NatHolder::Worker(0),
            first_local_reserve_ns,
        );
        assert_eq!(local_nat.rewrite_src, Some(peer_ip));
        assert_eq!(
            local_nat.rewrite_src_port,
            (!address_only).then_some(PEER_PORT)
        );
        let second_local_reserve_ns = first_local_reserve_ns + 1_000;
        assert_eq!(
            reserve_local_with_holder(
                &coordinator,
                &key,
                crate::nat::NatHolder::Worker(1),
                second_local_reserve_ns,
            ),
            local_nat
        );
        let local_flow = source_nat_flow(&key, local_nat);
        let permit = crate::nat::PersistentNatPermit::AnyRemoteHost;
        let source_allocator = &coordinator.forwarding.source_nat_rules[0].pool_allocator;
        assert_eq!(
            source_allocator.holder_mask_for_flow(&local_flow),
            Some(0b11)
        );
        if !address_only {
            assert!(source_allocator.debug_is_port_occupied(0, PEER_PORT));
        }
        let before_replay = source_allocator
            .debug_persistent_lease_for_flow(&local_flow, permit)
            .expect("the local flow still references the imported lease");
        assert!(before_replay.imported);
        assert_eq!(before_replay.timeout_ns, PEER_TIMEOUT_NS);
        assert_eq!(before_replay.active_flows, 1);
        assert_eq!(before_replay.translated.ip, peer_ip);
        assert_eq!(before_replay.translated.port, peer_port);

        let mut previous = synced_entry(key.clone(), local_nat, 5, 510);
        previous.origin = crate::session::SessionOrigin::ForwardFlow;
        publish_seeded_shared_entry(&coordinator, &previous);

        let replacement_nat = NatDecision {
            rewrite_src: Some(replacement_ip),
            rewrite_src_port: (!address_only).then_some(REPLACEMENT_PORT),
            ..local_nat
        };
        let mut replacement = synced_entry(key.clone(), replacement_nat, 6, 511);
        replacement.metadata.ingress_zone = 3;
        let mut refused_mirror_promotions = 0;
        assert_eq!(
            coordinator
                .session_domain
                .upsert_synced_session_mirror(replacement.clone()),
            SyncedImportOutcome::RejectedMirrorPublish
        );
        assert_eq!(
            source_allocator.holder_mask_for_flow(&local_flow),
            Some(0b11),
            "strict-mirror refusal must replay both displaced incumbent holders"
        );
        let after_replay = source_allocator
            .debug_persistent_lease_for_flow(&local_flow, permit)
            .expect("the incumbent persistent lease is restored");
        refused_mirror_promotions += (!after_replay.imported) as usize;
        assert!(
            after_replay.imported,
            "first strict-mirror refusal must not promote the imported lease"
        );
        assert_eq!(
            after_replay, before_replay,
            "replay restores the complete imported expiry/completion snapshot"
        );
        assert_eq!(after_replay.translated.ip, peer_ip);
        assert_eq!(after_replay.translated.port, peer_port);
        if !address_only {
            assert!(source_allocator.debug_is_port_occupied(0, PEER_PORT));
        }
        let stored = (coordinator.session_domain.sessions.synced).lock_recover_for_test()
            .get(&key)
            .cloned()
            .expect("the local authority survives mirror refusal");
        assert!(!stored.origin.is_peer_synced());
        assert_eq!(stored.generation, 5);
        assert!(worker_queue::lock_recover(&commands).is_empty());
        assert_eq!(coordinator.mirror_restore_failed_total(), 0);

        // A same-tuple replacement does not evict the incumbent, but still
        // carries its reservation snapshot through strict refusal. Metadata
        // restore must recognize the unchanged lease as a successful no-op.
        let mut same_tuple_replacement = synced_entry(key.clone(), local_nat, 7, 512);
        same_tuple_replacement.metadata.ingress_zone = 3;
        assert_eq!(
            coordinator
                .session_domain
                .upsert_synced_session_mirror(same_tuple_replacement),
            SyncedImportOutcome::RejectedMirrorPublish
        );
        assert_eq!(
            source_allocator.holder_mask_for_flow(&local_flow),
            Some(0b11)
        );
        let after_same_tuple_refusal = source_allocator
            .debug_persistent_lease_for_flow(&local_flow, permit)
            .expect("same-tuple refusal leaves the incumbent lease intact");
        refused_mirror_promotions += (!after_same_tuple_refusal.imported) as usize;
        assert_eq!(after_same_tuple_refusal, before_replay);
        assert!(
            after_same_tuple_refusal.imported,
            "same-tuple strict-mirror refusal must not promote the imported lease"
        );
        assert_eq!(
            coordinator.mirror_restore_failed_total(),
            0,
            "an unchanged same-tuple lease snapshot restores without failure"
        );

        // Rolling back the re-adopted local flow after replay returns exactly
        // to the imported idle lifetime; neither holder-mask nor metadata
        // replay may consume the local promotion marker.
        let rollback_at_ns = monotonic_nanos();
        crate::nat::rollback_source_nat_allocation_for_worker(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &key,
            local_nat,
            false,
            rollback_at_ns,
            0,
        );
        assert_eq!(
            source_allocator.holder_mask_for_flow(&local_flow),
            Some(0b10)
        );
        crate::nat::rollback_source_nat_allocation_for_worker(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &key,
            local_nat,
            false,
            rollback_at_ns + 1,
            1,
        );
        assert_eq!(source_allocator.holder_mask_for_flow(&local_flow), None);
        let idle_after_rollback = source_allocator
            .debug_persistent_lease_for_flow(&local_flow, permit)
            .expect("the failed adoption leaves the imported lease installed");
        assert!(idle_after_rollback.imported);
        assert_eq!(idle_after_rollback.active_flows, 0);
        assert_eq!(idle_after_rollback.completed_flows, 0);
        assert!(!idle_after_rollback.activation_saw_completion);
        assert_eq!(idle_after_rollback.timeout_ns, PEER_TIMEOUT_NS);
        assert_eq!(
            idle_after_rollback.expires_at_ns,
            imported_at_ns + PEER_REMAINING_NS
        );
        let display_at_ns = rollback_at_ns + 2;
        let rolled_back = coordinator.export_display_persistent_leases(display_at_ns);
        assert_eq!(rolled_back.len(), 1);
        assert_eq!(rolled_back[0].lease.active_flows, 0);
        assert_eq!(rolled_back[0].lease.timeout_ns, PEER_TIMEOUT_NS);
        assert_eq!(
            rolled_back[0].lease.remaining_ns,
            (imported_at_ns + PEER_REMAINING_NS).saturating_sub(display_at_ns)
        );
        assert!(
            coordinator
                .export_idle_persistent_leases(display_at_ns)
                .is_empty(),
            "the rolled-back imported lease must remain non-exportable"
        );

        // Repeat, then complete normally. The restored per-flow marker must
        // promote only when both incumbent worker holders release successfully.
        let second_adoption_ns = monotonic_nanos();
        let promoted_nat = reserve_local_with_holder(
            &coordinator,
            &key,
            crate::nat::NatHolder::Worker(0),
            second_adoption_ns,
        );
        assert_eq!(promoted_nat, local_nat);
        reserve_local_with_holder(
            &coordinator,
            &key,
            crate::nat::NatHolder::Worker(1),
            second_adoption_ns + 1,
        );
        let before_second_replay = source_allocator
            .debug_persistent_lease_for_flow(&local_flow, permit)
            .expect("the second adoption is active");
        assert_eq!(
            coordinator
                .session_domain
                .upsert_synced_session_mirror(replacement),
            SyncedImportOutcome::RejectedMirrorPublish
        );
        assert_eq!(
            source_allocator.holder_mask_for_flow(&local_flow),
            Some(0b11),
            "the second refusal must replay the re-adopted worker holders"
        );
        let after_second_refusal = source_allocator
            .debug_persistent_lease_for_flow(&local_flow, permit)
            .expect("the second incumbent is restored");
        refused_mirror_promotions += (!after_second_refusal.imported) as usize;
        assert_eq!(after_second_refusal, before_second_replay);
        assert!(
            after_second_refusal.imported,
            "second strict-mirror refusal must not promote the imported lease"
        );
        assert_eq!(
            refused_mirror_promotions, 0,
            "all three strict-mirror refusals must leave the imported lease unpromoted"
        );
        let release_at_ns = monotonic_nanos();
        crate::nat::release_source_nat_allocation_for_worker(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &key,
            promoted_nat,
            false,
            release_at_ns,
            0,
        );
        assert_eq!(
            source_allocator.holder_mask_for_flow(&local_flow),
            Some(0b10)
        );
        crate::nat::release_source_nat_allocation_for_worker(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &key,
            promoted_nat,
            false,
            release_at_ns + 1,
            1,
        );
        let promoted = coordinator.export_idle_persistent_leases(release_at_ns + 2);
        // #14322 exports one row per egress-scope grant bucket. The peer's
        // legacy unscoped grant and local lan->wan grant are two rows for one
        // persistent lease, not duplicate promotions of that lease.
        assert_eq!(
            promoted.len(),
            2,
            "one promoted lease has one exported record per permission scope"
        );
        assert_eq!(promoted[0].pool, promoted[1].pool);
        for record in &promoted {
            assert_eq!(record.pool_name, "p");
            assert_eq!(record.lease.protocol, key.protocol);
            assert_eq!(record.lease.src_ip, key.src_ip);
            assert_eq!(record.lease.src_port, key.src_port);
            assert_eq!(record.lease.routing_scope, key.routing_domain);
            assert_eq!(record.lease.translated_ip, peer_ip);
            assert_eq!(record.lease.translated_port, peer_port);
            assert_eq!(record.lease.address_only, address_only);
            assert_eq!(record.lease.timeout_ns, LOCAL_TIMEOUT_NS);
        }
        let imported_scope = promoted
            .iter()
            .find(|record| record.lease.egress_scope == 0)
            .expect("peer's imported unscoped permission remains represented");
        assert!(!imported_scope.lease.permit_any_remote);
        assert_eq!(imported_scope.lease.mint_from_zone, None);
        let local_scope = promoted
            .iter()
            .find(|record| record.lease.egress_scope != 0)
            .expect("completed local flow adds its scoped permission");
        assert!(local_scope.lease.permit_any_remote);
        assert_eq!(local_scope.lease.mint_from_zone.as_deref(), Some("lan"));
        assert_ne!(
            imported_scope.lease.egress_scope,
            local_scope.lease.egress_scope
        );
        assert_eq!(source_allocator.holder_mask_for_flow(&local_flow), None);
        let local_owned = source_allocator
            .debug_persistent_lease_for_flow(&local_flow, permit)
            .expect("successful release preserves the idle local lease");
        assert!(!local_owned.imported);
        assert_eq!(local_owned.timeout_ns, LOCAL_TIMEOUT_NS);
        assert_eq!(local_owned.completed_flows, 1);
    }

    #[test]
    fn strict_mirror_refusal_replays_imported_lease_and_holder_mask_11476_10789_f4() {
        for address_only in [false, true] {
            assert_strict_mirror_replay_restores_imported_lease(address_only);
        }
    }

    #[test]
    fn reverse_mirror_refusal_restores_exact_previous_bpf_snapshot_10788() {
        use crate::afxdp::bpf_map::{
            ConntrackPublishResult, conntrack_publishes, conntrack_row_for_test,
            override_conntrack_publish_results_for_test, take_conntrack_publish_guard,
        };

        let (coordinator, _commands) = worker_registered_coordinator(nat64_forwarding());
        install_test_conntrack_map(&coordinator);
        let key = nat64_key();
        let previous = synced_entry(key.clone(), translated_nat64(51_003), 5, 505);
        reserve_nat64_translation(&coordinator, &previous);
        publish_seeded_shared_entry(&coordinator, &previous);
        assert_eq!(
            coordinator
                .session_domain
                .publish_mirror_only(&previous),
            ConntrackPublishResult::Written
        );
        let current = synced_entry(key, translated_nat64(51_003), 6, 606);
        let _record_guard = take_conntrack_publish_guard();
        let _override_guard = override_conntrack_publish_results_for_test(&[
            ConntrackPublishResult::Written,
            ConntrackPublishResult::KernelError,
        ]);

        assert_eq!(
            coordinator
                .session_domain
                .upsert_synced_session_mirror(current),
            SyncedImportOutcome::RejectedMirrorPublish
        );
        let records = conntrack_publishes();
        assert_eq!(records.len(), 2, "forward and reverse refusal only");
        assert_eq!(
            records
                .iter()
                .map(|record| record.result)
                .collect::<Vec<_>>(),
            vec![
                Some(ConntrackPublishResult::Written),
                Some(ConntrackPublishResult::KernelError),
            ]
        );
        let restored = conntrack_row_for_test(&previous.key).expect("snapshot row restored");
        assert_eq!(restored.key, previous.key);
        assert_eq!(restored.nat, previous.decision.nat);
        assert!(!restored.is_reverse);
        assert_eq!(restored.ingress_zone, previous.metadata.ingress_zone);
        assert_eq!(restored.egress_zone, previous.metadata.egress_zone);
        assert_eq!(restored.ingress_ifindex, previous.metadata.ingress_ifindex);
        assert_eq!(restored.ingress_vlan_id, previous.metadata.ingress_vlan_id);
        assert_eq!(restored.session_id, previous.session_id);
        assert!(restored.cluster_synced);
        assert_eq!(coordinator.mirror_restore_republished_total(), 1);
        assert_eq!(coordinator.mirror_restore_failed_total(), 0);
    }

    #[test]
    fn reverse_mirror_refusal_restores_actual_last_writer_for_bare_tuple_10788() {
        use crate::afxdp::bpf_map::{
            ConntrackPublishResult, conntrack_publishes, conntrack_row_for_test,
            override_conntrack_publish_results_for_test, take_conntrack_publish_guard,
        };

        let (coordinator, _commands) = worker_registered_coordinator(nat64_forwarding());
        install_test_conntrack_map(&coordinator);
        let mut key_a = nat64_key();
        key_a.routing_domain = 1;
        let mut key_b = nat64_key();
        key_b.routing_domain = 2;
        let mut key_c = nat64_key();
        key_c.routing_domain = 3;
        let entry_a = synced_entry(key_a, translated_nat64(51_007), 1, 707);
        let entry_b = synced_entry(key_b, translated_nat64(51_008), 1, 808);
        publish_seeded_shared_entry(&coordinator, &entry_a);
        publish_seeded_shared_entry(&coordinator, &entry_b);
        assert_eq!(
            coordinator
                .session_domain
                .publish_mirror_only(&entry_a),
            ConntrackPublishResult::Written
        );
        assert_eq!(
            coordinator
                .session_domain
                .publish_mirror_only(&entry_b),
            ConntrackPublishResult::Written
        );
        let current = synced_entry(key_c.clone(), translated_nat64(51_009), 1, 909);
        let _record_guard = take_conntrack_publish_guard();
        let _override_guard = override_conntrack_publish_results_for_test(&[
            ConntrackPublishResult::Written,
            ConntrackPublishResult::KernelError,
        ]);

        assert_eq!(
            coordinator
                .session_domain
                .upsert_synced_session_mirror(current),
            SyncedImportOutcome::RejectedMirrorPublish
        );
        assert_eq!(conntrack_publishes().len(), 2);
        let restored = conntrack_row_for_test(&key_c).expect("the bare-tuple row remains");
        assert_eq!(restored.key, entry_b.key);
        assert_eq!(restored.nat, entry_b.decision.nat);
        assert_eq!(restored.session_id, entry_b.session_id);
        assert_eq!(coordinator.mirror_restore_republished_total(), 1);
        assert_eq!(coordinator.mirror_restore_failed_total(), 0);
        assert!(
            !(coordinator.session_domain.sessions.synced).lock_recover_for_test().contains_key(&key_c),
            "strict refusal must not publish C as shared authority"
        );
    }

    #[test]
    fn strict_mirror_refusal_touches_no_session_map_or_prewarm_state_10788() {
        use crate::afxdp::bpf_map::{
            OwnedFd, RECORDER_ONLY_MAP_FD, clear_session_map_writes, session_map_row,
            session_map_writes,
        };

        let (coordinator, _commands) = worker_registered_coordinator(nat64_forwarding());
        coordinator
            .bpf_maps
            .store(Arc::new(crate::afxdp::coordinator::BpfMaps {
                session_map_fd: Some(OwnedFd {
                    fd: RECORDER_ONLY_MAP_FD,
                }),
                ..Default::default()
            }));
        let key = v4_key();
        let nat = NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2))),
            rewrite_src_port: Some(51_005),
            ..NatDecision::default()
        };
        let entry = synced_entry(key.clone(), nat, 1, 105);
        let prewarm_before = lock_shared_recover(
            &coordinator
                .session_domain
                .sessions
                .owner_rg_indexes
                .reverse_prewarm_sessions,
        )
        .clone();
        clear_session_map_writes();

        assert_eq!(
            coordinator
                .session_domain
                .upsert_synced_session_mirror(entry),
            SyncedImportOutcome::RejectedMirrorPublish
        );
        assert!(
            session_map_writes().is_empty(),
            "the refused import must not write a session-map row"
        );
        assert_eq!(
            coordinator
                .steering_owners
                .owner_count(&session_map_row(&key)),
            0,
            "the refused import must not claim a session-map steering row"
        );
        let prewarm_after = lock_shared_recover(
            &coordinator
                .session_domain
                .sessions
                .owner_rg_indexes
                .reverse_prewarm_sessions,
        )
        .clone();
        assert_eq!(
            prewarm_after, prewarm_before,
            "a refused import must leave reverse-prewarm indexing unchanged"
        );
    }

    #[test]
    fn reverse_mirror_refusal_delete_fails_when_conntrack_map_is_absent_10788() {
        use crate::afxdp::bpf_map::{
            ConntrackPublishResult, conntrack_publishes,
            override_conntrack_publish_results_for_test, take_conntrack_publish_guard,
        };

        let (coordinator, _commands) = worker_registered_coordinator(nat64_forwarding());
        let entry = synced_entry(nat64_key(), translated_nat64(51_006), 1, 106);
        let _record_guard = take_conntrack_publish_guard();
        let _override_guard = override_conntrack_publish_results_for_test(&[
            ConntrackPublishResult::Written,
            ConntrackPublishResult::KernelError,
        ]);

        assert_eq!(
            coordinator
                .session_domain
                .upsert_synced_session_mirror(entry),
            SyncedImportOutcome::RejectedMirrorPublish
        );
        assert_eq!(conntrack_publishes().len(), 2);
        assert_eq!(coordinator.mirror_restore_deleted_total(), 0);
        assert_eq!(coordinator.mirror_restore_failed_total(), 1);
    }

    #[test]
    fn reverse_mirror_refusal_deletes_only_forward_row_when_no_snapshot_exists_10788() {
        use crate::afxdp::bpf_map::{
            ConntrackPublishResult, conntrack_row_for_test,
            override_conntrack_publish_results_for_test, take_conntrack_publish_guard,
        };

        let (coordinator, _commands) = worker_registered_coordinator(nat64_forwarding());
        install_test_conntrack_map(&coordinator);
        let key = nat64_key();
        let mut unrelated_key = key.clone();
        unrelated_key.src_port += 1;
        let unrelated = synced_entry(unrelated_key, translated_nat64(51_005), 1, 105);
        assert_eq!(
            coordinator
                .session_domain
                .publish_mirror_only(&unrelated),
            ConntrackPublishResult::Written
        );
        let entry = synced_entry(key.clone(), translated_nat64(51_006), 1, 106);
        let _record_guard = take_conntrack_publish_guard();
        let _override_guard = override_conntrack_publish_results_for_test(&[
            ConntrackPublishResult::Written,
            ConntrackPublishResult::KernelError,
        ]);

        assert_eq!(
            coordinator
                .session_domain
                .upsert_synced_session_mirror(entry),
            SyncedImportOutcome::RejectedMirrorPublish
        );
        assert!(
            conntrack_row_for_test(&key).is_none(),
            "the failed import's forward row must be deleted"
        );
        assert!(
            conntrack_row_for_test(&unrelated.key).is_some(),
            "rollback must preserve an unrelated bare tuple"
        );
        assert_eq!(coordinator.mirror_restore_deleted_total(), 1);
        assert_eq!(coordinator.mirror_restore_failed_total(), 0);
    }

    #[test]
    fn reverse_mirror_refusal_delete_fallback_runs_after_snapshot_restore_failure_10788() {
        use crate::afxdp::bpf_map::{
            ConntrackPublishResult, conntrack_row_for_test,
            force_conntrack_restore_failure_for_test, override_conntrack_publish_results_for_test,
            take_conntrack_publish_guard,
        };

        let (coordinator, _commands) = worker_registered_coordinator(nat64_forwarding());
        install_test_conntrack_map(&coordinator);
        let key = nat64_key();
        let previous = synced_entry(key.clone(), translated_nat64(51_003), 5, 505);
        reserve_nat64_translation(&coordinator, &previous);
        publish_seeded_shared_entry(&coordinator, &previous);
        assert_eq!(
            coordinator
                .session_domain
                .publish_mirror_only(&previous),
            ConntrackPublishResult::Written
        );
        let current = synced_entry(key.clone(), translated_nat64(51_003), 6, 606);
        let _record_guard = take_conntrack_publish_guard();
        let _restore_fail_guard = force_conntrack_restore_failure_for_test();
        let _override_guard = override_conntrack_publish_results_for_test(&[
            ConntrackPublishResult::Written,
            ConntrackPublishResult::KernelError,
        ]);

        assert_eq!(
            coordinator
                .session_domain
                .upsert_synced_session_mirror(current),
            SyncedImportOutcome::RejectedMirrorPublish
        );
        assert!(conntrack_row_for_test(&key).is_none());
        assert_eq!(coordinator.mirror_restore_deleted_total(), 1);
        assert_eq!(coordinator.mirror_restore_failed_total(), 1);
    }

    fn strict_refusal_with_gap_action(
        coordinator: &Coordinator,
        current: SyncedSessionEntry,
        gap_action: impl FnOnce() + Send,
    ) -> SyncedImportOutcome {
        let gap_worker = crate::nat::gap_barrier_11478::install();
        let outcome = std::thread::scope(|scope| {
            let worker = scope.spawn(move || gap_worker.run_at_gap(gap_action));
            let outcome = coordinator
                .session_domain
                .upsert_synced_session_mirror(current);
            worker.join().expect("the capture-gap worker must complete");
            outcome
        });
        assert!(
            crate::nat::gap_barrier_11478::fired(),
            "the strict import must reach the holder-capture seam"
        );
        crate::nat::gap_barrier_11478::uninstall();
        outcome
    }

    #[test]
    fn snat_capture_replace_captures_worker_release_in_gap_11478() {
        let (coordinator, _commands) = worker_registered_coordinator(nat64_forwarding());
        let key = v4_key();
        let previous_nat = NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2))),
            rewrite_src_port: Some(51_020),
            ..NatDecision::default()
        };
        let current_nat = NatDecision {
            rewrite_src: previous_nat.rewrite_src,
            rewrite_src_port: Some(51_021),
            ..NatDecision::default()
        };
        let previous = synced_entry(key.clone(), previous_nat, 5, 5_020);
        let allocator = &coordinator.forwarding.source_nat_rules[0].pool_allocator;
        for worker_id in [0, 1] {
            assert!(crate::nat::reserve_synced_source_nat_allocation_for_worker(
                &coordinator.forwarding.iface_nat_allocators,
                &coordinator.forwarding.source_nat_rules,
                &previous.key,
                previous_nat,
                false,
                None,
                1_000,
                worker_id,
        crate::nat::SyncedSourceNatDomains::default(),
    ));
        }
        publish_seeded_shared_entry(&coordinator, &previous);
        let current = synced_entry(key, current_nat, 6, 5_021);

        assert_eq!(
            strict_refusal_with_gap_action(&coordinator, current, || {
                crate::nat::release_source_nat_allocation_for_worker(
                    &coordinator.forwarding.iface_nat_allocators,
                    &coordinator.forwarding.source_nat_rules,
                    &previous.key,
                    previous_nat,
                    false,
                    2_000,
                    0,
                );
            }),
            SyncedImportOutcome::RejectedMirrorPublish
        );
        assert!(allocator.debug_is_port_occupied(0, 51_020));
        assert!(!allocator.debug_is_port_occupied(0, 51_021));

        crate::nat::release_source_nat_allocation_for_worker(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &previous.key,
            previous_nat,
            false,
            3_000,
            1,
        );
        assert!(
            !allocator.debug_is_port_occupied(0, 51_020),
            "the captured mask must exclude worker 0 after its gap release"
        );
    }

    #[test]
    fn nat64_capture_replace_captures_worker_release_in_gap_11478() {
        let (coordinator, _commands) = worker_registered_coordinator(nat64_forwarding());
        let key = nat64_key();
        let previous_nat = translated_nat64(51_030);
        let current_nat = previous_nat;
        let previous = synced_entry(key.clone(), previous_nat, 5, 5_030);
        let allocator = &coordinator.forwarding.nat64.prefixes[0].port_allocator;
        for worker_id in [0, 1] {
            assert!(crate::nat64::reserve_synced_nat64_allocation_for_worker(
                &coordinator.forwarding.nat64,
                &previous.key,
                previous_nat,
                false,
                1_000,
                worker_id,
            ));
        }
        publish_seeded_shared_entry(&coordinator, &previous);
        let current = synced_entry(key, current_nat, 6, 5_031);

        assert_eq!(
            strict_refusal_with_gap_action(&coordinator, current, || {
                crate::nat64::release_nat64_allocation_for_worker(
                    &coordinator.forwarding.nat64,
                    &previous.key,
                    previous_nat,
                    false,
                    2_000,
                    0,
                );
            }),
            SyncedImportOutcome::RejectedMirrorPublish
        );
        assert!(allocator.debug_is_port_occupied(0, 51_030));
        assert!(!allocator.debug_is_port_occupied(0, 51_031));

        crate::nat64::release_nat64_allocation_for_worker(
            &coordinator.forwarding.nat64,
            &previous.key,
            previous_nat,
            false,
            3_000,
            1,
        );
        assert!(
            allocator.debug_is_port_occupied(0, 51_030),
            "the final active release retains the idle BIB mapping"
        );
    }

    #[test]
    fn gap_upsert_or_is_included_in_replayed_snat_mask_11478() {
        let (coordinator, _commands) = worker_registered_coordinator(nat64_forwarding());
        let key = v4_key();
        let previous_nat = NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2))),
            rewrite_src_port: Some(51_040),
            ..NatDecision::default()
        };
        let current_nat = NatDecision {
            rewrite_src: previous_nat.rewrite_src,
            rewrite_src_port: Some(51_041),
            ..NatDecision::default()
        };
        let previous = synced_entry(key.clone(), previous_nat, 5, 5_040);
        let allocator = &coordinator.forwarding.source_nat_rules[0].pool_allocator;
        for worker_id in [0, 1] {
            assert!(crate::nat::reserve_synced_source_nat_allocation_for_worker(
                &coordinator.forwarding.iface_nat_allocators,
                &coordinator.forwarding.source_nat_rules,
                &previous.key,
                previous_nat,
                false,
                None,
                1_000,
                worker_id,
        crate::nat::SyncedSourceNatDomains::default(),
    ));
        }
        publish_seeded_shared_entry(&coordinator, &previous);
        let current = synced_entry(key, current_nat, 6, 5_041);

        assert_eq!(
            strict_refusal_with_gap_action(&coordinator, current, || {
                assert!(crate::nat::reserve_synced_source_nat_allocation_for_worker(
                    &coordinator.forwarding.iface_nat_allocators,
                    &coordinator.forwarding.source_nat_rules,
                    &previous.key,
                    previous_nat,
                    false,
                    None,
                    2_000,
                    2,
        crate::nat::SyncedSourceNatDomains::default(),
    ));
            }),
            SyncedImportOutcome::RejectedMirrorPublish
        );
        for (worker_id, now_ns) in [(0, 3_000), (1, 4_000)] {
            crate::nat::release_source_nat_allocation_for_worker(
                &coordinator.forwarding.iface_nat_allocators,
                &coordinator.forwarding.source_nat_rules,
                &previous.key,
                previous_nat,
                false,
                now_ns,
                worker_id,
            );
            assert!(
                allocator.debug_is_port_occupied(0, 51_040),
                "the gap upsert's holder bit must survive earlier worker releases"
            );
        }
        crate::nat::release_source_nat_allocation_for_worker(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &previous.key,
            previous_nat,
            false,
            5_000,
            2,
        );
        assert!(!allocator.debug_is_port_occupied(0, 51_040));
    }

    #[test]
    fn gap_upsert_or_is_included_in_replayed_nat64_mask_11478() {
        let (coordinator, _commands) = worker_registered_coordinator(nat64_forwarding());
        let key = nat64_key();
        let previous_nat = translated_nat64(51_050);
        let current_nat = previous_nat;
        let previous = synced_entry(key.clone(), previous_nat, 5, 5_050);
        let allocator = &coordinator.forwarding.nat64.prefixes[0].port_allocator;
        for worker_id in [0, 1] {
            assert!(crate::nat64::reserve_synced_nat64_allocation_for_worker(
                &coordinator.forwarding.nat64,
                &previous.key,
                previous_nat,
                false,
                1_000,
                worker_id,
            ));
        }
        publish_seeded_shared_entry(&coordinator, &previous);
        let current = synced_entry(key, current_nat, 6, 5_051);

        assert_eq!(
            strict_refusal_with_gap_action(&coordinator, current, || {
                assert!(crate::nat64::reserve_synced_nat64_allocation_for_worker(
                    &coordinator.forwarding.nat64,
                    &previous.key,
                    previous_nat,
                    false,
                    2_000,
                    2,
                ));
            }),
            SyncedImportOutcome::RejectedMirrorPublish
        );
        for (worker_id, now_ns) in [(0, 3_000), (1, 4_000)] {
            crate::nat64::release_nat64_allocation_for_worker(
                &coordinator.forwarding.nat64,
                &previous.key,
                previous_nat,
                false,
                now_ns,
                worker_id,
            );
            assert!(
                allocator.debug_is_port_occupied(0, 51_050),
                "the gap upsert's holder bit must survive earlier worker releases"
            );
        }
        crate::nat64::release_nat64_allocation_for_worker(
            &coordinator.forwarding.nat64,
            &previous.key,
            previous_nat,
            false,
            5_000,
            2,
        );
        assert!(
            allocator.debug_is_port_occupied(0, 51_050),
            "the final active release retains the idle BIB mapping"
        );
    }
    #[test]
    fn synced_import_rebinds_policy_counter_by_stable_rule_identity11070() {
        fn rule(name: &str, policy_id: u32) -> crate::PolicyRuleSnapshot {
            crate::PolicyRuleSnapshot {
                name: name.to_string(),
                policy_id,
                from_zone: "lan".to_string(),
                to_zone: "wan".to_string(),
                source_addresses: vec!["any".to_string()],
                destination_addresses: vec!["any".to_string()],
                applications: vec!["any".to_string()],
                action: "permit".to_string(),
                ..Default::default()
            }
        }

        let mut zones = rustc_hash::FxHashMap::default();
        zones.insert("lan".to_string(), 1);
        zones.insert("wan".to_string(), 2);
        let counter_store = crate::policy::PolicyCounterStore::default();
        let sender_policy = crate::policy::parse_policy_state_with_counters(
            "deny",
            &[rule("bee", 6)],
            &zones,
            &[],
            &counter_store,
        )
        .expect("sender policy");
        let sender_counter = sender_policy
            .hit_counter_by_idx(1)
            .cloned()
            .expect("sender rule counter");
        let mut forwarding = ForwardingState::default();
        forwarding.zone_name_to_id = zones.clone();
        forwarding.policy = crate::policy::parse_policy_state_with_counters(
            "deny",
            &[rule("aaa", 5), rule("bee", 6)],
            &zones,
            &[],
            &counter_store,
        )
        .expect("current policy");
        let current_counter = forwarding
            .policy
            .hit_counter_binding_by_stable_id("lan->wan/bee")
            .expect("current bee rule")
            .1
            .clone();
        let (coordinator, _) = worker_registered_coordinator(forwarding);

        let key = v4_key();
        let mut imported = synced_entry(key.clone(), NatDecision::default(), 1, 7_777);
        imported.metadata.policy_counter_idx = 1;
        imported.metadata.policy_counter = Some(sender_counter);
        imported.metadata.policy_id = 6;
        assert_eq!(
            coordinator.upsert_synced_session(imported),
            SyncedImportOutcome::Applied
        );
        {
            let sessions =
                (coordinator.sessions.synced).lock_recover_for_test();
            let stored = sessions.get(&key).expect("imported session");
            assert_eq!(
                stored.metadata.policy_counter_idx, 2,
                "bee moved behind aaa in the current policy ordering"
            );
            assert!(
                std::sync::Arc::ptr_eq(
                    stored
                        .metadata
                        .policy_counter
                        .as_ref()
                        .expect("bound counter"),
                    &current_counter,
                ),
                "the import must bind the current counter for bee"
            );
        }

        let mut unresolved_key = v4_key();
        unresolved_key.src_port += 1;
        let mut unresolved = synced_entry(unresolved_key.clone(), NatDecision::default(), 1, 7_778);
        unresolved.metadata.policy_counter_idx = 1;
        unresolved.metadata.policy_counter = Some(std::sync::Arc::new(
            crate::policy::PolicyRuleCounter::with_rule_id("lan->wan/deleted"),
        ));
        assert_eq!(
            coordinator.upsert_synced_session(unresolved),
            SyncedImportOutcome::Applied
        );
        let sessions = (coordinator.sessions.synced).lock_recover_for_test();
        let stored = sessions.get(&unresolved_key).expect("unresolved session");
        assert_eq!(
            stored.metadata.policy_counter_idx, 0,
            "an unknown stable ID must not retain a positional index"
        );
        assert!(stored.metadata.policy_counter.is_none());
    }

    // -------------------------------------------------------------------
    // #16575: an import whose UpsertSynced fan-out is refused (repair
    // debt) reserves Untracked; a peer delete whose push is then accepted
    // before the repair boundary must still release that reservation.
    // -------------------------------------------------------------------

    fn fill_worker_queue(commands: &Arc<crate::afxdp::WorkerCommandQueue>) {
        let mut pending = commands.lock().expect("worker commands");
        for i in 0..crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS {
            let mut filler = v4_key();
            filler.src_port = 30_000 + (i as u16 % 20_000);
            pending.push_back(WorkerCommand::DeleteSynced(filler));
        }
        assert_eq!(
            pending.len(),
            crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS,
            "fixture: queue must be at capacity so the import fan-out is refused"
        );
    }

    fn drain_worker_once(
        coordinator: &Coordinator,
        commands: &Arc<crate::afxdp::WorkerCommandQueue>,
        worker_sessions: &mut crate::session::SessionTable,
        scratch: &mut VecDeque<WorkerCommand>,
        worker_id: u32,
    ) {
        let dynamic_neighbors = Arc::new(crate::afxdp::ShardedNeighborMap::new());
        let results = crate::afxdp::session_glue::apply_worker_commands(
            commands,
            worker_sessions,
            crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &coordinator.forwarding,
            &std::collections::BTreeMap::new(),
            &dynamic_neighbors,
            worker_id,
            scratch,
        );
        let mut stale = Vec::new();
        let mut deleted = Vec::new();
        crate::afxdp::session_glue::apply_session_import_repairs(
            &results.session_import_repairs,
            &coordinator.sessions.synced,
            worker_sessions,
            crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
            &coordinator.forwarding,
            &std::collections::BTreeMap::new(),
            &dynamic_neighbors,
            &mut stale,
            &mut deleted,
            worker_id,
        );
    }

    /// DEFECT (SNAT): refused import + accepted delete -> PORT_HELD must
    /// become false. Pre-fix the Untracked record survives the delete and
    /// the repair boundary's shared-miss delete (no local entry).
    #[test]
    fn refused_import_then_accepted_delete_releases_untracked_snat_16575() {
        const WORKER_ID: u32 = 0;
        crate::afxdp::worker_queue::clear_session_import_repairs(WORKER_ID);
        let (coordinator, commands) = worker_registered_coordinator(nat64_forwarding());
        let key = v4_key();
        let nat = NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2))),
            rewrite_src_port: Some(51_075),
            ..NatDecision::default()
        };
        let entry = synced_entry(key.clone(), nat, 1, 7_575);
        fill_worker_queue(&commands);
        // #18792 (P1): non-PPTP synced import reserves `NatHolder::SharedAuthority`
        // without pushing `UpsertSynced` onto worker queues, so a full worker
        // queue does not block import or strand the port on delete.
        assert_eq!(
            coordinator.session_domain.upsert_synced_session(entry),
            SyncedImportOutcome::Applied,
            "#18792: non-PPTP import succeeds without worker queue push"
        );
        let alloc = &coordinator.forwarding.source_nat_rules[0].pool_allocator;
        assert!(
            alloc.debug_is_port_occupied(0, 51_075),
            "fixture: coordinator SharedAuthority reservation must hold the port"
        );
        {
            let mut pending = commands.lock().expect("worker commands");
            pending.pop_front();
        }
        coordinator
            .session_domain
            .delete_synced_session(key.clone(), false);
        assert!(
            !alloc.debug_is_port_occupied(0, 51_075),
            "#16575 / #18792: accepted delete must release SharedAuthority reservation when holders == 0"
        );
        let mut worker_sessions = crate::session::SessionTable::new();
        let mut scratch = VecDeque::new();
        for _ in 0..64 {
            if commands.lock().expect("commands").is_empty()
                && !crate::afxdp::worker_queue::has_session_import_repair_debt(WORKER_ID)
            {
                break;
            }
            drain_worker_once(
                &coordinator,
                &commands,
                &mut worker_sessions,
                &mut scratch,
                WORKER_ID,
            );
        }
        assert!(
            !alloc.debug_is_port_occupied(0, 51_075),
            "port must stay free after drain + repair boundary"
        );
        crate::afxdp::worker_queue::clear_session_import_repairs(WORKER_ID);
    }

    /// DEFECT (NAT64 twin): same interleaving on a NAT64 decision.
    #[test]
    fn refused_import_then_accepted_delete_releases_untracked_nat64_16575() {
        const WORKER_ID: u32 = 0;
        crate::afxdp::worker_queue::clear_session_import_repairs(WORKER_ID);
        let (coordinator, commands) = worker_registered_coordinator(nat64_forwarding());
        let key = nat64_key();
        let nat = translated_nat64(51_076);
        let entry = synced_entry(key.clone(), nat, 1, 7_576);
        fill_worker_queue(&commands);
        assert_eq!(
            coordinator.session_domain.upsert_synced_session(entry),
            SyncedImportOutcome::Applied
        );
        let flow = crate::nat::SourceNatFlowKey {
            protocol: key.protocol,
            src_ip: key.src_ip,
            dst_ip: nat.rewrite_dst.expect("nat64 dst"),
            src_port: key.src_port,
            dst_port: key.dst_port,
            routing_scope: 0,
        };
        let alloc = &coordinator.forwarding.nat64.prefixes[0].port_allocator;
        let permit = crate::nat::PersistentNatPermit::AnyRemoteHost;
        assert_eq!(
            alloc
                .debug_persistent_lease_for_flow(&flow, permit)
                .map(|l| l.active_flows),
            Some(1),
            "fixture: NAT64 Untracked reservation must hold one active flow"
        );
        {
            let mut pending = commands.lock().expect("worker commands");
            pending.pop_front();
        }
        coordinator
            .session_domain
            .delete_synced_session(key.clone(), false);
        assert_eq!(
            alloc
                .debug_persistent_lease_for_flow(&flow, permit)
                .map(|l| l.active_flows),
            Some(0),
            "#16575 NAT64: accepted delete stranded the holder-less NAT64 reservation"
        );
        let mut worker_sessions = crate::session::SessionTable::new();
        let mut scratch = VecDeque::new();
        for _ in 0..64 {
            if commands.lock().expect("commands").is_empty()
                && !crate::afxdp::worker_queue::has_session_import_repair_debt(WORKER_ID)
            {
                break;
            }
            drain_worker_once(
                &coordinator,
                &commands,
                &mut worker_sessions,
                &mut scratch,
                WORKER_ID,
            );
        }
        assert_eq!(
            alloc
                .debug_persistent_lease_for_flow(&flow, permit)
                .map(|l| l.active_flows),
            Some(0),
            "NAT64 active flows must stay 0 after drain + repair"
        );
        crate::afxdp::worker_queue::clear_session_import_repairs(WORKER_ID);
    }

    /// CONTROL A: refused delete (queue still full) frees via #6979 F4.
    #[test]
    fn refused_delete_still_frees_via_dropped_repair_16575() {
        const WORKER_ID: u32 = 0;
        crate::afxdp::worker_queue::clear_session_import_repairs(WORKER_ID);
        let (coordinator, commands) = worker_registered_coordinator(nat64_forwarding());
        let key = v4_key();
        let nat = NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2))),
            rewrite_src_port: Some(51_077),
            ..NatDecision::default()
        };
        let entry = synced_entry(key.clone(), nat, 1, 7_577);
        assert_eq!(
            coordinator.session_domain.upsert_synced_session(entry.clone()),
            SyncedImportOutcome::Applied
        );
        // #18792 (P1): adopt Worker(0) explicitly (modeling lazy materialization)
        // before testing Control A's refused-delete dropped-repair release.
        commands
            .lock()
            .expect("worker commands")
            .push_back(WorkerCommand::UpsertSynced(entry));
        let mut worker_sessions = crate::session::SessionTable::new();
        let mut scratch = VecDeque::new();
        drain_worker_once(
            &coordinator,
            &commands,
            &mut worker_sessions,
            &mut scratch,
            WORKER_ID,
        );
        assert!(
            worker_sessions.entry_with_origin(&key).is_some(),
            "fixture: worker must have adopted the session"
        );
        let alloc = &coordinator.forwarding.source_nat_rules[0].pool_allocator;
        assert!(alloc.debug_is_port_occupied(0, 51_077));
        fill_worker_queue(&commands);
        let drops_before = crate::afxdp::worker_queue::WORKER_COMMAND_QUEUE_DROPS
            .load(std::sync::atomic::Ordering::Relaxed);
        coordinator
            .session_domain
            .delete_synced_session(key.clone(), false);
        assert!(
            crate::afxdp::worker_queue::WORKER_COMMAND_QUEUE_DROPS
                .load(std::sync::atomic::Ordering::Relaxed)
                > drops_before,
            "fixture: delete must have been dropped"
        );
        assert!(
            !alloc.debug_is_port_occupied(0, 51_077),
            "control A: refused delete must free via dropped-delete repair"
        );
        crate::afxdp::worker_queue::clear_session_import_repairs(WORKER_ID);
    }

    /// CONTROL B: accepted import + accepted delete frees via worker drain.
    #[test]
    fn accepted_import_then_accepted_delete_frees_via_worker_16575() {
        const WORKER_ID: u32 = 0;
        crate::afxdp::worker_queue::clear_session_import_repairs(WORKER_ID);
        let (coordinator, commands) = worker_registered_coordinator(nat64_forwarding());
        let key = v4_key();
        let nat = NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2))),
            rewrite_src_port: Some(51_078),
            ..NatDecision::default()
        };
        let entry = synced_entry(key.clone(), nat, 1, 7_578);
        assert_eq!(
            coordinator.session_domain.upsert_synced_session(entry.clone()),
            SyncedImportOutcome::Applied
        );
        // #18792 (P1): adopt Worker(0) explicitly (modeling lazy materialization)
        // so Control B verifies that dropping SharedAuthority on coordinator
        // delete keeps the port held by Worker(0) until the worker drains DeleteSynced.
        commands
            .lock()
            .expect("worker commands")
            .push_back(WorkerCommand::UpsertSynced(entry));
        let mut worker_sessions = crate::session::SessionTable::new();
        let mut scratch = VecDeque::new();
        drain_worker_once(
            &coordinator,
            &commands,
            &mut worker_sessions,
            &mut scratch,
            WORKER_ID,
        );
        let alloc = &coordinator.forwarding.source_nat_rules[0].pool_allocator;
        assert!(alloc.debug_is_port_occupied(0, 51_078));
        coordinator
            .session_domain
            .delete_synced_session(key.clone(), false);
        assert!(
            alloc.debug_is_port_occupied(0, 51_078),
            "control B: adopted reservation must survive coordinator delete until worker drains"
        );
        for _ in 0..8 {
            if !alloc.debug_is_port_occupied(0, 51_078) {
                break;
            }
            drain_worker_once(
                &coordinator,
                &commands,
                &mut worker_sessions,
                &mut scratch,
                WORKER_ID,
            );
        }
        assert!(
            !alloc.debug_is_port_occupied(0, 51_078),
            "control B: worker drain of accepted delete must free the port"
        );
        crate::afxdp::worker_queue::clear_session_import_repairs(WORKER_ID);
    }

    /// Adopted twin: two workers hold the reservation; coordinator delete
    /// must not free while any worker bit remains.
    #[test]
    fn adopted_two_workers_delete_frees_exactly_once_16575() {
        let (mut coordinator, _commands0) = worker_registered_coordinator(nat64_forwarding());
        let commands1 = Arc::new(crate::afxdp::WorkerCommandQueue::new());
        coordinator.workers.register(
            1,
            crate::afxdp::coordinator::WorkerRuntimeRecord::for_test(worker_handle(commands1)),
            None,
        );
        let key = v4_key();
        let nat = NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2))),
            rewrite_src_port: Some(51_079),
            ..NatDecision::default()
        };
        let entry = synced_entry(key.clone(), nat, 1, 7_579);
        assert_eq!(
            coordinator.session_domain.upsert_synced_session(entry),
            SyncedImportOutcome::Applied
        );
        let flow = crate::nat::SourceNatFlowKey {
            protocol: key.protocol,
            src_ip: key.src_ip,
            dst_ip: key.dst_ip,
            src_port: key.src_port,
            dst_port: key.dst_port,
            routing_scope: 0,
        };
        let alloc = &coordinator.forwarding.source_nat_rules[0].pool_allocator;
        assert_eq!(alloc.holder_mask_for_flow(&flow), Some(0));
        for wid in [0u32, 1] {
            assert!(crate::nat::reserve_synced_source_nat_allocation_for_worker(
                &coordinator.forwarding.iface_nat_allocators,
                &coordinator.forwarding.source_nat_rules,
                &key,
                nat,
                false,
                None,
                1_000,
                wid,
                crate::nat::SyncedSourceNatDomains::default(),
            ));
        }
        assert_eq!(alloc.holder_mask_for_flow(&flow), Some(0b11));
        coordinator
            .session_domain
            .delete_synced_session(key.clone(), false);
        assert!(
            alloc.debug_is_port_occupied(0, 51_079),
            "adopted twin: coordinator must not free while worker bits remain"
        );
        assert_eq!(alloc.holder_mask_for_flow(&flow), Some(0b11));
        crate::nat::release_source_nat_allocation_for_worker(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &key,
            nat,
            false,
            2_000,
            0,
        );
        assert!(
            alloc.debug_is_port_occupied(0, 51_079),
            "one holder remains"
        );
        crate::nat::release_source_nat_allocation_for_worker(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &key,
            nat,
            false,
            3_000,
            1,
        );
        assert!(
            !alloc.debug_is_port_occupied(0, 51_079),
            "last worker release must free exactly once"
        );
    }

    fn assert_bare_tuple_index_matches_synced_19217(coordinator: &Coordinator) {
        let synced = (coordinator.session_domain.sessions.synced).lock_recover_for_test();
        let index = lock_shared_recover(
            &coordinator
                .session_domain
                .sessions
                .owner_rg_indexes
                .bare_tuple_sessions,
        );
        assert_eq!(
            index.is_empty(),
            synced.is_empty(),
            "#19217: bare_tuple_sessions emptiness must match synced"
        );
        assert_eq!(
            index.total_scope_count(),
            synced.len(),
            "#19217: bare_tuple_sessions scope count must match synced.len()"
        );
        let mut unique_tuples = std::collections::HashSet::new();
        for key in synced.keys() {
            unique_tuples.insert(key.bare_tuple());
            assert!(
                index.contains_key(key),
                "#19217: bare_tuple_sessions missing live synced key {key:?}"
            );
        }
        assert_eq!(
            index.tuple_count(),
            unique_tuples.len(),
            "#19217: bare_tuple_sessions unique tuple count must match synced"
        );
    }

    /// #19217 RED->GREEN: `clear_mirror_with_batch` already emptied both BPF
    /// conntrack maps under the global clear fence before iterating keys, so
    /// per-key teardown must NOT run `repair_or_delete` or re-publish a
    /// colliding-domain survivor back into the cleared conntrack map.
    #[test]
    fn clear_mirror_skips_survivor_mirror_republish_19217() {
        use crate::afxdp::bpf_map::{
            ConntrackPublishResult, conntrack_publishes, take_conntrack_publish_guard,
        };
        use crate::afxdp::shared_ops::bare_tuple_survivor_rows_visited_for_test;

        let coordinator = Coordinator::new();
        install_test_conntrack_map(&coordinator);

        let mut key_a = v4_key();
        key_a.routing_domain = 1;
        let mut key_b = v4_key();
        key_b.routing_domain = 2;
        let entry_a = synced_entry(key_a, NatDecision::default(), 1, 19_217_001);
        let entry_b = synced_entry(key_b, NatDecision::default(), 1, 19_217_002);
        publish_seeded_shared_entry(&coordinator, &entry_a);
        publish_seeded_shared_entry(&coordinator, &entry_b);
        assert_bare_tuple_index_matches_synced_19217(&coordinator);
        assert_eq!(
            coordinator.session_domain.publish_mirror_only(&entry_a),
            ConntrackPublishResult::Written
        );

        let _record_guard = take_conntrack_publish_guard();
        let visited_before = bare_tuple_survivor_rows_visited_for_test();
        let counts = coordinator
            .session_domain
            .clear_mirror_with_batch(64)
            .expect("clear_mirror_with_batch must succeed");
        assert_eq!(counts, (0, 0));
        assert_eq!(
            bare_tuple_survivor_rows_visited_for_test() - visited_before,
            0,
            "#19217: clear_mirror_with_batch must skip survivor lookup"
        );
        assert!(
            conntrack_publishes().is_empty(),
            "#19217: clear_mirror_with_batch must not re-publish colliding survivors \
             into an already-cleared conntrack map; got {} publishes",
            conntrack_publishes().len()
        );
        assert_bare_tuple_index_matches_synced_19217(&coordinator);
        assert!((coordinator.session_domain.sessions.synced).lock_recover_for_test().is_empty());
        assert!(lock_shared_recover(&coordinator.session_domain.sessions.nat).is_empty());
        assert!(lock_shared_recover(&coordinator.session_domain.sessions.forward_wire).is_empty());
    }

    /// #19217: deleting one of two same-bare-tuple entries (different routing
    /// domains or different tunnel discriminators) repairs BOTH forward and
    /// reverse conntrack mirror rows to the survivor in O(1); deleting the
    /// final survivor cleanly deletes the conntrack, NAT, forward-wire, and
    /// bare-tuple index rows with zero shared-row scans.
    #[test]
    fn synced_delete_repairs_survivor_and_deletes_last_in_o1_19217() {
        use crate::afxdp::bpf_map::{
            ConntrackPublishResult, conntrack_row_for_test, take_conntrack_publish_guard,
        };
        use crate::afxdp::shared_ops::bare_tuple_survivor_rows_visited_for_test;

        let coordinator = Coordinator::new();
        install_test_conntrack_map(&coordinator);

        // Two tenants sharing the exact same bare 5-tuple in domains 1 and 2,
        // with distinct metadata/NAT (non-NAT reverse also shares bare tuple).
        let mut fwd_a_key = v4_key();
        fwd_a_key.routing_domain = 1;
        let mut fwd_b_key = v4_key();
        fwd_b_key.routing_domain = 2;

        let mut fwd_a = synced_entry(fwd_a_key.clone(), NatDecision::default(), 1, 19_217_101);
        fwd_a.metadata.ingress_vlan_id = 101;
        let mut fwd_b = synced_entry(fwd_b_key.clone(), NatDecision::default(), 1, 19_217_102);
        fwd_b.metadata.ingress_vlan_id = 202;

        let rev_a_key = reverse_session_key(&fwd_a_key, NatDecision::default());
        let rev_b_key = reverse_session_key(&fwd_b_key, NatDecision::default());
        let mut rev_a = synced_entry(rev_a_key.clone(), NatDecision::default(), 1, 19_217_101);
        rev_a.metadata.is_reverse = true;
        rev_a.metadata.ingress_vlan_id = 101;
        let mut rev_b = synced_entry(rev_b_key.clone(), NatDecision::default(), 1, 19_217_102);
        rev_b.metadata.is_reverse = true;
        rev_b.metadata.ingress_vlan_id = 202;

        for e in [&fwd_a, &rev_a, &fwd_b, &rev_b] {
            publish_seeded_shared_entry(&coordinator, e);
        }
        assert_bare_tuple_index_matches_synced_19217(&coordinator);
        assert_eq!(
            coordinator.session_domain.publish_mirror_only(&fwd_a),
            ConntrackPublishResult::Written
        );
        assert_eq!(
            coordinator.session_domain.publish_mirror_only(&rev_a),
            ConntrackPublishResult::Written
        );

        // Delete tenant A: both forward and reverse mirror rows must be repaired
        // to tenant B, probing only 1 survivor row per direction (2 total).
        let _record_guard = take_conntrack_publish_guard();
        let visited_before = bare_tuple_survivor_rows_visited_for_test();
        let outcome = coordinator.session_domain.delete_synced(
            fwd_a_key.clone(),
            SyncedDeleteMode::LOCAL_MIRROR,
            false,
        );
        assert_eq!(outcome, SyncedDeleteOutcome::Applied);
        assert_eq!(
            bare_tuple_survivor_rows_visited_for_test() - visited_before,
            2,
            "#19217: forward + reverse survivor repair must probe exactly 2 rows"
        );
        let repaired_fwd =
            conntrack_row_for_test(&fwd_a_key).expect("forward mirror must survive for domain 2");
        assert_eq!(repaired_fwd.key, fwd_b_key);
        assert_eq!(repaired_fwd.session_id, fwd_b.session_id);
        let repaired_rev =
            conntrack_row_for_test(&rev_a_key).expect("reverse mirror must survive for domain 2");
        assert_eq!(repaired_rev.key, rev_b_key);
        assert_eq!(repaired_rev.session_id, rev_b.session_id);
        assert_bare_tuple_index_matches_synced_19217(&coordinator);

        // Delete tenant B (no remaining survivor): both mirror rows deleted,
        // zero shared_sessions probes, and all maps + index completely empty.
        let visited_before = bare_tuple_survivor_rows_visited_for_test();
        let outcome = coordinator.session_domain.delete_synced(
            fwd_b_key.clone(),
            SyncedDeleteMode::LOCAL_MIRROR,
            false,
        );
        assert_eq!(outcome, SyncedDeleteOutcome::Applied);
        assert_eq!(
            bare_tuple_survivor_rows_visited_for_test() - visited_before,
            0,
            "#19217: deleting last entry with no survivor must visit 0 shared rows"
        );
        assert!(
            conntrack_row_for_test(&fwd_b_key).is_none(),
            "forward mirror row must be deleted when no survivor exists"
        );
        assert!(
            conntrack_row_for_test(&rev_b_key).is_none(),
            "reverse mirror row must be deleted when no survivor exists"
        );
        assert_bare_tuple_index_matches_synced_19217(&coordinator);
        assert!((coordinator.session_domain.sessions.synced).lock_recover_for_test().is_empty());
        assert!(lock_shared_recover(&coordinator.session_domain.sessions.nat).is_empty());
        assert!(lock_shared_recover(&coordinator.session_domain.sessions.forward_wire).is_empty());

        // Tunnel-discriminator collision (GRE Keyed(1) vs Keyed(2)) in domain 0.
        let mut gre_1 = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: crate::ip_proto::PROTO_GRE,
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            src_port: 0,
            dst_port: 0,
            discriminator: crate::session::TunnelDiscriminator::Keyed(1),
            routing_domain: 0,
        };
        let mut gre_2 = gre_1.clone();
        gre_2.discriminator = crate::session::TunnelDiscriminator::Keyed(2);
        let e1 = synced_entry(gre_1.clone(), NatDecision::default(), 1, 19_217_201);
        let e2 = synced_entry(gre_2.clone(), NatDecision::default(), 1, 19_217_202);
        publish_seeded_shared_entry(&coordinator, &e1);
        publish_seeded_shared_entry(&coordinator, &e2);
        assert_eq!(
            coordinator.session_domain.publish_mirror_only(&e1),
            ConntrackPublishResult::Written
        );
        let outcome = coordinator.session_domain.delete_synced(
            gre_1.clone(),
            SyncedDeleteMode::LOCAL_MIRROR,
            true,
        );
        assert_eq!(outcome, SyncedDeleteOutcome::Applied);
        let repaired_gre =
            conntrack_row_for_test(&gre_1).expect("GRE Keyed(2) survivor must repair mirror");
        assert_eq!(repaired_gre.key, gre_2);
        assert_eq!(repaired_gre.session_id, e2.session_id);
        assert_bare_tuple_index_matches_synced_19217(&coordinator);
        gre_1.discriminator = crate::session::TunnelDiscriminator::Keyed(2);
        assert_eq!(
            coordinator
                .session_domain
                .delete_synced(gre_1, SyncedDeleteMode::LOCAL_MIRROR, true),
            SyncedDeleteOutcome::Applied
        );
        assert!(conntrack_row_for_test(&gre_2).is_none());
        assert_bare_tuple_index_matches_synced_19217(&coordinator);
    }

    /// #19217: `bare_tuple_sessions` stays in exact 1-to-1 bijection with
    /// `shared_sessions` across overwrites, NAT-changing replacements,
    /// generation-mismatch & identity-mismatch refusals, multi-scope `One` <->
    /// `Many` transitions, forward-only vs reverse teardown, and clear-all.
    #[test]
    fn bare_tuple_index_consistency_across_all_mutations_19217() {
        let coordinator = Coordinator::new();
        install_test_conntrack_map(&coordinator);

        let mut base = v4_key();
        base.src_port = 42_100;
        let nat_a = NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
            rewrite_src_port: Some(52_100),
            ..NatDecision::default()
        };
        let nat_b = NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
            rewrite_src_port: Some(52_101),
            ..NatDecision::default()
        };

        // 1. Insert 3 domains sharing the same bare tuple (`One` -> `Many`).
        for (domain, id) in [(1u32, 101u64), (2u32, 102u64), (3u32, 103u64)] {
            let mut k = base.clone();
            k.routing_domain = domain;
            let entry = synced_entry(k.clone(), nat_a, 5, id);
            publish_seeded_shared_entry(&coordinator, &entry);
            let mut rev = synced_entry(reverse_session_key(&k, nat_a), nat_a, 5, id);
            rev.metadata.is_reverse = true;
            publish_seeded_shared_entry(&coordinator, &rev);
        }
        assert_bare_tuple_index_matches_synced_19217(&coordinator);

        // 2. Same-key overwrite with newer generation & different NAT.
        let mut d1 = base.clone();
        d1.routing_domain = 1;
        let d1_overwrite = synced_entry(d1.clone(), nat_b, 9, 1011);
        publish_seeded_shared_entry(&coordinator, &d1_overwrite);
        assert_bare_tuple_index_matches_synced_19217(&coordinator);

        // 3. Stale-generation delete refusal must leave both synced and index intact.
        assert_eq!(
            coordinator
                .session_domain
                .delete_synced_session_gen(d1.clone(), 4, false),
            SyncedDeleteOutcome::RefusedStaleGeneration
        );
        assert_bare_tuple_index_matches_synced_19217(&coordinator);

        // 4. Scoped identity-mismatch refusal must leave both synced and index intact.
        let wrong_id = SyncedDeleteMode::peer_mirror_scoped(999_999).expect("nonzero");
        assert_eq!(
            coordinator
                .session_domain
                .delete_synced(d1.clone(), wrong_id, false),
            SyncedDeleteOutcome::RefusedIdentity
        );
        assert_bare_tuple_index_matches_synced_19217(&coordinator);

        // 5. Forward-only delete removes only d1 (its old nat_a reverse remains).
        assert_eq!(
            coordinator.session_domain.delete_synced(
                d1.clone(),
                SyncedDeleteMode::LOCAL_MIRROR,
                true
            ),
            SyncedDeleteOutcome::Applied
        );
        assert_bare_tuple_index_matches_synced_19217(&coordinator);

        // 6. Full forward+reverse teardown on domain 2 (`Many` -> `One` collapse).
        let mut d2 = base.clone();
        d2.routing_domain = 2;
        assert_eq!(
            coordinator.session_domain.delete_synced(
                d2.clone(),
                SyncedDeleteMode::LOCAL_MIRROR,
                false
            ),
            SyncedDeleteOutcome::Applied
        );
        assert_bare_tuple_index_matches_synced_19217(&coordinator);

        // 7. Clear-all removes remaining rows (d3 fwd+rev and d1 orphan rev)
        //    and leaves every map + bare_tuple_sessions empty.
        coordinator
            .session_domain
            .clear_mirror_with_batch(2)
            .expect("clear must succeed");
        assert_bare_tuple_index_matches_synced_19217(&coordinator);
        assert!((coordinator.session_domain.sessions.synced).lock_recover_for_test().is_empty());
        assert!(lock_shared_recover(&coordinator.session_domain.sessions.nat).is_empty());
        assert!(lock_shared_recover(&coordinator.session_domain.sessions.forward_wire).is_empty());
        assert!(
            lock_shared_recover(
                &coordinator
                    .session_domain
                    .sessions
                    .owner_rg_indexes
                    .bare_tuple_sessions
            )
            .is_empty()
        );
    }

    /// #19217: O(1)-per-delete, O(1)-per-policy-repair, and O(N)-clear-all
    /// scaling pinned deterministically via shared-row visit count at both
    /// N=256 and N=4096 (plus wall-clock sanity bound at N=4096).
    #[test]
    fn synced_delete_policy_repair_and_clear_all_are_o1_per_row_19217() {
        use crate::afxdp::bpf_map::{
            CONNTRACK_TEST_MAP_FD, ConntrackPublishResult, conntrack_publishes,
            conntrack_row_for_test, global_tuple_gate, take_conntrack_publish_guard,
        };
        use crate::afxdp::shared_ops::bare_tuple_survivor_rows_visited_for_test;

        let make_key = |idx: u32, domain: u32| SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(
                10,
                ((idx >> 16) & 0xff) as u8,
                ((idx >> 8) & 0xff) as u8,
                (idx & 0xff) as u8,
            )),
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            src_port: 10_000 + (idx % 50_000) as u16,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: domain,
        };

        // Part 1: scale invariance at N=256 and N=4096 background rows for
        // delete_synced (no survivor & with survivor) and repair_policy_bares.
        for background in [256u32, 4096u32] {
            let coordinator = Coordinator::new();
            install_test_conntrack_map(&coordinator);

            for i in 0..background {
                let k = make_key(i, 0);
                let e = synced_entry(k, NatDecision::default(), 1, u64::from(i) + 1);
                publish_seeded_shared_entry(&coordinator, &e);
            }

            // (a) Single non-colliding delete visits 0 shared rows regardless of N.
            let target_unique = make_key(background + 10, 0);
            let unique_entry = synced_entry(target_unique.clone(), NatDecision::default(), 1, 900_001);
            let mut unique_rev = synced_entry(
                reverse_session_key(&target_unique, NatDecision::default()),
                NatDecision::default(),
                1,
                900_001,
            );
            unique_rev.metadata.is_reverse = true;
            publish_seeded_shared_entry(&coordinator, &unique_entry);
            publish_seeded_shared_entry(&coordinator, &unique_rev);
            assert_eq!(
                coordinator.session_domain.publish_mirror_only(&unique_entry),
                ConntrackPublishResult::Written
            );
            assert_eq!(
                coordinator.session_domain.publish_mirror_only(&unique_rev),
                ConntrackPublishResult::Written
            );
            let before = bare_tuple_survivor_rows_visited_for_test();
            assert_eq!(
                coordinator.session_domain.delete_synced(
                    target_unique.clone(),
                    SyncedDeleteMode::LOCAL_MIRROR,
                    false
                ),
                SyncedDeleteOutcome::Applied
            );
            assert_eq!(
                bare_tuple_survivor_rows_visited_for_test() - before,
                0,
                "#19217: at N={background}, non-colliding delete must visit 0 shared rows"
            );
            assert!(conntrack_row_for_test(&target_unique).is_none());
            assert!(conntrack_row_for_test(&unique_rev.key).is_none());

            // (b) Single colliding delete visits exactly 1 survivor row regardless of N.
            let col_a = make_key(background + 20, 1);
            let col_b = make_key(background + 20, 2);
            let e_a = synced_entry(col_a.clone(), NatDecision::default(), 1, 900_002);
            let e_b = synced_entry(col_b.clone(), NatDecision::default(), 1, 900_003);
            publish_seeded_shared_entry(&coordinator, &e_a);
            publish_seeded_shared_entry(&coordinator, &e_b);
            assert_eq!(
                coordinator.session_domain.publish_mirror_only(&e_a),
                ConntrackPublishResult::Written
            );
            let before = bare_tuple_survivor_rows_visited_for_test();
            assert_eq!(
                coordinator.session_domain.delete_synced(
                    col_a.clone(),
                    SyncedDeleteMode::LOCAL_MIRROR,
                    true
                ),
                SyncedDeleteOutcome::Applied
            );
            assert_eq!(
                bare_tuple_survivor_rows_visited_for_test() - before,
                1,
                "#19217: at N={background}, colliding forward-only delete must visit 1 survivor row"
            );
            assert_eq!(
                conntrack_row_for_test(&col_a).expect("survivor repaired").key,
                col_b
            );

            // (c) `repair_policy_bares`: 0 rows visited for absent tuple, 1 row for present tuple.
            let absent_bare = make_key(background + 30, 0);
            let stale_absent_mirror =
                synced_entry(absent_bare.clone(), NatDecision::default(), 1, 900_004);
            assert_eq!(
                coordinator
                    .session_domain
                    .publish_mirror_only(&stale_absent_mirror),
                ConntrackPublishResult::Written
            );
            let present_bare = make_key(background + 20, 0);
            let bares = vec![absent_bare.clone(), present_bare.clone()];
            let lease = global_tuple_gate()
                .acquire_lease(bares.iter().cloned())
                .expect("acquire batch lease");
            lease.begin_finalizing().expect("begin finalizing");
            let found = Arc::new(Mutex::new(vec![None, None]));
            let before = bare_tuple_survivor_rows_visited_for_test();
            assert!(coordinator.session_domain.repair_policy_bares(
                &lease,
                CONNTRACK_TEST_MAP_FD,
                CONNTRACK_TEST_MAP_FD,
                &bares,
                &found,
            ));
            assert_eq!(
                bare_tuple_survivor_rows_visited_for_test() - before,
                1,
                "#19217: at N={background}, repair_policy_bares must visit 0 (absent) + 1 (present) rows"
            );
            assert!(conntrack_row_for_test(&absent_bare).is_none());
            assert_eq!(
                conntrack_row_for_test(&present_bare)
                    .expect("policy repair must republish survivor")
                    .key,
                col_b
            );
            drop(lease);
        }

        // Part 2: bulk delete of N=4096 distinct synced sessions via delete_synced.
        {
            const N: u32 = 4096;
            let coordinator = Coordinator::new();
            install_test_conntrack_map(&coordinator);
            let mut keys = Vec::with_capacity(N as usize);
            for i in 0..N {
                let k = make_key(i, 0);
                let e = synced_entry(k.clone(), NatDecision::default(), 1, u64::from(i) + 1);
                publish_seeded_shared_entry(&coordinator, &e);
                keys.push(k);
            }
            let before = bare_tuple_survivor_rows_visited_for_test();
            let start = std::time::Instant::now();
            for k in keys {
                assert_eq!(
                    coordinator.session_domain.delete_synced(
                        k,
                        SyncedDeleteMode::LOCAL,
                        false
                    ),
                    SyncedDeleteOutcome::Applied
                );
            }
            let elapsed = start.elapsed();
            assert_eq!(
                bare_tuple_survivor_rows_visited_for_test() - before,
                0,
                "#19217: bulk delete of {N} distinct sessions must visit 0 shared rows"
            );
            assert!(
                elapsed < std::time::Duration::from_secs(5),
                "#19217: bulk delete of {N} synced sessions took {:?} (expected O(N))",
                elapsed
            );
            assert_bare_tuple_index_matches_synced_19217(&coordinator);
            assert!((coordinator.session_domain.sessions.synced).lock_recover_for_test().is_empty());
        }

        // Part 3: clear_mirror_with_batch over N=4096 synced sessions.
        {
            const N: u32 = 4096;
            let coordinator = Coordinator::new();
            install_test_conntrack_map(&coordinator);
            for i in 0..N {
                let k = make_key(i, i % 2);
                let e = synced_entry(k, NatDecision::default(), 1, u64::from(i) + 1);
                publish_seeded_shared_entry(&coordinator, &e);
            }
            let _record_guard = take_conntrack_publish_guard();
            let before = bare_tuple_survivor_rows_visited_for_test();
            let start = std::time::Instant::now();
            coordinator
                .session_domain
                .clear_mirror_with_batch(512)
                .expect("clear_mirror_with_batch(512) must succeed for 4096 rows");
            let elapsed = start.elapsed();
            assert_eq!(
                bare_tuple_survivor_rows_visited_for_test() - before,
                0,
                "#19217: clear_mirror_with_batch over {N} rows must visit 0 shared rows"
            );
            assert!(
                conntrack_publishes().is_empty(),
                "#19217: clear_mirror_with_batch must perform 0 conntrack publishes"
            );
            assert!(
                elapsed < std::time::Duration::from_secs(5),
                "#19217: clear_mirror_with_batch over {N} rows took {:?} (expected O(N))",
                elapsed
            );
            assert_bare_tuple_index_matches_synced_19217(&coordinator);
            assert!((coordinator.session_domain.sessions.synced).lock_recover_for_test().is_empty());
        }
    }

    /// #19321 (R1 F1+F2): local-control delete (`peer_delete == false`) must
    /// fan out `WorkerCommand::DeleteLocalSibling` for the reverse companion so
    /// an active `SharedPromote` reverse row is deleted without tripping #9048,
    /// while a peer-sync delete (`peer_delete == true`) keeps
    /// `WorkerCommand::DeleteSynced` for both halves (preserving #9048 and
    /// updating the current-thread refusal mirror via
    /// `note_peer_delete_refused_local_owned()`).
    #[test]
    fn local_control_reverse_uses_local_sibling_while_peer_keeps_delete_synced_19321() {
        let forwarding = nat64_forwarding();
        let (coordinator, commands) = worker_registered_coordinator(forwarding.clone());
        let now_ns = crate::afxdp::neighbor::monotonic_nanos();
        let now_secs = now_ns / 1_000_000_000;
        let mut active_ha = BTreeMap::new();
        active_ha.insert(
            1,
            HAGroupRuntime {
                active: true,
                watchdog_timestamp: now_secs,
                lease: HAGroupRuntime::active_lease_until(now_secs, now_secs),
            },
        );
        coordinator.ha.rg_runtime.store(Arc::new(active_ha.clone()));

        let fwd_key = v4_key();
        let nat = NatDecision::default();
        let rev_key = reverse_session_key(&fwd_key, nat);
        let mut fwd_entry = synced_entry(fwd_key.clone(), nat, 1, 19_321);
        fwd_entry.origin = SessionOrigin::SharedPromote;
        let mut rev_entry = fwd_entry.clone();
        rev_entry.key = rev_key.clone();
        rev_entry.metadata.is_reverse = true;

        // Publish SharedPromote forward+reverse into shared maps and install
        // both into the worker table under active RG 1.
        publish_shared_session(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            &fwd_entry,
        );
        publish_shared_session(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            &rev_entry,
        );
        let mut worker_table = SessionTable::new();
        assert!(
            worker_table
                .upsert_synced_with_origin(fwd_entry.clone().into_session_install(now_ns), true)
        );
        assert!(
            worker_table
                .upsert_synced_with_origin(rev_entry.clone().into_session_install(now_ns), true)
        );

        // Part 1: peer-sync delete (`peer_delete == true`) of SharedPromote
        // forward under active RG 1 is refused at coordinator AND increments
        // the TLS mirror via `note_peer_delete_refused_local_owned()`.
        let refused_before =
            crate::afxdp::session_glue::current_thread_peer_delete_refused_local_owned_for_test();
        let peer_outcome = coordinator.session_domain.delete_synced(
            fwd_key.clone(),
            SyncedDeleteMode::PEER,
            false,
        );
        let refused_after_peer =
            crate::afxdp::session_glue::current_thread_peer_delete_refused_local_owned_for_test();
        assert_eq!(peer_outcome, SyncedDeleteOutcome::RefusedLocalOwned);
        assert_eq!(
            refused_after_peer,
            refused_before + 1,
            "#19321 F1: coordinator #9048 refusal must route through note_peer_delete_refused_local_owned"
        );
        assert!(commands.lock().expect("commands").is_empty());

        // Part 2: local-control delete (`peer_delete == false`, `expected_id == 0`)
        // fans out DeleteLocalControl(fwd) + DeleteLocalSibling(rev), deleting
        // both SharedPromote halves on the worker with zero #9048 refusals.
        let local_outcome = coordinator.session_domain.delete_synced(
            fwd_key.clone(),
            SyncedDeleteMode::LOCAL,
            false,
        );
        assert_eq!(local_outcome, SyncedDeleteOutcome::Applied);
        {
            let queued = commands.lock().expect("commands");
            assert!(
                queued
                    .iter()
                    .any(|c| matches!(c, WorkerCommand::DeleteLocalControl(k) if *k == fwd_key)),
                "#19321 F2: local control forward delete must be DeleteLocalControl: {queued:?}"
            );
            assert!(
                queued
                    .iter()
                    .any(|c| matches!(c, WorkerCommand::DeleteLocalSibling(k) if *k == rev_key)),
                "#19321 F2: local control reverse delete must be DeleteLocalSibling: {queued:?}"
            );
        }
        let neighbors = Arc::new(ShardedNeighborMap::new());
        crate::afxdp::session_glue::apply_worker_commands(
            &commands,
            &mut worker_table,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &forwarding,
            &active_ha,
            &neighbors,
            0,
            &mut VecDeque::new(),
        );
        assert_eq!(
            crate::afxdp::session_glue::current_thread_peer_delete_refused_local_owned_for_test(),
            refused_after_peer,
            "#19321 F2: local-control reverse fan-out must NOT trigger #9048 refusal"
        );
        assert!(worker_table.entry_with_origin(&fwd_key).is_none());
        assert!(
            worker_table.entry_with_origin(&rev_key).is_none(),
            "#19321 F2: active SharedPromote reverse row must be deleted by local-control clear"
        );

        // Part 3: positive control — applied peer-sync delete (`peer_delete == true`)
        // of a SyncImport pair still fans out `WorkerCommand::DeleteSynced` for
        // BOTH forward and reverse halves.
        let mut peer_fwd = synced_entry(fwd_key.clone(), nat, 1, 19_322);
        peer_fwd.origin = SessionOrigin::SyncImport;
        let mut peer_rev = peer_fwd.clone();
        peer_rev.key = rev_key.clone();
        peer_rev.metadata.is_reverse = true;
        publish_shared_session(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            &peer_fwd,
        );
        publish_shared_session(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            &peer_rev,
        );
        assert_eq!(
            coordinator.session_domain.delete_synced(
                fwd_key.clone(),
                SyncedDeleteMode::PEER,
                false,
            ),
            SyncedDeleteOutcome::Applied
        );
        let queued = commands.lock().expect("commands");
        assert!(
            queued
                .iter()
                .any(|c| matches!(c, WorkerCommand::DeleteSynced(k) if *k == fwd_key)),
            "#9048 control: peer-sync forward delete must remain DeleteSynced: {queued:?}"
        );
        assert!(
            queued
                .iter()
                .any(|c| matches!(c, WorkerCommand::DeleteSynced(k) if *k == rev_key)),
            "#9048 control: peer-sync reverse delete must remain DeleteSynced: {queued:?}"
        );
    }
}

#[cfg(test)]
#[path = "session_import_18714_tests.rs"]
mod session_import_18714_tests;
