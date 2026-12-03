//! #9560: owners of the rows in the XDP steering map (`userspace_sessions`).
//!
//! The steering key is a bare 40-byte tuple (`UserspaceSessionMapKey`). It carries
//! neither `routing_domain` nor the tunnel `discriminator`, so two sessions that the
//! authoritative `SessionKey` keeps apart can occupy ONE row (#9517). Publishing is
//! an identity-blind `BPF_ANY` overwrite. The OVERWRITE harm was closed by #9517's
//! REDIRECT demotion, but a plain delete let either session's teardown remove the row
//! the other still needed. With an `lo0` input filter configured, the survivor's next
//! packet then missed in the shim, went to the kernel and skipped the filter.
//!
//! This registry records who owns each row, so a row is deleted from the BPF map only
//! when its LAST owner goes.
//!
//! **An owner is an entry key held by a worker.**
//! - The ENTRY key, never the derived row key: `reverse_canonical_key` zeroes
//!   `routing_domain` (#7160), so two domains' reverse-canonical rows are identical
//!   `SessionKey`s, and owners keyed by row key would merge them.
//! - Held by a WORKER, because every entry is replicated. Each worker applies the same
//!   session (synced imports and local installs alike, via `replicate_session_upsert`),
//!   publishes its rows, and reaps its replica on its own schedule (#6211). Owned by
//!   the key alone, the first idle replica's reap emptied the row and deleted it under
//!   the worker still forwarding the flow.
//!
//! A row stores each entry key once, with a bitmask of the workers holding it, so N
//! replicas of one entry cost one slot. Worker ids at or above `MAX_NAT_HOLDER_WORKERS`
//! (128) are refused when bindings are planned (#6211 F2). An id outside the mask
//! registers nothing, which is the pre-#9560 behaviour rather than a wrong owner.
//!
//! **Coordinator writes claim too (#9560 round 3).** A coordinator write (HA
//! import, bringup replay, RG activation) claims its row with the coordinator
//! bit, so an aliased teardown cannot delete it in the handoff window; every
//! authoritative removal of the shared entry releases that claim.
//! - **Enforced by the shared store, not by call sites (#19147).** The removal
//!   primitive `remove_shared_session_if` releases the coordinator's held rows
//!   for every key it removes, still under the shared-session lock. The
//!   wholesale `SharedSessionOwnerRgIndexes::clear` retires every coordinator
//!   claim (`retire_coordinator`, no BPF delete).
//! - **The handle:** both reach the registry through the handle
//!   `Coordinator::new` attaches to the index set; every worker and tunnel
//!   thread works on a clone that shares it.
//! - **Why:** before #19147, eight removal paths (the census in #19147)
//!   released nothing, and the claim outlived the session.
//! - **The wholesale retire is fenced against coordinator claims**
//!   (`coordinator_publication`): a coordinator claim takes it shared before
//!   its holdings shard, and `retire_coordinator` takes it exclusively across
//!   both sweeps, so a claim lands wholly before or after the retire. It never
//!   splits into a row half with no holdings half (#19147 review, Codex P2).
//! - **Not immediate kernel reclamation.** The wholesale retire deletes no
//!   BPF row; rows left without an owner linger, as `retire_workers` leaves
//!   them, and the daemon's post-enable orphan-row re-adjudication
//!   (`pkg/dataplane/userspace/process.go`) decides them.
//! - **Cost:** a removal of an entry the coordinator never claimed is a
//!   holdings-shard lookup, with no BPF syscall. One that WAS claimed does
//!   only the bookkeeping under the global shared-session lock. Its BPF delete,
//!   or its rewrite of a surviving owner's action (#14650), is DEFERRED until
//!   after that lock (#19147 review, seat r23 P3-2: in the lock, a ~1 ms tail
//!   delete raised contending lockers' p999 ~10x).
//! - **The deferred op is re-checked under the row-shard lock**
//!   (`commit_deferred_row`): a row that is still ownerless is deleted; one a
//!   replacement claimed (and wrote) in between is left alone; a restore
//!   writes the CURRENT survivors' action.
//! - **Residuals, which predate #19147:**
//!   - **A late publisher.** A coordinator publisher that claims AFTER its
//!     key's removal recreates a claim with no shared authority behind it.
//!     The HA import publishes shared, then claims after the lock drops,
//!     against the removers that take no tuple permit.
//!   - **The LocalDelivery replacement** (`forwarding/local_delivery.rs`) now
//!     has a few-µs window with no steering row: the leaked coordinator claim
//!     used to bridge it. That is the pre-existing no-coordinator-claim case.
//!     Publishing the replacement first would rely on its publish to move the
//!     holdings, which a failed install or a failed write does not.
//!   - **Removed in the review fold:** the explicit post-lock coordinator
//!     releases in `session_glue/revalidation.rs` and
//!     `session_glue/install_table_purge.rs`. They ran with no tuple permit, so
//!     they could drop a concurrent import's claim on a new incarnation. The
//!     ones in `session_delta.rs` and the admission shed run under a permit or
//!     lease and stay.
//! - **Residuals of the deferred release** (#19147 Codex re-check):
//!   - **The pending ops are not crash-safe.** They are a local value between
//!     the two phases, with no Drop-based commit and no durable retry. An
//!     unwind or termination between the phases loses them, which can leave
//!     an orphaned row or an unapplied restore. No fallible operation or user
//!     callback sits in that gap today, and a whole-process restart clears
//!     stale rows before spawning (`pkg/dataplane/userspace/process.go`).
//!   - **A commit attempts, it does not guarantee.** BPF delete and restore
//!     errors are discarded (`delete_steering_row`, `commit_deferred_steering_ops`),
//!     and a teardown that publishes empty maps first leaves the commit an fd
//!     of -1. There is no retry queue. This is the release's existing
//!     best-effort policy, as for every other steering delete.
//!   - **The late publisher** above is unchanged: the fence makes a racing
//!     claim land whole, but a claim made after its key's removal still stands
//!     for no shared authority.
//!
//! **Actions are recorded (#14650).** Each owner records the action byte it
//! published. A physical row shared by owners with different actions is
//! coalesced fail-safe — REDIRECT wins over PASS_TO_KERNEL — on publish, and
//! a release/retire restores the surviving owners' action instead of leaving
//! the removed owner's PASS value behind. Before this the registry was
//! action-blind: a PASS publish overwrote a shared REDIRECT row and the PASS
//! release stranded the survivor at PASS permanently.
//!
//! **Holdings move with the entry.** The registry also records, per entry key, the
//! rows each worker holds. An entry publish releases the rows the worker held for that
//! key and the new publish does not name. A same-key replacement (a NAT change, or a
//! kernel-local <-> live row set on refresh, demote or promote) therefore moves
//! ownership without its call site remembering the old decision.
//!
//! **One registry per `Coordinator`, never replaced.** `sync_session` runs without the
//! `ServerState` mutex (#7209), so an HA delete can race a teardown and bringup. With
//! one registry it sees the owners the new workers register. Once `stop_inner` has
//! joined every worker, `retire_workers` drops every WORKER claim WITHOUT a BPF
//! delete (coordinator claims survive, #14650): worker sessions died with their
//! workers and their rows linger unowned as before #9560, while coordinator rows
//! still stand for live shared authority. A worker that panics is not respawned,
//! so its claims stay until that stop.
//!
//! **Locking.** An operation for a worker takes its key's holdings shard, then one row
//! shard at a time; row-shard code never takes a holdings lock. Each BPF write or
//! delete runs inside its row's shard lock, so a sibling's teardown cannot find a row
//! ownerless and delete it after a publish landed in between. A claim is recorded only
//! after its write succeeded.

use std::io;
use std::sync::{LazyLock, Mutex, MutexGuard};

use smallvec::SmallVec;

use crate::afxdp::types::FastMap;
use crate::session::SessionKey;
use crate::sharded::{PaddedShard, ShardedMap, shard_index_with_seed};

/// The steering-map row a key occupies: the 40 bytes the shim looks up.
pub(crate) type SteeringRow = [u8; 40];

const NUM_SHARDS: usize = 64;
const _: () = assert!(
    crate::nat::MAX_NAT_HOLDER_WORKERS == u128::BITS,
    "every plannable worker id must have a bit in the u128 holder mask"
);

/// Who is writing or deleting a steering row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SteeringHolder {
    /// A packet worker. It registers what it publishes.
    Worker(u32),
    /// The coordinator: HA import and delete, bringup replay, RG activation. It
    /// registers its writes too (#9560 round 3), and releases them where the shared
    /// authority they stand for is removed.
    Coordinator,
}

impl SteeringHolder {
    /// The holder as a one-member claim. A worker id the plan should have refused
    /// yields an EMPTY claim (the `NatHolder::bit` shape).
    fn claim(self) -> Claim {
        match self {
            Self::Coordinator => Claim {
                workers: 0,
                coordinator: true,
            },
            Self::Worker(id) => {
                debug_assert!(
                    id < crate::nat::MAX_NAT_HOLDER_WORKERS,
                    "worker_id {id} exceeds MAX_NAT_HOLDER_WORKERS; \
                     replan_bindings_from_candidates must refuse the plan"
                );
                Claim {
                    workers: 1u128.checked_shl(id).unwrap_or(0),
                    coordinator: false,
                }
            }
        }
    }
}

/// The holders of one row, as a set: one bit per plannable worker id, plus the single
/// out-of-worker holder.
///
/// The coordinator cannot live in `workers`. The assert above pins
/// `MAX_NAT_HOLDER_WORKERS == u128::BITS`, so every bit is already a plannable worker
/// id and there is no spare one to take.
///
/// ROUND 2 GAVE THE COORDINATOR NO CLAIM, and that is what this replaces. Its writes
/// (the HA import, the bringup replay, the RG-activation prewarm) left the row
/// unowned, so an aliased session's teardown deleted the row the imported session was
/// still using — the original #9560 defect, surviving inside the handoff window
/// between the coordinator's synchronous write and the first worker claim, and
/// surviving permanently when every queued upsert was dropped. A claim closes the
/// window. Since #19147 every removal of the shared entry releases it, in the
/// removal primitive and under the shared lock. A claim made AFTER the removal
/// still outlives the session (a residual that predates #19147): coordinator
/// claimers publish shared first and claim after the lock drops (the HA import:
/// `publish_shared_session`, then `publish_synced_entry_or_note_unpublished`,
/// in `ha/session_import.rs`), so a removal in that window leaves the later
/// claim with no session behind it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Claim {
    workers: u128,
    coordinator: bool,
}

impl Claim {
    fn is_empty(self) -> bool {
        self.workers == 0 && !self.coordinator
    }

    fn insert(&mut self, other: Self) {
        self.workers |= other.workers;
        self.coordinator |= other.coordinator;
    }

    fn remove(&mut self, other: Self) {
        self.workers &= !other.workers;
        if other.coordinator {
            self.coordinator = false;
        }
    }

    fn intersects(self, other: Self) -> bool {
        self.workers & other.workers != 0 || (self.coordinator && other.coordinator)
    }

    fn count(self) -> usize {
        self.workers.count_ones() as usize + usize::from(self.coordinator)
    }
}

/// The owners of one row: each entry key once, with the holders claiming it and
/// the action byte that entry last published (#14650). One entry is the common
/// case, so it is stored inline and a row costs no heap allocation.
///
/// #14650: before this, owners stored `(SessionKey, Claim)` with NO action, so
/// a `PASS_TO_KERNEL` (2) publish blindly overwrote a shared `REDIRECT` (1)
/// row and the PASS owner's release left the survivor at 2 permanently — a
/// cross-session kernel-pass hijack. The recorded action lets a release (or
/// retire) restore the surviving owner's value, and lets two owners of the
/// SAME entry key with different actions stay distinct claims.
type Owners = SmallVec<[(SessionKey, Claim, u8); 1]>;

/// The rows one entry key's holders hold, each with the holders claiming it and
/// the action published for that row. The action rides here too so a stale-row
/// release in `publish_entry` can tell whether the physical row still carries
/// this holder's value or a survivor's.
type Held = SmallVec<[(SteeringRow, Claim, u8); 4]>;

/// Result of removing one holder from a row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OwnerRemoval {
    /// Another owner still holds the row: the BPF row must stay.
    Remaining,
    /// That was the last owner: the BPF row is deleted.
    Emptied,
    /// No owner holds the row: one whose claims were retired, or one an earlier helper
    /// incarnation wrote into the pinned map. It is deleted as it was before #9560.
    /// Before round 3 a coordinator write also landed here, which is the defect that
    /// round closed.
    Unregistered,
}


pub(crate) struct SteeringRowOwners {
    rows: ShardedMap<SteeringRow, Mutex<FastMap<SteeringRow, Owners>>, NUM_SHARDS>,
    holdings: ShardedMap<SessionKey, Mutex<FastMap<SessionKey, Held>>, NUM_SHARDS>,
    /// #19147 (review, Codex P2): serializes `retire_coordinator` against
    /// every COORDINATOR claim. A coordinator publish takes it shared, before
    /// its holdings shard; the retire takes it exclusively across BOTH of its
    /// sweeps (rows, then holdings). Without it a coordinator claim landing
    /// between the two sweeps kept its row half and lost its holdings half: a
    /// ghost row owner that no held-only release can find, so an aliased
    /// owner's teardown preserved the kernel row forever. Worker claims need
    /// no such fence: `retire_workers` runs only after every worker is joined.
    /// Releases do not take it, since they remove both halves under the
    /// holdings guard and cannot split a claim.
    coordinator_publication: std::sync::RwLock<()>,
}

#[cfg(test)]
std::thread_local! {
    /// #19147: test-only seam BETWEEN `retire_coordinator`'s row sweep and its
    /// holdings sweep, so a cell can race a coordinator claim into exactly
    /// that window.
    pub(crate) static RETIRE_COORDINATOR_BETWEEN_SWEEPS_19147:
        std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
    /// #19147 (review, Codex re-check P3): test-only probe, fired on THIS
    /// thread when its coordinator claim is about to BLOCK on the publication
    /// lock (a `try_read` found it write-held). A cell uses it as a
    /// deterministic handshake: the claimer has provably reached the fence.
    pub(crate) static COORDINATOR_PUBLICATION_WOULD_BLOCK_19147:
        std::cell::RefCell<Option<Box<dyn Fn()>>> = std::cell::RefCell::new(None);
}

impl Default for SteeringRowOwners {
    fn default() -> Self {
        Self {
            rows: ShardedMap::with_seed_and(*SHARD_SEED, || Mutex::new(FastMap::default())),
            holdings: ShardedMap::with_seed_and(*SHARD_SEED, || Mutex::new(FastMap::default())),
            coordinator_publication: std::sync::RwLock::new(()),
        }
    }
}

/// Seeded keyed-hash selection prevents offline shard targeting (#12794).
static SHARD_SEED: LazyLock<u64> =
    LazyLock::new(crate::hot_hash_seed::hot_path_hash_seed);


fn row_shard_idx_with(seed: u64, row: &SteeringRow) -> usize {
    shard_index_with_seed::<SteeringRow, NUM_SHARDS>(row, seed)
}

fn key_shard_idx_with(seed: u64, key: &SessionKey) -> usize {
    shard_index_with_seed::<SessionKey, NUM_SHARDS>(key, seed)
}

fn row_shard_idx(row: &SteeringRow) -> usize {
    row_shard_idx_with(*SHARD_SEED, row)
}

fn key_shard_idx(key: &SessionKey) -> usize {
    key_shard_idx_with(*SHARD_SEED, key)
}

// #19145 / #19147 LOCK ORDER:
// shared-session lock → coordinator_publication → holdings shard → row shard.
//
// The registry's locks are the innermost locks around a steering row.
// - **holdings before row** is this registry's own rule (see the module doc).
// - **coordinator_publication before shards** (#19147): coordinator publishes
//   take it shared before `holdings`; `retire_coordinator` takes it exclusive
//   and sweeps `rows` and `holdings` one shard at a time (never nested).
// - **shared-session before all of the above** (#19145 / #19147):
//   - `shared_ops::owner_rg::publish_steering_while_shared` (#19145) publishes
//     while holding the shared-session lock so its presence check and
//     coordinator claim are atomic against removal;
//   - `shared_ops::store::remove_shared_session_if` (#19147) runs deferred
//     release bookkeeping under the shared-session lock (committing BPF ops
//     through `commit_deferred_row` after unlock);
//   - `SharedSessionOwnerRgIndexes::clear` (#19147) calls `retire_coordinator`
//     under the shared-session lock.
// - **Nothing may take a shared-ops lock while a registry shard is held.**
//
// The census: every shard lock is taken through `lock()` below, and the only
// code that runs under one is this file's bookkeeping and the caller closures
// in `bpf_map/mod.rs`:
// - `publish_session_rows`: `write_steering_row`, `delete_steering_row` and
//   `session_key_for_row`;
// - `release_session_rows` / `release_coordinator_held_rows_deferred`: a slice
//   `position` lookup, `delete_steering_row`, `session_key_for_row`,
//   `write_steering_row`, or collecting deferred ops;
// - `commit_deferred_steering_ops` (`commit_deferred_row`):
//   `delete_steering_row`, `session_key_for_row`, and `write_steering_row`;
// - `publish_session_map_key`: `write_steering_row`;
// - `delete_live_session_key`: `delete_steering_row` and
//   `write_steering_row`;
// - `retire_worker_steering_rows`: `delete_steering_row`,
//   `session_key_for_row` and `write_steering_row`.
// Those do BPF syscalls and touch the test recorder's thread-local, and take
// no lock other than `shard_is_locked`'s `try_lock` on a registry shard.
//
// Debug builds ENFORCE the order. Each shard guard and `coordinator_publication`
// guard counts itself on its thread, `shared_ops::lock_shared_recover` /
// `lock_shared_publish` assert neither is held
// (`steering_lock_held_by_this_thread`), and acquiring
// `coordinator_publication` asserts `!registry_shard_held_by_this_thread()`.
#[cfg(debug_assertions)]
std::thread_local! {
    static REGISTRY_SHARDS_HELD: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static COORDINATOR_PUB_HELD: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// #19145: whether this thread holds a steering-registry shard lock. Always
/// false in release builds; the debug count backs the lock-order assertion.
pub(crate) fn registry_shard_held_by_this_thread() -> bool {
    #[cfg(debug_assertions)]
    {
        REGISTRY_SHARDS_HELD.with(|held| held.get() > 0)
    }
    #[cfg(not(debug_assertions))]
    {
        false
    }
}

/// #19145/#19147: whether this thread holds ANY steering-registry lock
/// (`coordinator_publication` OR a shard lock). Always false in release builds.
pub(crate) fn steering_lock_held_by_this_thread() -> bool {
    #[cfg(debug_assertions)]
    {
        REGISTRY_SHARDS_HELD.with(|held| held.get() > 0)
            || COORDINATOR_PUB_HELD.with(|held| held.get() > 0)
    }
    #[cfg(not(debug_assertions))]
    {
        false
    }
}

/// #19145/#19147: read guard for `coordinator_publication` that tracks this
/// thread's held count in debug builds.
struct CoordinatorPubReadGuard<'a> {
    _guard: std::sync::RwLockReadGuard<'a, ()>,
}

impl Drop for CoordinatorPubReadGuard<'_> {
    fn drop(&mut self) {
        #[cfg(debug_assertions)]
        COORDINATOR_PUB_HELD.with(|held| held.set(held.get() - 1));
    }
}

/// #19145/#19147: write guard for `coordinator_publication` that tracks this
/// thread's held count in debug builds.
struct CoordinatorPubWriteGuard<'a> {
    _guard: std::sync::RwLockWriteGuard<'a, ()>,
}

impl Drop for CoordinatorPubWriteGuard<'_> {
    fn drop(&mut self) {
        #[cfg(debug_assertions)]
        COORDINATOR_PUB_HELD.with(|held| held.set(held.get() - 1));
    }
}

/// A registry shard guard. It is the `MutexGuard` plus, in debug builds, this
/// thread's held-shard count (#19145).
struct ShardGuard<'a, T> {
    guard: MutexGuard<'a, T>,
}

impl<T> std::ops::Deref for ShardGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.guard
    }
}

impl<T> std::ops::DerefMut for ShardGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.guard
    }
}

impl<T> Drop for ShardGuard<'_, T> {
    fn drop(&mut self) {
        #[cfg(debug_assertions)]
        REGISTRY_SHARDS_HELD.with(|held| held.set(held.get() - 1));
    }
}

fn lock<T>(shard: &PaddedShard<Mutex<T>>) -> ShardGuard<'_, T> {
    // Poison-tolerant (engineering-style): a panic under one shard's lock must not
    // wedge every later steering write that lands in the same shard.
    let guard = shard
        .get()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    #[cfg(debug_assertions)]
    REGISTRY_SHARDS_HELD.with(|held| held.set(held.get() + 1));
    ShardGuard { guard }
}

/// Clear `claim` from `owner`'s claim on `row` and report what is left of the row.
fn remove_claim(
    rows: &mut FastMap<SteeringRow, Owners>,
    row: &SteeringRow,
    owner: &SessionKey,
    claim: Claim,
) -> OwnerRemoval {
    let Some(owners) = rows.get_mut(row) else {
        return OwnerRemoval::Unregistered;
    };
    if let Some(position) = owners.iter().position(|(key, _, _)| key == owner) {
        owners[position].1.remove(claim);
        if owners[position].1.is_empty() {
            owners.swap_remove(position);
        }
    }
    if owners.is_empty() {
        rows.remove(row);
        OwnerRemoval::Emptied
    } else {
        OwnerRemoval::Remaining
    }
}

/// The action the surviving owners of a row need in the BPF map. REDIRECT (1)
/// wins over PASS_TO_KERNEL (2): steering to the policy engine is the
/// fail-safe direction (#9517), so a mixed-action row must never sit at PASS
/// while a REDIRECT owner survives (#14650).
fn surviving_action(owners: &Owners) -> Option<u8> {
    if owners.iter().any(|(_, _, action)| *action == 1) {
        Some(1)
    } else {
        owners.first().map(|(_, _, action)| *action)
    }
}

/// The rows `claim`'s holder holds for `owner`.
fn held_rows(
    holdings: &FastMap<SessionKey, Held>,
    owner: &SessionKey,
    claim: Claim,
) -> SmallVec<[SteeringRow; 4]> {
    holdings
        .get(owner)
        .into_iter()
        .flatten()
        .filter(|(_, held, _)| held.intersects(claim))
        .map(|(row, _, _)| *row)
        .collect()
}

impl SteeringRowOwners {
    /// #19147: the shared side of `coordinator_publication`, for a COORDINATOR
    /// claim only; a worker claim takes nothing. Taken BEFORE the holdings
    /// shard, so the order is publication lock, holdings, rows, matching
    /// `retire_coordinator` (publication lock, then rows and holdings one
    /// shard at a time).
    fn coordinator_publication_shared(
        &self,
        holder: SteeringHolder,
    ) -> Option<CoordinatorPubReadGuard<'_>> {
        matches!(holder, SteeringHolder::Coordinator).then(|| {
            debug_assert!(
                !registry_shard_held_by_this_thread(),
                "#19145/#19147 lock order: coordinator_publication taken while a steering-registry shard is held"
            );
            #[cfg(test)]
            if matches!(
                self.coordinator_publication.try_read(),
                Err(std::sync::TryLockError::WouldBlock)
            ) {
                COORDINATOR_PUBLICATION_WOULD_BLOCK_19147.with(|probe| {
                    if let Some(probe) = probe.borrow().as_ref() {
                        probe();
                    }
                });
            }
            let guard = self
                .coordinator_publication
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            #[cfg(debug_assertions)]
            COORDINATOR_PUB_HELD.with(|held| held.set(held.get() + 1));
            CoordinatorPubReadGuard { _guard: guard }
        })
    }

    fn coordinator_publication_exclusive(&self) -> CoordinatorPubWriteGuard<'_> {
        debug_assert!(
            !registry_shard_held_by_this_thread(),
            "#19145/#19147 lock order: coordinator_publication taken while a steering-registry shard is held"
        );
        let guard = self
            .coordinator_publication
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        #[cfg(debug_assertions)]
        COORDINATOR_PUB_HELD.with(|held| held.set(held.get() + 1));
        CoordinatorPubWriteGuard { _guard: guard }
    }

    fn row_shard(&self, row: &SteeringRow) -> ShardGuard<'_, FastMap<SteeringRow, Owners>> {
        lock(self.rows.shard_at(row_shard_idx(row)))
    }

    fn holdings_shard(&self, key: &SessionKey) -> ShardGuard<'_, FastMap<SessionKey, Held>> {
        lock(self.holdings.shard_at(key_shard_idx(key)))
    }

    /// Write ONE row for `owner` as `holder` with action byte `action`,
    /// releasing nothing else the holder has for `owner`. `write(action)`
    /// (the BPF update) runs under the row's shard lock, and a claim is
    /// recorded only if it succeeds.
    ///
    /// #14650: the registry is action-aware. If the row already has owners
    /// whose recorded action differs, the physical write is COALESCED to the
    /// fail-safe surviving action (REDIRECT wins): the caller still believes
    /// it wrote `action`, but the shim never sees PASS while a REDIRECT
    /// owner shares the row. The claim records the caller's `action` so a
    /// later release can recompute what the survivor needs.
    pub(crate) fn publish_row(
        &self,
        row: &SteeringRow,
        owner: &SessionKey,
        holder: SteeringHolder,
        action: u8,
        write: impl FnOnce(u8) -> io::Result<()>,
    ) -> io::Result<()> {
        let claim = holder.claim();
        let _publication = self.coordinator_publication_shared(holder);
        let mut holdings = self.holdings_shard(owner);
        self.write_and_claim(&mut holdings, row, owner, claim, action, write)
    }

    /// Test-only action-less publish (recorded action 0 = unknown; fixtures
    /// using it never share a row across actions). Production steering writes
    /// go through the `u8`-payload `publish_entry` / action-explicit
    /// `publish_row` above.
    #[cfg(test)]
    pub(crate) fn publish_row_for_test(
        &self,
        row: &SteeringRow,
        owner: &SessionKey,
        holder: SteeringHolder,
        write: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        self.publish_row(row, owner, holder, 0, |_| write())
    }

    /// Publish every row of one entry as `holder`. The payload is carried
    /// through to `write`; `action_of` extracts its BPF action byte and
    /// `with_action` rebuilds it with the (possibly coalesced) action, so
    /// the physical write never carries PASS while a REDIRECT owner shares
    /// the row (#14650). Each row whose write succeeds is claimed, and once
    /// every row is written the rows the holder held for `owner` that `rows`
    /// does not name are released; `delete`/`restore` run under the row lock.
    ///
    /// A failed write stops the publish and releases nothing.
    pub(crate) fn publish_entry<T: Copy>(
        &self,
        owner: &SessionKey,
        holder: SteeringHolder,
        rows: &[(SteeringRow, T)],
        action_of: impl Fn(&T) -> u8,
        with_action: impl Fn(&T, u8) -> T,
        mut write: impl FnMut(&T) -> io::Result<()>,
        mut delete: impl FnMut(&SteeringRow),
        mut restore: impl FnMut(&SteeringRow, u8),
    ) -> io::Result<()> {
        let claim = holder.claim();
        let _publication = self.coordinator_publication_shared(holder);
        let mut holdings = self.holdings_shard(owner);
        for (row, payload) in rows {
            let action = action_of(payload);
            let payload = *payload;
            self.write_and_claim(&mut holdings, row, owner, claim, action, |a| {
                write(&with_action(&payload, a))
            })?;
        }
        let stale: SmallVec<[SteeringRow; 4]> = held_rows(&holdings, owner, claim)
            .into_iter()
            .filter(|held| !rows.iter().any(|(row, _)| row == held))
            .collect();
        for row in &stale {
            self.release_locked(Some(&mut *holdings), row, owner, claim, &mut delete, &mut restore);
        }
        Ok(())
    }

    /// Give up one entry's rows as `holder`: every row in `rows` and every
    /// other row the holder holds for `owner`. Each row goes from the BPF
    /// map (`delete`) unless another owner holds it; when owners remain but
    /// the removed claim may have overwritten the row, `restore(row, action)`
    /// rewrites the survivor's fail-safe action (#14650). A row in `rows`
    /// that no owner holds is deleted too, as it was before #9560.
    pub(crate) fn release_entry(
        &self,
        owner: &SessionKey,
        holder: SteeringHolder,
        rows: &[SteeringRow],
        mut delete: impl FnMut(&SteeringRow),
        mut restore: impl FnMut(&SteeringRow, u8),
    ) {
        let claim = holder.claim();
        let mut released: SmallVec<[SteeringRow; 8]> = SmallVec::new();
        let mut holdings = self.holdings_shard(owner);
        let held = held_rows(&holdings, owner, claim);
        for row in rows.iter().chain(held.iter()) {
            if !released.contains(row) {
                released.push(*row);
                self.release_locked(Some(&mut *holdings), row, owner, claim, &mut delete, &mut restore);
            }
        }
    }


    /// Give up ONE row as `holder`; see `release_entry`.
    pub(crate) fn release_row(
        &self,
        row: &SteeringRow,
        owner: &SessionKey,
        holder: SteeringHolder,
        mut delete: impl FnMut(&SteeringRow),
        mut restore: impl FnMut(&SteeringRow, u8),
    ) -> OwnerRemoval {
        let claim = holder.claim();
        let mut holdings = self.holdings_shard(owner);
        self.release_locked(Some(&mut *holdings), row, owner, claim, &mut delete, &mut restore)
    }

    /// Drop every WORKER claim WITHOUT a BPF delete, preserving coordinator
    /// claims (#14650). Call only once every worker is joined
    /// (`Coordinator::stop_inner`): no worker may register after it.
    ///
    /// Before #14650 this `mem::take`n EVERY shard, wiping the coordinator
    /// claims #9560 round 3 added precisely so coordinator rows survive —
    /// contradicting the module contract and desynchronising rows vs
    /// holdings against a concurrent lock-free `sync_session` coordinator
    /// publish (#7209). Now only the worker bits are cleared, per shard
    /// under that shard's lock; entries left with no holder are dropped,
    /// coordinator-only entries survive intact in both maps.
    pub(crate) fn retire_workers(&self) {
        // Rows first (mirrors the old ordering rationale): a racing
        // coordinator delete that finds a row workerless still sees any
        // coordinator claim, so it cannot delete a coordinator-held row.
        for shard in self.rows.shards().iter() {
            let mut rows = lock(shard);
            rows.retain(|_, owners| {
                owners.retain_mut(|(_, claim, _)| {
                    claim.workers = 0;
                    !claim.is_empty()
                });
                !owners.is_empty()
            });
        }
        for shard in self.holdings.shards().iter() {
            let mut holdings = lock(shard);
            holdings.retain(|_, held| {
                held.retain_mut(|(_, claim, _)| {
                    claim.workers = 0;
                    !claim.is_empty()
                });
                !held.is_empty()
            });
        }
    }

    /// Drop every COORDINATOR claim WITHOUT a BPF delete, preserving worker
    /// claims (#19147). The mirror of [`Self::retire_workers`], for a wholesale
    /// clear of the shared session store
    /// (`SharedSessionOwnerRgIndexes::clear`): the shared authority every
    /// coordinator claim stands for is gone. Before #19147 the coordinator
    /// claims survived that clear with nothing behind them, so a later worker
    /// teardown could never delete those rows (the #9560 leak class). Rows
    /// left with no holder linger unowned, as `retire_workers` leaves worker
    /// rows; a later release that names the row deletes it.
    pub(crate) fn retire_coordinator(&self) {
        // #19147 (review, Codex P2): exclusive across BOTH sweeps, so no
        // coordinator claim lands between them.
        let _publication = self.coordinator_publication_exclusive();
        for shard in self.rows.shards().iter() {
            let mut rows = lock(shard);
            rows.retain(|_, owners| {
                owners.retain_mut(|(_, claim, _)| {
                    claim.coordinator = false;
                    !claim.is_empty()
                });
                !owners.is_empty()
            });
        }
        #[cfg(test)]
        RETIRE_COORDINATOR_BETWEEN_SWEEPS_19147.with(|hook| {
            let hook = hook.borrow_mut().take();
            if let Some(hook) = hook {
                hook();
            }
        });
        for shard in self.holdings.shards().iter() {
            let mut holdings = lock(shard);
            holdings.retain(|_, held| {
                held.retain_mut(|(_, claim, _)| {
                    claim.coordinator = false;
                    !claim.is_empty()
                });
                !held.is_empty()
            });
        }
    }

    /// Retire ONE holder's claims everywhere, deleting each row whose last
    /// owner it was (and restoring the survivor's action where one remains).
    pub(crate) fn retire_worker(
        &self,
        worker_id: u32,
        mut delete: impl FnMut(&SteeringRow),
        mut restore: impl FnMut(&SteeringRow, u8),
    ) -> usize {
        let claim = SteeringHolder::Worker(worker_id).claim();
        if claim.is_empty() {
            return 0;
        }
        let mut retired = 0;
        for shard in self.holdings.shards().iter() {
            let mut holdings = lock(shard);
            let owners: SmallVec<[SessionKey; 8]> = holdings.keys().cloned().collect();
            for owner in &owners {
                for row in held_rows(&holdings, owner, claim) {
                    self.release_locked(Some(&mut *holdings), &row, owner, claim, &mut delete, &mut restore);
                    retired += 1;
                }
            }
        }
        retired
    }

    /// Under the caller's holdings guard for `owner`: run `write` under the
    /// row's shard lock, then record the claim if it succeeded. The physical
    /// action written is the fail-safe coalesce of the caller's `action`
    /// with every existing owner's recorded action (#14650).
    fn write_and_claim(
        &self,
        holdings: &mut FastMap<SessionKey, Held>,
        row: &SteeringRow,
        owner: &SessionKey,
        claim: Claim,
        action: u8,
        write: impl FnOnce(u8) -> io::Result<()>,
    ) -> io::Result<()> {
        {
            let mut rows = self.row_shard(row);
            write(coalesce_action(rows.get(row), owner, action))?;
            let owners = rows.entry(*row).or_default();
            match owners.iter_mut().find(|(key, _, _)| key == owner) {
                Some((_, held_claim, held_action)) => {
                    held_claim.insert(claim);
                    *held_action = action;
                }
                None => owners.push((owner.clone(), claim, action)),
            }
        }
        match holdings.get_mut(owner) {
            Some(rows_held) => match rows_held.iter_mut().find(|(held_row, _, _)| held_row == row) {
                Some((_, held_claim, held_action)) => {
                    held_claim.insert(claim);
                    *held_action = action;
                }
                None => rows_held.push((*row, claim, action)),
            },
            None => {
                let mut held = Held::new();
                held.push((*row, claim, action));
                holdings.insert(owner.clone(), held);
            }
        }
        Ok(())
    }

    /// Clear `claim` from `owner`'s claim on `row` and, unless another owner
    /// remains, run `delete` before the row's shard lock is released; when
    /// owners remain, run `restore(row, surviving_action)` under the same
    /// lock so the physical row can never sit at the removed owner's PASS
    /// value while a REDIRECT survivor exists (#14650). Then drop the row
    /// from that holder's holding.
    fn release_locked(
        &self,
        holdings: Option<&mut FastMap<SessionKey, Held>>,
        row: &SteeringRow,
        owner: &SessionKey,
        claim: Claim,
        delete: &mut impl FnMut(&SteeringRow),
        restore: &mut impl FnMut(&SteeringRow, u8),
    ) -> OwnerRemoval {
        let outcome = {
            let mut rows = self.row_shard(row);
            // Capture survivors BEFORE removal for the restore decision.
            let outcome = remove_claim(&mut rows, row, owner, claim);
            if outcome != OwnerRemoval::Remaining {
                delete(row);
            } else if let Some(survivors) = rows.get(row) {
                if let Some(action) = surviving_action(survivors) {
                    restore(row, action);
                }
            }
            outcome
        };
        if let Some(holdings) = holdings
            && let Some(held) = holdings.get_mut(owner)
        {
            if let Some(position) = held.iter().position(|(held_row, _, _)| held_row == row) {
                held[position].1.remove(claim);
                if held[position].1.is_empty() {
                    held.swap_remove(position);
                }
            }
            if held.is_empty() {
                holdings.remove(owner);
            }
        }
        outcome
    }

    /// #19145 (review Seat 2, mirroring #19147): phase 1 of a DEFERRED
    /// publish, run under the shared-session lock with ZERO BPF syscalls.
    /// Records every `(row, action)` claim for `(owner, holder)` under
    /// `coordinator_publication -> holdings -> row` and collects any stale
    /// previously-held rows into `delete` / `restore` callbacks (NO I/O).
    /// Phase 2 (`commit_deferred_publish_row` + `commit_deferred_row`) runs
    /// after the shared-session lock is released.
    pub(crate) fn claim_entry_deferred(
        &self,
        owner: &SessionKey,
        holder: SteeringHolder,
        rows: &[(SteeringRow, u8)],
        mut delete: impl FnMut(&SteeringRow),
        mut restore: impl FnMut(&SteeringRow, u8),
    ) {
        let claim = holder.claim();
        let _publication = self.coordinator_publication_shared(holder);
        let mut holdings = self.holdings_shard(owner);
        for &(row, action) in rows {
            {
                let mut row_map = self.row_shard(&row);
                let owners = row_map.entry(row).or_default();
                match owners.iter_mut().find(|(key, _, _)| key == owner) {
                    Some((_, held_claim, held_action)) => {
                        held_claim.insert(claim);
                        *held_action = action;
                    }
                    None => owners.push((owner.clone(), claim, action)),
                }
            }
            match holdings.get_mut(owner) {
                Some(rows_held) => {
                    match rows_held.iter_mut().find(|(held_row, _, _)| *held_row == row) {
                        Some((_, held_claim, held_action)) => {
                            held_claim.insert(claim);
                            *held_action = action;
                        }
                        None => rows_held.push((row, claim, action)),
                    }
                }
                None => {
                    let mut held = Held::new();
                    held.push((row, claim, action));
                    holdings.insert(owner.clone(), held);
                }
            }
        }
        let stale: SmallVec<[SteeringRow; 4]> = held_rows(&holdings, owner, claim)
            .into_iter()
            .filter(|held| !rows.iter().any(|(row, _)| row == held))
            .collect();
        for row in &stale {
            self.release_locked(
                Some(&mut *holdings),
                row,
                owner,
                claim,
                &mut delete,
                &mut restore,
            );
        }
    }

    /// #19145 (review Seat 2, mirroring #19147): phase 2 of a DEFERRED
    /// publish, run AFTER the shared-session lock is dropped. Re-checks under
    /// `holdings -> row` that `(owner, holder)` STILL holds `row`:
    /// - **claim gone** (a concurrent `remove_shared_session_if` or
    ///   `retire_coordinator` dropped it between phase 1 and phase 2): skips
    ///   `write` completely so nothing is resurrected;
    /// - **claim still held:** calls `write(surviving_action)` with the
    ///   current coalesced fail-safe action; on `Err`, rolls back `(owner,
    ///   claim)` from both `rows` and `holdings` under the same lock hold so
    ///   no phantom claim lingers after a failed BPF syscall.
    pub(crate) fn commit_deferred_publish_row(
        &self,
        row: &SteeringRow,
        owner: &SessionKey,
        holder: SteeringHolder,
        write: impl FnOnce(u8) -> io::Result<()>,
    ) -> io::Result<()> {
        let claim = holder.claim();
        let mut holdings = self.holdings_shard(owner);
        let mut rows = self.row_shard(row);
        let Some(owners) = rows.get(row) else {
            return Ok(());
        };
        if !owners
            .iter()
            .any(|(key, held_claim, _)| key == owner && held_claim.intersects(claim))
        {
            return Ok(());
        }
        let action = surviving_action(owners).unwrap_or(0);
        if let Err(err) = write(action) {
            remove_claim(&mut rows, row, owner, claim);
            drop(rows);
            if let Some(held) = holdings.get_mut(owner) {
                if let Some(position) = held.iter().position(|(held_row, _, _)| held_row == row) {
                    held[position].1.remove(claim);
                    if held[position].1.is_empty() {
                        held.swap_remove(position);
                    }
                }
                if held.is_empty() {
                    holdings.remove(owner);
                }
            }
            return Err(err);
        }
        Ok(())
    }

    /// #19147 (review, seat r23 P3-2): phase 2 of a DEFERRED release. Phase 1
    /// (`release_entry` with collecting callbacks, under the shared-session
    /// lock) did the bookkeeping and decided that `row` needed a BPF delete (or,
    /// when `restore`, a survivor-action rewrite). This performs it after that
    /// lock is gone, re-checking under the row's shard lock, with the I/O inside
    /// that lock as every registry operation does:
    /// - **no owner now:** the row is deleted;
    /// - **an owner claimed it since, for a delete:** skipped. A replacement
    ///   that claimed the row also wrote it, and deleting it would strand that
    ///   replacement with no row;
    /// - **for a restore:** the CURRENT survivors' fail-safe action is written.
    pub(crate) fn commit_deferred_row(
        &self,
        row: &SteeringRow,
        restore: bool,
        delete: impl FnOnce(&SteeringRow),
        write: impl FnOnce(&SteeringRow, u8),
    ) {
        let rows = self.row_shard(row);
        match rows.get(row) {
            None => delete(row),
            Some(owners) if restore => {
                if let Some(action) = surviving_action(owners) {
                    write(row, action);
                }
            }
            Some(_) => {}
        }
    }

    /// Whether `row`'s shard is locked at this instant.
    #[cfg(test)]
    pub(crate) fn shard_is_locked(&self, row: &SteeringRow) -> bool {
        self.rows
            .shard_at(row_shard_idx(row))
            .get()
            .try_lock()
            .is_err()
    }

    /// The owners of `row`, counted as (entry key, holder) claims.
    #[cfg(test)]
    pub(crate) fn owner_count(&self, row: &SteeringRow) -> usize {
        self.row_shard(row)
            .get(row)
            .map_or(0, |owners| owners.iter().map(|(_, held, _)| held.count()).sum())
    }

    /// The fail-safe action the surviving owners of `row` require, or `None`
    /// if no owner remains (#14650). Production restore writes exactly this.
    #[cfg(test)]
    pub(crate) fn recorded_action(&self, row: &SteeringRow) -> Option<u8> {
        self.row_shard(row).get(row).and_then(|owners| surviving_action(owners))
    }


    /// The rows `worker` holds for `owner`.
    #[cfg(test)]
    pub(crate) fn held_row_count(&self, owner: &SessionKey, worker: u32) -> usize {
        self.held_row_count_for(owner, SteeringHolder::Worker(worker))
    }

    #[cfg(test)]
    pub(crate) fn held_rows_for(
        &self,
        owner: &SessionKey,
        holder: SteeringHolder,
    ) -> SmallVec<[SteeringRow; 4]> {
        held_rows(&self.holdings_shard(owner), owner, holder.claim())
    }

    #[cfg(test)]
    pub(crate) fn held_row_count_for(&self, owner: &SessionKey, holder: SteeringHolder) -> usize {
        self.held_rows_for(owner, holder).len()
    }
}

/// #14650 fail-safe coalesce: REDIRECT (1) if the incoming action or ANY
/// existing owner (other than a same-owner re-publish, whose old action is
/// being replaced) wants REDIRECT; otherwise the incoming action.
fn coalesce_action(existing: Option<&Owners>, owner: &SessionKey, incoming: u8) -> u8 {
    if incoming == 1 {
        return 1;
    }
    if let Some(owners) = existing {
        if owners.iter().any(|(k, _, a)| k != owner && *a == 1) {
            return 1;
        }
    }
    incoming
}


#[cfg(test)]
mod tests {
    use super::*;

    const W0: SteeringHolder = SteeringHolder::Worker(0);
    const W1: SteeringHolder = SteeringHolder::Worker(1);
    const COORDINATOR: SteeringHolder = SteeringHolder::Coordinator;

    fn key(domain: u32, src_port: u16) -> SessionKey {
        SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: 6,
            src_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 61, 102)),
            dst_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 61, 1)),
            src_port,
            dst_port: 22,
            discriminator: Default::default(),
            routing_domain: domain,
        }
    }

    fn row(byte: u8) -> SteeringRow {
        [byte; 40]
    }

    /// Publish rows `bytes` for `owner` as `holder` (action 1); returns deleted.
    fn publish(owners: &SteeringRowOwners, owner: &SessionKey, holder: SteeringHolder, bytes: &[u8]) -> Vec<u8> {
        let rows: Vec<(SteeringRow, u8)> = bytes.iter().map(|b| (row(*b), 1u8)).collect();
        let mut deleted = Vec::new();
        owners
            .publish_entry(owner, holder, &rows, |a| *a, |_, a| a, |_| Ok(()), |r| deleted.push(r[0]), |_, _| {})
            .expect("a publish whose every write succeeds");
        deleted.sort_unstable();
        deleted
    }

    /// Release rows `bytes` (plus whatever `holder` holds for `owner`); returns deleted.
    fn release(owners: &SteeringRowOwners, owner: &SessionKey, holder: SteeringHolder, bytes: &[u8]) -> Vec<u8> {
        let rows: Vec<SteeringRow> = bytes.iter().map(|b| row(*b)).collect();
        let mut deleted = Vec::new();
        owners.release_entry(owner, holder, &rows, |r| deleted.push(r[0]), |_, _| {});
        deleted.sort_unstable();
        deleted
    }

    #[test]
    fn a_single_owner_empties_its_row_9560() {
        let owners = SteeringRowOwners::default();
        publish(&owners, &key(0, 1000), W0, &[1]);
        assert_eq!(release(&owners, &key(0, 1000), W0, &[1]), vec![1]);
        assert_eq!(owners.owner_count(&row(1)), 0);
    }

    #[test]
    fn a_shared_row_survives_until_its_last_owner_goes_9560() {
        let owners = SteeringRowOwners::default();
        publish(&owners, &key(1, 1000), W0, &[2]);
        publish(&owners, &key(2, 1000), W0, &[2]);
        assert_eq!(
            release(&owners, &key(1, 1000), W0, &[2]),
            Vec::<u8>::new(),
            "the other domain's session still owns the row"
        );
        assert_eq!(release(&owners, &key(2, 1000), W0, &[2]), vec![2]);
    }

    /// The round-1 defect: one entry replicated to two workers. Owned by the key alone,
    /// the idle replica's reap emptied the row under the forwarding worker.
    #[test]
    fn a_replica_reap_keeps_the_row_the_forwarding_worker_holds_9560() {
        let owners = SteeringRowOwners::default();
        publish(&owners, &key(0, 1000), W0, &[3]);
        publish(&owners, &key(0, 1000), W1, &[3]);
        assert_eq!(owners.owner_count(&row(3)), 2, "each replica must claim the row");
        assert_eq!(
            release(&owners, &key(0, 1000), W1, &[3]),
            Vec::<u8>::new(),
            "worker 1's reap of its idle replica deleted the steering row worker 0 still \
             forwards the flow on (#9560)"
        );
        assert_eq!(release(&owners, &key(0, 1000), W0, &[3]), vec![3]);
    }

    #[test]
    fn a_non_owner_cannot_empty_a_row_others_own_9560() {
        let owners = SteeringRowOwners::default();
        publish(&owners, &key(1, 1000), W0, &[4]);
        assert_eq!(release(&owners, &key(9, 1000), W0, &[4]), Vec::<u8>::new());
        assert_eq!(owners.owner_count(&row(4)), 1);
    }

    #[test]
    fn an_unowned_row_is_deleted_9560() {
        let owners = SteeringRowOwners::default();
        assert_eq!(release(&owners, &key(0, 1000), W0, &[5]), vec![5]);
        assert_eq!(
            owners.release_row(&row(5), &key(0, 1000), W0, |_| (), |_, _| ()),
            OwnerRemoval::Unregistered
        );
    }

    #[test]
    fn publishing_the_same_claim_twice_is_idempotent_9560() {
        let owners = SteeringRowOwners::default();
        publish(&owners, &key(0, 1000), W0, &[6]);
        publish(&owners, &key(0, 1000), W0, &[6]);
        assert_eq!(owners.owner_count(&row(6)), 1);
        assert_eq!(release(&owners, &key(0, 1000), W0, &[6]), vec![6]);
    }

    /// Round 3 inverts round 2's rule here. A coordinator write CLAIMS its row, and the
    /// claim is what stops an unrelated session's teardown from deleting a row the
    /// imported session is still using — the #9560 defect, which round 2 left alive for
    /// every row between the coordinator's write and a worker's first claim.
    #[test]
    fn a_coordinator_write_claims_the_row_9560() {
        let owners = SteeringRowOwners::default();
        publish(&owners, &key(0, 1000), COORDINATOR, &[7]);
        assert_eq!(owners.owner_count(&row(7)), 1);
        assert_eq!(
            release(&owners, &key(3, 1000), W0, &[7]),
            Vec::<u8>::new(),
            "another session's teardown deleted the row the coordinator holds; that is the \
             aliased-row delete #9560 exists to prevent"
        );
        assert_eq!(owners.owner_count(&row(7)), 1);
        assert_eq!(
            release(&owners, &key(0, 1000), COORDINATOR, &[7]),
            vec![7],
            "the coordinator's own release is the last owner's, so the row goes"
        );
    }

    /// The claim is per (entry key, holder): a worker claiming the same row the
    /// coordinator published keeps the row alive until BOTH give it up, in either order.
    #[test]
    fn a_coordinator_and_a_worker_both_hold_the_same_row_9560() {
        let owners = SteeringRowOwners::default();
        let owner = key(0, 1000);
        publish(&owners, &owner, COORDINATOR, &[19]);
        publish(&owners, &owner, W0, &[19]);
        assert_eq!(owners.owner_count(&row(19)), 2);
        assert_eq!(
            release(&owners, &owner, COORDINATOR, &[19]),
            Vec::<u8>::new(),
            "the worker still forwards on this row"
        );
        assert_eq!(owners.held_row_count_for(&owner, COORDINATOR), 0);
        assert_eq!(release(&owners, &owner, W0, &[19]), vec![19]);
    }

    /// A dead worker's claims are retired, and a row it was the last owner of is deleted.
    /// Without this its bit suppresses every later delete of that row for the life of the
    /// process, because the worker never runs its own teardown.
    #[test]
    fn retiring_a_dead_worker_releases_its_claims_9560() {
        let owners = SteeringRowOwners::default();
        let owner = key(0, 1000);
        publish(&owners, &owner, W0, &[20, 21]);
        publish(&owners, &owner, W1, &[21]);
        let mut deleted: Vec<u8> = Vec::new();
        let retired = owners.retire_worker(0, |r| deleted.push(r[0]), |_, _| {});
        assert_eq!(retired, 2, "both of worker 0's claims must be retired");
        assert_eq!(
            deleted,
            vec![20],
            "only the row worker 0 was the LAST owner of is deleted; worker 1 still holds \
             the other"
        );
        assert_eq!(owners.held_row_count(&owner, 0), 0);
        assert_eq!(owners.owner_count(&row(21)), 1);
    }

    #[test]
    fn a_coordinator_delete_skips_a_worker_held_row_and_deletes_an_unowned_one_9560() {
        let owners = SteeringRowOwners::default();
        publish(&owners, &key(0, 1000), W0, &[8]);
        assert_eq!(
            release(&owners, &key(0, 1000), COORDINATOR, &[8, 9]),
            vec![9],
            "the coordinator's delete must leave a row a worker holds (its DeleteSynced \
             fan-out releases it) and delete an unowned one"
        );
        assert_eq!(owners.owner_count(&row(8)), 1);
    }

    #[test]
    fn a_failed_write_claims_nothing_9560() {
        let owners = SteeringRowOwners::default();
        let owner = key(0, 1000);
        let result = owners.publish_entry(
            &owner,
            W0,
            &[(row(10), 1u8)],
            |a: &u8| *a,
            |_, a| a,
            |_| Err(io::Error::other("no map")),
            |_| panic!("a failed publish must delete nothing"),
            |_, _| {},
        );
        assert!(result.is_err());
        assert_eq!(owners.owner_count(&row(10)), 0, "a claim was kept for a failed write");
        assert_eq!(owners.held_row_count(&owner, 0), 0);
    }

    #[test]
    fn a_republish_releases_the_rows_the_new_decision_does_not_name_9560() {
        let owners = SteeringRowOwners::default();
        let owner = key(0, 1000);
        publish(&owners, &owner, W0, &[11, 12]);
        assert_eq!(
            publish(&owners, &owner, W0, &[11, 13]),
            vec![12],
            "a same-key republish (a NAT change) must release the row only the old decision \
             named, or it leaks a REDIRECT row and blocks the next owner's delete"
        );
        assert_eq!(owners.held_row_count(&owner, 0), 2);
        assert_eq!(owners.owner_count(&row(12)), 0);
    }

    #[test]
    fn a_republish_keeps_a_released_row_another_owner_holds_9560() {
        let owners = SteeringRowOwners::default();
        publish(&owners, &key(1, 1000), W0, &[14, 15]);
        publish(&owners, &key(2, 1000), W1, &[15]);
        assert_eq!(publish(&owners, &key(1, 1000), W0, &[14]), Vec::<u8>::new());
        assert_eq!(owners.owner_count(&row(15)), 1);
    }

    #[test]
    fn a_failed_republish_releases_nothing_9560() {
        let owners = SteeringRowOwners::default();
        let owner = key(0, 1000);
        publish(&owners, &owner, W0, &[16, 17]);
        let result = owners.publish_entry(
            &owner,
            W0,
            &[(row(18), 1u8)],
            |a: &u8| *a,
            |_, a| a,
            |_| Err(io::Error::other("no map")),
            |_| panic!("a failed republish must release nothing"),
            |_, _| {},
        );
        assert!(result.is_err());
        assert_eq!(owners.held_row_count(&owner, 0), 2);
    }

    #[test]
    fn releasing_an_entry_also_releases_rows_its_old_decision_held_9560() {
        let owners = SteeringRowOwners::default();
        let owner = key(0, 1000);
        publish(&owners, &owner, W0, &[19, 20]);
        assert_eq!(
            release(&owners, &owner, W0, &[19]),
            vec![19, 20],
            "a teardown that derives rows from the current decision must still release a row \
             an earlier decision published"
        );
        assert_eq!(owners.held_row_count(&owner, 0), 0);
    }

    #[test]
    fn retiring_workers_drops_claims_without_deleting_9560() {
        let owners = SteeringRowOwners::default();
        publish(&owners, &key(0, 1000), W0, &[21]);
        owners.retire_workers();
        assert_eq!(owners.owner_count(&row(21)), 0);
        assert_eq!(owners.held_row_count(&key(0, 1000), 0), 0);
        assert_eq!(
            release(&owners, &key(5, 1000), W1, &[21]),
            vec![21],
            "a retired claim must not block a later delete of the row"
        );
    }
    /// #14650 decisive cell (registry level): the registry stores no action
    /// byte, so a PASS publish overwrites a REDIRECT row shared by an aliased
    /// owner, and the PASS release then leaves the survivor's row at PASS.
    /// The `RefCell<u8>` models the BPF row value: `write` sets it,
    /// `release_entry`'s delete sets it to 0, and a correct registry must
    /// restore the surviving owner's action via its write seam on release
    /// (or refuse/coalesce the conflicting publish so 2 is never written).
    #[test]
    fn aliased_pass_publish_restores_redirect_on_release_14650() {
        use std::cell::Cell;
        let owners = SteeringRowOwners::default();
        let redirect_owner = key(1, 1000);
        let pass_owner = key(2, 1000);
        let shared = row(30);
        let bpf_value = Cell::new(0u8);
        let bpf_deleted = Cell::new(false);
        owners
            .publish_entry(
                &redirect_owner,
                W0,
                &[(shared, 1u8)],
                |a: &u8| *a,
                |_, a| a,
                |v: &u8| { bpf_value.set(*v); Ok(()) },
                |_| panic!("publish must not delete"),
                |_, _| {},
            )
            .expect("redirect publish");
        assert_eq!(bpf_value.get(), 1, "control: REDIRECT must be written first");
        owners
            .publish_entry(
                &pass_owner,
                W0,
                &[(shared, 2u8)],
                |a: &u8| *a,
                |_, a| a,
                |v: &u8| { bpf_value.set(*v); Ok(()) },
                |_| panic!("publish must not delete"),
                |_, _| {},
            )
            .expect("pass publish");
        assert_eq!(
            bpf_value.get(), 1,
            "the PASS publish must be coalesced to REDIRECT while a REDIRECT \
             owner shares the row; writing 2 hijacks the survivor to the kernel (#14650)"
        );
        // Release the PASS owner through the same seam production uses:
        // delete_live/release paths have no write callback, so the registry
        // itself must restore via the restore seam (see fix). For RED this
        // uses release_entry + rewrites observed through a fresh publish of
        // the survivor only if the registry exposes the survivor's action.
        owners.release_entry(&pass_owner, W0, &[shared], |_| bpf_deleted.set(true), |_, a| bpf_value.set(a));
        assert!(
            !bpf_deleted.get(),
            "releasing one aliased owner must not delete the shared row"
        );
        assert_eq!(
            owners.recorded_action(&shared),
            Some(1),
            "after the PASS owner releases, the surviving REDIRECT owner's \
             recorded action must be REDIRECT (1), not PASS_TO_KERNEL (2): the \
             registry is action-blind today (#14650)"
        );
        assert_eq!(
            owners.owner_count(&shared), 1,
            "the REDIRECT owner must still hold the shared row"
        );
    }

    #[test]
    fn retire_workers_preserves_coordinator_claims_14650() {
        let owners = SteeringRowOwners::default();
        publish(&owners, &key(0, 1000), COORDINATOR, &[31]);
        publish(&owners, &key(0, 1001), W0, &[32]);
        owners.retire_workers();
        assert_eq!(
            owners.owner_count(&row(31)), 1,
            "retire_workers wiped the coordinator claim; coordinator rows must survive worker retirement (#14650)"
        );
        assert_eq!(owners.held_row_count_for(&key(0, 1000), COORDINATOR), 1);
        assert_eq!(owners.owner_count(&row(32)), 0, "worker claims must still be retired");
    }

    #[test]
    fn shard_selection_stays_in_bounds_9560() {
        for byte in 0..=u8::MAX {
            let mut r = [0u8; 40];
            r[39] = byte;
            r[0] = byte.wrapping_mul(31);
            assert!(row_shard_idx(&r) < NUM_SHARDS);
            assert!(key_shard_idx(&key(u32::from(byte), u16::from(byte))) < NUM_SHARDS);
        }
    }

    /// #19145: the lock order is enforced, not just written down. A shared-ops
    /// lock taken while a registry shard is held must trip the debug
    /// assertion. The fence's own order (shared, then registry) is exercised
    /// by every activation cell that publishes with the recorder descriptor.
    #[test]
    #[should_panic(expected = "#19145 lock order")]
    fn a_shared_ops_lock_inside_a_registry_shard_trips_the_order_assertion_19145() {
        let owners = SteeringRowOwners::default();
        let _row = owners.row_shard(&row(7));
        let inner = std::sync::Mutex::new(());
        let _inner = crate::afxdp::shared_ops::lock_shared_recover(&inner);
    }

    /// #19145: the held-shard count returns to zero when a guard drops, so a
    /// later shared-ops lock on the same thread is not refused.
    #[test]
    fn the_registry_shard_count_returns_to_zero_19145() {
        let owners = SteeringRowOwners::default();
        {
            let _row = owners.row_shard(&row(7));
            assert!(registry_shard_held_by_this_thread());
            assert!(steering_lock_held_by_this_thread());
        }
        assert!(!registry_shard_held_by_this_thread());
        assert!(!steering_lock_held_by_this_thread());
        publish(&owners, &key(0, 1000), W0, &[7]);
        assert!(!registry_shard_held_by_this_thread());
        assert!(!steering_lock_held_by_this_thread());
    }

    /// #19145/#19147 (review): taking a shared-ops lock while
    /// `coordinator_publication` is held must trip the debug lock-order
    /// assertion.
    #[test]
    #[should_panic(expected = "#19145 lock order")]
    fn a_shared_ops_lock_inside_coordinator_publication_trips_the_order_assertion_19145() {
        let owners = SteeringRowOwners::default();
        let _pub_guard = owners.coordinator_publication_shared(COORDINATOR);
        assert!(steering_lock_held_by_this_thread());
        let inner = std::sync::Mutex::new(());
        let _inner = crate::afxdp::shared_ops::lock_shared_recover(&inner);
    }

    /// #19145/#19147 (review): taking `coordinator_publication` while a
    /// registry shard is held must trip the debug lock-order assertion.
    #[test]
    #[should_panic(expected = "#19145/#19147 lock order")]
    fn coordinator_publication_inside_a_registry_shard_trips_the_order_assertion_19145() {
        let owners = SteeringRowOwners::default();
        let _row = owners.row_shard(&row(7));
        let _pub_guard = owners.coordinator_publication_shared(COORDINATOR);
    }

    /// #19145 (review Seat 2): deferred publish skips the BPF write when a
    /// concurrent release drops the claim before commit, and rolls back its
    /// claim on a write error.
    #[test]
    fn deferred_claim_commit_skips_write_after_release_and_rolls_back_on_error_19145() {
        let owners = SteeringRowOwners::default();
        let owner = key(0, 19145);
        let r = row(9);

        // 1. Stage claim, release before commit -> commit must NOT write.
        owners.claim_entry_deferred(&owner, COORDINATOR, &[(r, 1)], |_| {}, |_, _| {});
        assert_eq!(owners.owner_count(&r), 1);
        owners.release_entry(&owner, COORDINATOR, &[], |_| {}, |_, _| {});
        assert_eq!(owners.owner_count(&r), 0);
        let mut wrote = false;
        owners
            .commit_deferred_publish_row(&r, &owner, COORDINATOR, |_| {
                wrote = true;
                Ok(())
            })
            .expect("released claim is a no-op commit");
        assert!(!wrote, "commit after release must issue no BPF write");

        // 2. Stage claim, commit fails with I/O error -> claim rolled back.
        owners.claim_entry_deferred(&owner, COORDINATOR, &[(r, 1)], |_| {}, |_, _| {});
        assert_eq!(owners.owner_count(&r), 1);
        let err = owners.commit_deferred_publish_row(&r, &owner, COORDINATOR, |_| {
            Err(io::Error::new(io::ErrorKind::Other, "injected bpf failure"))
        });
        assert!(err.is_err());
        assert_eq!(owners.owner_count(&r), 0, "failed commit must roll back row claim");
        assert_eq!(
            owners.held_row_count_for(&owner, COORDINATOR),
            0,
            "failed commit must roll back holdings claim"
        );
    }

    #[test]
    fn a_poisoned_shard_is_still_usable_9560() {
        let owners = std::sync::Arc::new(SteeringRowOwners::default());
        let poisoner = owners.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.row_shard(&row(22));
            panic!("poison the shard that row 22 lives in");
        })
        .join();
        publish(&owners, &key(0, 1000), W0, &[22]);
        assert_eq!(release(&owners, &key(0, 1000), W0, &[22]), vec![22]);
    }

    #[test]
    fn keyed_shards_disperse_and_depend_on_seed_12794() {
        let rows: Vec<SteeringRow> = (0..256u16)
            .map(|i| {
                let mut r = [0u8; 40];
                r[14..16].copy_from_slice(&i.to_be_bytes());
                r
            })
            .collect();
        let assignment = |seed| rows.iter().map(|r| row_shard_idx_with(seed, r)).collect::<Vec<_>>();
        for seed in [1u64, 42, 0x0123_4567_89AB_CDEF, u64::MAX] {
            let distinct: std::collections::BTreeSet<_> =
                rows.iter().map(|r| row_shard_idx_with(seed, r)).collect();
            assert!(
                distinct.len() > 32,
                "#12794: steering row clique collapsed to {} shards under seed {seed:#x}",
                distinct.len()
            );
        }
        assert_eq!(assignment(42), assignment(42));
        assert_ne!(assignment(42), assignment(43));
        assert_eq!(row_shard_idx_with(42, &row(1)), 51, "pinned row shard");
        // #18808: re-pin after #15739 (439a10a241) changed SessionKey's hash image.
        assert_eq!(key_shard_idx_with(42, &key(1, 1000)), 59, "pinned key shard");
    }
}
