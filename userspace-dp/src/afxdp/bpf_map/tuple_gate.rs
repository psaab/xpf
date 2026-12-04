use crate::session::SessionKey;
use crate::sharded::{ShardedMap, shard_index_with_seed};
use smallvec::SmallVec;
use std::cmp::Ordering as CmpOrdering;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
#[cfg(not(test))]
use std::sync::LazyLock;

use crate::sync_util::{lock_tolerant_counted, wait_timeout_tolerant_counted};
use std::thread;
use std::time::{Duration, Instant};

const SHARD_COUNT: usize = 256;
const SHARD_CAP: usize = 1024;
const ACQUIRE_BUDGET: Duration = Duration::from_millis(100);

/// #17201: TupleGate mutex poison recoveries (shard, entry and admission
/// locks, including the admission Condvar wait). A counter bump on the
/// poisoned arm only — no journald line per acquisition (worker install,
/// GC-teardown, HA-import and BPF-publish paths).
pub(crate) static TUPLE_GATE_POISON_RECOVERIES: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GateState {
    Idle,
    Publishing,
    Draining,
    Held,
    Finalizing,
    Aborting,
}

#[derive(Clone, Copy)]
enum GateClaim {
    Publish,
    Install,
    Lease,
}

#[derive(Debug)]
struct GateEntry {
    state: GateState,
    publishers: usize,
    installs: usize,
    sequence: u64,
}

impl GateEntry {
    fn idle() -> Self {
        Self {
            state: GateState::Idle,
            publishers: 0,
            installs: 0,
            sequence: 0,
        }
    }
}

struct Shard {
    entries: Mutex<HashMap<SessionKey, Arc<Mutex<GateEntry>>>>,
    next_sequence: AtomicU64,
}

#[derive(Default)]
struct Admission {
    active: usize,
    clear_pending: bool,
    clear_active: bool,
}

/// Shared helper-side admission gate for bare conntrack tuples.
///
/// The shard lock covers state validation and counter increment together. A
/// permit therefore cannot observe Idle, get pre-empted by a lease transition,
/// and then issue a BPF syscall after the tuple is Held. Different tuples use
/// different shard locks and proceed independently. The admission state fences
/// only the map-wide clear.
pub(crate) struct TupleGate {
    shards: ShardedMap<SessionKey, Shard, SHARD_COUNT>,
    admission: Mutex<Admission>,
    admission_changed: Condvar,
}

impl TupleGate {
    pub(crate) fn new() -> Self {
        let shards = ShardedMap::with_seed_and(
            crate::hot_hash_seed::hot_path_hash_seed(),
            || Shard {
                entries: Mutex::new(HashMap::new()),
                next_sequence: AtomicU64::new(0),
            },
        );
        Self {
            shards,
            admission: Mutex::new(Admission::default()),
            admission_changed: Condvar::new(),
        }
    }

    fn canonical(key: &SessionKey) -> SessionKey {
        let mut key = key.clone();
        key.routing_domain = 0;
        key.discriminator = Default::default();
        key
    }

    fn shard_index(key: &SessionKey) -> usize {
        shard_index_with_seed::<SessionKey, SHARD_COUNT>(
            key,
            crate::hot_hash_seed::hot_path_hash_seed(),
        )
    }

    /// #19148: zero-allocation deterministic total lock order on canonical
    /// keys: primary key is the precomputed shard index, tie-broken by the
    /// derived structural `SessionKey::Ord` across all key fields (no `Debug`
    /// string formatting or heap allocation).
    #[inline]
    fn cmp_lock_order_parts(
        idx_a: usize,
        a: &SessionKey,
        idx_b: usize,
        b: &SessionKey,
    ) -> CmpOrdering {
        idx_a.cmp(&idx_b).then_with(|| a.cmp(b))
    }

    #[cfg(test)]
    fn cmp_lock_order(a: &SessionKey, b: &SessionKey) -> CmpOrdering {
        Self::cmp_lock_order_parts(Self::shard_index(a), a, Self::shard_index(b), b)
    }

    /// #19148: canonicalize, hash each key ONCE to its shard index, sort in
    /// total lock order without allocating on the common <= 4-key path, and
    /// deduplicate.
    fn sorted_canonical_keys(
        keys: impl IntoIterator<Item = SessionKey>,
    ) -> SmallVec<[(usize, SessionKey); 4]> {
        let mut ordered: SmallVec<[(usize, SessionKey); 4]> = keys
            .into_iter()
            .map(|key| {
                let canonical = Self::canonical(&key);
                let index = Self::shard_index(&canonical);
                (index, canonical)
            })
            .collect();
        ordered.sort_unstable_by(|(idx_a, key_a), (idx_b, key_b)| {
            Self::cmp_lock_order_parts(*idx_a, key_a, *idx_b, key_b)
        });
        ordered.dedup();
        ordered
    }

    fn claim_entry(
        &self,
        key: &SessionKey,
        mode: GateClaim,
    ) -> Result<(usize, Arc<Mutex<GateEntry>>, u64), &'static str> {
        self.claim_entry_at(Self::shard_index(key), key, mode)
    }

    fn claim_entry_at(
        &self,
        index: usize,
        key: &SessionKey,
        mode: GateClaim,
    ) -> Result<(usize, Arc<Mutex<GateEntry>>, u64), &'static str> {
        let mut entries =
            lock_tolerant_counted(
                &self.shards.shard_at(index).get().entries,
                Some(&TUPLE_GATE_POISON_RECOVERIES),
            );
        let entry = if let Some(entry) = entries.get(key) {
            Arc::clone(entry)
        } else {
            if entries.len() >= SHARD_CAP {
                return Err("gate_shard_full");
            }
            let entry = Arc::new(Mutex::new(GateEntry::idle()));
            entries.insert(key.clone(), Arc::clone(&entry));
            entry
        };
        let mut state = lock_tolerant_counted(&entry, Some(&TUPLE_GATE_POISON_RECOVERIES));
        let allowed = match mode {
            GateClaim::Publish | GateClaim::Install => state.state == GateState::Idle,
            GateClaim::Lease => {
                state.state == GateState::Idle || state.state == GateState::Publishing
            }
        };
        if !allowed {
            return Err("gate_busy");
        }
        let sequence = if matches!(mode, GateClaim::Lease) {
            let sequence = self.shards.shard_at(index).get().next_sequence
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_add(1);
            state.sequence = sequence;
            state.state = GateState::Draining;
            sequence
        } else {
            state.state = GateState::Publishing;
            match mode {
                GateClaim::Publish => state.publishers += 1,
                GateClaim::Install => state.installs += 1,
                GateClaim::Lease => unreachable!(),
            }
            state.sequence
        };
        Ok((index, Arc::clone(&entry), sequence))
    }

    fn admit_tuple(self: &Arc<Self>) -> Result<Arc<TupleAdmission>, &'static str> {
        let mut admission = lock_tolerant_counted(&self.admission, Some(&TUPLE_GATE_POISON_RECOVERIES));
        if admission.clear_pending || admission.clear_active {
            return Err("clear_in_progress");
        }
        admission.active += 1;
        Ok(Arc::new(TupleAdmission {
            gate: Arc::clone(self),
        }))
    }

    fn remove_if_idle(&self, index: usize, key: &SessionKey, entry: &Arc<Mutex<GateEntry>>) {
        let mut shard =
            lock_tolerant_counted(
                &self.shards.shard_at(index).get().entries,
                Some(&TUPLE_GATE_POISON_RECOVERIES),
            );
        if !shard
            .get(key)
            .is_some_and(|current| Arc::ptr_eq(current, entry))
        {
            return;
        }
        // Keep the shard lock while re-checking the entry. No caller can
        // remove-and-reinsert this tuple between the check and the removal,
        // which closes the permit/ABA window.
        let state = lock_tolerant_counted(&entry, Some(&TUPLE_GATE_POISON_RECOVERIES));
        if state.state == GateState::Idle && state.publishers == 0 && state.installs == 0 {
            drop(state);
            shard.remove(key);
        }
    }

    fn rollback_claim(entry: &Arc<Mutex<GateEntry>>) {
        let mut state = lock_tolerant_counted(&entry, Some(&TUPLE_GATE_POISON_RECOVERIES));
        if state.state == GateState::Draining {
            state.state = if state.publishers == 0 && state.installs == 0 {
                GateState::Idle
            } else {
                GateState::Publishing
            };
        }
    }

    fn release_admission(&self) {
        let mut admission = lock_tolerant_counted(&self.admission, Some(&TUPLE_GATE_POISON_RECOVERIES));
        admission.active = admission.active.saturating_sub(1);
        self.admission_changed.notify_all();
    }

    pub(crate) fn with_publish<T>(
        self: &Arc<Self>,
        key: &SessionKey,
        f: impl FnOnce() -> T,
    ) -> Result<T, &'static str> {
        let admission = self.admit_tuple()?;
        let canonical = Self::canonical(key);
        let (index, entry, _) = self.claim_entry(&canonical, GateClaim::Publish)?;
        let permit = PublishPermit {
            gate: Arc::clone(self),
            index,
            key: canonical,
            entry,
            admission,
        };
        let result = f();
        drop(permit);
        Ok(result)
    }

    /// Non-blocking worker-install admission. The returned permit remains
    /// live through the complete table/BPF mutation and through clear fencing.
    pub(crate) fn try_acquire_install(
        self: &Arc<Self>,
        key: &SessionKey,
    ) -> Result<InstallPermit, &'static str> {
        let admission = self.admit_tuple()?;
        let canonical = Self::canonical(key);
        let (index, entry, _) = self.claim_entry(&canonical, GateClaim::Install)?;
        Ok(InstallPermit {
            gate: Arc::clone(self),
            index,
            key: canonical,
            entry,
            admission,
        })
    }
    pub(crate) fn try_acquire_installs(
        self: &Arc<Self>,
        keys: impl IntoIterator<Item = SessionKey>,
    ) -> Result<Vec<InstallPermit>, &'static str> {
        let keys = Self::sorted_canonical_keys(keys);
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let admission = self.admit_tuple()?;
        let mut permits = Vec::with_capacity(keys.len());
        for (index, key) in keys {
            match self.claim_entry_at(index, &key, GateClaim::Install) {
                Ok((index, entry, _)) => permits.push(InstallPermit {
                    gate: Arc::clone(self),
                    index,
                    key,
                    entry,
                    admission: Arc::clone(&admission),
                }),
                Err(err) => {
                    drop(permits);
                    drop(admission);
                    return Err(err);
                }
            }
        }
        Ok(permits)
    }

    /// #18552 (review r24 P3-1): an ADVISORY, non-allocating pre-check for a
    /// non-blocking install claim on `keys`. True when `try_acquire_installs`
    /// would refuse right now: a map-wide clear is pending or active, a
    /// canonical key's entry is not Idle (a lease, a sibling's install or
    /// close permit, or a `with_publish` publisher holds it), or the key has no
    /// entry and its shard is full.
    ///
    /// A caller that retries on its next packet (the synced promotion) calls
    /// this first, so a refusal that lasts as long as its holder (a lease's
    /// drain, up to `ACQUIRE_BUDGET`, or a whole clear) costs lock operations
    /// only, not the keys Vec, the permits Vec, the admission Arc and an entry
    /// insert-and-rollback per packet. It never inserts an entry and never
    /// takes an admission slot. `false` promises nothing: the state can change
    /// before the claim, and `try_acquire_installs` stays the authority.
    pub(crate) fn install_claim_would_refuse(&self, keys: &[&SessionKey]) -> bool {
        {
            let admission =
                lock_tolerant_counted(&self.admission, Some(&TUPLE_GATE_POISON_RECOVERIES));
            if admission.clear_pending || admission.clear_active {
                return true;
            }
        }
        keys.iter().any(|key| {
            let canonical = Self::canonical(key);
            let index = Self::shard_index(&canonical);
            let entries = lock_tolerant_counted(
                &self.shards.shard_at(index).get().entries,
                Some(&TUPLE_GATE_POISON_RECOVERIES),
            );
            match entries.get(&canonical) {
                Some(entry) => {
                    lock_tolerant_counted(entry, Some(&TUPLE_GATE_POISON_RECOVERIES)).state
                        != GateState::Idle
                }
                None => entries.len() >= SHARD_CAP,
            }
        })
    }

    pub(crate) fn acquire_lease(
        self: &Arc<Self>,
        keys: impl IntoIterator<Item = SessionKey>,
    ) -> Result<GateLease, &'static str> {
        let keys = Self::sorted_canonical_keys(keys);
        if keys.is_empty() {
            return Err("empty_gate_lease");
        }
        let admission = self.admit_tuple()?;
        let deadline = Instant::now() + ACQUIRE_BUDGET;
        loop {
            let mut claimed = Vec::with_capacity(keys.len());
            let mut failed = false;
            for (index, key) in &keys {
                let (index, entry, sequence) =
                    match self.claim_entry_at(*index, key, GateClaim::Lease) {
                    Ok(value) => value,
                    Err(err) => {
                        for (index, key, held_entry, _) in claimed.drain(..) {
                            Self::rollback_claim(&held_entry);
                            self.remove_if_idle(index, &key, &held_entry);
                        }
                        if err == "gate_shard_full" {
                            return Err(err);
                        }
                        failed = true;
                        break;
                    }
                };
                claimed.push((index, key.clone(), entry, sequence));
            }
            if failed {
                for (index, key, held_entry, _) in claimed.drain(..) {
                    Self::rollback_claim(&held_entry);
                    self.remove_if_idle(index, &key, &held_entry);
                }
                if Instant::now() >= deadline {
                    return Err("gate_timeout");
                }
                thread::yield_now();
                continue;
            }
            loop {
                let drained = claimed.iter().all(|(_, _, entry, _)| {
                    let state = lock_tolerant_counted(&entry, Some(&TUPLE_GATE_POISON_RECOVERIES));
                    state.publishers == 0 && state.installs == 0
                });
                if drained {
                    for (_, _, entry, _) in &claimed {
                        lock_tolerant_counted(&entry, Some(&TUPLE_GATE_POISON_RECOVERIES)).state = GateState::Held;
                    }
                    return Ok(GateLease {
                        gate: Arc::clone(self),
                        entries: claimed,
                        admission,
                    });
                }
                if Instant::now() >= deadline {
                    for (index, key, entry, _) in claimed {
                        Self::rollback_claim(&entry);
                        self.remove_if_idle(index, &key, &entry);
                    }
                    return Err("gate_timeout");
                }
                thread::yield_now();
            }
        }
    }
    pub(crate) fn begin_clear(self: &Arc<Self>) -> Result<ClearFence, &'static str> {
        let mut admission = lock_tolerant_counted(&self.admission, Some(&TUPLE_GATE_POISON_RECOVERIES));
        admission.clear_pending = true;
        while admission.active != 0 || admission.clear_active {
            let (next, timeout) = wait_timeout_tolerant_counted(
                &self.admission_changed,
                admission,
                Duration::from_millis(50),
                Some(&TUPLE_GATE_POISON_RECOVERIES),
            );
            admission = next;
            if timeout.timed_out() && admission.active != 0 {
                admission.clear_pending = false;
                self.admission_changed.notify_all();
                return Err("clear_timeout");
            }
        }
        admission.clear_active = true;
        admission.clear_pending = false;
        Ok(ClearFence {
            gate: Arc::clone(self),
        })
    }


    /// #19026: read-only, cold-path view of who holds `key`, for the worker's
    /// close-permit barrier diagnostic (a requeued Close that could not take
    /// its install permit for longer than the barrier). Takes the shard and
    /// admission locks briefly; never called on the packet path.
    pub(crate) fn probe(&self, key: &SessionKey) -> TupleGateProbe {
        let canonical = Self::canonical(key);
        let index = Self::shard_index(&canonical);
        let (shard_len, entry) = {
            let entries = lock_tolerant_counted(
                &self.shards.shard_at(index).get().entries,
                Some(&TUPLE_GATE_POISON_RECOVERIES),
            );
            (entries.len(), entries.get(&canonical).cloned())
        };
        let (state, publishers, installs) = match entry {
            Some(entry) => {
                let state = lock_tolerant_counted(&entry, Some(&TUPLE_GATE_POISON_RECOVERIES));
                let name = match state.state {
                    GateState::Idle => "idle",
                    GateState::Publishing => "publishing",
                    GateState::Draining => "draining",
                    GateState::Held => "held",
                    GateState::Finalizing => "finalizing",
                    GateState::Aborting => "aborting",
                };
                (name, state.publishers, state.installs)
            }
            None => ("absent", 0, 0),
        };
        let admission = lock_tolerant_counted(&self.admission, Some(&TUPLE_GATE_POISON_RECOVERIES));
        TupleGateProbe {
            state,
            publishers,
            installs,
            shard_len,
            shard_cap: SHARD_CAP,
            admitted: admission.active,
            clear_pending: admission.clear_pending,
            clear_active: admission.clear_active,
        }
    }

    #[cfg(test)]
    pub(crate) fn shard_count(&self) -> usize {
        SHARD_COUNT
    }

    #[cfg(test)]
    pub(crate) fn shard_capacity(&self) -> usize {
        SHARD_CAP
    }
}

/// #19026: snapshot returned by [`TupleGate::probe`]. `state` names the
/// holder class: `publishing` with `installs > 0` is a worker install/close
/// permit, `publishers > 0` a `with_publish` BPF write, `draining`/`held`/
/// `finalizing` a coordinator lease; `clear_*` is a map-wide clear fence, and
/// `shard_len == shard_cap` means new tuples in this shard are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TupleGateProbe {
    pub(crate) state: &'static str,
    pub(crate) publishers: usize,
    pub(crate) installs: usize,
    pub(crate) shard_len: usize,
    pub(crate) shard_cap: usize,
    pub(crate) admitted: usize,
    pub(crate) clear_pending: bool,
    pub(crate) clear_active: bool,
}

struct TupleAdmission {
    gate: Arc<TupleGate>,
}

impl Drop for TupleAdmission {
    fn drop(&mut self) {
        self.gate.release_admission();
    }
}

pub(crate) struct GateLease {
    gate: Arc<TupleGate>,
    entries: Vec<(usize, SessionKey, Arc<Mutex<GateEntry>>, u64)>,
    admission: Arc<TupleAdmission>,
}

impl GateLease {
    pub(crate) fn sequence(&self, key: &SessionKey) -> Option<u64> {
        let key = TupleGate::canonical(key);
        self.entries
            .iter()
            .find(|(_, held, _, _)| *held == key)
            .map(|(_, _, _, sequence)| *sequence)
    }

    /// Whether this lease fences `key` (canonical bare-tuple compare). Lets a
    /// repair path mechanically verify its probe set against its lease instead
    /// of trusting the caller to pass matching sets — an uncovered repair is
    /// a programmer bug that must fail loud, never run unfenced.
    pub(crate) fn covers(&self, key: &SessionKey) -> bool {
        let key = TupleGate::canonical(key);
        self.entries.iter().any(|(_, held, _, _)| *held == key)
    }

    /// Transition the lease to Finalizing before the final survivor probe.
    pub(crate) fn begin_finalizing(&self) -> Result<(), &'static str> {
        for (_, _, entry, _) in &self.entries {
            let mut state = lock_tolerant_counted(&entry, Some(&TUPLE_GATE_POISON_RECOVERIES));
            if state.state != GateState::Held || state.publishers != 0 || state.installs != 0 {
                return Err("gate_busy");
            }
            state.state = GateState::Finalizing;
        }
        Ok(())
    }
}

impl Drop for GateLease {
    fn drop(&mut self) {
        for (index, key, entry, _) in self.entries.drain(..) {
            let mut state = lock_tolerant_counted(&entry, Some(&TUPLE_GATE_POISON_RECOVERIES));
            state.state = GateState::Idle;
            drop(state);
            self.gate.remove_if_idle(index, &key, &entry);
        }
    }
}

pub(crate) struct PublishPermit {
    gate: Arc<TupleGate>,
    index: usize,
    key: SessionKey,
    entry: Arc<Mutex<GateEntry>>,
    admission: Arc<TupleAdmission>,
}

impl Drop for PublishPermit {
    fn drop(&mut self) {
        let mut state = lock_tolerant_counted(&self.entry, Some(&TUPLE_GATE_POISON_RECOVERIES));
        state.publishers = state.publishers.saturating_sub(1);
        // A lease may already have moved Publishing -> Draining. Preserve
        // Draining after the last publisher exits so the lease can atomically
        // observe zero counts and claim Held without an admission gap.
        if state.publishers == 0
            && state.installs == 0
            && state.state == GateState::Publishing
        {
            state.state = GateState::Idle;
        }
        drop(state);
        self.gate.remove_if_idle(self.index, &self.key, &self.entry);
    }
}

pub(crate) struct InstallPermit {
    gate: Arc<TupleGate>,
    index: usize,
    key: SessionKey,
    entry: Arc<Mutex<GateEntry>>,
    admission: Arc<TupleAdmission>,
}

impl InstallPermit {
    /// #18552 (review P3-1): whether this permit fences `key` (canonical
    /// bare-tuple compare), mirroring [`GateLease::covers`]. Lets a raw
    /// RMW that takes a permit as its admission witness check the witness.
    pub(crate) fn covers(&self, key: &SessionKey) -> bool {
        self.key == TupleGate::canonical(key)
    }
}

impl Drop for InstallPermit {
    fn drop(&mut self) {
        let mut state = lock_tolerant_counted(&self.entry, Some(&TUPLE_GATE_POISON_RECOVERIES));
        state.installs = state.installs.saturating_sub(1);
        if state.publishers == 0
            && state.installs == 0
            && state.state == GateState::Publishing
        {
            state.state = GateState::Idle;
        }
        drop(state);
        self.gate.remove_if_idle(self.index, &self.key, &self.entry);
    }
}

pub(crate) struct ClearFence {
    gate: Arc<TupleGate>,
}

impl Drop for ClearFence {
    fn drop(&mut self) {
        let mut admission = lock_tolerant_counted(&self.gate.admission, Some(&TUPLE_GATE_POISON_RECOVERIES));
        admission.clear_active = false;
        self.gate.admission_changed.notify_all();
    }
}

#[cfg(not(test))]
static GLOBAL_TUPLE_GATE: LazyLock<Arc<TupleGate>> = LazyLock::new(|| Arc::new(TupleGate::new()));

#[cfg(not(test))]
pub(crate) fn global_tuple_gate() -> Arc<TupleGate> {
    Arc::clone(&GLOBAL_TUPLE_GATE)
}

// #18834: under `cfg(test)` every TEST THREAD owns its gate. cargo runs the
// whole unit-test suite in ONE process across a thread pool, and ~55 fabric
// cells install the same canonical tuple (10.0.61.102:12345 -> 8.8.8.8:443).
// On the one process-global gate a sibling thread's live install claim made
// this thread's new-flow install `gate_busy` (non-blocking, no wait), so the
// install was refused: NAT rollback, 0 sessions, and "install count 0"
// panics. Evidence: pre-fix binary was red in 7/8 default-parallel runs
// and green in 3/3 serial runs; process-global-gate mutant was red in
// 6/8 explicit 16-thread runs.
// HA clear fences also block EVERY tuple process-wide while active.
// Separate test-thread gates isolate unrelated tests' claims and clear fences.
// `thread::spawn` does not inherit TLS; a test
// deliberately exercising cross-thread gate contention must move an explicit
// `Arc<TupleGate>` into the worker and call the gate API through that handle
// rather than reacquire this accessor. Permits and fences retain the Arc, so
// explicit cross-thread gate operations keep using the same gate.
// #18552: when the code under test reacquires this accessor internally (an HA
// import on a spawned thread racing a worker promotion), the spawned thread
// calls `adopt_tuple_gate_for_test` with the racing thread's handle first.
#[cfg(test)]
thread_local! {
    static TEST_TUPLE_GATE: std::cell::RefCell<Arc<TupleGate>> =
        std::cell::RefCell::new(Arc::new(TupleGate::new()));
}

#[cfg(test)]
pub(crate) fn global_tuple_gate() -> Arc<TupleGate> {
    TEST_TUPLE_GATE.with(|gate| Arc::clone(&gate.borrow()))
}

/// #18552 test seam: make THIS thread's `global_tuple_gate()` resolve to
/// `gate`, so production code that reacquires the accessor on a spawned test
/// thread contends on the same gate as the thread that spawned it.
#[cfg(test)]
pub(crate) fn adopt_tuple_gate_for_test(gate: Arc<TupleGate>) {
    TEST_TUPLE_GATE.with(|slot| *slot.borrow_mut() = gate);
}

/// #17201: read the process-global TupleGate poison-recovery counter.
pub(crate) fn tuple_gate_poison_recoveries() -> u64 {
    TUPLE_GATE_POISON_RECOVERIES.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::mpsc;

    fn key(port: u16, domain: u32) -> SessionKey {
        SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: 6,
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            src_port: port,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: domain,
        }
    }

    #[test]
    fn unrelated_tuples_have_independent_entries() {
        let gate = Arc::new(TupleGate::new());
        assert_eq!(gate.shard_count(), 256);
        assert_eq!(gate.shard_capacity(), 1024);
        gate.with_publish(&key(1000, 7), || ()).unwrap();
        gate.with_publish(&key(1001, 8), || ()).unwrap();
    }

    #[test]
    fn lease_blocks_same_tuple_publish_without_racing() {
        let gate = Arc::new(TupleGate::new());
        let lease = gate.acquire_lease([key(1000, 7)]).unwrap();
        assert_eq!(gate.with_publish(&key(1000, 8), || ()), Err("gate_busy"));
        drop(lease);
        assert_eq!(gate.with_publish(&key(1000, 8), || ()), Ok(()));
    }

    #[test]
    fn lease_drains_existing_publisher_and_blocks_reentry() {
        let gate = Arc::new(TupleGate::new());
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let worker_gate = Arc::clone(&gate);
        let worker = thread::spawn(move || {
            worker_gate
                .with_publish(&key(1000, 7), || {
                    started_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                })
                .unwrap();
        });
        started_rx.recv().unwrap();
        let lease_gate = Arc::clone(&gate);
        let lease_worker = thread::spawn(move || lease_gate.acquire_lease([key(1000, 8)]));
        thread::sleep(Duration::from_millis(2));
        assert_eq!(gate.with_publish(&key(1000, 9), || ()), Err("gate_busy"));
        release_tx.send(()).unwrap();
        worker.join().unwrap();
        let lease = lease_worker.join().unwrap().unwrap();
        assert!(lease.sequence(&key(1000, 10)).is_some());
        drop(lease);
    }

    #[test]
    fn lease_sequence_survives_entry_recreation() {
        let gate = Arc::new(TupleGate::new());
        let first = gate.acquire_lease([key(1000, 1)]).unwrap();
        let first_seq = first.sequence(&key(1000, 2)).unwrap();
        drop(first);
        let second = gate.acquire_lease([key(1000, 3)]).unwrap();
        let second_seq = second.sequence(&key(1000, 4)).unwrap();
        assert!(second_seq > first_seq);
    }
    #[test]
    fn finalizing_lease_blocks_publish_and_install_until_drop() {
        let gate = Arc::new(TupleGate::new());
        let lease = gate.acquire_lease([key(1000, 7)]).unwrap();
        assert_eq!(gate.with_publish(&key(1000, 8), || ()), Err("gate_busy"));
        assert!(matches!(
            gate.try_acquire_install(&key(1000, 9)),
            Err("gate_busy")
        ));
        drop(lease);
        assert_eq!(gate.with_publish(&key(1000, 10), || ()), Ok(()));
    }

    #[test]
    fn lease_covers_matches_bare_tuples_10512() {
        let gate = Arc::new(TupleGate::new());
        let lease = gate.acquire_lease([key(1000, 1), key(2000, 1)]).unwrap();
        assert!(lease.covers(&key(1000, 1)));
        assert!(lease.covers(&key(2000, 1)));
        assert!(!lease.covers(&key(3000, 1)));
        // Canonicalization: routing domain and discriminator are ignored,
        // so scoped variants of a leased tuple still report covered.
        let mut scoped = key(1000, 1);
        scoped.routing_domain = 100007;
        scoped.discriminator = crate::session::TunnelDiscriminator::Keyed(9);
        assert!(lease.covers(&scoped));
        drop(lease);
    }

    #[test]
    fn paired_install_failure_releases_prior_claim() {
        // Kimi #17269: placement is process-seeded, so shard order of
        // the two candidate keys is not fixed. Pick (in seed order) the
        // FREE key that sorts FIRST and the held key second, so the
        // first claim really lands before the blocked one — otherwise
        // the rollback path is exercised only for lucky seeds.
        let gate = Arc::new(TupleGate::new());
        // Ordering is seed-dependent TWICE over (Sol/GLM/Kimi seats at
        // dd83e0dc80, Sol again at 78fcde4250): try_acquire_installs
        // canonicalizes (domain 0) BEFORE sorting by (shard, SessionKey::Ord),
        // so (a) the fixture order must be computed on canonical keys — the
        // raw domain-1 hash is never what the install sort sees — and
        // (b) fixing the held port and searching only smaller free ports
        // leaves ~14 candidates when the held canonical shard is 0, none of
        // which need hash to shard 0, so an .expect on the search can still
        // panic per seed. Determinism therefore comes from choosing BOTH keys
        // by the canonical comparator, tracked as MINIMUM and MAXIMUM below:
        // derived Ord includes the varying src_port, so even if every key
        // landed on one shard the structural tie-break still yields a strict
        // span — the pair fails to exist only if all 65,535 scanned keys
        // compare equal, which the port variation prevents by construction.
        // Taking the extremes is scan-order independent (an order-dependent
        // first-pair search misses the pair whenever the scanned prefix is
        // the minimum run — measured 11/2800 fresh-process panics before
        // this form). Cost is bounded and test-only (~65k hash+compare
        // iterations).
        let sorts_before = |a: &SessionKey, b: &SessionKey| TupleGate::cmp_lock_order(a, b).is_lt();
        let mut min_key: Option<SessionKey> = None;
        let mut max_key: Option<SessionKey> = None;
        for port in 1..=u16::MAX {
            let candidate = TupleGate::canonical(&key(port, 1));
            if min_key
                .as_ref()
                .is_none_or(|min| sorts_before(&candidate, min))
            {
                min_key = Some(candidate.clone());
            }
            if max_key
                .as_ref()
                .is_none_or(|max| sorts_before(max, &candidate))
            {
                max_key = Some(candidate);
            }
        }
        let free = min_key.expect("scan yields a minimum key");
        let held_canonical = max_key.expect("scan yields a maximum key");
        assert!(
            sorts_before(&free, &held_canonical),
            "canonical key span must be strict (min < max) for every seed"
        );
        let held_key = held_canonical.clone();
        // The fixture template fixes every field except the port, so
        // the raw domain-1 spelling of either canonical key is just
        // key(port, 1) — canonical() clears only domain/discriminator.
        let free = key(free.src_port, 1);
        // The blocked claim is the held port under domain 2: it
        // canonicalizes onto held_key, which the lease already holds.
        let blocked_port = held_key.src_port;
        let held = gate.acquire_lease([held_key.clone()]).unwrap();
        assert!(sorts_before(
            &TupleGate::canonical(&free),
            &TupleGate::canonical(&held_key)
        ));
        let probe = gate
            .try_acquire_install(&free)
            .expect("free key sorting first must claim cleanly before the blocked key");
        drop(probe);
        // Probe claim released above; the paired install below starts
        // clean, and its own rollback is what the rest of this cell proves.
        assert!(matches!(
            gate.try_acquire_installs([free.clone(), key(blocked_port, 2)]),
            Err("gate_busy")
        ));
        drop(held);
        // Rollback proof: the first (successful) claim was released.
        assert!(gate.try_acquire_install(&free).is_ok());
    }

    #[test]
    fn clear_fence_rejects_new_admission() {
        let gate = Arc::new(TupleGate::new());
        let fence = gate.begin_clear().unwrap();
        assert_eq!(gate.with_publish(&key(1000, 7), || ()), Err("clear_in_progress"));
        drop(fence);
        assert_eq!(gate.with_publish(&key(1000, 7), || ()), Ok(()));
    }

    #[test]
    fn clear_fence_rejects_new_tuple_lease() {
        let gate = Arc::new(TupleGate::new());
        let fence = gate.begin_clear().unwrap();
        assert!(matches!(
            gate.acquire_lease([key(1000, 7)]),
            Err("clear_in_progress")
        ));
        drop(fence);
        assert!(gate.acquire_lease([key(1000, 7)]).is_ok());
    }

    #[test]
    fn clear_waits_for_active_permit() {
        let gate = Arc::new(TupleGate::new());
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let worker_gate = Arc::clone(&gate);
        let worker = thread::spawn(move || {
            worker_gate
                .with_publish(&key(1000, 7), || {
                    started_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                })
                .unwrap();
        });
        started_rx.recv().unwrap();
        let clear_gate = Arc::clone(&gate);
        let clear = thread::spawn(move || clear_gate.begin_clear().unwrap());
        thread::sleep(Duration::from_millis(2));
        assert!(!clear.is_finished());
        release_tx.send(()).unwrap();
        worker.join().unwrap();
        drop(clear.join().unwrap());
    }

    #[test]
    fn a_poisoned_tuple_gate_shard_does_not_panic_installs() {
        // #17201 twin of steering_owners' a_poisoned_shard_is_still_usable_9560.
        let gate = Arc::new(TupleGate::new());
        let k = key(1000, 7);
        let index = TupleGate::shard_index(&TupleGate::canonical(&k));
        let permit = gate.try_acquire_install(&k).unwrap();
        let entry = {
            let shard =
                crate::sync_util::lock_tolerant(&gate.shards.shard_at(index).get().entries);
            Arc::clone(shard.get(&TupleGate::canonical(&k)).unwrap())
        };
        drop(permit);
        for mutex_is_entry in [false, true] {
            let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if mutex_is_entry {
                    let _guard = entry.lock().unwrap();
                    panic!("17201 tuple-gate probe panic");
                } else {
                    let _guard = gate.shards.shard_at(index).get().entries.lock().unwrap();
                    panic!("17201 tuple-gate probe panic");
                }
            }));
            assert!(caught.is_err());
        }
        {
            let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _guard = gate.admission.lock().unwrap();
                panic!("17201 tuple-gate admission probe panic");
            }));
            assert!(caught.is_err());
        }
        // The entry poisoned above is orphaned: dropping `permit`
        // removed it from the shard map (InstallPermit::drop ->
        // remove_if_idle), so no later gate operation ever locks it
        // again and its recovery is never counted. Re-poison a live,
        // still-mapped entry instead. This setup install recovers the
        // shard-entries and admission locks (before the snapshot
        // below, so unmeasured) and creates a fresh mapped entry;
        // that entry, the shard-entries lock and the admission lock
        // are then all poisoned again while the entry stays mapped
        // and `live_permit` stays held.
        let live_permit = gate
            .try_acquire_install(&k)
            .expect("poisoned shard must not panic setup installs");
        let live_entry = {
            let shard =
                crate::sync_util::lock_tolerant(&gate.shards.shard_at(index).get().entries);
            Arc::clone(shard.get(&TupleGate::canonical(&k)).unwrap())
        };
        for mutex_is_entry in [false, true] {
            let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if mutex_is_entry {
                    let _guard = live_entry.lock().unwrap();
                    panic!("17201 tuple-gate live-entry probe panic");
                } else {
                    let _guard = gate.shards.shard_at(index).get().entries.lock().unwrap();
                    panic!("17201 tuple-gate live-shard probe panic");
                }
            }));
            assert!(caught.is_err());
        }
        {
            let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _guard = gate.admission.lock().unwrap();
                panic!("17201 tuple-gate live admission probe panic");
            }));
            assert!(caught.is_err());
        }
        let before = TUPLE_GATE_POISON_RECOVERIES.load(Ordering::Relaxed);
        // Dropping the held live permit is the measured window's
        // first operation: it re-acquires all three poisoned locks
        // while the live entry is still mapped (entry lock in
        // InstallPermit::drop, shard-entries lock in
        // remove_if_idle, admission lock in TupleAdmission::drop ->
        // release_admission).
        drop(live_permit);
        drop(gate.try_acquire_install(&k).expect("poisoned shard must not panic installs"));
        gate.with_publish(&k, || ()).expect("poisoned shard must not panic publishes");
        let lease = gate.acquire_lease([k]).expect("poisoned shard must not panic leases");
        drop(lease);
        let fence = gate.begin_clear().expect("poisoned admission must not panic clears");
        drop(fence);
        // Exactly +3: dropping the held live permit (the measured
        // window's first operation) re-acquires, while the live entry
        // is still mapped, all three locks poisoned in the live phase
        // -- the live entry lock and the shard-entries lock in
        // InstallPermit::drop / remove_if_idle, and the admission
        // lock in TupleAdmission::drop -> release_admission -- and
        // `lock_tolerant_counted` recovers each poisoned lock exactly
        // once (+1 counted event per lock, `clear_poison()` before
        // return). The earlier poisonings count only +2
        // (shard-entries + admission): the first test-poisoned entry
        // was orphaned when the first `permit`'s drop removed it from
        // the shard map, so no later operation re-acquires it. Every
        // operation after the live-permit drop runs on
        // poison-cleared locks, so none of them recounts. Pinning
        // exactly 3, not "> before", is what catches a missing
        // `clear_poison()`: without clearing, every later acquisition
        // above touches shard, entry and admission repeatedly and
        // would recount, pushing the delta far past 3.
        let after = TUPLE_GATE_POISON_RECOVERIES.load(Ordering::Relaxed);
        assert_eq!(
            after,
            before + 3,
            "exactly one counted recovery per re-acquired poisoned lock (shard, entry, admission)"
        );
        assert_eq!(
            tuple_gate_poison_recoveries(),
            after,
            "the surfaced accessor must read the same counter"
        );
        // A further clean install must not move the counter at all.
        drop(gate.try_acquire_install(&key(1000, 7)).expect("clean install after recovery"));
        assert_eq!(
            TUPLE_GATE_POISON_RECOVERIES.load(Ordering::Relaxed),
            after,
            "clean acquisitions after cleared recoveries must not recount"
        );
    }

    /// #19026 (R13 F6): `probe` names the holder class the close-permit
    /// barrier log reports — every state a blocked Close can meet.
    #[test]
    fn probe_names_each_holder_class_19026() {
        let gate = Arc::new(TupleGate::new());
        let k = key(1900, 0);
        let idle = gate.probe(&k);
        assert_eq!((idle.state, idle.publishers, idle.installs), ("absent", 0, 0));
        assert_eq!(idle.shard_cap, SHARD_CAP);
        assert!(!idle.clear_pending && !idle.clear_active);

        let install = gate.try_acquire_install(&k).unwrap();
        let held = gate.probe(&key(1900, 9)); // canonical: domain is ignored
        assert_eq!((held.state, held.installs, held.publishers), ("publishing", 1, 0));
        assert_eq!(held.shard_len, 1);
        assert_eq!(held.admitted, 1);
        drop(install);
        assert_eq!(gate.probe(&k).state, "absent", "an idle entry is removed");

        let lease = gate.acquire_lease([k.clone()]).unwrap();
        assert_eq!(gate.probe(&k).state, "held");
        lease.begin_finalizing().unwrap();
        assert_eq!(gate.probe(&k).state, "finalizing");
        drop(lease);

        let fence = gate.begin_clear().unwrap();
        let fenced = gate.probe(&k);
        assert!(fenced.clear_active, "a map-wide clear fence is visible");
        drop(fence);
        assert!(!gate.probe(&k).clear_active);
    }

    /// #18552 (r24 P3-1): the promotion's advisory pre-check agrees with
    /// `try_acquire_installs` on every refusal class a held tuple can show,
    /// and it never creates a gate entry (the allocation it exists to avoid).
    #[test]
    fn install_claim_would_refuse_tracks_every_holder_without_inserting_18552() {
        let gate = Arc::new(TupleGate::new());
        let forward = key(1855, 0);
        let reply = key(1856, 0);
        assert!(
            !gate.install_claim_would_refuse(&[&forward, &reply]),
            "an idle pair must not be refused"
        );
        assert_eq!(
            gate.probe(&forward).state,
            "absent",
            "the pre-check must not insert a gate entry for an idle tuple"
        );
        assert_eq!(gate.probe(&forward).shard_len, 0);

        // A lease on only the REPLY key refuses the pair.
        let lease = gate.acquire_lease([key(1856, 4)]).unwrap();
        assert!(gate.install_claim_would_refuse(&[&forward, &reply]));
        assert!(gate.try_acquire_installs([forward.clone(), reply.clone()]).is_err());
        drop(lease);

        // A sibling's install (or close) permit.
        let install = gate.try_acquire_install(&forward).unwrap();
        assert!(gate.install_claim_would_refuse(&[&forward, &reply]));
        drop(install);

        // A `with_publish` publisher, observed from inside its closure.
        let refused_inside_publish = gate
            .with_publish(&reply, || gate.install_claim_would_refuse(&[&forward, &reply]))
            .unwrap();
        assert!(refused_inside_publish, "a publisher holds the tuple");

        // A map-wide clear fence.
        let fence = gate.begin_clear().unwrap();
        assert!(gate.install_claim_would_refuse(&[&forward, &reply]));
        drop(fence);

        assert!(!gate.install_claim_would_refuse(&[&forward, &reply]));
        drop(gate.try_acquire_installs([forward.clone(), reply.clone()]).unwrap());
    }

    /// #18552 (review P3-1): `InstallPermit::covers` compares canonical
    /// tuples, as `GateLease::covers` does.
    #[test]
    fn install_permit_covers_its_canonical_tuple_only_18552() {
        let gate = Arc::new(TupleGate::new());
        let permits = gate.try_acquire_installs([key(1855, 3)]).unwrap();
        assert!(permits[0].covers(&key(1855, 9)), "the routing domain is not identity");
        assert!(!permits[0].covers(&key(1857, 3)));
    }

    /// Find two distinct canonical keys that land on the same shard under the
    /// current process hash seed, ordered `(lo, hi)` by `cmp_lock_order`.
    fn find_shard_tie_pair() -> (SessionKey, SessionKey) {
        let mut by_shard: HashMap<usize, SessionKey> = HashMap::new();
        for port in 1..=u16::MAX {
            let candidate = TupleGate::canonical(&key(port, 0));
            let shard = TupleGate::shard_index(&candidate);
            if let Some(first) = by_shard.get(&shard) {
                return if TupleGate::cmp_lock_order(first, &candidate).is_lt() {
                    (first.clone(), candidate)
                } else {
                    (candidate, first.clone())
                };
            }
            by_shard.insert(shard, candidate);
        }
        unreachable!("pigeonhole: SHARD_COUNT=256 < 65535 ports guarantees a shard tie")
    }

    /// #19148: the lock-order comparator is a strict total order across every
    /// field of `SessionKey` (reflexive, antisymmetric, transitive, agrees with
    /// `Eq`) with zero heap allocations.
    #[test]
    fn lock_order_comparator_is_strict_total_order_19148() {
        use crate::session::TunnelDiscriminator;
        use std::net::Ipv6Addr;

        let base = key(1000, 0);
        let mut keys = vec![base.clone()];
        let mut add = |mutator: fn(&mut SessionKey)| {
            let mut k = base.clone();
            mutator(&mut k);
            keys.push(k);
        };
        add(|k| k.addr_family = libc::AF_INET6 as u8);
        add(|k| k.protocol = 17);
        add(|k| k.src_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)));
        add(|k| k.src_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));
        add(|k| k.dst_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)));
        add(|k| k.dst_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)));
        add(|k| k.src_port = 1001);
        add(|k| k.dst_port = 8443);
        add(|k| k.routing_domain = 42);
        add(|k| k.discriminator = TunnelDiscriminator::Unkeyed);
        add(|k| k.discriminator = TunnelDiscriminator::Keyed(0));
        add(|k| k.discriminator = TunnelDiscriminator::Keyed(1));
        add(|k| k.discriminator = TunnelDiscriminator::Pptp(1));
        add(|k| k.discriminator = TunnelDiscriminator::Ipsec(1));
        add(|k| k.discriminator = TunnelDiscriminator::Unparseable);
        let (tie_lo, tie_hi) = find_shard_tie_pair();
        keys.push(tie_lo);
        keys.push(tie_hi);

        let ((), allocs) = crate::test_alloc::count_allocs(|| {
            for (i, a) in keys.iter().enumerate() {
                assert_eq!(TupleGate::cmp_lock_order(a, a), CmpOrdering::Equal);
                for (j, b) in keys.iter().enumerate() {
                    let ab = TupleGate::cmp_lock_order(a, b);
                    let ba = TupleGate::cmp_lock_order(b, a);
                    assert_eq!(ab, ba.reverse(), "antisymmetry failed for ({i}, {j})");
                    assert_eq!(
                        ab == CmpOrdering::Equal,
                        a == b,
                        "order must agree with Eq for ({i}, {j})"
                    );
                    for (k_idx, c) in keys.iter().enumerate() {
                        let bc = TupleGate::cmp_lock_order(b, c);
                        let ac = TupleGate::cmp_lock_order(a, c);
                        if ab.is_le() && bc.is_le() {
                            assert!(
                                ac.is_le(),
                                "transitivity failed for ({i}, {j}, {k_idx})"
                            );
                        }
                    }
                }
            }
        });
        assert_eq!(
            allocs, 0,
            "lock-order comparison must perform zero heap allocations across all key fields and shard ties"
        );
    }

    /// #19148: `sorted_canonical_keys` hashes each input key once and performs
    /// zero heap allocations for <= 4 keys, including forced shard ties and
    /// canonical duplicates (where the old comparator always formatted Debug).
    #[test]
    fn sorted_canonical_keys_zero_alloc_and_single_hash_on_shard_ties_19148() {
        let (tie_lo, tie_hi) = find_shard_tie_pair();
        assert_eq!(
            TupleGate::shard_index(&tie_lo),
            TupleGate::shard_index(&tie_hi),
            "fixture must force a shard tie"
        );
        assert!(TupleGate::cmp_lock_order(&tie_lo, &tie_hi).is_lt());

        let mut tie_lo_d2 = tie_lo.clone();
        tie_lo_d2.routing_domain = 99;
        let mut tie_hi_d3 = tie_hi.clone();
        tie_hi_d3.routing_domain = 100;

        // Forward and reversed input orders yield identical sorted output with
        // 0 heap allocations and exactly 2 key hashes (one per input key).
        crate::session::SESSION_KEY_HASHES_FOR_TEST.with(|c| c.set(0));
        let (fwd, fwd_allocs) =
            crate::test_alloc::count_allocs(|| TupleGate::sorted_canonical_keys([tie_lo.clone(), tie_hi.clone()]));
        let fwd_hashes = crate::session::SESSION_KEY_HASHES_FOR_TEST.with(|c| c.get());

        crate::session::SESSION_KEY_HASHES_FOR_TEST.with(|c| c.set(0));
        let (rev, rev_allocs) =
            crate::test_alloc::count_allocs(|| TupleGate::sorted_canonical_keys([tie_hi.clone(), tie_lo.clone()]));
        let rev_hashes = crate::session::SESSION_KEY_HASHES_FOR_TEST.with(|c| c.get());

        assert_eq!(fwd_allocs, 0, "two-key shard tie must not allocate");
        assert_eq!(rev_allocs, 0, "reversed two-key shard tie must not allocate");
        assert_eq!(fwd_hashes, 2, "each key must be hashed exactly once");
        assert_eq!(rev_hashes, 2, "each key must be hashed exactly once");
        assert_eq!(fwd.as_slice(), rev.as_slice());
        assert_eq!(fwd[0].1, tie_lo);
        assert_eq!(fwd[1].1, tie_hi);

        // Canonical duplicates + shard ties (4 keys) dedup to [tie_lo, tie_hi]
        // with 0 heap allocations and 4 hashes (one per input key).
        crate::session::SESSION_KEY_HASHES_FOR_TEST.with(|c| c.set(0));
        let (deduped, dedup_allocs) = crate::test_alloc::count_allocs(|| {
            TupleGate::sorted_canonical_keys([
                tie_hi_d3.clone(),
                tie_lo_d2.clone(),
                tie_lo.clone(),
                tie_hi.clone(),
            ])
        });
        let dedup_hashes = crate::session::SESSION_KEY_HASHES_FOR_TEST.with(|c| c.get());
        assert_eq!(dedup_allocs, 0, "4-key tie+dedup must stay inline with 0 allocs");
        assert_eq!(dedup_hashes, 4, "4 input keys must hash once each");
        assert_eq!(deduped.len(), 2);
        assert_eq!(deduped[0].1, tie_lo);
        assert_eq!(deduped[1].1, tie_hi);
    }

    /// #19148: `try_acquire_installs` and `acquire_lease` preserve deterministic
    /// lock order on shard ties (including rollback on contention) and pay zero
    /// extra heap allocations on a shard tie compared to distinct shards.
    #[test]
    fn shard_tie_install_and_lease_lock_order_without_extra_allocs_19148() {
        let gate = Arc::new(TupleGate::new());
        let (tie_lo, tie_hi) = find_shard_tie_pair();
        let tie_shard = TupleGate::shard_index(&tie_lo);
        assert_eq!(tie_shard, TupleGate::shard_index(&tie_hi));

        // Find a distinct-shard pair as an allocation-count baseline.
        let mut distinct_a = None;
        let mut distinct_b = None;
        for port in 1..=u16::MAX {
            let candidate = TupleGate::canonical(&key(port, 0));
            let s = TupleGate::shard_index(&candidate);
            if s != tie_shard {
                match distinct_a {
                    None => distinct_a = Some((s, candidate)),
                    Some((sa, _)) if sa != s => {
                        distinct_b = Some(candidate);
                        break;
                    }
                    _ => {}
                }
            }
        }
        let (_, distinct_a) = distinct_a.expect("distinct shard a");
        let distinct_b = distinct_b.expect("distinct shard b");

        // Warm shard HashMaps once so bucket table growth is excluded from both.
        drop(gate.try_acquire_installs([tie_lo.clone(), tie_hi.clone()]).unwrap());
        drop(gate.try_acquire_installs([distinct_a.clone(), distinct_b.clone()]).unwrap());

        // Allocation count on a forced shard tie must equal a non-tie pair
        // (zero Debug-string or tie-break allocations).
        let (tie_permits, tie_allocs) = crate::test_alloc::count_allocs(|| {
            gate.try_acquire_installs([tie_hi.clone(), tie_lo.clone()])
                .unwrap()
        });
        assert_eq!(tie_permits.len(), 2);
        assert!(tie_permits[0].covers(&tie_lo));
        assert!(tie_permits[1].covers(&tie_hi));
        drop(tie_permits);

        let (distinct_permits, distinct_allocs) = crate::test_alloc::count_allocs(|| {
            gate.try_acquire_installs([distinct_b.clone(), distinct_a.clone()])
                .unwrap()
        });
        assert_eq!(distinct_permits.len(), 2);
        drop(distinct_permits);
        assert_eq!(
            tie_allocs, distinct_allocs,
            "shard-tie try_acquire_installs must not allocate more than a distinct-shard call"
        );

        // Same lock order on acquire_lease regardless of input order.
        let lease_rev = gate.acquire_lease([tie_hi.clone(), tie_lo.clone()]).unwrap();
        assert_eq!(lease_rev.entries.len(), 2);
        assert_eq!(lease_rev.entries[0].1, tie_lo);
        assert_eq!(lease_rev.entries[1].1, tie_hi);
        drop(lease_rev);

        // Lock-order rollback proof on a shard tie: hold tie_hi, then try to
        // acquire [tie_hi, tie_lo]. tie_lo claims first, tie_hi fails busy,
        // and tie_lo must be cleanly rolled back.
        let held = gate.acquire_lease([tie_hi.clone()]).unwrap();
        assert!(matches!(
            gate.try_acquire_installs([tie_hi.clone(), tie_lo.clone()]),
            Err("gate_busy")
        ));
        assert!(
            gate.try_acquire_install(&tie_lo).is_ok(),
            "prior shard-tie claim must be rolled back on busy failure"
        );
        drop(held);
    }
}
