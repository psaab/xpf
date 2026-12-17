use super::*;
use crate::xsk_ffi::{self, DeviceQueue, IfInfo, RingRx, RingTx, SocketConfig};
use std::path::Path;
use std::time::Instant;

// #9924 AUTO row: request zero-copy and NEED_WAKEUP explicitly, then fall
// back to copy mode with NEED_WAKEUP if the driver cannot do zero-copy. A
// private socket has no owner pool to inherit these bits from. The explicit
// pair preserves the old row's zero-copy-then-copy negotiation while making
// both wake requests visible to the kernel.
const AUTO_BIND_FLAGS: [u16; 2] = [XSK_BIND_FLAGS_ZEROCOPY, XSK_BIND_FLAGS_COPY];
const COPY_ONLY_BIND_FLAGS: [u16; 1] = [XSK_BIND_FLAGS_COPY];
const EXPLICIT_MODE_BIND_FLAGS: [u16; 2] = [XSK_BIND_FLAGS_ZEROCOPY, XSK_BIND_FLAGS_COPY];
const SHARED_OWNER_BIND_FLAGS: [u16; 1] = [XSK_BIND_FLAGS_ZEROCOPY];
// #9924 secondary row: SHARED_UMEM-only is KERNEL-MANDATED, not an omission.
// `xsk_bind` rejects a shared socket carrying any of COPY/ZEROCOPY/NEED_WAKEUP
// with -EINVAL ("Cannot specify flags for shared sockets", `net/xdp/xsk.c`,
// verified v5.15/v6.12/v6.18/v7.0/master), so requesting NEED_WAKEUP here
// would break the bind. The secondary instead inherits both properties from
// the owner pool: same-queue secondaries share the pool object outright
// (`xs->pool = umem_xs->pool`, `xs->zc = xs->umem->zc`), and cross-queue
// secondaries go through `xp_assign_dev_shared`, which rebuilds
// `umem->zc ? ZEROCOPY : COPY` plus the owner's `uses_need_wakeup`
// (`net/xdp/xsk_buff_pool.c`). The owner row above is therefore the source of
// both inherited bits, and `try_open_bind` fails a secondary closed when
// zero-copy was not inherited. (The kernel spells the flag
// `XDP_USE_NEED_WAKEUP`, `linux/if_xdp.h`; the repo alias
// `XDP_BIND_NEED_WAKEUP` is the same 1<<3.)
const SHARED_SECONDARY_BIND_FLAGS: [u16; 1] = [SocketConfig::XDP_BIND_SHARED_UMEM];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AfXdpBindStrategy {
    UmemOwnerSocket,
    #[expect(dead_code, reason = "#17195: dead in every build checked (release and --tests stripped probes in docs/log/17195.md); retained deliberately, so expect fires if a caller appears and the item should then lose this attribute instead of regaining allow(dead_code)")]
    SeparateOwnerSocket,
}

impl AfXdpBindStrategy {
    #[expect(dead_code, reason = "#17195: dead in every build checked (release and --tests stripped probes in docs/log/17195.md); retained deliberately, so expect fires if a caller appears and the item should then lose this attribute instead of regaining allow(dead_code)")]
    fn uses_umem_owner_socket(self) -> bool {
        matches!(self, Self::UmemOwnerSocket)
    }

    pub(super) fn describe(self) -> &'static str {
        match self {
            Self::UmemOwnerSocket => "umem-owner-socket",
            Self::SeparateOwnerSocket => "separate-owner-socket",
        }
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AfXdpBinder {
    Umem,
    DeviceQueue,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum XskSocketRole {
    Private,
    SharedOwner,
    SharedSecondary,
}

impl XskSocketRole {
    pub(super) fn describe(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::SharedOwner => "shared-owner",
            Self::SharedSecondary => "shared-secondary",
        }
    }

    fn create_mode(self) -> xsk_ffi::XskCreateMode {
        match self {
            Self::Private => xsk_ffi::XskCreateMode::PrivateUmem,
            // #15088 (A61-02): the owner gets its own mode so libxdp is
            // handed NULL fill/comp and substitutes the UMEM's
            // fill_save/comp_save (see xsk_ffi::create_xsk_binding_shared_owner).
            Self::SharedOwner => xsk_ffi::XskCreateMode::SharedOwnerUmem,
            Self::SharedSecondary => xsk_ffi::XskCreateMode::SharedUmem,
        }
    }

    fn requires_zerocopy(self) -> bool {
        !matches!(self, Self::Private)
    }
}

/// #15088 (A61-02): whether a failed socket create may be retried in place
/// on the SAME UMEM (the 20 x 250 ms EBUSY loop in `try_open_bind`).
///
/// Never for the shared owner. In the pre-fix tree the owner was created
/// like a secondary, with fresh per-socket fill/comp structs; libxdp
/// 1.6.3 memcpy'd the UMEM's `fill_save`/`comp_save` into them and, on
/// any post-ctx failure (bind `-EBUSY` from the kernel's deferred XSK
/// pool release — the documented reason this retry exists), computed
/// `unmap = (fill_save != fill) == true` and munmapped the UMEM's only
/// FILL/COMP mapping. The retry then re-copied the now-dangling
/// `fill_save` pointers and reported a bound zero-copy socket whose fill
/// ring writes landed in unmapped/aliased memory and never fed the
/// kernel. Even with the owner now created via NULL fill/comp (so a
/// single failed attempt no longer unmaps), an in-place retry still
/// re-enters create on a UMEM whose post-failure state this tree cannot
/// prove from its linked libxdp: the same reasoning that already forbids
/// an in-bind retry after an identity-mismatch delete (see
/// `try_open_bind`). A failed owner create therefore fails the group
/// bind closed; recovery is the outer reconcile loop, which rebuilds the
/// `WorkerUmem` wholesale (`create_shared_binding_group` constructs a
/// fresh `WorkerUmemPool` per attempt) and then falls back to private
/// UMEMs (`fallback_shared_group_to_private`).
///
/// Private and shared-secondary creates keep the retry: a private socket
/// is the UMEM's only socket and borrows its rings (libxdp's non-shared
/// path never unmaps them on failure), and a secondary's `xsk_put_ctx`
/// unmap only releases that secondary's own per-socket mapping copy —
/// the owner's live mapping, referenced by the owner's context, is not
/// the secondary's to unmap (the secondary ctx is a distinct queue ctx;
/// `xsk_socket__delete` of the owner is what unmaps the UMEM rings, once
/// refcount reaches zero).
pub(super) fn ebusy_retry_allowed(role: XskSocketRole) -> bool {
    !matches!(role, XskSocketRole::SharedOwner)
}

/// #15244 (A61-03): a bind failure that happened AFTER a successful
/// `xsk_socket__create`. libxdp clears the UMEM's saved fill/comp
/// state on the first successful create, so a further
/// `xsk_socket__create` on the SAME UMEM hands libxdp NULL fill/comp
/// and fails `-EFAULT` ("Bad address") — and for the shared owner /
/// private borrows, the post-create teardown (`xsk_socket__delete`)
/// also unmaps the UMEM's rings. Retrying the flag/strategy ladder
/// in `open_binding_worker_rings` on such a UMEM therefore cannot
/// succeed and only replaces the true cause with the `-EFAULT`
/// noise. Post-create failures are TERMINAL for the candidate loop:
/// `open_binding_worker_rings` returns them immediately and the
/// outer reconcile loop retries on a FRESH UMEM (a fresh
/// `WorkerUmemPool` per group attempt, then private fallback).
/// Create failures themselves (no socket was created — e.g. a
/// `-EOPNOTSUPP` or `-EINVAL` when zero-copy is unsupported) keep the
/// ladder: the UMEM is untouched and the next candidate may legitimately
/// succeed. Create-time `-EBUSY` exits the ladder early per #19312 because
/// queue pool occupancy (`xsk_reg_pool_at_qid`) is queue-scoped rather than
/// ZC-vs-COPY negotiable.
#[derive(Debug)]
pub(super) struct PostCreateBindError {
    message: String,
}

impl std::fmt::Display for PostCreateBindError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PostCreateBindError {}

pub(super) fn post_create_bind_error(message: String) -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(PostCreateBindError { message })
}

/// Whether `err` is a post-create (terminal-for-the-ladder) bind
/// failure. Pure so the ladder-exit decision is unit-testable
/// without a bound socket.
pub(super) fn is_post_create_bind_error(err: &(dyn std::error::Error + 'static)) -> bool {
    err.is::<PostCreateBindError>()
}

/// #19312: sleep granularity for polling the worker `stop` flag during an
/// EBUSY bind retry wait. Short enough that `WorkerManager::stop_and_clear`
/// unblocks in ~10 ms instead of blocking behind a multi-second retry ladder.
const BIND_RETRY_STOP_POLL_SLICE: Duration = Duration::from_millis(10);

/// #19312: per-worker cancellation and shared EBUSY retry budget threaded from
/// `worker_loop_setup` through `BindingWorker::create` into `try_open_bind`.
///
/// All old workers are stopped and joined before bring-up spawns new workers,
/// so every queue's kernel pool teardown advances concurrently from bring-up
/// start. Sharing one `ebusy_deadline` across all sequential bindings on a
/// worker gives transient teardown races the full ~5 s recovery window while
/// ensuring durable EBUSY on >=2 bindings finishes well inside
/// `WORKER_STARTUP_BARRIER_TIMEOUT_NS` (10 s).
#[derive(Clone, Copy)]
pub(super) struct BindRetryContext<'a> {
    pub(super) stop: &'a AtomicBool,
    pub(super) ebusy_deadline: Instant,
}

impl<'a> BindRetryContext<'a> {
    pub(super) fn new(stop: &'a AtomicBool, budget: Duration) -> Self {
        Self {
            stop,
            ebusy_deadline: Instant::now() + budget,
        }
    }

    #[inline]
    pub(super) fn is_stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }
}

/// #19312: wait before the next EBUSY bind retry, bounded by both `delay` and
/// `retry_ctx.ebusy_deadline`, while polling `retry_ctx.stop` every
/// `BIND_RETRY_STOP_POLL_SLICE`.
///
/// Returns `true` when the caller should execute the next attempt, or `false`
/// when worker stop was signalled or the per-worker EBUSY retry budget was
/// already exhausted.
pub(super) fn wait_for_ebusy_retry(delay: Duration, retry_ctx: BindRetryContext<'_>) -> bool {
    if retry_ctx.is_stopped() {
        return false;
    }
    let now = Instant::now();
    if now >= retry_ctx.ebusy_deadline {
        return false;
    }
    let wait_until = (now + delay).min(retry_ctx.ebusy_deadline);
    loop {
        if retry_ctx.is_stopped() {
            return false;
        }
        let now = Instant::now();
        if now >= wait_until {
            return !retry_ctx.is_stopped();
        }
        let remaining = wait_until.saturating_duration_since(now);
        thread::sleep(remaining.min(BIND_RETRY_STOP_POLL_SLICE));
    }
}

/// Total UMEM frames per binding: reserved TX + 2×ring_entries for RX fill.
/// For virtio_net (fabric parent), reserved TX = ring_entries, so total is
/// 3×ring_entries frames. At UMEM_FRAME_SIZE=4096 and ring_entries=8192,
/// that's ~96 MB per binding (×queues per interface).
pub(super) fn binding_frame_count_for_driver(driver: Option<&str>, ring_entries: u32) -> u32 {
    reserved_tx_frames_for_driver(driver, ring_entries)
        .saturating_add(ring_entries.saturating_mul(2).max(1))
}

/// #15096: RX fill frames owned by one binding --- the frames the
/// pending-neighbor park can actually pin. Derived from the SAME
/// arithmetic as total frames (total minus reserved TX), never
/// restated, so a change to the reserved-TX policy moves the park cap
/// with it. At ring=1024: total = reserved (512 non-virtio, 1024
/// virtio) + 2048, so fill = 2048 for every driver.
pub(super) fn rx_fill_frames_for_driver(driver: Option<&str>, ring_entries: u32) -> u32 {
    binding_frame_count_for_driver(driver, ring_entries)
        .saturating_sub(reserved_tx_frames_for_driver(driver, ring_entries))
}

pub(super) fn ifinfo_from_binding(
    binding: &BindingStatus,
) -> Result<IfInfo, Box<dyn std::error::Error + Send + Sync>> {
    let mut info = IfInfo::invalid();
    info.from_ifindex(binding.ifindex as u32)
        .map_err(|e| format!("lookup ifindex {}: {e}", binding.ifindex))?;
    info.set_queue(binding.queue_id);
    Ok(info)
}

// F-151 (#9904): post-bind identity re-verification.
//
// Bind resolves the planned ifindex to a name (`if_indextoname` in
// `IfInfo::from_ifindex`) and then creates the socket BY NAME
// (`xsk_socket__create*` takes `ifname`). A rename landing in that window
// binds another interface's queue, and the rename actor is the product
// itself (xpf renames interfaces at startup via `pkg/daemon/linksetup.go`
// positional renames + `.link` files) — a product-internal ordering
// question, not a hypothetical operator race.
//
// The guard re-resolves the BOUND name back to an ifindex after socket
// creation and fails on any planned-vs-observed mismatch. It is deliberately
// best-effort, with two documented residuals: (1) a rename landing between
// socket creation and this check false-positives on a HEALTHY socket (the
// kernel holds an ifindex reference; post-bind renames do not move it), so
// callers MUST fresh-resolve + retry on mismatch rather than failing the
// whole bind immediately — transients self-heal, persistent mismatches fail
// closed after the retry budget; (2) delete+recreate reusing both the name
// AND the ifindex is invisible to a name→ifindex check (no getsockname-style
// ground truth exists for AF_XDP). What this catches is the ordering window
// itself: binding under a name that already means a different ifindex.
pub(super) fn verify_bind_identity_with_resolver(
    planned_ifindex: u32,
    bound_ifname: &std::ffi::CStr,
    resolve: impl Fn(&std::ffi::CStr) -> Option<u32>,
) -> Result<(), String> {
    match resolve(bound_ifname) {
        Some(observed) if observed == planned_ifindex => Ok(()),
        Some(observed) => Err(format!(
            "planned ifindex {planned_ifindex} but bound name {:?} now resolves to ifindex {observed}",
            bound_ifname.to_string_lossy()
        )),
        None => Err(format!(
            "planned ifindex {planned_ifindex} but bound name {:?} no longer resolves",
            bound_ifname.to_string_lossy()
        )),
    }
}

pub(super) fn verify_bind_identity(
    planned_ifindex: u32,
    bound_ifname: &std::ffi::CStr,
) -> Result<(), String> {
    verify_bind_identity_with_resolver(planned_ifindex, bound_ifname, |name| {
        let idx = unsafe { libc::if_nametoindex(name.as_ptr()) };
        (idx != 0).then_some(idx)
    })
}

pub(super) fn preferred_bind_strategy(binding: &BindingStatus) -> AfXdpBindStrategy {
    bind_strategy_for_driver(interface_driver_name(&binding.interface).as_deref())
}

/// Open the AF_XDP socket/ring handles for one binding.
///
/// # Safety
/// The returned XSK handles must be stored/dropped before `worker_umem`, so
/// `xsk_socket__delete` runs while the UMEM state is still live and before
/// `xsk_umem__delete`. Private UMEM sockets borrow `worker_umem`'s
/// fill/completion ring structs directly. Shared-secondary sockets own
/// socket-local fill/completion rings but still depend on the live shared
/// UMEM pointer passed through `worker_umem`. The shared owner (#15088)
/// also borrows the UMEM's ring structs — they are libxdp's
/// `fill_save`/`comp_save` — so it carries the private case's drop-order
/// requirement: socket first, UMEM last.
pub(super) unsafe fn open_binding_worker_rings(
    worker_umem: &mut WorkerUmem,
    info: &IfInfo,
    ring_entries: u32,
    bind_strategy: AfXdpBindStrategy,
    socket_role: XskSocketRole,
    driver_name: Option<&str>,
    poll_mode: crate::PollMode,
    pre_bind_fill_offsets: Option<&[u64]>,
    retry_ctx: BindRetryContext<'_>,
) -> Result<
    (
        User,
        RingRx,
        RingTx,
        XskBindMode,
        u16,
        AfXdpBindStrategy,
        DeviceQueue,
        // #2374: fill-ring suffix the bringup prime could not place — the
        // caller stashes this in `pending_fill_frames` so it is retried by
        // the steady-state drain rather than leaked.
        Vec<u64>,
    ),
    Box<dyn std::error::Error + Send + Sync>,
> {
    let bind_flag_candidates = bind_flag_candidates_for_socket_role(info, driver_name, socket_role);
    let mut strategies = vec![bind_strategy];
    if let Some(fallback_strategy) = alternate_bind_strategy(driver_name, bind_strategy) {
        strategies.push(fallback_strategy);
    }
    let mut last_err: Option<Box<dyn std::error::Error + Send + Sync>> = None;
    for (strategy_idx, strategy) in strategies.iter().copied().enumerate() {
        for (flags_idx, flags) in bind_flag_candidates.iter().copied().enumerate() {
            if retry_ctx.is_stopped() {
                return Err(last_err
                    .unwrap_or_else(|| "AF_XDP bind aborted: worker stop signalled".into()));
            }
            match try_open_bind(
                worker_umem,
                info,
                ring_entries,
                flags,
                socket_role,
                poll_mode,
                pre_bind_fill_offsets,
                retry_ctx,
            ) {
                Ok((user, rx, tx, bind_mode, actual_flags, device, uninserted_fill)) => {
                    return Ok((
                        user,
                        rx,
                        tx,
                        bind_mode,
                        actual_flags,
                        strategy,
                        device,
                        uninserted_fill,
                    ));
                }
                Err(err) => {
                    // #15244 (A61-03): a post-create failure is
                    // terminal for this ladder. The create succeeded
                    // and its teardown deleted the socket (unmapping
                    // the UMEM's rings for owner/private borrows;
                    // libxdp also cleared the saved fill/comp), so
                    // every further candidate on this UMEM fails
                    // `-EFAULT` and would replace the true cause in
                    // `last_err` with "Bad address". Return the true
                    // cause now; the outer reconcile loop retries on
                    // a fresh UMEM.
                    if is_post_create_bind_error(err.as_ref()) {
                        return Err(err);
                    }
                    // #19312: create-time EBUSY means the kernel queue/UMEM
                    // already has a pool bound or pending teardown, which is
                    // queue-scoped rather than ZC-vs-COPY negotiable. Trying
                    // COPY next burns a second retry ladder (9.5 s per busy
                    // binding) and risks silently downgrading mode if teardown
                    // clears during COPY. Also exit immediately once worker
                    // stop is signalled so the true bind cause surfaces.
                    if should_exit_bind_ladder_19312(err.as_ref(), retry_ctx.stop) {
                        return Err(err);
                    }
                    last_err = Some(err);
                    let more_flag_attempts = flags_idx + 1 < bind_flag_candidates.len();
                    let more_strategy_attempts = strategy_idx + 1 < strategies.len();
                    if more_flag_attempts {
                        eprintln!(
                            "xpf-userspace-dp: {} bind failed using {}: {} — trying {}",
                            describe_bind_flags(flags),
                            strategy.describe(),
                            last_err.as_ref().unwrap(),
                            describe_bind_flags(bind_flag_candidates[flags_idx + 1]),
                        );
                    } else if more_strategy_attempts {
                        eprintln!(
                            "xpf-userspace-dp: {} bind failed using {} on driver {:?}: {} — retrying {}",
                            describe_bind_flags(flags),
                            strategy.describe(),
                            driver_name,
                            last_err.as_ref().unwrap(),
                            strategies[strategy_idx + 1].describe(),
                        );
                    }
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| "AF_XDP bind: no attempts executed".into()))
}

pub(super) fn bind_flag_candidates_for_interface(
    info: &IfInfo,
    driver: Option<&str>,
) -> &'static [u16] {
    if interface_uses_generic_xdp(info.ifindex()) {
        return match driver {
            Some("virtio_net") => &AUTO_BIND_FLAGS,
            _ => &COPY_ONLY_BIND_FLAGS,
        };
    }
    bind_flag_candidates_for_driver(driver)
}

pub(super) fn bind_flag_candidates_for_socket_role(
    info: &IfInfo,
    driver: Option<&str>,
    socket_role: XskSocketRole,
) -> &'static [u16] {
    match socket_role {
        XskSocketRole::Private => bind_flag_candidates_for_interface(info, driver),
        XskSocketRole::SharedOwner => &SHARED_OWNER_BIND_FLAGS,
        XskSocketRole::SharedSecondary => &SHARED_SECONDARY_BIND_FLAGS,
    }
}

pub(super) fn bind_flag_candidates_for_driver(driver: Option<&str>) -> &'static [u16] {
    match driver {
        Some("virtio_net") => &AUTO_BIND_FLAGS,
        _ => &EXPLICIT_MODE_BIND_FLAGS,
    }
}

fn interface_uses_generic_xdp(ifindex: u32) -> bool {
    let mut opts = libbpf_sys::bpf_xdp_query_opts {
        sz: core::mem::size_of::<libbpf_sys::bpf_xdp_query_opts>() as _,
        ..Default::default()
    };
    let rc = unsafe { libbpf_sys::bpf_xdp_query(ifindex as c_int, 0, &mut opts) };
    if rc != 0 {
        eprintln!(
            "xpf-userspace-dp: bpf_xdp_query(ifindex={}) failed rc={} — assuming generic XDP",
            ifindex, rc
        );
        return true;
    }
    opts.attach_mode == libbpf_sys::XDP_ATTACHED_SKB as u8
}

pub(super) fn describe_bind_flags(flags: u16) -> &'static str {
    if flags == 0 {
        "auto-mode"
    } else if (flags & SocketConfig::XDP_BIND_SHARED_UMEM) != 0 {
        "shared-umem"
    } else if (flags & SocketConfig::XDP_BIND_ZEROCOPY) != 0 {
        "zero-copy"
    } else {
        "copy-mode"
    }
}

/// Bringup fill-ring total-failure predicate (#2374).
///
/// A *total* failure (the very first reserve placed zero frames into a
/// non-empty fill request) is fatal: the socket would run with no RX
/// descriptors at all, so the bind must fail closed. An empty request
/// (`total == 0`) is not a failure. Extracted as a pure helper so the
/// fail-closed decision is unit-testable without a bound `DeviceQueue`.
pub(super) fn fill_prime_is_total_failure(total: usize, inserted_first: usize) -> bool {
    total > 0 && inserted_first == 0
}

/// Bringup fill-ring partial-insert suffix recovery (#2374).
///
/// Given the offsets handed to the bringup prime and the total number the fill
/// ring eventually accepted (after retries), return the un-inserted suffix the
/// caller MUST defer into the worker's `pending_fill_frames` queue. Returning
/// the suffix (rather than dropping it) is what prevents the UMEM frame leak:
/// the steady-state `tx::rings::drain_pending_fill` loop then retries exactly
/// these offsets. A full insert returns an empty `Vec`. Pure helper so the
/// recovery is unit-testable without a bound `DeviceQueue`.
pub(super) fn defer_uninserted_fill_suffix(offsets: &[u64], inserted_total: usize) -> Vec<u64> {
    let inserted_total = inserted_total.min(offsets.len());
    offsets[inserted_total..].to_vec()
}

/// Upper bound on bringup NAPI-trigger iterations in `prime_fill_ring_offsets`.
///
/// mlx5 zero-copy consumes the fill ring during RX NAPI poll, so we kick NAPI
/// (recvmsg/poll/sendto) to make the kernel post RX WQEs. A transiently-full
/// ring may need several kicks before it accepts the deferred suffix; this caps
/// the retries so a persistently-rejecting ring still falls through to the
/// deferred-suffix path instead of spinning.
pub(super) const FILL_PRIME_MAX_ITERS: usize = 20;

/// Drive the bringup fill-ring NAPI-trigger loop (#2481).
///
/// Runs `iter` (one NAPI kick + deferred-suffix retry, returning the
/// post-iteration `remaining` count) at most `FILL_PRIME_MAX_ITERS` times,
/// starting from `initial_remaining`. Stops as soon as the ring is fully primed
/// (`remaining == total`) — but only AFTER at least one iteration, so the NAPI
/// kick that posts the RX WQEs always fires even when the initial fill already
/// placed every frame. Returns the final `remaining`.
///
/// Before #2481 the loop ran the full `FILL_PRIME_MAX_ITERS` unconditionally:
/// a fully-successful prime still burned 19 wasted recvmsg/poll/sendto + 1ms
/// poll iterations (~20ms/queue × up to 16 queues ≈ ~320ms avoidable serial
/// bringup latency). The early-out cuts that tail while preserving the >=1 NAPI
/// trigger and the up-to-cap retry for a partial prime. Extracted as a pure
/// driver so the early-out is unit-testable without a bound `DeviceQueue`.
pub(super) fn drive_fill_prime_loop(
    initial_remaining: usize,
    total: usize,
    mut iter: impl FnMut(usize) -> usize,
) -> usize {
    let mut remaining = initial_remaining;
    for _ in 0..FILL_PRIME_MAX_ITERS {
        // Always run at least one iteration: the NAPI kick that posts the RX
        // WQEs must fire even if the initial fill already primed the ring.
        remaining = iter(remaining);
        // Early-out once fully primed (#2481) — the break is at the END of the
        // iteration so the post-work `remaining` is read; a partial prime
        // (remaining < total) keeps retrying up to the cap.
        if remaining == total {
            break;
        }
    }
    remaining
}

/// Prime the RX fill ring with `offsets` at socket bringup.
///
/// Returns the suffix of `offsets` that could NOT be inserted into the fill
/// ring (empty `Vec` when all `offsets.len()` frames were placed). The caller
/// MUST hand that suffix to the worker's `pending_fill_frames` queue so the
/// steady-state `drain_pending_fill` loop retries it — otherwise those UMEM
/// frame addresses are leaked from every local pool, permanently shrinking RX
/// capacity (#2374).
///
/// A *total* failure (`inserted == 0` on the very first reserve) is fatal and
/// returns `Err` so the bind fails closed rather than running with no RX
/// descriptors. A *partial* insert is recovered: this matches the steady-state
/// suffix recovery in `tx::rings::drain_pending_fill` (push the un-inserted
/// suffix back for retry) rather than silently dropping it.
pub(super) fn prime_fill_ring_offsets(
    device: &mut DeviceQueue,
    offsets: &[u64],
) -> Result<Vec<u64>, Box<dyn std::error::Error + Send + Sync>> {
    // An empty prime request is a no-op (not a total failure — see
    // `fill_prime_is_total_failure`). Return the empty deferred suffix without
    // entering the NAPI-trigger loop below (which always runs at least one
    // iteration), avoiding a wasted recvmsg/poll/sendto at bringup for no frames.
    if offsets.is_empty() {
        return Ok(Vec::new());
    }
    // `remaining` is the slice index of the first not-yet-inserted offset.
    // We retry the insert across the NAPI-trigger loop below: each NAPI kick
    // lets the kernel consume fill-ring entries and post RX WQEs, which frees
    // ring slots so a transiently-full ring can accept the suffix on a later
    // iteration without leaking frames.
    let total = offsets.len();
    let mut remaining: usize = {
        let mut fill = device.fill(total as u32);
        let inserted = fill.insert(offsets.iter().copied());
        fill.commit();
        inserted as usize
    };
    eprintln!(
        "prime_fill_ring: inserted={}/{} fill_pending={}",
        remaining,
        total,
        device.pending()
    );
    // A total failure on the first reserve means the ring rejected everything;
    // fail closed (no RX descriptors at all). Do NOT regress this behavior.
    if fill_prime_is_total_failure(total, remaining) {
        return Err(format!("prefill fill ring inserted 0/{}", total).into());
    }
    // Trigger NAPI to consume fill ring entries and post RX WQEs.
    // mlx5 zero-copy processes the fill ring during RX NAPI poll.
    // We trigger it by calling recvmsg() which enters the busy-poll
    // path (if SO_BUSY_POLL is set) and drives NAPI processing.
    // Also use poll(POLLIN) and sendto() as belt-and-suspenders.
    let fd = device.as_raw_fd();
    remaining = drive_fill_prime_loop(remaining, total, |remaining| {
        // recvmsg with MSG_DONTWAIT triggers xsk_recvmsg → busy-poll
        let mut iov = libc::iovec {
            iov_base: core::ptr::null_mut(),
            iov_len: 0,
        };
        let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) };
        // Also poll and sendto
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        unsafe { libc::poll(&mut pfd, 1, 1) };
        unsafe {
            libc::sendto(
                fd,
                core::ptr::null_mut(),
                0,
                libc::MSG_DONTWAIT,
                core::ptr::null_mut(),
                0,
            );
        }
        // After NAPI has had a chance to drain the ring, retry inserting the
        // un-inserted suffix. This recovers a transiently-full fill ring at
        // bringup the same way the steady-state drain does.
        let mut remaining = remaining;
        if remaining < total {
            let suffix = &offsets[remaining..];
            let inserted = {
                let mut fill = device.fill(suffix.len() as u32);
                let inserted = fill.insert(suffix.iter().copied());
                fill.commit();
                inserted as usize
            };
            remaining += inserted;
        }
        std::thread::yield_now();
        remaining
    });
    if remaining < total {
        eprintln!(
            "prime_fill_ring: partial prime — {} of {} frames not placed, deferring suffix to pending_fill_frames",
            total - remaining,
            total
        );
    }
    // Return the un-inserted suffix (frames the ring still has not accepted).
    // The worker constructor stashes these in `pending_fill_frames` so the
    // running loop's `drain_pending_fill` retries them — never leaked.
    Ok(defer_uninserted_fill_suffix(offsets, remaining))
}

pub(super) fn bind_strategy_for_driver(driver: Option<&str>) -> AfXdpBindStrategy {
    match driver {
        _ => AfXdpBindStrategy::UmemOwnerSocket,
    }
}

#[cfg(test)]
pub(super) fn binder_for_strategy(strategy: AfXdpBindStrategy) -> AfXdpBinder {
    if strategy.uses_umem_owner_socket() {
        AfXdpBinder::Umem
    } else {
        AfXdpBinder::DeviceQueue
    }
}

pub(super) fn alternate_bind_strategy(
    driver: Option<&str>,
    current: AfXdpBindStrategy,
) -> Option<AfXdpBindStrategy> {
    match (driver, current) {
        _ => None,
    }
}

pub(super) fn reserved_tx_frames_for_driver(driver: Option<&str>, ring_entries: u32) -> u32 {
    let preferred = match driver {
        Some("virtio_net") => ring_entries,
        _ => ring_entries.saturating_div(2),
    };
    preferred
        .clamp(MIN_RESERVED_TX_FRAMES, MAX_RESERVED_TX_FRAMES)
        .min(ring_entries.saturating_mul(2).saturating_sub(1))
        .max(1)
}

pub(super) fn umem_ring_size(entries: u32) -> u32 {
    entries
        .max(64)
        .checked_next_power_of_two()
        .unwrap_or(entries.max(64))
}

pub(super) fn interface_driver_name(ifname: &str) -> Option<String> {
    if ifname.is_empty() {
        return None;
    }
    let driver_link = Path::new("/sys/class/net")
        .join(ifname)
        .join("device")
        .join("driver");
    let target = std::fs::read_link(driver_link).ok()?;
    target.file_name()?.to_str().map(str::to_string)
}

#[cfg(test)]
pub(super) fn shared_umem_group_key_for_device(
    driver: Option<&str>,
    device_path: Option<&str>,
) -> Option<String> {
    match (driver, device_path) {
        // Narrow prototype only: same-device mlx5 bindings can share UMEM safely.
        (Some("mlx5_core"), Some(path)) if !path.is_empty() => Some(format!("mlx5:{path}")),
        _ => None,
    }
}

/// Create and bind an XSK socket using libxdp's `xsk_socket__create_shared`.
///
/// This replaces the multi-step xdpilone flow (Socket::with_shared →
/// umem.fq_cq → umem.rx_tx → user.map_rx/map_tx → umem.bind) with a
/// single libxdp call that does UMEM registration, ring setup, and bind
/// atomically — matching the proven libbpf xsk code path.
// F-151 (#9904): mismatch teardown. Takes ownership of the just-created
// handles and returns the terminal bind error. Drops run device-first —
// socket delete while the rx/tx ring boxes are still alive — matching
// `WorkerXskRings` declaration order (`worker/xsk_rings.rs`: device, rx,
// tx), whose normal teardown likewise deletes the socket before freeing
// the rings libxdp was handed. Only `DeviceQueue` has a `Drop`
// (`xsk_socket__delete`); `User`/`RingRx`/`RingTx` hold a raw fd (closed
// by the delete, never by us) plus Box rings. Nothing is XSKMAP-registered
// yet — registration happens later in the caller — so the delete is the
// complete undo. Hermetically tested below (`new_for_test` fixtures make
// the delete a null-handle no-op while exercising the real drop path).
fn fail_identity_mismatched_bind(
    _user: User,
    rx: RingRx,
    tx: RingTx,
    device: DeviceQueue,
    attempt: usize,
    mismatch: String,
) -> Box<dyn std::error::Error + Send + Sync> {
    eprintln!(
        "xpf-userspace-dp: bind identity mismatch after socket create \
         (attempt {attempt}): {mismatch} — failing bind closed",
    );
    drop(device);
    drop(tx);
    drop(rx);
    // `user` (no Drop: raw fd closed by the socket delete above) drops at scope exit, last as before.
    post_create_bind_error(format!("bind identity mismatch: {mismatch}"))
}

#[expect(clippy::too_many_arguments, reason = "#19312: cold bind path carries stop-aware retry context alongside libxdp bind parameters")]
fn try_open_bind(
    worker_umem: &mut WorkerUmem,
    info: &IfInfo,
    ring_entries: u32,
    bind_flags: u16,
    socket_role: XskSocketRole,
    poll_mode: crate::PollMode,
    pre_bind_fill_offsets: Option<&[u64]>,
    retry_ctx: BindRetryContext<'_>,
) -> Result<
    (
        User,
        RingRx,
        RingTx,
        XskBindMode,
        u16,
        DeviceQueue,
        Vec<u64>,
    ),
    Box<dyn std::error::Error + Send + Sync>,
> {
    for attempt in 0..BIND_RETRY_ATTEMPTS {
        let create_result = match socket_role.create_mode() {
            xsk_ffi::XskCreateMode::PrivateUmem => unsafe {
                xsk_ffi::create_xsk_binding_private(
                    &mut worker_umem.umem_mut(),
                    info,
                    ring_entries,
                    bind_flags,
                )
            },
            xsk_ffi::XskCreateMode::SharedUmem => unsafe {
                xsk_ffi::create_xsk_binding_shared(
                    worker_umem.as_raw_umem_ptr(),
                    info,
                    ring_entries,
                    bind_flags,
                )
            },
            // #15088 (A61-02): the owner borrows the UMEM's rings, so it
            // needs the same &mut Umem access as the private create.
            xsk_ffi::XskCreateMode::SharedOwnerUmem => unsafe {
                xsk_ffi::create_xsk_binding_shared_owner(
                    &mut worker_umem.umem_mut(),
                    info,
                    ring_entries,
                    bind_flags,
                )
            },
        };
        match create_result {
            Ok((user, rx, tx, mut device)) => {
                // F-151 (#9904): re-resolve the bound name BEFORE priming or
                // publishing anything, and fail the bind closed on any
                // mismatch. Deliberately NO in-bind retry: re-creating a
                // socket on a UMEM whose owner socket was just deleted would
                // reuse owner resources across the delete/re-create boundary,
                // whose post-delete state this tree cannot prove from its
                // linked libxdp. Recovery is the outer reconcile loop, which
                // rebuilds workers wholesale (fresh UMEM + fresh `IfInfo`
                // from `BindingStatus` on every `bring_up_workers`) — the
                // retry boundary that reconstructs owner resources. A
                // transient rename-storm mismatch therefore delays bringup
                // until the next driven reconcile instead of bricking it.
                let bound_ifname = info.ifname_cstring();
                if let Err(mismatch) = verify_bind_identity(info.ifindex(), &bound_ifname) {
                    return Err(fail_identity_mismatched_bind(
                        user, rx, tx, device, attempt, mismatch,
                    ));
                }
                let user_fd = user.as_raw_fd();

                // Prime the fill ring AFTER bind — libxdp already binds
                // the socket during create_shared. Post-bind fill ring
                // priming triggers NAPI to consume entries and post WQEs.
                // Any suffix the ring could not accept is returned so the
                // worker stashes it in `pending_fill_frames` (#2374) instead
                // of leaking the UMEM frames.
                let uninserted_fill = match pre_bind_fill_offsets {
                    Some(offsets) => match prime_fill_ring_offsets(&mut device, offsets) {
                        Ok(suffix) => suffix,
                        Err(err) => {
                            // #15244 (A61-03): the socket was created;
                            // dropping `device` here deletes it and
                            // (owner/private) unmaps the UMEM rings, so
                            // this failure is post-create terminal —
                            // drop the handles device-first, matching
                            // `fail_identity_mismatched_bind`.
                            drop(device);
                            drop(tx);
                            drop(rx);
                            // `user` has no Drop (raw fd closed by the delete); it drops on return.
                            return Err(post_create_bind_error(format!(
                                "prime fill ring after socket create: {err}"
                            )));
                        }
                    },
                    None => Vec::new(),
                };

                let (bind_mode, mode_query_diag) = query_bound_xsk_mode(user_fd);
                if let Some(diag) = mode_query_diag {
                    eprintln!(
                        "xpf-userspace-dp: WARNING bind(fd={}) role={} XDP_OPTIONS query unavailable ({}); preserving mode={:?} (conservative wake semantics)",
                        user_fd,
                        socket_role.describe(),
                        diag,
                        bind_mode,
                    );
                }
                if !validate_bound_xsk_mode_for_role(socket_role, bind_mode) {
                    // #15244 (A61-03): post-create terminal — dropping
                    // the handles deletes the socket and (owner/
                    // private) unmaps the UMEM rings; a further ladder
                    // candidate on this UMEM would only fail `-EFAULT`.
                    drop(device);
                    drop(tx);
                    drop(rx);
                    // `user` has no Drop (raw fd closed by the delete); it drops on return.
                    return Err(post_create_bind_error(format!(
                        "{} bind(fd={}) did not report XDP_OPTIONS_ZEROCOPY after bind",
                        socket_role.describe(),
                        user_fd
                    )));
                }
                let busy_poll = set_busy_poll_opts(user_fd, poll_mode);
                eprintln!(
                    "xpf-userspace-dp: libxdp bind(fd={}) OK on attempt {} role={} mode={:?} flags=0x{:04x}",
                    user_fd,
                    attempt,
                    socket_role.describe(),
                    bind_mode,
                    bind_flags,
                );
                // #5190 (A1-b12-F2) / #20811: report accepted vs refused busy-poll
                // options truthfully (partial success keeps accepted options active).
                if let Some(warning) = busy_poll.format_warning(user_fd, poll_mode) {
                    eprintln!("{warning}");
                }

                return Ok((user, rx, tx, bind_mode, bind_flags, device, uninserted_fill));
            }
            Err(err) => {
                let msg = err.to_string();
                // #15088 (A61-02): the shared owner never retries on the
                // same UMEM — see ebusy_retry_allowed. Its failure fails
                // the group bind closed and the reconcile loop rebuilds
                // the WorkerUmem before any re-attempt.
                if ebusy_retry_allowed(socket_role)
                    && attempt + 1 < BIND_RETRY_ATTEMPTS
                    && msg.contains("Device or resource busy")
                    && wait_for_ebusy_retry(BIND_RETRY_DELAY, retry_ctx)
                {
                    continue;
                }
                return Err(format!(
                    "libxdp {} bind(flags=0x{:04x}): {msg}",
                    socket_role.describe(),
                    bind_flags,
                )
                .into());
            }
        }
    }
    Err(format!(
        "libxdp bind: exhausted {} retries with flags=0x{:04x}",
        BIND_RETRY_ATTEMPTS, bind_flags,
    )
    .into())
}

/// #19312: whether a pre-create bind failure must exit the flag/strategy ladder
/// in `open_binding_worker_rings` immediately rather than trying the remaining
/// flag candidates (e.g. `XSK_BIND_FLAGS_COPY` after `XSK_BIND_FLAGS_ZEROCOPY`).
///
/// Defined after `try_open_bind` so the `#15088` source tripwire continues to
/// anchor the first EBUSY string in `bind.rs` strictly after
/// `ebusy_retry_allowed(socket_role)`.
pub(super) fn should_exit_bind_ladder_19312(
    err: &(dyn std::error::Error + 'static),
    stop: &AtomicBool,
) -> bool {
    if stop.load(Ordering::Relaxed) {
        return true;
    }
    err.to_string().contains("Device or resource busy")
}

/// #20808: classify raw `getsockopt(SOL_XDP, XDP_OPTIONS)` results without
/// silently converting failed or short queries into confirmed `XskBindMode::Copy`.
pub(super) fn classify_bound_xsk_mode_query(
    rc: c_int,
    optlen: usize,
    flags: u32,
    errno: i32,
) -> (XskBindMode, Option<String>) {
    if rc != 0 {
        return (
            XskBindMode::Unknown,
            Some(format!(
                "getsockopt(SOL_XDP, XDP_OPTIONS) failed: errno {errno}"
            )),
        );
    }
    let expected = core::mem::size_of::<XdpOptions>();
    if optlen != expected {
        return (
            XskBindMode::Unknown,
            Some(format!(
                "getsockopt(SOL_XDP, XDP_OPTIONS) short read: got {optlen} bytes, expected {expected}"
            )),
        );
    }
    if (flags & XDP_OPTIONS_ZEROCOPY) != 0 {
        (XskBindMode::ZeroCopy, None)
    } else {
        (XskBindMode::Copy, None)
    }
}

/// #20808: shared UMEM roles require confirmed zero-copy; private sockets
/// accept `ZeroCopy`, confirmed `Copy`, or `Unknown` (with conservative wakes).
pub(super) fn validate_bound_xsk_mode_for_role(
    socket_role: XskSocketRole,
    bind_mode: XskBindMode,
) -> bool {
    !socket_role.requires_zerocopy() || bind_mode.is_zerocopy()
}

fn query_bound_xsk_mode(fd: c_int) -> (XskBindMode, Option<String>) {
    let mut opt = XdpOptions { flags: 0 };
    let mut optlen = core::mem::size_of::<XdpOptions>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            SOL_XDP,
            XDP_OPTIONS,
            (&mut opt as *mut XdpOptions).cast::<c_void>(),
            &mut optlen,
        )
    };
    let errno = if rc != 0 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    } else {
        0
    };
    classify_bound_xsk_mode_query(rc, optlen as usize, opt.flags, errno)
}

/// #5190 (A1-b12-F2): outcome of the three busy-poll `setsockopt` calls.
/// `0` means the option was accepted by the kernel; any other value is the
/// `errno` the kernel returned. Every one of these can legitimately fail on
/// a production box — `SO_PREFER_BUSY_POLL` requires `CAP_NET_ADMIN`,
/// `SO_BUSY_POLL_BUDGET` requires it above the sysctl default, and all three
/// are absent on old kernels — so a failure is NOT fatal to the bind. It is,
/// however, a real change in the worker's NAPI/poll semantics, and before
/// #5190 all three returns were discarded with `let _ =` and the caller
/// logged an unqualified "bind OK".
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct BusyPollSetup {
    pub(super) busy_poll_errno: i32,
    pub(super) prefer_busy_poll_errno: i32,
    pub(super) budget_errno: i32,
}

impl BusyPollSetup {
    /// True when at least one option the worker asked for was refused, i.e.
    /// the socket is running with different poll semantics than configured.
    pub(super) fn degraded(&self) -> bool {
        self.busy_poll_errno != 0 || self.prefer_busy_poll_errno != 0 || self.budget_errno != 0
    }

    /// True when every busy-poll setsockopt failed so the socket genuinely
    /// uses the kernel's default NAPI/poll semantics (#20811).
    pub(super) fn all_refused(&self) -> bool {
        self.busy_poll_errno != 0 && self.prefer_busy_poll_errno != 0 && self.budget_errno != 0
    }

    /// Operator-facing summary naming each accepted option (#20811).
    pub(super) fn describe_accepted(&self) -> String {
        let mut out = String::new();
        for (name, err) in [
            ("SO_BUSY_POLL", self.busy_poll_errno),
            ("SO_PREFER_BUSY_POLL", self.prefer_busy_poll_errno),
            ("SO_BUSY_POLL_BUDGET", self.budget_errno),
        ] {
            if err == 0 {
                if !out.is_empty() {
                    out.push(' ');
                }
                out.push_str(name);
            }
        }
        out
    }

    /// Operator-facing summary naming each refused option and its errno.
    /// Bind-time only — never called on the packet path.
    pub(super) fn describe(&self) -> String {
        let mut out = String::new();
        for (name, err) in [
            ("SO_BUSY_POLL", self.busy_poll_errno),
            ("SO_PREFER_BUSY_POLL", self.prefer_busy_poll_errno),
            ("SO_BUSY_POLL_BUDGET", self.budget_errno),
        ] {
            if err != 0 {
                if !out.is_empty() {
                    out.push(' ');
                }
                out.push_str(&format!("{name}=errno {err}"));
            }
        }
        out
    }

    /// Render the operator-facing degraded warning (#20811). Returns `None`
    /// when all options succeeded; distinguishes partial success (accepted
    /// options stay active) from total refusal (kernel default semantics).
    pub(super) fn format_warning(&self, fd: c_int, poll_mode: crate::PollMode) -> Option<String> {
        if !self.degraded() {
            return None;
        }
        if self.all_refused() {
            Some(format!(
                "xpf-userspace-dp: WARNING bind(fd={}) busy-poll DEGRADED — accepted: none; kernel refused: {} (poll_mode={:?}); the worker runs with the kernel's default NAPI/poll semantics",
                fd,
                self.describe(),
                poll_mode,
            ))
        } else {
            Some(format!(
                "xpf-userspace-dp: WARNING bind(fd={}) busy-poll PARTIALLY DEGRADED — accepted: {}; kernel refused: {} (poll_mode={:?}); accepted options remain active on the socket",
                fd,
                self.describe_accepted(),
                self.describe(),
                poll_mode,
            ))
        }
    }
}

/// Apply the three busy-poll socket options, REPORTING which ones the kernel
/// refused (#5190). The bind itself still succeeds on refusal — busy poll is
/// an optimisation, not a correctness requirement — but the caller logs the
/// degradation instead of claiming an unqualified success.
fn set_busy_poll_opts(fd: c_int, poll_mode: crate::PollMode) -> BusyPollSetup {
    const SO_BUSY_POLL: c_int = 46;
    const SO_PREFER_BUSY_POLL: c_int = 69;
    const SO_BUSY_POLL_BUDGET: c_int = 70;
    // Use 1us timeout: just enough to trigger one napi_busy_loop() cycle
    // per poll() call, which posts fill ring WQEs. The 50us value caused
    // 15% CPU overhead from spin-waiting. 1us triggers NAPI and returns
    // immediately, bootstrapping the fill ring with negligible overhead.
    let busy_poll_us: c_int = if poll_mode == crate::PollMode::Interrupt {
        1
    } else {
        50
    };
    let prefer: c_int = 1;
    let budget: c_int = RX_BATCH_SIZE as c_int;

    // `errno` is only meaningful immediately after a failing call, so each
    // return is classified before the next setsockopt runs.
    let apply = |opt: c_int, val: &c_int| -> i32 {
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                (val as *const c_int).cast::<c_void>(),
                core::mem::size_of::<c_int>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            0
        } else {
            std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
        }
    };
    BusyPollSetup {
        busy_poll_errno: apply(SO_BUSY_POLL, &busy_poll_us),
        prefer_busy_poll_errno: apply(SO_PREFER_BUSY_POLL, &prefer),
        budget_errno: apply(SO_BUSY_POLL_BUDGET, &budget),
    }
}

/// #5190 (A1-b12-F2) fail-on-revert: the three busy-poll `setsockopt`
/// returns used to be discarded with `let _ =`, so a kernel refusal
/// (missing support, missing `CAP_NET_ADMIN`, sysctl budget cap) was
/// invisible and the caller still logged an unqualified "bind OK". These
/// tests drive the REAL `set_busy_poll_opts` against a closed descriptor
/// so every call is guaranteed to fail, and assert the failure is both
/// reported and named. Restoring `let _ =` (making the function return a
/// default/empty report) turns them RED.
#[cfg(test)]
mod busy_poll_report_tests {
    use super::{set_busy_poll_opts, BusyPollSetup};

    #[test]
    fn refused_busy_poll_opts_are_reported_not_swallowed() {
        // fd -1 is never a socket: every setsockopt returns EBADF (9).
        let report = set_busy_poll_opts(-1, crate::PollMode::Interrupt);
        assert!(
            report.degraded(),
            "a kernel refusal of the busy-poll options must be REPORTED, \
             not discarded — a silently-degraded socket runs with different \
             NAPI/poll semantics than the worker asked for (#5190)"
        );
        assert_eq!(
            report.busy_poll_errno,
            libc::EBADF,
            "SO_BUSY_POLL failure must carry the kernel errno"
        );
        assert_eq!(
            report.prefer_busy_poll_errno,
            libc::EBADF,
            "SO_PREFER_BUSY_POLL failure must carry the kernel errno"
        );
        assert_eq!(
            report.budget_errno,
            libc::EBADF,
            "SO_BUSY_POLL_BUDGET failure must carry the kernel errno"
        );
        let described = report.describe();
        for opt in ["SO_BUSY_POLL", "SO_PREFER_BUSY_POLL", "SO_BUSY_POLL_BUDGET"] {
            assert!(
                described.contains(opt),
                "the operator warning must NAME each refused option; {opt} \
                 missing from {described:?}"
            );
        }
    }

    #[test]
    fn all_applied_busy_poll_setup_is_not_degraded() {
        // Control: the "everything accepted" report must not warn, so the
        // degraded() gate cannot fire on a healthy bind.
        let ok = BusyPollSetup::default();
        assert!(!ok.degraded());
        assert_eq!(ok.describe(), "");
        assert!(ok.format_warning(7, crate::PollMode::Interrupt).is_none());
    }

    #[test]
    fn xsk_mode_query_preserves_unknown_on_failed_or_short_read_20808() {
        use super::{
            XDP_OPTIONS_ZEROCOPY, XdpOptions, XskBindMode, XskSocketRole,
            classify_bound_xsk_mode_query, validate_bound_xsk_mode_for_role,
        };
        let full_len = core::mem::size_of::<XdpOptions>();

        // 1. Confirmed ZeroCopy.
        let (mode_zc, diag_zc) = classify_bound_xsk_mode_query(0, full_len, XDP_OPTIONS_ZEROCOPY, 0);
        assert_eq!(mode_zc, XskBindMode::ZeroCopy);
        assert!(diag_zc.is_none());
        assert_eq!(mode_zc.as_str(), "zerocopy");
        assert!(mode_zc.is_zerocopy());
        assert!(validate_bound_xsk_mode_for_role(XskSocketRole::Private, mode_zc));
        assert!(validate_bound_xsk_mode_for_role(XskSocketRole::SharedOwner, mode_zc));

        // 2. Confirmed Copy (rc == 0, full optlen, zero-copy bit clear).
        let (mode_cp, diag_cp) = classify_bound_xsk_mode_query(0, full_len, 0, 0);
        assert_eq!(mode_cp, XskBindMode::Copy);
        assert!(diag_cp.is_none());
        assert_eq!(mode_cp.as_str(), "copy");
        assert!(!mode_cp.is_zerocopy());
        assert!(validate_bound_xsk_mode_for_role(XskSocketRole::Private, mode_cp));
        assert!(!validate_bound_xsk_mode_for_role(XskSocketRole::SharedOwner, mode_cp));

        // 3. Failed getsockopt -> Unknown + diagnostic; private allowed, shared rejected.
        let (mode_err, diag_err) = classify_bound_xsk_mode_query(-1, full_len, 0, libc::ENOPROTOOPT);
        assert_eq!(mode_err, XskBindMode::Unknown);
        assert!(diag_err.as_deref().is_some_and(|d| d.contains("errno")));
        assert_eq!(mode_err.as_str(), "");
        assert!(!mode_err.is_zerocopy());
        assert!(validate_bound_xsk_mode_for_role(XskSocketRole::Private, mode_err));
        assert!(!validate_bound_xsk_mode_for_role(XskSocketRole::SharedOwner, mode_err));
        assert!(!validate_bound_xsk_mode_for_role(XskSocketRole::SharedSecondary, mode_err));

        // 4. Short optlen -> Unknown + diagnostic; distinct from confirmed Copy.
        let (mode_short, diag_short) =
            classify_bound_xsk_mode_query(0, full_len.saturating_sub(1), XDP_OPTIONS_ZEROCOPY, 0);
        assert_eq!(mode_short, XskBindMode::Unknown);
        assert!(diag_short.as_deref().is_some_and(|d| d.contains("short read")));
        assert_ne!(mode_short.as_str(), mode_cp.as_str());
        assert!(validate_bound_xsk_mode_for_role(XskSocketRole::Private, mode_short));
        assert!(!validate_bound_xsk_mode_for_role(XskSocketRole::SharedOwner, mode_short));
    }

    #[test]
    fn busy_poll_warning_distinguishes_partial_success_from_all_refused_20811() {
        // Mixed outcome: SO_BUSY_POLL + SO_PREFER_BUSY_POLL accepted, SO_BUSY_POLL_BUDGET refused.
        let mixed = BusyPollSetup {
            busy_poll_errno: 0,
            prefer_busy_poll_errno: 0,
            budget_errno: libc::EPERM,
        };
        assert!(mixed.degraded());
        assert!(!mixed.all_refused());
        let warn = mixed
            .format_warning(9, crate::PollMode::BusyPoll)
            .expect("mixed setup must warn");
        assert!(warn.contains("PARTIALLY DEGRADED"));
        assert!(warn.contains("accepted: SO_BUSY_POLL SO_PREFER_BUSY_POLL"));
        assert!(warn.contains(&format!("SO_BUSY_POLL_BUDGET=errno {}", libc::EPERM)));
        assert!(
            !warn.contains("kernel's default NAPI/poll semantics"),
            "#20811: partial success must not claim kernel default semantics"
        );

        // Control: all-refused still names every refused option/errno and notes default semantics.
        let all_bad = BusyPollSetup {
            busy_poll_errno: libc::EBADF,
            prefer_busy_poll_errno: libc::EPERM,
            budget_errno: libc::ENOPROTOOPT,
        };
        let bad_warn = all_bad
            .format_warning(9, crate::PollMode::Interrupt)
            .expect("all-refused must warn");
        assert!(bad_warn.contains("accepted: none"));
        assert!(bad_warn.contains("kernel's default NAPI/poll semantics"));
        assert!(bad_warn.contains("SO_BUSY_POLL=errno"));
        assert!(bad_warn.contains("SO_PREFER_BUSY_POLL=errno"));
        assert!(bad_warn.contains("SO_BUSY_POLL_BUDGET=errno"));
    }
}

#[cfg(test)]
mod fill_prime_tests {
    use super::{
        defer_uninserted_fill_suffix, drive_fill_prime_loop, fill_prime_is_total_failure,
        FILL_PRIME_MAX_ITERS,
    };
    use std::cell::Cell;

    // #2374: a partial bringup prime (inserted < N) MUST recover the
    // un-inserted suffix so the worker can stash it in pending_fill_frames.
    // If the recovery is removed (e.g. revert to dropping the suffix), the
    // returned Vec would be empty and the (N - inserted) frames would leak —
    // this test asserts the suffix is the EXACT tail and FAILS on that revert.
    #[test]
    fn partial_prime_recovers_uninserted_suffix_not_leaked() {
        let offsets: Vec<u64> = vec![0, 4096, 8192, 12288, 16384];
        // Ring accepted only the first 3; the remaining 2 must be deferred.
        let inserted = 3;
        let suffix = defer_uninserted_fill_suffix(&offsets, inserted);
        assert_eq!(
            suffix,
            vec![12288, 16384],
            "partial bringup prime must defer the exact un-inserted suffix \
             (else the (N - inserted) UMEM frames leak — #2374)"
        );
        // No frame is lost: inserted-count + deferred-count == total.
        assert_eq!(
            inserted + suffix.len(),
            offsets.len(),
            "every bringup fill frame must be either inserted or deferred — none dropped"
        );
        // A partial insert is NOT a total failure (must not fail closed).
        assert!(
            !fill_prime_is_total_failure(offsets.len(), inserted),
            "a partial insert must be recovered, not treated as a fatal bind failure"
        );
    }

    // No regression: a full insert defers nothing and is not a failure.
    #[test]
    fn full_prime_defers_nothing() {
        let offsets: Vec<u64> = vec![0, 4096, 8192, 12288];
        let inserted = offsets.len();
        let suffix = defer_uninserted_fill_suffix(&offsets, inserted);
        assert!(
            suffix.is_empty(),
            "a full insert must defer nothing (no spurious pending_fill_frames)"
        );
        assert!(!fill_prime_is_total_failure(offsets.len(), inserted));
        // Defensive: an over-count (inserted reported > total) still defers
        // nothing and never panics (min() clamp).
        assert!(defer_uninserted_fill_suffix(&offsets, inserted + 10).is_empty());
    }

    // No regression: a total failure (inserted == 0 on a non-empty request)
    // must still be classified as fatal so the bind fails closed.
    #[test]
    fn zero_insert_is_total_failure() {
        let offsets: Vec<u64> = vec![0, 4096, 8192];
        assert!(
            fill_prime_is_total_failure(offsets.len(), 0),
            "inserted == 0 on a non-empty prime must remain a fatal bind failure (fail closed)"
        );
        // An empty prime request is a no-op, not a failure. The empty-offsets
        // early return in `prime_fill_ring_offsets` yields exactly this: no
        // total failure AND an empty deferred suffix (and skips the NAPI loop).
        assert!(
            !fill_prime_is_total_failure(0, 0),
            "an empty fill request must not be treated as a failure"
        );
        let empty: Vec<u64> = Vec::new();
        assert!(
            defer_uninserted_fill_suffix(&empty, 0).is_empty(),
            "an empty prime defers nothing"
        );
        // Even when total-failure errors out upstream, the suffix helper for a
        // zero insert would be the whole set (nothing accepted) — proving the
        // recovery path would otherwise carry all frames.
        assert_eq!(defer_uninserted_fill_suffix(&offsets, 0), offsets);
    }

    // #2481: when the initial fill already primed the whole ring
    // (initial_remaining == total), the NAPI-trigger loop must run EXACTLY ONE
    // iteration — one kick to post the RX WQEs, then break. If the early-out is
    // reverted (loop runs the full cap unconditionally), this asserts 1 != 20
    // and FAILS. This is the fail-on-revert guard for the avoidable ~320ms
    // bringup latency the early-out removes.
    #[test]
    fn already_primed_runs_exactly_one_iteration() {
        let total = 8;
        let calls = Cell::new(0usize);
        let final_remaining = drive_fill_prime_loop(total, total, |remaining| {
            calls.set(calls.get() + 1);
            // Ring is already full: nothing to retry, remaining stays at total.
            remaining
        });
        assert_eq!(
            calls.get(),
            1,
            "an already-primed ring must run exactly ONE NAPI-trigger iteration \
             (>=1 to post RX WQEs, then early-out) — not the full {} cap (#2481)",
            FILL_PRIME_MAX_ITERS
        );
        assert_eq!(final_remaining, total);
    }

    // #2481: a ring that completes after a few retries must break as soon as it
    // is fully primed — not run the remaining cap iterations. Mocks a ring that
    // accepts one more frame per kick until full.
    #[test]
    fn stops_as_soon_as_fully_primed() {
        let total = 5;
        let calls = Cell::new(0usize);
        // Start with 2 of 5 placed; each kick lets the kernel free one slot.
        let final_remaining = drive_fill_prime_loop(2, total, |remaining| {
            calls.set(calls.get() + 1);
            (remaining + 1).min(total)
        });
        // 2 -> 3 -> 4 -> 5: three iterations reach total, then break.
        assert_eq!(
            calls.get(),
            3,
            "the loop must stop the iteration it reaches full, not spin to the cap"
        );
        assert_eq!(final_remaining, total);
    }

    // #2481: a persistently-rejecting ring (remaining < total forever) must run
    // the full cap — the early-out must NOT short-circuit a partial prime, or
    // the ring would be left under-primed (RX drops). Also confirms the final
    // remaining is carried out so the caller defers the un-inserted suffix.
    #[test]
    fn partial_prime_runs_full_cap_and_never_underprimes() {
        let total = 6;
        let calls = Cell::new(0usize);
        // Ring never accepts more than the initial 4 — stuck below total.
        let final_remaining = drive_fill_prime_loop(4, total, |remaining| {
            calls.set(calls.get() + 1);
            remaining // no progress
        });
        assert_eq!(
            calls.get(),
            FILL_PRIME_MAX_ITERS,
            "a partial prime that never completes must retry up to the full cap \
             (no premature break that leaves the ring under-primed)"
        );
        assert_eq!(
            final_remaining, 4,
            "the final remaining must be returned so the caller defers the \
             un-inserted suffix to pending_fill_frames (no leak)"
        );
    }
}

// ---------------------------------------------------------------------------
// #7497 acceptance criterion 1: the UMEM memory figures are a CONTRACT.
// ---------------------------------------------------------------------------
//
// `etc/sysctl.d/99-xpf-hugepages.conf` reserves a hugepage pool, and
// `docs/userspace-dataplane-architecture.md` states a per-binding cost and a
// RAM sizing formula. Both are arithmetic over THIS function, and until now
// neither had a test — so a change to `MAX_RESERVED_TX_FRAMES` or to the
// reserved-TX policy would silently invalidate an operator's provisioning
// without failing anything.
//
// The numbers below were cross-checked against a live measurement, not derived
// from the doc: on `loss:xpf-userspace-fw1` (mlx5, `--ring-entries 16384`,
// 3 binding candidates x 6 queues = 18 bindings) `/proc/<pid>/smaps_rollup`
// reported `Private_Hugetlb: 2949120 kB` = 2880 MiB = 18 x 160 MiB.
#[cfg(test)]
mod umem_sizing_contract_tests {
    use super::{
        binding_frame_count_for_driver, reserved_tx_frames_for_driver, rx_fill_frames_for_driver,
    };

    const FRAME: u64 = 4096;
    const MIB: u64 = 1024 * 1024;
    const HUGE: u64 = 2 * MIB;

    fn mib_per_binding(driver: Option<&str>, ring: u32) -> u64 {
        binding_frame_count_for_driver(driver, ring) as u64 * FRAME / MIB
    }

    /// At the maximum permitted `ring_entries` the reserved-TX CLAMP makes both
    /// drivers cost the SAME, and that is the non-obvious half.
    ///
    /// `reserved_tx_frames_for_driver` prefers `ring_entries` for virtio_net
    /// and `ring_entries / 2` otherwise, but then clamps to
    /// `MAX_RESERVED_TX_FRAMES` (8192). At ring = 16384 the virtio preference
    /// (16384) is clamped down to 8192 — the same value mlx5 arrives at from
    /// below — so both are `8192 + 2*16384 = 40960` frames.
    ///
    /// The architecture doc claimed virtio_net cost `3 x ring_entries` =
    /// 192 MB per binding at ring = 16384. That ignores the clamp and
    /// over-states the figure by 20%; it is corrected in the same change that
    /// added this test.
    #[test]
    fn per_binding_umem_at_max_ring_entries_is_160_mib_for_both_drivers_7497() {
        for driver in [Some("mlx5_core"), Some("virtio_net"), None] {
            assert_eq!(
                reserved_tx_frames_for_driver(driver, 16384),
                8192,
                "reserved TX at ring=16384 must be the MAX_RESERVED_TX_FRAMES \
                 clamp for driver {driver:?}; if this moves, the hugepage \
                 reservation in etc/sysctl.d/99-xpf-hugepages.conf is wrong"
            );
            assert_eq!(
                binding_frame_count_for_driver(driver, 16384),
                40960,
                "driver {driver:?} at ring=16384 must cost 40960 frames"
            );
            assert_eq!(
                mib_per_binding(driver, 16384),
                160,
                "driver {driver:?} at ring=16384 must cost 160 MiB per binding \
                 — the figure both the architecture doc and the hugepage \
                 sysctl are computed from"
            );
        }
    }

    /// Below the clamp the two drivers genuinely DIFFER, so the equality above
    /// is a property of ring=16384 and not of the function. Without this cell a
    /// mutation collapsing the virtio branch into the default would leave the
    /// test above green.
    #[test]
    fn reserved_tx_still_differs_by_driver_below_the_clamp_7497() {
        assert_eq!(
            reserved_tx_frames_for_driver(Some("virtio_net"), 8192),
            8192
        );
        assert_eq!(reserved_tx_frames_for_driver(Some("mlx5_core"), 8192), 4096);
        assert_eq!(mib_per_binding(Some("virtio_net"), 8192), 96);
        assert_eq!(mib_per_binding(Some("mlx5_core"), 8192), 80);
    }

    /// The quantity `etc/sysctl.d/99-xpf-hugepages.conf` must be sized in.
    ///
    /// The shipped reservation was 600 pages, derived from "one NIC's UMEM"
    /// (6 bindings). Since #7497 the planner mints `Σ min(rx_i, 16)` across
    /// ALL binding candidates — the fabric IPVLAN parent included — so the
    /// pool has to cover the SUM, not one interface's share. The measured
    /// loss-cluster topology is 3 candidates x 6 queues.
    #[test]
    fn hugepages_needed_tracks_total_bindings_not_one_nic_7497() {
        let per_binding_pages =
            binding_frame_count_for_driver(Some("mlx5_core"), 16384) as u64 * FRAME / HUGE;
        assert_eq!(per_binding_pages, 80, "160 MiB / 2 MiB");

        let one_nic = 6 * per_binding_pages;
        assert_eq!(one_nic, 480, "the old 'one NIC' basis for nr_hugepages=600");

        // 3 binding candidates x 6 queues, measured on loss:xpf-userspace-fw1.
        let measured_cluster = 18 * per_binding_pages;
        assert_eq!(measured_cluster, 1440);
        assert!(
            measured_cluster > 600,
            "the shipped nr_hugepages=600 does NOT cover the measured 18-binding \
             topology ({measured_cluster} pages needed); the reservation must be \
             sized from the total binding count"
        );
    }

    /// #15096: the RX fill pool the pending-neighbor cap derives from
    /// is total frames minus reserved TX — at the default ring=1024
    /// that is 2048 frames for every driver: reserved TX is
    /// ring/2 = 512 non-virtio (above the 256 floor) and ring = 1024
    /// on virtio, while total is reserved + 2*ring — so fill is
    /// 2048 in both cases, still below the old flat 4096 park cap.
    #[test]
    fn rx_fill_frames_is_total_minus_reserved_tx_15096() {
        for driver in [None, Some("virtio_net"), Some("mlx5_core")] {
            for ring in [64u32, 1024, 4096, 16384] {
                assert_eq!(
                    rx_fill_frames_for_driver(driver, ring),
                    binding_frame_count_for_driver(driver, ring)
                        - reserved_tx_frames_for_driver(driver, ring),
                    "fill = total - reserved for {driver:?} ring={ring}",
                );
            }
        }
        assert_eq!(rx_fill_frames_for_driver(None, 1024), 2048);
        assert_eq!(rx_fill_frames_for_driver(Some("virtio_net"), 1024), 2048);
    }
}

#[cfg(test)]
mod bind_flags_9043_tests {
    use super::*;

    /// #9043: a generic-XDP interface binds COPY-ONLY, so `XDP_PASS` there
    /// cannot consume a UMEM frame at all.
    ///
    /// This is the in-repo fact that settles one of the two mutually
    /// inconsistent README claims: `userspace-dp/README.md` said "Generic-XDP
    /// fallback consumes UMEM frames permanently on mlx5", and the umem README
    /// says copy mode "operates on kernel DMA buffers, not UMEM frames". Both
    /// cannot be right, and the bind decision is what makes the second one the
    /// true one.
    ///
    /// Pinned as a cell because the correction is now DOCUMENTATION, and a
    /// documented fact with nothing asserting it is how the wrong version got
    /// written in the first place. If this bind ever stops being copy-only, the
    /// corrected README sentence becomes false and this fails.
    #[test]
    fn generic_xdp_binds_copy_only_9043() {
        assert_eq!(
            COPY_ONLY_BIND_FLAGS,
            [XSK_BIND_FLAGS_COPY],
            "the copy-only bind must actually request copy mode; the README \
             correction in #9043 rests on this"
        );
        // And AUTO must NOT be copy-only, or the distinction the branch draws
        // is vacuous and the assertion above says nothing.
        assert_ne!(
            AUTO_BIND_FLAGS.first(),
            Some(&XSK_BIND_FLAGS_COPY),
            "AUTO and COPY_ONLY must differ, or the generic-XDP branch is not \
             choosing anything"
        );
    }
}

#[cfg(test)]
mod bind_identity_9904_tests {
    use super::*;
    use std::ffi::CString;

    // F-151 (#9904): the post-bind identity check with an injected resolver
    // (no real interfaces needed). Match → Ok; mismatch → Err carrying
    // planned-vs-observed; unresolvable → Err (fail closed: an interface
    // that vanished mid-bind cannot be proven to be the planned one).
    // The wiring (called in `try_open_bind` before the fill prime, with
    // fresh-resolve retry) is review-pinned: driving it needs a real AF_XDP
    // bind, and the source tripwire
    // `tests/bind_identity_verification_9904.rs` pins the call site.
    #[test]
    fn verify_bind_identity_matches_and_mismatches_9904() {
        let name = CString::new("eth0").expect("fixture name");
        assert!(verify_bind_identity_with_resolver(11, &name, |_| Some(11)).is_ok());
        let err = verify_bind_identity_with_resolver(11, &name, |_| Some(12))
            .expect_err("ifindex 12 for planned 11 must fail");
        assert!(
            err.contains("11") && err.contains("12"),
            "mismatch must log planned-vs-observed, got: {err}"
        );
        let gone = verify_bind_identity_with_resolver(11, &name, |_| None)
            .expect_err("unresolvable bound name must fail closed");
        assert!(
            gone.contains("11"),
            "unresolvable error must name the planned ifindex, got: {gone}"
        );
    }
}

#[cfg(test)]
mod bind_mismatch_teardown_9904_tests {
    use super::*;

    // F-151 (#9904): behavioral result-handling pin for the mismatch arm.
    // The `new_for_test` device carries a null xsk handle, so the socket
    // delete inside is a no-op while the real ordered-drop path (device,
    // tx, rx, user) and the terminal error still execute. What this cannot
    // cover — driving `try_open_bind` itself to the mismatch — needs a real
    // AF_XDP bind; that invocation ordering (after create, before prime) is
    // pinned by the `tests/bind_identity_verification_9904.rs` tripwire.
    #[test]
    fn mismatched_bind_teardown_fails_closed_with_planned_vs_observed_9904() {
        let err = fail_identity_mismatched_bind(
            User::new_for_test(-1),
            RingRx::new_for_test(-1, 8),
            RingTx::new_for_test(-1, 8),
            DeviceQueue::new_for_test(-1, 8),
            3,
            "planned ifindex 11 but bound name \"eth0\" now resolves to ifindex 12".to_string(),
        );
        let msg = err.to_string();
        assert!(
            msg.contains("bind identity mismatch") && msg.contains("11") && msg.contains("12"),
            "mismatch teardown must fail closed with planned-vs-observed, got: {msg}"
        );
    }
}

#[cfg(test)]
mod bind_owner_retry_15088_tests {
    use super::*;

    // #15088 (A61-02): a failed shared-owner create must NEVER be retried
    // on the same UMEM. Pre-fix, SharedOwner mapped to SharedUmem and the
    // EBUSY loop re-created it up to 20 times; the first failure had
    // already made libxdp munmap the UMEM's only FILL/COMP mapping, so
    // the retried "OK" socket primed an unmapped fill ring. The retry
    // decision is pinned here; the in-place loop's use of it is pinned by
    // tests/shared_owner_ebusy_retry_15088.rs. Controls: private and
    // shared-secondary creates keep the EBUSY retry (their failure paths
    // do not unmap a mapping another socket's liveness depends on).
    #[test]
    fn shared_owner_ebusy_is_never_retried_on_same_umem_15088() {
        assert!(
            !ebusy_retry_allowed(XskSocketRole::SharedOwner),
            "#15088: shared-owner EBUSY must fail the group bind closed, \
             not retry on the same UMEM"
        );
        assert!(
            ebusy_retry_allowed(XskSocketRole::Private),
            "private create must keep the EBUSY retry"
        );
        assert!(
            ebusy_retry_allowed(XskSocketRole::SharedSecondary),
            "shared-secondary create must keep the EBUSY retry"
        );
    }

    // #15088 (A61-02): the owner must reach libxdp through the NULL
    // fill/comp owner create, not the per-socket shared create. Pre-fix
    // both shared roles shared XskCreateMode::SharedUmem.
    #[test]
    fn shared_owner_uses_owner_create_mode_15088() {
        assert_eq!(
            XskSocketRole::SharedOwner.create_mode(),
            xsk_ffi::XskCreateMode::SharedOwnerUmem,
            "#15088: owner must use the NULL fill/comp owner create"
        );
        assert_eq!(
            XskSocketRole::SharedSecondary.create_mode(),
            xsk_ffi::XskCreateMode::SharedUmem,
            "secondary must keep the per-socket shared create"
        );
        assert_eq!(
            XskSocketRole::Private.create_mode(),
            xsk_ffi::XskCreateMode::PrivateUmem,
            "private must keep the private create"
        );
    }
}

#[cfg(test)]
mod bind_post_create_terminal_15244_tests {
    use super::*;

    // #15244 (A61-03): a forced identity mismatch must surface
    // "bind identity mismatch: …" as the bind's reported cause, not
    // the `-EFAULT` ("Bad address") of a follow-on create. The
    // mismatch teardown returns a `PostCreateBindError`;
    // `open_binding_worker_rings` returns such an error immediately
    // instead of overwriting `last_err` with the next candidate's
    // failure on the now-unmapped UMEM. The wiring is pinned by
    // tests/post_create_bind_terminal_15244.rs; driving
    // `open_binding_worker_rings` itself needs a real AF_XDP bind.
    //
    // RED on the pre-fix mechanism: `PostCreateBindError` /
    // `is_post_create_bind_error` do not exist pre-fix and the
    // mismatch error was a plain `String` error the ladder treated
    // as an ordinary candidate failure.
    #[test]
    fn identity_mismatch_error_is_post_create_terminal_15244() {
        let err = fail_identity_mismatched_bind(
            User::new_for_test(-1),
            RingRx::new_for_test(-1, 8),
            RingTx::new_for_test(-1, 8),
            DeviceQueue::new_for_test(-1, 8),
            0,
            "planned ifindex 11 but bound name \"eth0\" now resolves to ifindex 12".to_string(),
        );
        assert!(
            is_post_create_bind_error(err.as_ref()),
            "#15244: identity-mismatch error must be marked post-create \
             terminal so the flag/strategy ladder exits with the true cause"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("bind identity mismatch") && msg.contains("11") && msg.contains("12"),
            "forced identity mismatch must surface as the reported cause, got: {msg}"
        );
        assert!(
            !msg.contains("Bad address"),
            "the reported cause must not be the -EFAULT follow-on noise, got: {msg}"
        );
    }

    // Control: a plain create failure (no socket was created) is NOT
    // post-create terminal — the ladder keeps its next candidate.
    #[test]
    fn plain_create_error_is_not_post_create_terminal_15244() {
        let plain: Box<dyn std::error::Error + Send + Sync> =
            "libxdp private bind(flags=0x0002): Device or resource busy".into();
        assert!(
            !is_post_create_bind_error(plain.as_ref()),
            "#15244 control: a pre-create failure must keep the flag/strategy ladder"
        );
        let tagged = post_create_bind_error("prime fill ring after socket create: x".to_string());
        assert!(
            is_post_create_bind_error(tagged.as_ref()),
            "#15244: post_create_bind_error must tag its error as terminal"
        );
        assert_eq!(
            tagged.to_string(),
            "prime fill ring after socket create: x",
            "the tagged error must carry its message verbatim"
        );
    }
}

#[cfg(test)]
mod bind_ebusy_stop_aware_19312_tests {
    use super::*;

    // #19312: create-time EBUSY must exit the flag/strategy ladder immediately
    // rather than burning a second 4.75 s ladder on XSK_BIND_FLAGS_COPY, while
    // non-EBUSY errors (e.g. EOPNOTSUPP on a driver without zero-copy) keep
    // falling through to COPY unless worker stop is signalled.
    #[test]
    fn ebusy_and_stop_exit_flag_ladder_while_non_ebusy_keeps_copy_fallback_19312() {
        let stop = AtomicBool::new(false);
        let ebusy: Box<dyn std::error::Error + Send + Sync> =
            "libxdp private bind(flags=0x0004): Device or resource busy".into();
        let eopnotsupp: Box<dyn std::error::Error + Send + Sync> =
            "libxdp private bind(flags=0x0004): Operation not supported".into();

        assert!(
            should_exit_bind_ladder_19312(ebusy.as_ref(), &stop),
            "#19312: create-time EBUSY must exit the flag ladder without trying COPY"
        );
        assert!(
            !should_exit_bind_ladder_19312(eopnotsupp.as_ref(), &stop),
            "control: non-EBUSY create error (e.g. EOPNOTSUPP) must still fall back to COPY"
        );

        stop.store(true, Ordering::Relaxed);
        assert!(
            should_exit_bind_ladder_19312(eopnotsupp.as_ref(), &stop),
            "#19312: worker stop must abort the flag ladder immediately on any error"
        );
    }

    // #19312: wait_for_ebusy_retry must wake up in milliseconds (not wait the
    // full retry delay) once worker stop is signalled.
    #[test]
    fn wait_for_ebusy_retry_aborts_promptly_on_stop_19312() {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_trigger = Arc::clone(&stop);
        let trigger = thread::spawn(move || {
            thread::sleep(Duration::from_millis(25));
            stop_trigger.store(true, Ordering::Relaxed);
        });

        let started = Instant::now();
        let retry_ctx = BindRetryContext::new(&stop, Duration::from_secs(5));
        let should_retry = wait_for_ebusy_retry(Duration::from_secs(5), retry_ctx);
        let elapsed = started.elapsed();
        trigger.join().expect("stop trigger thread");

        assert!(
            !should_retry,
            "#19312: wait_for_ebusy_retry must return false when stop is signalled"
        );
        assert!(
            elapsed < Duration::from_millis(1500),
            "#19312: stop-aware EBUSY retry wait must unblock promptly (well under 5 s delay), took {elapsed:?}"
        );
    }

    // #19312: sequential persistently-EBUSY bindings on one worker share one
    // per-worker EBUSY retry budget (WORKER_EBUSY_RETRY_BUDGET = 4.75 s), so
    // >=2 busy bindings finish within ONE budget rather than multiplying
    // N x 9.5 s past the 10 s startup readiness barrier.
    #[test]
    fn shared_worker_ebusy_budget_caps_sequential_bindings_19312() {
        assert_eq!(
            WORKER_EBUSY_RETRY_BUDGET,
            Duration::from_millis(4750),
            "WORKER_EBUSY_RETRY_BUDGET must equal (BIND_RETRY_ATTEMPTS - 1) * BIND_RETRY_DELAY"
        );

        let stop = AtomicBool::new(false);
        let budget = Duration::from_millis(250);
        let delay = Duration::from_millis(25);
        let retry_ctx = BindRetryContext::new(&stop, budget);
        let started = Instant::now();

        let mut attempts_per_binding = Vec::new();
        for _binding_idx in 0..3 {
            let mut attempts = 0usize;
            for attempt in 0..BIND_RETRY_ATTEMPTS {
                attempts += 1;
                if attempt + 1 < BIND_RETRY_ATTEMPTS && wait_for_ebusy_retry(delay, retry_ctx) {
                    continue;
                }
                break;
            }
            attempts_per_binding.push(attempts);
        }
        let elapsed = started.elapsed();

        assert!(
            attempts_per_binding[0] > 1,
            "first binding must still retry transiently within the budget: {attempts_per_binding:?}"
        );
        assert_eq!(
            attempts_per_binding[1], 1,
            "second sequential EBUSY binding must fail immediately once the worker budget is spent: {attempts_per_binding:?}"
        );
        assert_eq!(
            attempts_per_binding[2], 1,
            "third sequential EBUSY binding must fail immediately once the worker budget is spent: {attempts_per_binding:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "3 sequential EBUSY bindings must stay bounded near 1x budget ({budget:?}), took {elapsed:?}"
        );
    }
}
