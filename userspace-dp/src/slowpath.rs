use crate::afxdp::ipsec_inner_queue::{
    IPSEC_INNER_STN_MAX, IpsecInnerDescriptor, IpsecInnerVerdict, IpsecInnerWorkerTransport,
    reason as ipsec_reason,
};
use crate::io_uring_write::WriteResult;
use crate::slowpath_reinject_9506::{
    ADMIT_BAD_LEASE, ADMIT_FULL, ADMIT_SHUTDOWN, ADMIT_STALE, AdmissionClass, AdmitDecision,
    ReinjectCore, ReinjectLease, ReinjectStatusSnapshot, SUBMIT_FLAG_DRY_RUN, SubmitFrame,
    TransferVerdict, classify_leased_write,
};
use std::ffi::CString;
use std::fs::OpenOptions;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

// Firewall-local traffic is reinjected through the slow path. Keep the queue
// bounded, but do not rate-limit it so aggressively that normal TCP ACK
// traffic collapses sender throughput.
/// #7820: how long `SlowPathReinjector::new` waits for the worker to report
/// live-or-failed before giving up and returning optimistically. `open_tun`
/// resolves in microseconds; this bound exists so a pathological stall cannot
/// wedge dataplane startup.
const INIT_HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(500);
/// Poll granularity for that handshake.
const INIT_HANDSHAKE_POLL: Duration = Duration::from_millis(1);
const DEFAULT_QUEUE_DEPTH: usize = 16_384;
/// #19214: bounded dedicated channel depth for the reply-only slow-path TUN
/// (`xpf-usp2`), isolated from `xpf-usp0` and `xpf-usp1` (`Adjudicated`).
const HOST_REPLY_QUEUE_DEPTH: usize = 2_048;
const DEFAULT_RATE_LIMIT_PACKETS_PER_SEC: u64 = 1_000_000;
const DEFAULT_RATE_LIMIT_BYTES_PER_SEC: u64 = 4 * 1024 * 1024 * 1024;
/// #19214: conservative lock-free rate limits for unverified interface-SNAT
/// reply candidates (`xpf-usp2`), evaluated before allocating a `Vec<u8>`.
const HOST_REPLY_RATE_LIMIT_PACKETS_PER_SEC: u64 = 10_000;
const HOST_REPLY_RATE_LIMIT_BYTES_PER_SEC: u64 = 16 * 1024 * 1024;
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_MULTI_QUEUE: libc::c_short = 0x0100;
const IFF_NO_PI: libc::c_short = 0x1000;
/// #19323: Linux `IFF_TUN_EXCL` (`0x8000` in `<linux/if_tun.h>`). Fail closed
/// with `EBUSY` if the TUN netdev already exists, preventing an adjudicated q0
/// open from silently attaching to a stale/overlapping `xpf-usp1` at a non-zero
/// queue index.
const IFF_TUN_EXCL: libc::c_short = 0x8000u16 as libc::c_short;

fn tun_set_iff_flags(multi_queue: bool, exclusive: bool) -> libc::c_short {
    IFF_TUN
        | IFF_NO_PI
        | if multi_queue { IFF_MULTI_QUEUE } else { 0 }
        | if exclusive { IFF_TUN_EXCL } else { 0 }
}

/// Queue zero is opened by the sole adjudicated xpf-usp1 writer. Linux stores
/// an RX queue in skb->queue_mapping as queue_index + 1, so the TC program
/// matches mapping one; every other mapping is explicitly cleared to zero.
const ADJUDICATED_QUEUE_INDEX: u32 = 0;
const ADJUDICATED_QUEUE_MAPPING: u32 = ADJUDICATED_QUEUE_INDEX + 1;
const ADJUDICATED_TRANSIT_MARK: u32 = 0x5846_5001;
const ADJUDICATED_TC_PRIORITY: u32 = 0x7fff;

/// The MTU the kernel assigns a freshly created TUN device. When the
/// desired-MTU programming ioctl fails, this is the MTU the live TUN still
/// has, so it is the largest L3 frame the slow path can actually inject
/// (#2471). Reinjected frames above it are silently dropped by the kernel on
/// TUN egress, so the reinjector must refuse them with a counter and the
/// status must report the degraded state rather than a plain `active`.
const DEFAULT_TUN_MTU: i32 = 1500;
/// #10069: cap delegated MTU recovery to three attempts per eight reconcile
/// ticks. The retry state is logical-tick based so tests can pin the exact
/// ioctl bound without sleeping, while production reconciles naturally advance
/// the same bounded window.
const MTU_RETRY_MAX_ATTEMPTS_PER_WINDOW: u8 = 3;
const MTU_RETRY_WINDOW_TICKS: u32 = 8;

#[derive(Default)]
struct MtuRetryState {
    desired_mtu: i32,
    tick: u32,
    /// Ticks at which the last bounded attempts were issued, oldest first.
    /// Keeping the fixed-size ring inline avoids allocations on reconcile.
    attempt_ticks: [u32; MTU_RETRY_MAX_ATTEMPTS_PER_WINDOW as usize],
    attempts: u8,
    next_retry_tick: u32,
    was_degraded: bool,
}

#[derive(Clone, Debug, Default)]
pub struct SlowPathStatus {
    pub active: bool,
    /// #2471: the slow-path worker is running (`active`) but the desired-MTU
    /// programming ioctl failed, so the live TUN MTU is below the configured
    /// data-interface MTU. Jumbo reinjection is refused (see `live_mtu`);
    /// status must surface this so an operator is not misled by a bare
    /// `active = true` while jumbo frames silently drop.
    pub degraded: bool,
    /// #2471: the MTU the live TUN device is actually programmed with. On a
    /// successful program this equals the desired MTU; on a failed program it
    /// falls back to the kernel-default `DEFAULT_TUN_MTU` (1500). Frames whose
    /// total length exceeds this are refused at enqueue.
    pub live_mtu: i32,
    pub device_name: String,
    pub mode: String,
    pub last_error: String,
    pub queued_packets: u64,
    pub injected_packets: u64,
    pub injected_bytes: u64,
    pub dropped_packets: u64,
    pub dropped_bytes: u64,
    pub rate_limited_packets: u64,
    pub queue_full_packets: u64,
    pub write_errors: u64,
    /// #2471: frames refused at enqueue because their length exceeds the live
    /// TUN MTU (counted into `dropped_packets`/`dropped_bytes` as well). A
    /// non-zero value while `degraded` is the operator-visible proof that
    /// jumbo reinjection is being dropped by the firewall, not the kernel.
    pub mtu_dropped_packets: u64,
}

pub enum EnqueueOutcome {
    Accepted,
    RateLimited,
    QueueFull,
    /// #2471: the frame's length exceeds the live TUN MTU (the slow path is
    /// degraded — MTU programming failed and the TUN is at the 1500 default).
    /// Refused at enqueue with a counter instead of being silently dropped by
    /// the kernel on TUN egress.
    MtuExceeded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PacketQueue {
    /// The xpf-usp0 single queue; no skb mark is needed there.
    Trusted,
    /// Queue zero of the xpf-usp1 multi-queue TUN; TC marks this packet.
    Adjudicated,
    /// Queue one of the xpf-usp1 multi-queue TUN; TC clears its mark.
    Delegated,
    /// #19214: dedicated reply-only xpf-usp2 single queue; kernel nftables
    /// accepts only `ct state established,related ct direction reply` and
    /// drops everything else.
    HostReply,
}
fn rate_limiter_index(queue: PacketQueue) -> usize {
    match queue {
        PacketQueue::Trusted => 0,
        PacketQueue::Adjudicated => 1,
        PacketQueue::Delegated => 2,
        PacketQueue::HostReply => {
            unreachable!(
                "HostReply uses AtomicHostReplyRateLimiter via try_enqueue_host_reply_slice"
            )
        }
    }
}

/// #19214: lock-free per-second window rate limiter for `SlowPathOutlet::HostReply`.
/// Evaluated BEFORE `frame[l3..].to_vec()` so an external WAN flood targeting an
/// interface-SNAT IP cannot allocate heap memory or contend on any global mutex.
struct AtomicHostReplyRateLimiter {
    max_packets_per_sec: AtomicU64,
    max_bytes_per_sec: AtomicU64,
    window_sec: AtomicU64,
    packets_in_window: AtomicU64,
    bytes_in_window: AtomicU64,
}

impl AtomicHostReplyRateLimiter {
    fn new(max_packets_per_sec: u64, max_bytes_per_sec: u64) -> Self {
        let now_sec = crate::afxdp::monotonic_nanos() / 1_000_000_000;
        Self::new_at(max_packets_per_sec, max_bytes_per_sec, now_sec)
    }

    fn new_at(max_packets_per_sec: u64, max_bytes_per_sec: u64, initial_sec: u64) -> Self {
        Self {
            max_packets_per_sec: AtomicU64::new(max_packets_per_sec),
            max_bytes_per_sec: AtomicU64::new(max_bytes_per_sec),
            window_sec: AtomicU64::new(initial_sec),
            packets_in_window: AtomicU64::new(0),
            bytes_in_window: AtomicU64::new(0),
        }
    }

    #[inline]
    fn try_admit(&self, bytes: u64) -> Option<u64> {
        let now_sec = crate::afxdp::monotonic_nanos() / 1_000_000_000;
        self.try_admit_at(now_sec, bytes)
    }

    #[inline]
    fn try_admit_at(&self, now_sec: u64, bytes: u64) -> Option<u64> {
        let mut cur_sec = self.window_sec.load(Ordering::Acquire);
        if now_sec > cur_sec {
            if self
                .window_sec
                .compare_exchange(cur_sec, now_sec, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.packets_in_window.store(0, Ordering::Release);
                self.bytes_in_window.store(0, Ordering::Release);
                cur_sec = now_sec;
            } else {
                cur_sec = self.window_sec.load(Ordering::Acquire);
            }
        }
        let active_sec = cur_sec.max(now_sec);
        let max_pkts = self.max_packets_per_sec.load(Ordering::Relaxed);
        let max_bytes = self.max_bytes_per_sec.load(Ordering::Relaxed);
        // Read-only fast-reject avoids MESI write-invalidation thrash under flood.
        if self.packets_in_window.load(Ordering::Relaxed) >= max_pkts
            || self
                .bytes_in_window
                .load(Ordering::Relaxed)
                .saturating_add(bytes)
                > max_bytes
        {
            return None;
        }
        // Bounded CAS reservation never overshoots and never needs wrapping fetch_sub.
        if self
            .packets_in_window
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                (v < max_pkts).then_some(v + 1)
            })
            .is_err()
        {
            return None;
        }
        if self
            .bytes_in_window
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                let next = v.saturating_add(bytes);
                (next <= max_bytes).then_some(next)
            })
            .is_err()
        {
            if self.window_sec.load(Ordering::Acquire) == active_sec {
                let _ =
                    self.packets_in_window
                        .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                            Some(v.saturating_sub(1))
                        });
            }
            return None;
        }
        Some(active_sec)
    }

    #[inline]
    fn refund(&self, window_sec: u64, bytes: u64) {
        if self.window_sec.load(Ordering::Acquire) == window_sec {
            let _ = self
                .packets_in_window
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                    Some(v.saturating_sub(1))
                });
            let _ = self
                .bytes_in_window
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                    Some(v.saturating_sub(bytes))
                });
        }
    }
}

struct PacketRequest {
    bytes: Vec<u8>,
    queue: PacketQueue,
    /// Some only for the adjudicated 9506 path. Trusted/delegated and the
    /// legacy adjudicated caller intentionally retain lease=None semantics.
    lease: Option<ReinjectLease>,
    flow_tag: u64,
    connection_id: u64,
}

/// #19323: channel payload carrying either a packet or a non-blocking shutdown
/// wake sentinel. Uses `PacketQueue`'s unused discriminant niches so it adds
/// zero bytes to `PacketRequest`.
enum SlowPathMessage {
    Packet(PacketRequest),
    Shutdown,
}

impl SlowPathMessage {
    fn into_packet(self) -> PacketRequest {
        match self {
            Self::Packet(req) => req,
            Self::Shutdown => unreachable!("enqueue path only sends Packet messages"),
        }
    }
}
fn admission_class(queue: PacketQueue) -> Option<AdmissionClass> {
    match queue {
        PacketQueue::Adjudicated => Some(AdmissionClass::Adjudicated),
        PacketQueue::Delegated => Some(AdmissionClass::Delegated),
        PacketQueue::Trusted | PacketQueue::HostReply => None,
    }
}
/// Guard holding the adjudicated (`xpf-usp1` queue 0) TUN fd and the shared TC
/// queue-mark classifier. Declaration order guarantees `tun` (q0) is dropped
/// BEFORE `_classifier`, so TC detaches only after the last fd closes.
struct AdjudicatedTunGuard {
    tun: Arc<std::fs::File>,
    _classifier: Arc<QueueMarkClassifier>,
}

/// Guard holding the delegated (`xpf-usp1` queue 1) TUN fd, a pin reference to
/// queue 0's fd, and the shared TC queue-mark classifier.
///
/// #19238 Linux `drivers/net/tun.c` (`__tun_detach`) safety invariant:
/// Closing queue 0 while queue 1 is still open causes the kernel to swap the
/// last queue (`tfiles[1]`, delegated) into slot 0 (`queue_index = 0`), which
/// would cause `xpf_usp1_queue_mark` to stamp delegated packets with
/// `ADJUDICATED_TRANSIT_MARK`. Field drop order drops `tun` (q1) FIRST, then
/// `_pin_q0` (q0), then `_classifier`, making it structurally impossible for
/// q0 to close while q1 can still write — even if the adjudicated worker exits
/// or panics first.
struct DelegatedTunGuard {
    tun: std::fs::File,
    _pin_q0: Arc<std::fs::File>,
    _classifier: Arc<QueueMarkClassifier>,
}
struct QueueMarkClassifier {
    ifindex: i32,
    handle: u32,
    priority: u32,
}

impl QueueMarkClassifier {
    fn detach_with<F>(&self, mut detach: F)
    where
        F: FnMut(&libbpf_sys::bpf_tc_hook, &libbpf_sys::bpf_tc_opts) -> libc::c_int,
    {
        let hook = libbpf_sys::bpf_tc_hook {
            sz: std::mem::size_of::<libbpf_sys::bpf_tc_hook>() as u64,
            ifindex: self.ifindex,
            attach_point: libbpf_sys::BPF_TC_INGRESS,
            ..Default::default()
        };
        let opts = libbpf_sys::bpf_tc_opts {
            sz: std::mem::size_of::<libbpf_sys::bpf_tc_opts>() as u64,
            handle: self.handle,
            priority: self.priority,
            ..Default::default()
        };
        let _ = detach(&hook, &opts);
    }
}

impl Drop for QueueMarkClassifier {
    fn drop(&mut self) {
        // #19323: detach ONLY this classifier's exact `(handle, priority)`
        // filter. Never call `bpf_tc_hook_destroy` on `BPF_TC_INGRESS` —
        // libbpf executes that as a wildcard ingress flush, which would wipe
        // a sibling or next-generation filter if the ifindex were still live.
        // During normal teardown the ephemeral `xpf-usp1` netdev (and its
        // clsact qdisc) disappears when q0 closes; a benign ENODEV here is
        // ignored so it never masks terminal status.
        self.detach_with(|hook, opts| unsafe { libbpf_sys::bpf_tc_detach(hook, opts) });
    }
}

fn bpf_insn(code: u32, dst: u8, src: u8, off: i16, imm: i32) -> libbpf_sys::bpf_insn {
    let mut insn = libbpf_sys::bpf_insn {
        code: code as u8,
        off,
        imm,
        ..Default::default()
    };
    insn.set_dst_reg(dst);
    insn.set_src_reg(src);
    insn
}

fn load_queue_mark_program(queue_mapping: u32, mark: u32) -> Result<i32, String> {
    // tc ingress __sk_buff offsets are stable UAPI fields:
    // mark=8 and queue_mapping=12. Clear mark for every queue first, then
    // set the adjudicated value only for queue zero. Unknown queues therefore
    // remain explicitly unmarked and hit the fence's DROP policy.
    let insns = [
        bpf_insn(
            libbpf_sys::BPF_LDX | libbpf_sys::BPF_W | libbpf_sys::BPF_MEM,
            2,
            1,
            12,
            0,
        ),
        bpf_insn(
            libbpf_sys::BPF_ALU64 | libbpf_sys::BPF_MOV | libbpf_sys::BPF_K,
            0,
            0,
            0,
            0,
        ),
        bpf_insn(
            libbpf_sys::BPF_STX | libbpf_sys::BPF_W | libbpf_sys::BPF_MEM,
            1,
            0,
            8,
            0,
        ),
        bpf_insn(
            libbpf_sys::BPF_JMP | libbpf_sys::BPF_JEQ | libbpf_sys::BPF_K,
            2,
            0,
            1,
            queue_mapping as i32,
        ),
        bpf_insn(libbpf_sys::BPF_JMP | libbpf_sys::BPF_JA, 0, 0, 3, 0),
        bpf_insn(
            libbpf_sys::BPF_ALU64 | libbpf_sys::BPF_MOV | libbpf_sys::BPF_K,
            0,
            0,
            0,
            mark as i32,
        ),
        bpf_insn(
            libbpf_sys::BPF_STX | libbpf_sys::BPF_W | libbpf_sys::BPF_MEM,
            1,
            0,
            8,
            0,
        ),
        bpf_insn(
            libbpf_sys::BPF_ALU64 | libbpf_sys::BPF_MOV | libbpf_sys::BPF_K,
            0,
            0,
            0,
            0,
        ),
        bpf_insn(libbpf_sys::BPF_JMP | libbpf_sys::BPF_EXIT, 0, 0, 0, 0),
    ];
    let name = b"xpf_usp1_queue_mark\0";
    let license = b"GPL\0";
    let mut opts = libbpf_sys::bpf_prog_load_opts {
        sz: std::mem::size_of::<libbpf_sys::bpf_prog_load_opts>() as u64,
        ..Default::default()
    };
    let fd = unsafe {
        libbpf_sys::bpf_prog_load(
            libbpf_sys::BPF_PROG_TYPE_SCHED_CLS,
            name.as_ptr().cast(),
            license.as_ptr().cast(),
            insns.as_ptr(),
            insns.len() as u64,
            &mut opts,
        )
    };
    if fd < 0 {
        return Err(format!(
            "load xpf-usp1 queue-mark classifier: {}",
            io::Error::from_raw_os_error(-fd)
        ));
    }
    Ok(fd)
}

fn install_queue_mark_classifier(ifname: &str) -> Result<QueueMarkClassifier, String> {
    let c_name = CString::new(ifname).map_err(|_| format!("invalid TUN name {ifname:?}"))?;
    let ifindex = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if ifindex == 0 {
        return Err(format!(
            "resolve xpf-usp1 ifindex for queue-mark classifier: {}",
            io::Error::last_os_error()
        ));
    }
    let prog_fd = load_queue_mark_program(ADJUDICATED_QUEUE_MAPPING, ADJUDICATED_TRANSIT_MARK)?;
    let mut hook = libbpf_sys::bpf_tc_hook {
        sz: std::mem::size_of::<libbpf_sys::bpf_tc_hook>() as u64,
        ifindex: ifindex as i32,
        attach_point: libbpf_sys::BPF_TC_INGRESS,
        ..Default::default()
    };
    let create_rc = unsafe { libbpf_sys::bpf_tc_hook_create(&mut hook) };
    if create_rc != 0 && create_rc != -libc::EEXIST {
        unsafe {
            libc::close(prog_fd);
        }
        return Err(format!(
            "create xpf-usp1 queue-mark clsact: {}",
            io::Error::from_raw_os_error(-create_rc)
        ));
    }
    let priority = ADJUDICATED_TC_PRIORITY;
    let mut opts = libbpf_sys::bpf_tc_opts {
        sz: std::mem::size_of::<libbpf_sys::bpf_tc_opts>() as u64,
        prog_fd,
        priority,
        ..Default::default()
    };
    let attach_rc = unsafe { libbpf_sys::bpf_tc_attach(&hook, &mut opts) };
    unsafe {
        libc::close(prog_fd);
    }
    if attach_rc < 0 {
        return Err(format!(
            "attach xpf-usp1 queue-mark classifier: {}",
            io::Error::from_raw_os_error(-attach_rc)
        ));
    }
    Ok(QueueMarkClassifier {
        ifindex: ifindex as i32,
        handle: opts.handle,
        priority,
    })
}

/// Dual token-bucket rate limiter for the slow-path control queue (#2912).
///
/// The previous fixed-window limiter zeroed its counters whenever 1s of wall
/// time had elapsed since the window opened. A fixed window admits the full
/// per-second budget at the very end of window N AND the full budget at the
/// start of window N+1 — up to **2x** the configured rate in an arbitrarily
/// short interval straddling the boundary, which can overload downstream
/// control processing.
///
/// A token bucket smooths the admitted rate across boundaries: tokens
/// accumulate continuously at `rate` per second (one packet-token and one
/// byte-token bucket) and are spent on admission. The bucket caps at `rate`
/// (1s of accumulation) so the maximum burst in ANY interval is bounded by the
/// configured per-second rate, not 2x. Fractional accrual is preserved by
/// tracking the token balance as `f64` and folding the proportional refill into
/// it on every admission, so a steady stream at exactly the rate is never
/// under-admitted by repeated truncation.
struct RateLimiter {
    /// Wall-clock instant the token balances were last refreshed. Each refill
    /// reads `now - last_refill`, accrues `elapsed * rate` tokens into the f64
    /// balances (capped at capacity), and advances `last_refill` to `now`.
    last_refill: Instant,
    /// Currently available packet tokens (capacity == `max_packets_per_sec`).
    packet_tokens: f64,
    /// Currently available byte tokens (capacity == `max_bytes_per_sec`).
    byte_tokens: f64,
    max_packets_per_sec: u64,
    max_bytes_per_sec: u64,
}

impl RateLimiter {
    fn new(max_packets_per_sec: u64, max_bytes_per_sec: u64) -> Self {
        Self {
            last_refill: Instant::now(),
            // Start full so a freshly created limiter does not penalize the
            // first burst (matches the prior fixed-window behaviour, which
            // admitted a full budget in the first window).
            packet_tokens: max_packets_per_sec as f64,
            byte_tokens: max_bytes_per_sec as f64,
            max_packets_per_sec,
            max_bytes_per_sec,
        }
    }

    /// Admit (or refuse) one `packet_len`-byte frame, using the real clock.
    /// Production entry point; thin wrapper over the clock-injectable
    /// [`Self::allow_at`].
    fn allow(&mut self, packet_len: usize) -> bool {
        self.allow_at(Instant::now(), packet_len)
    }

    /// Accrue elapsed time into both token buckets, capped at their capacities.
    fn refill_at(&mut self, now: Instant) {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.last_refill = now;

        // A zero rate admits nothing and never accrues tokens.
        if self.max_packets_per_sec > 0 {
            let cap = self.max_packets_per_sec as f64;
            self.packet_tokens = (self.packet_tokens + elapsed * cap).min(cap);
        } else {
            self.packet_tokens = 0.0;
        }
        if self.max_bytes_per_sec > 0 {
            let cap = self.max_bytes_per_sec as f64;
            self.byte_tokens = (self.byte_tokens + elapsed * cap).min(cap);
        } else {
            self.byte_tokens = 0.0;
        }
    }

    /// Clock-injectable core of [`Self::allow`]. `now` is the current instant
    /// (the real clock in production; a controlled instant in tests so the
    /// boundary behaviour is deterministic without sleeping). Accrues tokens for
    /// the time since the last refill, then spends one packet token and
    /// `packet_len` byte tokens iff BOTH buckets can pay — a refused frame
    /// charges neither bucket.
    fn allow_at(&mut self, now: Instant, packet_len: usize) -> bool {
        self.refill_at(now);

        let need_bytes = packet_len as f64;
        // Both buckets must have a token available; do not spend either unless
        // both can be paid (avoid charging one bucket for a refused packet).
        if self.packet_tokens < 1.0 || self.byte_tokens < need_bytes {
            return false;
        }
        self.packet_tokens -= 1.0;
        self.byte_tokens -= need_bytes;
        true
    }

    /// Return tokens when a successful rate admission cannot be enqueued.
    /// The capacity clamp matters if time elapsed between admission and refund.
    fn refund(&mut self, packet_len: usize) {
        self.refill_at(Instant::now());
        self.packet_tokens = (self.packet_tokens + 1.0).min(self.max_packets_per_sec as f64);
        self.byte_tokens =
            (self.byte_tokens + packet_len as f64).min(self.max_bytes_per_sec as f64);
    }
    fn would_allow(&self, packet_len: usize) -> bool {
        let elapsed = Instant::now()
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        let packet_cap = self.max_packets_per_sec as f64;
        let byte_cap = self.max_bytes_per_sec as f64;
        let packets = if self.max_packets_per_sec == 0 {
            0.0
        } else {
            (self.packet_tokens + elapsed * packet_cap).min(packet_cap)
        };
        let bytes = if self.max_bytes_per_sec == 0 {
            0.0
        } else {
            (self.byte_tokens + elapsed * byte_cap).min(byte_cap)
        };
        packets >= 1.0 && bytes >= packet_len as f64
    }
}

enum WriteMode {
    IoUring(crate::io_uring_write::RingWriter),
    SyncFallback,
}

struct SharedStatus {
    active: AtomicBool,
    /// #9637 GPT-1: single-atomic worker initialization outcome, published
    /// by the worker thread and read by the constructor handshake. The old
    /// handshake sampled `active` and the `last_error` diagnostic in two
    /// loads: a worker that had published `active` but not yet its
    /// io_uring-fallback note (or an MTU-degradation error before `active`)
    /// could be misread as failed-while-healthy. One load decides; the
    /// diagnostic slot is consulted ONLY after Failed is observed (the
    /// worker records the cause BEFORE publishing Failed, so it is present).
    /// 0 = starting, 1 = live, 2 = failed.
    init_state: AtomicU8,
    /// #2471: set when the worker is active but the live TUN MTU is below the
    /// configured/desired MTU (set_if_mtu failed). See `SlowPathStatus`.
    degraded: AtomicBool,
    /// #2471: the live TUN MTU. `AtomicI64` so the reinjector enqueue path can
    /// read it lock-free on the hot path. Defaults to `DEFAULT_TUN_MTU` until
    /// the worker programs (or fails to program) the device.
    live_mtu: AtomicI64,
    queued_packets: AtomicU64,
    injected_packets: AtomicU64,
    injected_bytes: AtomicU64,
    dropped_packets: AtomicU64,
    dropped_bytes: AtomicU64,
    rate_limited_packets: AtomicU64,
    queue_full_packets: AtomicU64,
    write_errors: AtomicU64,
    mtu_dropped_packets: AtomicU64,
    mode: Mutex<String>,
    device_name: Mutex<String>,
    last_error: Mutex<String>,
}

/// #9637 GPT-1: worker initialization outcome as a single atomic value.
/// Values match the `init_state` encoding (0 = starting, 1 = live,
/// 2 = failed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutletInit {
    Starting,
    Live,
    Failed,
}

impl SharedStatus {
    /// The worker's published initialization outcome: ONE atomic load, so
    /// the constructor handshake can never combine a stale `active` with
    /// a fresh diagnostic (or vice versa).
    fn init_outcome(&self) -> OutletInit {
        match self.init_state.load(Ordering::Acquire) {
            1 => OutletInit::Live,
            2 => OutletInit::Failed,
            _ => OutletInit::Starting,
        }
    }
    fn new() -> Self {
        Self {
            active: AtomicBool::new(false),
            init_state: AtomicU8::new(OutletInit::Starting as u8),
            degraded: AtomicBool::new(false),
            live_mtu: AtomicI64::new(DEFAULT_TUN_MTU as i64),
            queued_packets: AtomicU64::new(0),
            injected_packets: AtomicU64::new(0),
            injected_bytes: AtomicU64::new(0),
            dropped_packets: AtomicU64::new(0),
            dropped_bytes: AtomicU64::new(0),
            rate_limited_packets: AtomicU64::new(0),
            queue_full_packets: AtomicU64::new(0),
            write_errors: AtomicU64::new(0),
            mtu_dropped_packets: AtomicU64::new(0),
            mode: Mutex::new(String::from("sync")),
            device_name: Mutex::new(String::new()),
            last_error: Mutex::new(String::new()),
        }
    }

    /// #7820: the worker's recorded failure cause, or `None` if it has not
    /// recorded one. Distinguishes "no error yet" from an error, which the
    /// startup handshake needs and a bare `String` getter cannot express —
    /// the empty string is the initial value, not a failure.
    fn last_error_if_set(&self) -> Option<String> {
        let err = self.last_error.lock().unwrap_or_else(|e| e.into_inner());
        if err.is_empty() {
            None
        } else {
            Some(err.clone())
        }
    }

    /// #2471: apply the desired MTU to the live TUN and record the resulting
    /// status. On success the live MTU is the desired MTU and the path is not
    /// degraded. On failure the live MTU falls back to the kernel-default TUN
    /// MTU (1500), `degraded` is set, and the error is recorded — the path
    /// stays usable for <=1500 frames but jumbo reinjection is refused.
    ///
    /// `programmer` is the MTU-programming seam (`set_if_mtu` in production, a
    /// failure-injecting closure in tests). Returns the live MTU now in
    /// effect.
    fn apply_mtu_status(
        &self,
        name: &str,
        desired_mtu: i32,
        programmer: impl FnOnce(&str, i32) -> Result<(), String>,
    ) -> i32 {
        match programmer(name, desired_mtu) {
            Ok(()) => {
                self.live_mtu.store(desired_mtu as i64, Ordering::Relaxed);
                self.degraded.store(false, Ordering::Relaxed);
                desired_mtu
            }
            Err(err) => {
                eprintln!(
                    "xpf-slowpath: set MTU {desired_mtu} on {name}: {err} \
                     (slow-path DEGRADED: jumbo frames > {DEFAULT_TUN_MTU} will be refused)"
                );
                self.set_last_error(err);
                self.live_mtu
                    .store(DEFAULT_TUN_MTU as i64, Ordering::Relaxed);
                self.degraded.store(true, Ordering::Relaxed);
                DEFAULT_TUN_MTU
            }
        }
    }

    /// Reprogram the live TUN MTU on a day-2 reconcile (#5801) and update
    /// status, returning the live MTU now in effect.
    ///
    /// This is the day-2 sibling of [`Self::apply_mtu_status`]. The creation
    /// path falls a FAILED program back to the kernel-default 1500 because the
    /// TUN was just created at 1500. On a reconcile the running TUN already
    /// carries whatever MTU it was last programmed with, so a failed
    /// `SIOCSIFMTU` must KEEP the existing `live_mtu` (resetting it to 1500
    /// would wrongly refuse frames the device can still carry). On success
    /// `live_mtu` advances to `desired_mtu` and `degraded` clears; on failure
    /// `live_mtu` is unchanged, `degraded` is set, and the error is recorded.
    fn reprogram_mtu_status(
        &self,
        name: &str,
        desired_mtu: i32,
        programmer: impl FnOnce(&str, i32) -> Result<(), String>,
    ) -> i32 {
        match programmer(name, desired_mtu) {
            Ok(()) => {
                self.live_mtu.store(desired_mtu as i64, Ordering::Relaxed);
                self.degraded.store(false, Ordering::Relaxed);
                desired_mtu
            }
            Err(err) => {
                let live = self.live_mtu.load(Ordering::Relaxed) as i32;
                eprintln!(
                    "xpf-slowpath: reconcile MTU {desired_mtu} on {name}: {err} \
                     (slow-path DEGRADED: live TUN stays at {live}; frames > {live} refused)"
                );
                self.set_last_error(err);
                self.degraded.store(true, Ordering::Relaxed);
                live
            }
        }
    }

    fn set_mode(&self, mode: &str) {
        *crate::sync_util::lock_tolerant(&self.mode) = mode.to_string();
    }

    fn set_device_name(&self, name: &str) {
        *crate::sync_util::lock_tolerant(&self.device_name) = name.to_string();
    }

    fn set_last_error(&self, err: String) {
        *crate::sync_util::lock_tolerant(&self.last_error) = err;
    }

    fn snapshot(&self) -> SlowPathStatus {
        SlowPathStatus {
            active: self.active.load(Ordering::Relaxed),
            degraded: self.degraded.load(Ordering::Relaxed),
            live_mtu: self.live_mtu.load(Ordering::Relaxed) as i32,
            device_name: crate::sync_util::lock_tolerant(&self.device_name).clone(),
            mode: crate::sync_util::lock_tolerant(&self.mode).clone(),
            last_error: crate::sync_util::lock_tolerant(&self.last_error).clone(),
            queued_packets: self.queued_packets.load(Ordering::Relaxed),
            injected_packets: self.injected_packets.load(Ordering::Relaxed),
            injected_bytes: self.injected_bytes.load(Ordering::Relaxed),
            dropped_packets: self.dropped_packets.load(Ordering::Relaxed),
            dropped_bytes: self.dropped_bytes.load(Ordering::Relaxed),
            rate_limited_packets: self.rate_limited_packets.load(Ordering::Relaxed),
            queue_full_packets: self.queue_full_packets.load(Ordering::Relaxed),
            write_errors: self.write_errors.load(Ordering::Relaxed),
            mtu_dropped_packets: self.mtu_dropped_packets.load(Ordering::Relaxed),
        }
    }
}

struct SlowPathWorkers {
    /// Top-level worker threads (`xpf-slowpath`, `xpf-slowpath-adjudicated`,
    /// `xpf-slowpath-reply`) spawned by `SlowPathReinjector`.
    handles: Vec<thread::JoinHandle<()>>,
    /// Handle for `xpf-slowpath-delegated`, deposited by
    /// `xpf-slowpath-adjudicated` before it publishes `Live` and joined ONLY
    /// after `xpf-slowpath-adjudicated` has terminated.
    delegated_handle: Arc<Mutex<Option<thread::JoinHandle<()>>>>,
}

pub struct SlowPathReinjector {
    /// 9506 completion/epoch state. This mutex is independent of the
    /// snapshot-wide ServerState lock and is safe for socket + worker threads.
    reinject_core: Arc<ReinjectCore>,
    /// D11 per-worker slab transport shared by the submit socket and workers.
    ipsec_inner_transport: Arc<IpsecInnerWorkerTransport>,
    tx: SyncSender<SlowPathMessage>,
    /// #19238: isolated bounded channel for userspace-adjudicated (`xpf-usp1`
    /// queue 0) packets — IPsec-inner `#9506` permits and `#19213` xfrmi
    /// reinjects. Kept strictly separate from `tx_delegated` so a delegated
    /// flood (e.g. unauthenticated ESP-in-UDP / IKE) can never fill the
    /// adjudicated queue or head-of-line block permitted IPsec transit.
    tx_adjudicated: SyncSender<SlowPathMessage>,
    /// #9637 operator narrowing / #11326 route-identity gate: outlet for
    /// generic fallback reinjects not covered by host-inbound adjudication
    /// and still eligible for TUN copying. Non-tunnel MissingNeighbor and
    /// table-stamped NoRoute/ForwardCandidate dispositions are blocked before
    /// this outlet. The armed fence has no device-wide xpf-usp1 accept: only
    /// exact-marked q0 traffic is admitted; unmarked delegated q1 stays DROP.
    tx_delegated: SyncSender<SlowPathMessage>,
    /// #19214: dedicated reply-only outlet (`xpf-usp2`), completely isolated
    /// from `tx_delegated` and `tx_adjudicated` so WAN floods can never starve
    /// `#19213`/`#9506` `Adjudicated` (`xfrmi`/IPsec) traffic.
    tx_host_reply: SyncSender<SlowPathMessage>,
    /// #19323: atomic shutdown flag shared with all 4 slow-path workers so
    /// teardown aborts immediately without draining up to 16,384 queued
    /// packets.
    stop: Arc<AtomicBool>,
    /// #19323: worker join handles guarded across `shutdown()` / `Drop` so no
    /// subsequent generation can open `xpf-usp1` while a previous generation's
    /// workers still hold TUN fds or TC filters.
    workers: Mutex<SlowPathWorkers>,
    /// Independent buckets prevent one outlet from starving its siblings.
    limiters: [Mutex<RateLimiter>; 3],
    /// #19214: lock-free conservative rate limiter for `tx_host_reply`, checked
    /// before allocating a `Vec<u8>`.
    host_reply_limiter: AtomicHostReplyRateLimiter,
    status: Arc<SharedStatus>,
    /// #19238: dedicated per-outlet status for the adjudicated queue
    /// (`xpf-usp1` q0), isolated from `status_delegated` so delegated flood
    /// drops never contend with or pollute adjudicated counters.
    status_adjudicated: Arc<SharedStatus>,
    /// Per-outlet status for the delegated queue (`xpf-usp1` q1: live MTU,
    /// degraded, active, counters). Admission and MTU gating read the outlet's
    /// own status.
    status_delegated: Arc<SharedStatus>,
    /// #19214: per-outlet status for the reply-only TUN (`xpf-usp2`).
    status_host_reply: Arc<SharedStatus>,
    /// #10069: logical-tick retry state for delegated MTU recovery. This is
    /// preserved with the reinjector across snapshots and bounds SIOCSIFMTU
    /// attempts under a persistent delegated failure.
    mtu_retry: Mutex<MtuRetryState>,
    /// MTU the live slow-path TUN is currently programmed with. Set at
    /// creation (#2408) and, on a day-2 config MTU change (#5801), updated by
    /// [`Self::reconcile_mtu`]: the reinjector is PRESERVED across snapshot
    /// reconciles, so a later MTU change must reprogram the RUNNING TUN and
    /// record the new value here so `mtu()`, `live_mtu`, and enqueue admission
    /// stay in agreement. `AtomicI64` (mirroring `SharedStatus::live_mtu`) so
    /// `mtu()`/`reconcile_mtu` need no `&mut` on the Arc-shared reinjector.
    /// Dual-outlet (#9637): both TUNs take the same desired MTU;
    /// `reconcile_mtu` reprograms both and records the minimum live value.
    mtu: AtomicI64,
    /// Test-only queue-observation seam for outlet routing cells. Each
    /// successful queue send records whether its `PacketQueue` was Delegated.
    #[cfg(test)]
    test_enqueued_delegated: Mutex<Vec<bool>>,
    #[cfg(test)]
    test_capture_enqueued_packets: AtomicBool,
    #[cfg(test)]
    test_enqueued_packets: Mutex<Vec<(bool, Vec<u8>)>>,
}

/// #9637 F3 (GPT-1 form): one dual-outlet startup-handshake step as pure logic.
///
/// Each outlet contributes its single-atom `OutletInit` outcome: Live means
/// the worker owns a TUN (later diagnostics, e.g. the io_uring-unavailable
/// note recorded while the sync fallback succeeds, cannot un-live it);
/// Failed means it recorded a cause THEN published failure (so the Fail arm
/// can always report it). Terminal failure fast-fails without waiting for
/// the sibling; a both-pending timeout stays optimistic (pre-existing
/// behaviour). The pinning matrix lives in slowpath_tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HandshakePoll {
    Wait,
    Ready,
    Fail,
}

fn combine_init(a: OutletInit, b: OutletInit) -> OutletInit {
    if a == OutletInit::Failed || b == OutletInit::Failed {
        OutletInit::Failed
    } else if a == OutletInit::Live && b == OutletInit::Live {
        OutletInit::Live
    } else {
        OutletInit::Starting
    }
}

fn handshake_step(a: OutletInit, b: OutletInit, timed_out: bool) -> HandshakePoll {
    // #9637 GPT-1: each outlet contributes ONE atomic outcome, so the four
    // booleans (and their read-skew) are gone. Live dominates: a live
    // outlet's diagnostics can never fail the handshake — the worker
    // publishes Live before recording any diagnostic note, and Failed only
    // after recording its cause (which the Fail arm below then reports).
    // A both-pending timeout stays optimistic (pre-existing behaviour).
    if a == OutletInit::Live && b == OutletInit::Live {
        return HandshakePoll::Ready;
    }
    if a == OutletInit::Failed || b == OutletInit::Failed {
        return HandshakePoll::Fail;
    }
    if timed_out {
        return HandshakePoll::Ready;
    }
    HandshakePoll::Wait
}

fn ipsec_inner_descriptor(
    frame: &SubmitFrame,
    slab_id: u32,
    worker_set_generation: u64,
    connection_id: u64,
) -> IpsecInnerDescriptor {
    let bytes = &frame.bytes;
    let (inner_family, inner_eth_proto) = match bytes.first().map(|byte| byte >> 4) {
        Some(4) => (libc::AF_INET as u8, 0x0800),
        Some(6) => (libc::AF_INET6 as u8, 0x86dd),
        _ => (0, 0),
    };
    // #17164: the shared tunnel-inner parser (GRE/WG/IPsec) is the
    // single source for (protocol, rel_l4_offset, payload_offset). The
    // former private copy over `packet_rel_l4_offset_and_protocol`
    // diverged: short UDP was admitted with payload == L4 instead of
    // failing closed (the shared parser returns None, mapped to
    // (0,0,0) here), ICMP got payload == L4 instead of L4+8, and the
    // TCP arm carried a rustc-flagged unreachable `6 => None`. The
    // shared parser already resolves the #15787 fragment-no-L4
    // sentinel (255, payload == L4) and walks HbH/AH chains, so
    // non-first fragments and extension-headed inners keep their
    // admitted verdicts; AH identity needs no exception here because
    // it is resolved downstream (`flowless_effective_protocol`,
    // ipsec_inner.rs). Unlike the GRE/WG decap paths this descriptor
    // path does not trim to the IP-declared length first: the slab
    // holds exactly the decrypted inner datagram and the descriptor's
    // `len` is its byte length.
    let (rel_l4_offset, protocol, payload_offset) = if inner_family == 0 {
        (0, 0, 0)
    } else {
        match crate::afxdp::frame::parse_inner_protocol_and_offsets(bytes, inner_family) {
            Some((protocol, rel_l4_offset, payload_offset)) => {
                (rel_l4_offset, protocol, payload_offset)
            }
            None => (0, 0, 0),
        }
    };
    let mut stn = [0u8; IPSEC_INNER_STN_MAX];
    let stn_len = frame.origin.stn.len().min(IPSEC_INNER_STN_MAX);
    stn[..stn_len].copy_from_slice(&frame.origin.stn.as_bytes()[..stn_len]);
    IpsecInnerDescriptor {
        slab_id,
        len: bytes.len() as u32,
        tunnel_if_id: frame.if_id,
        stn_ifindex: frame.origin.owned_ifindex,
        stn,
        stn_len: stn_len as u8,
        inner_family,
        inner_eth_proto,
        protocol,
        rel_l4_offset,
        payload_offset,
        logical_ifindex: 0,
        rx_queue_index: frame.lease.queue_number as u32,
        flow_tag: frame.flow_tag,
        advisory_zone_id: frame.zone_id,
        advisory_if_id: frame.if_id,
        expected_routing_domain: 0,
        expected_fib_table: 254,
        permit_epoch: frame.lease.permit_epoch,
        queue_number: frame.lease.queue_number,
        queue_epoch: frame.lease.queue_epoch,
        snapshot_generation: frame.snapshot_generation,
        config_generation: frame.config_generation,
        fib_generation: frame.fib_generation,
        pmech_inventory_generation: frame.pmech_inventory_generation,
        pmech_inventory_fib_generation: frame.pmech_inventory_fib_generation,
        pmech_policy_identity: frame.pmech_policy_identity,
        phase_epoch: 0,
        worker_set_generation,
        request_id: frame.lease.request_id,
        connection_id,
        flags: frame.flags,
        deadline_mono_ns: frame.deadline_mono_ns,
        enqueue_ns: 0,
    }
}

impl SlowPathReinjector {
    /// Create the slow-path reinjector and spawn its worker.
    ///
    /// `mtu` is the MTU (in bytes) to program on the slow-path TUN device so
    /// that reinjected frames up to the largest configured data-interface MTU
    /// are not dropped on the TUN egress (#2408). The caller sources it from
    /// the config snapshot (`ConfigSnapshot::slow_path_mtu`), never hardcoded.
    pub fn new(name: &str, mtu: i32) -> Result<Self, String> {
        Self::new_with_reinject_core(name, mtu, ReinjectCore::new_shared())
    }

    /// Construct the slow-path reinjector around the server-owned completion
    /// core. #13196: the socket and target must retain the same in-flight state
    /// across target publication; copying authority between distinct cores
    /// strands queued entries and counters.
    pub(crate) fn new_with_reinject_core(
        name: &str,
        mtu: i32,
        reinject_core: Arc<ReinjectCore>,
    ) -> Result<Self, String> {
        let stop = Arc::new(AtomicBool::new(false));
        let delegated_handle = Arc::new(Mutex::new(None));

        let status = Arc::new(SharedStatus::new());
        let (tx, rx) = mpsc::sync_channel(DEFAULT_QUEUE_DEPTH);
        // #9637 / #19238 / #19323: `xpf-usp1` is a multi-queue TUN whose queue
        // 0 (`Adjudicated`) and queue 1 (`Delegated`) get independent bounded
        // channels, independent `SharedStatus` counters, and independent writer
        // threads (`xpf-slowpath-adjudicated` and `xpf-slowpath-delegated`).
        // Queue 0 opens with `IFF_TUN_EXCL` and queue 1 attaches immediately
        // after BEFORE spawning `xpf-slowpath-delegated` so queue index
        // assignment (q0 -> marked, q1 -> cleared) is strictly deterministic;
        // `DelegatedTunGuard` pins q0 open until q1 closes to prevent kernel
        // `__tun_detach` queue-index swap, and `SlowPathReinjector::shutdown()`
        // / `Drop` joins all 4 threads synchronously before any next generation
        // can open `xpf-usp1`.
        let status_adjudicated = Arc::new(SharedStatus::new());
        let (tx_adjudicated, rx_adjudicated) = mpsc::sync_channel(DEFAULT_QUEUE_DEPTH);
        let status_delegated = Arc::new(SharedStatus::new());
        let (tx_delegated, rx_delegated) = mpsc::sync_channel(DEFAULT_QUEUE_DEPTH);
        // #19214: dedicated reply-only outlet (`xpf-usp2`) with its own
        // bounded queue and worker thread so interface-SNAT reply candidates
        // can never share backpressure with `xpf-usp1` (`Adjudicated`).
        let status_host_reply = Arc::new(SharedStatus::new());
        let (tx_host_reply, rx_host_reply) = mpsc::sync_channel(HOST_REPLY_QUEUE_DEPTH);

        // Construct `reinjector` BEFORE spawning workers so any spawn error or
        // handshake failure drops `reinjector`, invoking `Drop::drop` ->
        // `shutdown()` to stop and join every already-spawned worker cleanly
        // without leaking threads or TUN fds (#19323).
        let reinjector = Self {
            reinject_core: reinject_core.clone(),
            ipsec_inner_transport: Arc::new(IpsecInnerWorkerTransport::new([])),
            tx,
            tx_adjudicated,
            tx_delegated,
            tx_host_reply,
            stop: stop.clone(),
            workers: Mutex::new(SlowPathWorkers {
                handles: Vec::with_capacity(3),
                delegated_handle: delegated_handle.clone(),
            }),
            limiters: std::array::from_fn(|_| {
                Mutex::new(RateLimiter::new(
                    DEFAULT_RATE_LIMIT_PACKETS_PER_SEC,
                    DEFAULT_RATE_LIMIT_BYTES_PER_SEC,
                ))
            }),
            host_reply_limiter: AtomicHostReplyRateLimiter::new(
                HOST_REPLY_RATE_LIMIT_PACKETS_PER_SEC,
                HOST_REPLY_RATE_LIMIT_BYTES_PER_SEC,
            ),
            status: status.clone(),
            status_adjudicated: status_adjudicated.clone(),
            status_delegated: status_delegated.clone(),
            status_host_reply: status_host_reply.clone(),
            mtu_retry: Mutex::new(MtuRetryState::default()),
            mtu: AtomicI64::new(mtu as i64),
            #[cfg(test)]
            test_enqueued_delegated: Mutex::new(Vec::new()),
            #[cfg(test)]
            test_capture_enqueued_packets: AtomicBool::new(false),
            #[cfg(test)]
            test_enqueued_packets: Mutex::new(Vec::new()),
        };

        let thread_status = status.clone();
        let thread_stop = stop.clone();
        let name = name.to_string();
        let trusted_handle = thread::Builder::new()
            .name("xpf-slowpath".to_string())
            .spawn(move || {
                slow_path_single_queue_worker(
                    &name,
                    mtu,
                    rx,
                    thread_status,
                    PacketQueue::Trusted,
                    thread_stop,
                )
            })
            .map_err(|e| format!("spawn slow-path worker: {e}"))?;
        crate::sync_util::lock_tolerant(&reinjector.workers)
            .handles
            .push(trusted_handle);

        let thread_status_adjudicated = status_adjudicated.clone();
        let thread_status_delegated = status_delegated.clone();
        let adjudicated_core = reinject_core;
        let adjudicated_stop = stop.clone();
        let usp1_name = crate::afxdp::DELEGATED_SLOW_PATH_TUN.to_string();
        let adjudicated_handle = thread::Builder::new()
            .name("xpf-slowpath-adjudicated".to_string())
            .spawn(move || {
                slow_path_usp1_adjudicated_worker(
                    &usp1_name,
                    mtu,
                    rx_adjudicated,
                    rx_delegated,
                    thread_status_adjudicated,
                    thread_status_delegated,
                    adjudicated_core,
                    adjudicated_stop,
                    delegated_handle,
                )
            })
            .map_err(|e| format!("spawn adjudicated slow-path worker: {e}"))?;
        crate::sync_util::lock_tolerant(&reinjector.workers)
            .handles
            .push(adjudicated_handle);

        let thread_status_host_reply = status_host_reply.clone();
        let reply_stop = stop;
        let host_reply_name = crate::afxdp::HOST_REPLY_SLOW_PATH_TUN.to_string();
        let reply_handle = thread::Builder::new()
            .name("xpf-slowpath-reply".to_string())
            .spawn(move || {
                slow_path_single_queue_worker(
                    &host_reply_name,
                    mtu,
                    rx_host_reply,
                    thread_status_host_reply,
                    PacketQueue::HostReply,
                    reply_stop,
                )
            })
            .map_err(|e| format!("spawn host-reply slow-path worker: {e}"))?;
        crate::sync_util::lock_tolerant(&reinjector.workers)
            .handles
            .push(reply_handle);

        // #7820: wait for the worker to report EITHER that it is live or why it
        // is not, instead of returning Ok the instant the thread is spawned.
        //
        // Each worker opens its TUN(s) as its first act, and on failure it
        // records the cause, clears `active`, and RETURNS. Without this
        // handshake `new` had already handed back an `Ok` reinjector whose
        // worker was gone and whose receiver was dropped, so the real cause
        // ("TUNSETIFF ...: Operation not permitted", a name collision, a
        // missing /dev/net/tun) sat unread in `last_error` while every
        // subsequent enqueue failed with the downstream symptom
        // "slow-path worker is not running". That is the production form of
        // #7820: the one caller (`reconcile/snapshot.rs`) has an `Err` arm that
        // surfaces the cause into `last_slow_path_status`, and it could never
        // be reached.
        //
        // A timeout, not a block: `open_tun` either succeeds or fails
        // promptly, so exceeding the deadline means something pathological and
        // we prefer today's optimistic behaviour to hanging dataplane startup.
        let deadline = Instant::now() + INIT_HANDSHAKE_TIMEOUT;
        loop {
            // One load per outlet: no read-skew between a flag and a
            // diagnostic is possible here by construction.
            let a = status.init_outcome();
            let b = status_adjudicated.init_outcome();
            let c = status_delegated.init_outcome();
            let d = status_host_reply.init_outcome();
            match handshake_step(
                combine_init(a, b),
                combine_init(c, d),
                Instant::now() >= deadline,
            ) {
                HandshakePoll::Wait => thread::sleep(INIT_HANDSHAKE_POLL),
                HandshakePoll::Ready => break,
                HandshakePoll::Fail => {
                    // Report the first terminally failed outlet's cause
                    // (Failed ⟹ cause present by worker contract). Returning
                    // `Err` drops `reinjector`, which synchronously stops and
                    // joins all spawned worker threads before returning.
                    if a == OutletInit::Failed {
                        return Err(status.last_error_if_set().unwrap_or_else(|| {
                            "slow-path worker failed without a recorded cause".to_string()
                        }));
                    }
                    if b == OutletInit::Failed {
                        return Err(status_adjudicated.last_error_if_set().unwrap_or_else(|| {
                            "adjudicated slow-path worker failed without a recorded cause"
                                .to_string()
                        }));
                    }
                    if c == OutletInit::Failed {
                        return Err(status_delegated.last_error_if_set().unwrap_or_else(|| {
                            "delegated slow-path worker failed without a recorded cause".to_string()
                        }));
                    }
                    return Err(status_host_reply.last_error_if_set().unwrap_or_else(|| {
                        "host-reply slow-path worker failed without a recorded cause".to_string()
                    }));
                }
            }
        }

        Ok(reinjector)
    }

    /// #19323: deterministically signal, wake, and join all slow-path worker
    /// threads (`xpf-slowpath`, `xpf-slowpath-adjudicated`,
    /// `xpf-slowpath-delegated`, `xpf-slowpath-reply`).
    ///
    /// Idempotent and safe under concurrent callers: holding `self.workers`
    /// across every `join()` guarantees no caller returns while any previous
    /// worker thread still holds a TUN fd or TC classifier. Cannot deadlock
    /// with workers because no worker thread acquires `self.workers` (only the
    /// separate `delegated_handle` slot, which is taken after
    /// `xpf-slowpath-adjudicated` has terminated).
    pub(crate) fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.tx.try_send(SlowPathMessage::Shutdown);
        let _ = self.tx_adjudicated.try_send(SlowPathMessage::Shutdown);
        let _ = self.tx_delegated.try_send(SlowPathMessage::Shutdown);
        let _ = self.tx_host_reply.try_send(SlowPathMessage::Shutdown);

        let mut workers = crate::sync_util::lock_tolerant(&self.workers);
        for handle in workers.handles.drain(..) {
            let _ = handle.join();
        }
        if let Some(handle) = crate::sync_util::lock_tolerant(&workers.delegated_handle).take() {
            let _ = handle.join();
        }
        self.status.active.store(false, Ordering::Relaxed);
        self.status_adjudicated.active.store(false, Ordering::Relaxed);
        self.status_delegated.active.store(false, Ordering::Relaxed);
        self.status_host_reply.active.store(false, Ordering::Relaxed);
    }

    /// #7820: a reinjector with NO worker thread and NO TUN, for tests of the
    /// enqueue-side logic.
    ///
    /// Six tests built a real `SlowPathReinjector` purely to exercise logic
    /// that needs no device — the #2471 live-MTU admission gate and the day-2
    /// reconcile, both driven entirely by `status.live_mtu`. Wherever the suite
    /// runs without CAP_NET_ADMIN (which is everywhere it currently runs)
    /// `open_tun` fails, so the worker exited immediately and dropped the
    /// receiver. Those tests passed only when they won the race to enqueue
    /// before the disconnect landed, and lost it under load — the whole of
    /// #7820. One of them documented the dead worker in a comment and asserted
    /// around it, accepting either outcome; that is a test that cannot fail for
    /// the reason it was written.
    ///
    /// The receiver is deliberately `forget`-ed rather than returned: it must
    /// outlive the reinjector for the channel to stay connected, and making
    /// every call site thread a binding through would reintroduce the same
    /// disconnect the moment one of them dropped it. Leaking one channel
    /// endpoint per construction is confined to the test binary.
    ///
    /// `active` is set because the gate under test runs on the live path — not
    /// as a claim that a device exists.
    #[cfg(test)]
    pub(crate) fn new_without_worker(mtu: i32) -> Self {
        Self::new_without_worker_with_core(mtu, ReinjectCore::new_shared())
    }

    /// Same hermetic constructor with an injected completion core for the
    /// lease/socket tests.
    #[cfg(test)]
    pub(crate) fn new_without_worker_with_core(mtu: i32, reinject_core: Arc<ReinjectCore>) -> Self {
        let status = Arc::new(SharedStatus::new());
        let (tx, rx) = mpsc::sync_channel(DEFAULT_QUEUE_DEPTH);
        std::mem::forget(rx);
        status.active.store(true, Ordering::Relaxed);
        status
            .init_state
            .store(OutletInit::Live as u8, Ordering::Relaxed);
        let status_adjudicated = Arc::new(SharedStatus::new());
        let (tx_adjudicated, rx_adjudicated) = mpsc::sync_channel(DEFAULT_QUEUE_DEPTH);
        std::mem::forget(rx_adjudicated);
        status_adjudicated.active.store(true, Ordering::Relaxed);
        status_adjudicated
            .init_state
            .store(OutletInit::Live as u8, Ordering::Release);
        let status_delegated = Arc::new(SharedStatus::new());
        let (tx_delegated, rx_delegated) = mpsc::sync_channel(DEFAULT_QUEUE_DEPTH);
        std::mem::forget(rx_delegated);
        status_delegated.active.store(true, Ordering::Relaxed);
        status_delegated
            .init_state
            .store(OutletInit::Live as u8, Ordering::Release);
        let status_host_reply = Arc::new(SharedStatus::new());
        let (tx_host_reply, rx_host_reply) = mpsc::sync_channel(HOST_REPLY_QUEUE_DEPTH);
        std::mem::forget(rx_host_reply);
        status_host_reply.active.store(true, Ordering::Relaxed);
        status_host_reply
            .live_mtu
            .store(mtu as i64, Ordering::Relaxed);
        status_host_reply
            .init_state
            .store(OutletInit::Live as u8, Ordering::Release);
        Self {
            reinject_core,
            ipsec_inner_transport: Arc::new(IpsecInnerWorkerTransport::new([])),
            tx,
            tx_adjudicated,
            tx_delegated,
            tx_host_reply,
            stop: Arc::new(AtomicBool::new(false)),
            workers: Mutex::new(SlowPathWorkers {
                handles: Vec::new(),
                delegated_handle: Arc::new(Mutex::new(None)),
            }),
            limiters: std::array::from_fn(|_| {
                Mutex::new(RateLimiter::new(
                    DEFAULT_RATE_LIMIT_PACKETS_PER_SEC,
                    DEFAULT_RATE_LIMIT_BYTES_PER_SEC,
                ))
            }),
            host_reply_limiter: AtomicHostReplyRateLimiter::new(
                HOST_REPLY_RATE_LIMIT_PACKETS_PER_SEC,
                HOST_REPLY_RATE_LIMIT_BYTES_PER_SEC,
            ),
            status,
            status_adjudicated,
            status_delegated,
            status_host_reply,
            mtu_retry: Mutex::new(MtuRetryState::default()),
            mtu: AtomicI64::new(mtu as i64),
            #[cfg(test)]
            test_enqueued_delegated: Mutex::new(Vec::new()),
            #[cfg(test)]
            test_capture_enqueued_packets: AtomicBool::new(false),
            #[cfg(test)]
            test_enqueued_packets: Mutex::new(Vec::new()),
        }
    }

    /// The MTU the live slow-path TUN is currently programmed with. Equals the
    /// creation MTU (#2408) until a day-2 [`Self::reconcile_mtu`] reprograms it
    /// (#5801).
    ///
    /// #6097: the day-2 reconcile TRIGGER no longer reads this — it compares the
    /// desired MTU against `status().live_mtu` (the value the TUN is actually
    /// programmed with) so a startup-`SIOCSIFMTU`-failure divergence self-heals.
    /// `mtu()` is retained as the reinjector's "installed MTU" accessor (updated
    /// by `reconcile_mtu`) and is exercised by the #5801/#6097 tests, so it is
    /// no longer read on the production path; keep it compiled without warning.
    #[cfg(test)]
    pub fn mtu(&self) -> i32 {
        self.mtu.load(Ordering::Relaxed) as i32
    }

    /// Test-only seam: force the reinjector into a specific
    /// `(mtu(), live_mtu, degraded)` triple so a test can reproduce the
    /// STARTUP-`SIOCSIFMTU`-failure divergence (#6097) — `mtu()` at the
    /// creation-desired value (e.g. 9000) while the live TUN is stuck at the
    /// 1500 kernel default and the path is marked `degraded`. That state is
    /// otherwise reachable only by a real ioctl failure inside the worker
    /// thread, which needs CAP_NET_ADMIN to provoke deterministically. Compiled
    /// out of release builds.
    #[cfg(test)]
    pub(crate) fn force_mtu_state_for_test(&self, mtu: i32, live_mtu: i32, degraded: bool) {
        self.mtu.store(mtu as i64, Ordering::Relaxed);
        self.status
            .live_mtu
            .store(live_mtu as i64, Ordering::Relaxed);
        self.status.degraded.store(degraded, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn force_delegated_mtu_state_for_test(&self, live_mtu: i32, degraded: bool) {
        self.status_delegated
            .live_mtu
            .store(live_mtu as i64, Ordering::Relaxed);
        self.status_delegated
            .degraded
            .store(degraded, Ordering::Relaxed);
        self.sync_adjudicated_mtu_from_delegated();
    }

    #[cfg(test)]
    pub(crate) fn force_adjudicated_active_for_test(&self, active: bool) {
        self.status_adjudicated
            .active
            .store(active, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn force_delegated_active_for_test(&self, active: bool) {
        self.status_delegated
            .active
            .store(active, Ordering::Relaxed);
    }

    /// #19238: `Adjudicated` (q0) and `Delegated` (q1) share the physical
    /// `xpf-usp1` TUN netdev, so a single `SIOCSIFMTU` reprogram updates both
    /// outlets' live MTU and degraded flags in lockstep.
    fn sync_adjudicated_mtu_from_delegated(&self) {
        self.status_adjudicated.live_mtu.store(
            self.status_delegated.live_mtu.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        let degraded = self.status_delegated.degraded.load(Ordering::Relaxed);
        self.status_adjudicated
            .degraded
            .store(degraded, Ordering::Relaxed);
        if degraded {
            if let Some(err) = self.status_delegated.last_error_if_set() {
                self.status_adjudicated.set_last_error(err);
            }
        }
    }

    /// Reprogram the live slow-path TUN to `desired_mtu` on a day-2 config MTU
    /// change (#5801) and return the MTU now in effect.
    ///
    /// The reinjector is preserved across snapshot reconciles, so a config MTU
    /// change committed after startup does NOT reach the running TUN unless the
    /// live device is reprogrammed here. This:
    ///   1. reprograms the live TUN via `programmer` (`set_if_mtu`/`SIOCSIFMTU`
    ///      in production; injectable in tests),
    ///   2. updates `live_mtu`/`degraded` from the result so enqueue admission
    ///      (which reads `live_mtu`) converges, and
    ///   3. records the installed MTU as this reinjector's `mtu()`.
    ///
    /// A failed `SIOCSIFMTU` is non-fatal: [`SharedStatus::reprogram_mtu_status`]
    /// KEEPS the current live MTU (the running TUN retains whatever it was last
    /// programmed with — it is NOT reset to the 1500 creation default), marks
    /// the path DEGRADED, and records the error; `mtu()` then reports the
    /// retained value, so `mtu()`, `live_mtu`, and admission still agree.
    pub(crate) fn reconcile_mtu(
        &self,
        desired_mtu: i32,
        mut programmer: impl FnMut(&str, i32) -> Result<(), String>,
    ) -> i32 {
        // #9637: reprogram BOTH outlets; report the minimum live MTU so no
        // caller treats one outlet's success as both converged. A partial
        // failure degrades exactly like the single-outlet case (retained live
        // MTU, degraded flag, logged cause) on the failing outlet only.
        let live_trusted = self.reconcile_outlet_mtu(&self.status, desired_mtu, &mut programmer);
        let live_delegated =
            self.reconcile_outlet_mtu(&self.status_delegated, desired_mtu, &mut programmer);
        self.sync_adjudicated_mtu_from_delegated();
        // #19214: reprogram live `xpf-usp2` when its worker has named the TUN
        // (keeps 2-outlet workerless MTU-retry unit tests untouched).
        let host_reply_named =
            !crate::sync_util::lock_tolerant(&self.status_host_reply.device_name).is_empty();
        let live_host_reply = if host_reply_named {
            self.reconcile_outlet_mtu(&self.status_host_reply, desired_mtu, &mut programmer)
        } else {
            desired_mtu
        };
        let live = live_trusted.min(live_delegated).min(live_host_reply);
        // Record what was ACTUALLY installed (== desired on success, or the
        // retained live MTU on a failed program) so mtu() never over-reports a
        // ceiling the device cannot honour.
        self.mtu.store(live as i64, Ordering::Relaxed);
        live
    }
    /// Reprogram lagging non-trusted outlets (delegated/adjudicated on
    /// `xpf-usp1` and, when named, host-reply on `xpf-usp2`). Used once the
    /// trusted outlet has converged, so recovery does not re-issue a trusted
    /// ioctl on every retry.
    pub(crate) fn reconcile_delegated_mtu(
        &self,
        desired_mtu: i32,
        mut programmer: impl FnMut(&str, i32) -> Result<(), String>,
    ) -> i32 {
        let cur_delegated = self.status_delegated.live_mtu.load(Ordering::Relaxed) as i32;
        let cur_adjudicated = self.status_adjudicated.live_mtu.load(Ordering::Relaxed) as i32;
        let live_delegated = if cur_delegated != desired_mtu || cur_adjudicated != desired_mtu {
            let live =
                self.reconcile_outlet_mtu(&self.status_delegated, desired_mtu, &mut programmer);
            self.sync_adjudicated_mtu_from_delegated();
            live
        } else {
            cur_delegated
        };
        let host_reply_named =
            !crate::sync_util::lock_tolerant(&self.status_host_reply.device_name).is_empty();
        let live_host_reply = if host_reply_named {
            let cur_host_reply = self.status_host_reply.live_mtu.load(Ordering::Relaxed) as i32;
            if cur_host_reply != desired_mtu {
                self.reconcile_outlet_mtu(&self.status_host_reply, desired_mtu, &mut programmer)
            } else {
                cur_host_reply
            }
        } else {
            desired_mtu
        };
        let live_trusted = self.status.live_mtu.load(Ordering::Relaxed) as i32;
        let live = live_trusted.min(live_delegated).min(live_host_reply);
        self.mtu.store(live as i64, Ordering::Relaxed);
        live
    }

    /// #10069: admit one delegated retry in a rolling logical-tick window.
    /// A degraded transition re-arms the next retry without discarding
    /// attempt history, while old attempt ticks age out. This permits eventual
    /// recovery after a persistent failure without allowing one reconcile tick
    /// to issue an unbounded ioctl stream.
    pub(crate) fn delegated_mtu_retry_permitted(
        &self,
        desired_mtu: i32,
        delegated_degraded: bool,
    ) -> bool {
        let mut state = self.mtu_retry.lock().unwrap_or_else(|e| e.into_inner());
        state.tick = state.tick.saturating_add(1);
        if desired_mtu != state.desired_mtu {
            state.desired_mtu = desired_mtu;
            state.attempts = 0;
            state.attempt_ticks = [0; MTU_RETRY_MAX_ATTEMPTS_PER_WINDOW as usize];
            state.next_retry_tick = state.tick;
        }
        if delegated_degraded && !state.was_degraded {
            // A newly observed degraded edge re-arms the next retry without
            // erasing the rolling attempt history. Clearing `attempts` here
            // could exceed the three-attempt bound when an outlet becomes
            // degraded as the result of the retry that just ran.
            state.next_retry_tick = state.tick;
        }
        while state.attempts > 0
            && state.tick.saturating_sub(state.attempt_ticks[0]) >= MTU_RETRY_WINDOW_TICKS
        {
            state.attempts -= 1;
            state.attempt_ticks.rotate_left(1);
            let remaining = state.attempts as usize;
            state.attempt_ticks[remaining] = 0;
            if state.attempts == 0 {
                state.next_retry_tick = state.tick;
            }
        }
        state.was_degraded = delegated_degraded;
        state.attempts < MTU_RETRY_MAX_ATTEMPTS_PER_WINDOW && state.tick >= state.next_retry_tick
    }

    /// Record the result of a delegated retry and apply exponential backoff
    /// before the next logical reconcile tick.
    pub(crate) fn record_delegated_mtu_retry(&self, succeeded: bool) {
        let mut state = self.mtu_retry.lock().unwrap_or_else(|e| e.into_inner());
        if succeeded {
            state.attempts = 0;
            state.attempt_ticks = [0; MTU_RETRY_MAX_ATTEMPTS_PER_WINDOW as usize];
            state.next_retry_tick = state.tick;
            state.was_degraded = false;
            return;
        }
        let slot = state.attempts as usize;
        state.attempt_ticks[slot] = state.tick;
        state.attempts += 1;
        let shift = state.attempts.saturating_sub(1).min(3) as u32;
        state.next_retry_tick = state.tick.saturating_add(1u32 << shift);
    }

    fn reconcile_outlet_mtu(
        &self,
        status: &Arc<SharedStatus>,
        desired_mtu: i32,
        programmer: &mut impl FnMut(&str, i32) -> Result<(), String>,
    ) -> i32 {
        let name = crate::sync_util::lock_tolerant(&status.device_name).clone();
        status.reprogram_mtu_status(&name, desired_mtu, programmer)
    }

    pub fn enqueue(&self, bytes: Vec<u8>) -> Result<EnqueueOutcome, String> {
        self.enqueue_on(&self.tx, &self.status, bytes, PacketQueue::Trusted)
    }

    /// #10391 / #19238: enqueue a userspace-adjudicated xfrm/reinject packet
    /// to queue zero of the multi-queue `xpf-usp1` TUN via its isolated
    /// `tx_adjudicated` channel and dedicated `status_adjudicated` counters.
    /// The TC ingress classifier maps queue zero to `ADJUDICATED_TRANSIT_MARK`;
    /// callers cannot choose the queue through the delegated API, and a
    /// saturated `tx_delegated` queue cannot drop or block adjudicated frames.
    pub fn enqueue_adjudicated(&self, bytes: Vec<u8>) -> Result<EnqueueOutcome, String> {
        self.enqueue_on(
            &self.tx_adjudicated,
            &self.status_adjudicated,
            bytes,
            PacketQueue::Adjudicated,
        )
    }

    /// #9637 operator narrowing: enqueue to the DELEGATED outlet
    /// (`xpf-usp1`) for reinjects that did NOT pass a userspace host-inbound
    /// gate. Admission, rate limiting and counters run on that outlet's own
    /// status; the kernel holds no accept for it.
    pub fn enqueue_delegated(&self, bytes: Vec<u8>) -> Result<EnqueueOutcome, String> {
        self.enqueue_on(
            &self.tx_delegated,
            &self.status_delegated,
            bytes,
            PacketQueue::Delegated,
        )
    }

    /// #19214: enqueue one untranslated interface-SNAT host-reply candidate to
    /// the dedicated reply-only TUN (`xpf-usp2`). Live MTU and the lock-free
    /// conservative rate limiter are checked BEFORE allocating `Vec<u8>`, so
    /// a WAN flood drops with zero heap allocations and zero mutex contention.
    pub fn try_enqueue_host_reply_slice(&self, l3_bytes: &[u8]) -> Result<EnqueueOutcome, String> {
        let packet_len = l3_bytes.len() as u64;
        let status = &self.status_host_reply;
        if self.stop.load(Ordering::Acquire) {
            status.dropped_packets.fetch_add(1, Ordering::Relaxed);
            status
                .dropped_bytes
                .fetch_add(packet_len, Ordering::Relaxed);
            let err = "host-reply slow-path worker is not running".to_string();
            status.set_last_error(err.clone());
            return Err(err);
        }
        let live_mtu = status.live_mtu.load(Ordering::Relaxed);
        if live_mtu > 0 && packet_len > live_mtu as u64 {
            status.mtu_dropped_packets.fetch_add(1, Ordering::Relaxed);
            status.dropped_packets.fetch_add(1, Ordering::Relaxed);
            status
                .dropped_bytes
                .fetch_add(packet_len, Ordering::Relaxed);
            return Ok(EnqueueOutcome::MtuExceeded);
        }
        let Some(window_sec) = self.host_reply_limiter.try_admit(packet_len) else {
            status.dropped_packets.fetch_add(1, Ordering::Relaxed);
            status
                .dropped_bytes
                .fetch_add(packet_len, Ordering::Relaxed);
            status.rate_limited_packets.fetch_add(1, Ordering::Relaxed);
            return Ok(EnqueueOutcome::RateLimited);
        };
        let bytes = l3_bytes.to_vec();
        status.queued_packets.fetch_add(1, Ordering::Relaxed);
        match self.tx_host_reply.try_send(SlowPathMessage::Packet(PacketRequest {
            bytes,
            queue: PacketQueue::HostReply,
            lease: None,
            flow_tag: 0,
            connection_id: 0,
        })) {
            Ok(()) => Ok(EnqueueOutcome::Accepted),
            Err(TrySendError::Full(msg)) => {
                let req = msg.into_packet();
                self.host_reply_limiter.refund(window_sec, packet_len);
                status.queued_packets.fetch_sub(1, Ordering::Relaxed);
                status.dropped_packets.fetch_add(1, Ordering::Relaxed);
                status
                    .dropped_bytes
                    .fetch_add(req.bytes.len() as u64, Ordering::Relaxed);
                status.queue_full_packets.fetch_add(1, Ordering::Relaxed);
                Ok(EnqueueOutcome::QueueFull)
            }
            Err(TrySendError::Disconnected(msg)) => {
                let req = msg.into_packet();
                self.host_reply_limiter.refund(window_sec, packet_len);
                status.queued_packets.fetch_sub(1, Ordering::Relaxed);
                status.dropped_packets.fetch_add(1, Ordering::Relaxed);
                status
                    .dropped_bytes
                    .fetch_add(req.bytes.len() as u64, Ordering::Relaxed);
                let err = "host-reply slow-path worker is not running".to_string();
                status.set_last_error(err.clone());
                Err(err)
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn set_host_reply_rate_limit_for_test(
        &self,
        max_packets_per_sec: u64,
        max_bytes_per_sec: u64,
    ) {
        self.host_reply_limiter
            .max_packets_per_sec
            .store(max_packets_per_sec, Ordering::Relaxed);
        self.host_reply_limiter
            .max_bytes_per_sec
            .store(max_bytes_per_sec, Ordering::Relaxed);
        self.host_reply_limiter
            .packets_in_window
            .store(0, Ordering::Relaxed);
        self.host_reply_limiter
            .bytes_in_window
            .store(0, Ordering::Relaxed);
    }

    /// #9506 S9.5 permit join: hand one worker-adjudicated WouldPermit
    /// frame to the adjudicated-TUN writer under its lease. Arming happens
    /// before the enqueue so the WouldPermit verdict cannot terminalize the
    /// completion entry; the writer's `pre_write_check` is the authorization
    /// linearization point and `resolve_write` emits the terminal outcome.
    /// Admission-class accounting already ran at submit admission, so this
    /// path does not record the class again. Any enqueue refusal rolls the
    /// entry back to a definitive Refused terminal (fail-closed: no write,
    /// no NF_ACCEPT, Go drops the original).
    pub(crate) fn forward_ipsec_inner_permit(
        &self,
        bytes: Vec<u8>,
        lease: ReinjectLease,
        flow_tag: u64,
        connection_id: u64,
    ) -> bool {
        if self.stop.load(Ordering::Acquire) {
            self.reinject_core.refuse_queued_for(
                connection_id,
                &lease,
                "slow-path shutdown".to_string(),
            );
            return false;
        }
        if !self.reinject_core.arm_write_for(connection_id, &lease) {
            return false;
        }
        match self.enqueue_request(
            &self.tx_adjudicated,
            &self.status_adjudicated,
            bytes,
            PacketQueue::Adjudicated,
            Some(lease),
            flow_tag,
            connection_id,
            false,
        ) {
            Ok(EnqueueOutcome::Accepted) => {
                crate::afxdp::ipsec_inner::ipsec_inner_permit_forward_armed_total
                    .fetch_add(1, Ordering::Relaxed);
                true
            }
            outcome => {
                let _ = outcome;
                self.reinject_core.refuse_queued_for(
                    connection_id,
                    &lease,
                    "permit forward enqueue refused".to_string(),
                );
                false
            }
        }
    }

    fn enqueue_on(
        &self,
        tx: &SyncSender<SlowPathMessage>,
        status: &Arc<SharedStatus>,
        bytes: Vec<u8>,
        queue: PacketQueue,
    ) -> Result<EnqueueOutcome, String> {
        self.enqueue_request(tx, status, bytes, queue, None, 0, 0, true)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
    )]
    fn enqueue_request(
        &self,
        tx: &SyncSender<SlowPathMessage>,
        status: &Arc<SharedStatus>,
        bytes: Vec<u8>,
        queue: PacketQueue,
        lease: Option<ReinjectLease>,
        flow_tag: u64,
        connection_id: u64,
        record_class: bool,
    ) -> Result<EnqueueOutcome, String> {
        let packet_len = bytes.len() as u64;
        if self.stop.load(Ordering::Acquire) {
            status.dropped_packets.fetch_add(1, Ordering::Relaxed);
            status
                .dropped_bytes
                .fetch_add(packet_len, Ordering::Relaxed);
            if record_class {
                if let Some(class) = admission_class(queue) {
                    self.reinject_core.record_class_refused(class);
                }
            }
            let err = "slow-path worker is not running".to_string();
            status.set_last_error(err.clone());
            return Err(err);
        }
        // Refuse frames larger than the live TUN MTU before they reach a
        // worker; this keeps the existing degraded-path accounting intact.
        let live_mtu = status.live_mtu.load(Ordering::Relaxed);
        if live_mtu > 0 && packet_len > live_mtu as u64 {
            status.mtu_dropped_packets.fetch_add(1, Ordering::Relaxed);
            status.dropped_packets.fetch_add(1, Ordering::Relaxed);
            status
                .dropped_bytes
                .fetch_add(packet_len, Ordering::Relaxed);
            if record_class {
                if let Some(class) = admission_class(queue) {
                    self.reinject_core.record_class_refused(class);
                }
            }
            return Ok(EnqueueOutcome::MtuExceeded);
        }
        let limiter = &self.limiters[rate_limiter_index(queue)];
        let allowed = limiter
            .lock()
            .map_err(|_| "slow-path limiter lock poisoned".to_string())?
            .allow(bytes.len());
        if !allowed {
            status.dropped_packets.fetch_add(1, Ordering::Relaxed);
            status
                .dropped_bytes
                .fetch_add(packet_len, Ordering::Relaxed);
            status.rate_limited_packets.fetch_add(1, Ordering::Relaxed);
            if record_class {
                if let Some(class) = admission_class(queue) {
                    self.reinject_core.record_class_refused(class);
                }
            }
            return Ok(EnqueueOutcome::RateLimited);
        }
        #[cfg(test)]
        let captured_packet = self
            .test_capture_enqueued_packets
            .load(Ordering::Relaxed)
            .then(|| bytes.clone());
        status.queued_packets.fetch_add(1, Ordering::Relaxed);
        match tx.try_send(SlowPathMessage::Packet(PacketRequest {
            bytes,
            queue,
            lease,
            flow_tag,
            connection_id,
        })) {
            Ok(()) => {
                #[cfg(test)]
                self.test_enqueued_delegated
                    .lock()
                    .expect("test outlet observation")
                    .push(matches!(queue, PacketQueue::Delegated));
                #[cfg(test)]
                if let Some(bytes) = captured_packet {
                    self.test_enqueued_packets
                        .lock()
                        .expect("test packet observation")
                        .push((matches!(queue, PacketQueue::Delegated), bytes));
                }
                if record_class {
                    if let Some(class) = admission_class(queue) {
                        self.reinject_core.record_class_admitted(class);
                    }
                }
                Ok(EnqueueOutcome::Accepted)
            }
            Err(TrySendError::Full(msg)) => {
                let req = msg.into_packet();
                crate::sync_util::lock_tolerant(&limiter).refund(req.bytes.len());
                status.queued_packets.fetch_sub(1, Ordering::Relaxed);
                status.dropped_packets.fetch_add(1, Ordering::Relaxed);
                status
                    .dropped_bytes
                    .fetch_add(req.bytes.len() as u64, Ordering::Relaxed);
                status.queue_full_packets.fetch_add(1, Ordering::Relaxed);
                if record_class {
                    if let Some(class) = admission_class(queue) {
                        self.reinject_core.record_class_refused(class);
                    }
                }
                Ok(EnqueueOutcome::QueueFull)
            }
            Err(TrySendError::Disconnected(msg)) => {
                let req = msg.into_packet();
                crate::sync_util::lock_tolerant(&limiter).refund(req.bytes.len());
                status.queued_packets.fetch_sub(1, Ordering::Relaxed);
                status.dropped_packets.fetch_add(1, Ordering::Relaxed);
                status
                    .dropped_bytes
                    .fetch_add(req.bytes.len() as u64, Ordering::Relaxed);
                if record_class {
                    if let Some(class) = admission_class(queue) {
                        self.reinject_core.record_class_refused(class);
                    }
                }
                let err = "slow-path worker is not running".to_string();
                status.set_last_error(err.clone());
                Err(err)
            }
        }
    }
    /// Admit one leased adjudicated frame. V1 submits enter the Rust
    /// IPsec-inner transport and never create a TUN `PacketRequest`.
    /// Validate-only socket path never allocates a `PacketRequest` or touches
    /// the worker channel/TUN.
    pub(crate) fn validate_dry_run_frame(&self, frame: SubmitFrame) -> AdmitDecision {
        let mut decision = self.reinject_core.validate_dry_run(&frame);
        if decision.admitted
            && !crate::slowpath_reinject_9506::pmech_deadline_admissible_at(
                frame.deadline_mono_ns,
                frame.deadline_clock_id,
                crate::afxdp::monotonic_nanos(),
            )
        {
            decision.admitted = false;
            decision.reason = ADMIT_BAD_LEASE;
        }
        if decision.admitted {
            let packet_len = frame.bytes.len() as u64;
            let live_mtu = self.status_adjudicated.live_mtu.load(Ordering::Relaxed);
            if live_mtu > 0 && packet_len > live_mtu as u64 {
                decision.admitted = false;
                decision.reason = ADMIT_BAD_LEASE;
            } else {
                let allowed = crate::sync_util::lock_tolerant(
                    &self.limiters[rate_limiter_index(PacketQueue::Adjudicated)],
                )
                .would_allow(frame.bytes.len());
                if !allowed {
                    decision.admitted = false;
                    decision.reason = ADMIT_BAD_LEASE;
                }
            }
        }
        self.reinject_core.note_dry_run(decision.admitted);
        decision
    }
    /// #17169 B3: single source of truth for the IPsec-inner transport
    /// refusal -> ADMIT wire-reason map, shared by the non-pooled and
    /// pooled V1 submit paths so the production pooled path cannot
    /// drift from the hermetically tested non-pooled map.
    fn ipsec_inner_admit_reason(reason: u8) -> u8 {
        match reason {
            ipsec_reason::STALE_GENERATION => ADMIT_STALE,
            ipsec_reason::EVALUATOR_UNAVAILABLE => ADMIT_SHUTDOWN,
            // #15151: BUSY (61) is Rust-internal, never on the wire;
            // map it to the same fail-closed ADMIT_FULL drop as FULL.
            ipsec_reason::WORKER_QUEUE_FULL
            | ipsec_reason::WORKER_QUEUE_BUSY
            | ipsec_reason::SLAB_EXHAUSTED => ADMIT_FULL,
            _ => ADMIT_BAD_LEASE,
        }
    }

    /// D11/V1 admission: copy the Go-owned submit bytes into a bounded slab
    /// and hand the descriptor to the Rust worker transport. V1 never enters
    /// q0 and never asks Rust to permit a frame.
    fn submit_ipsec_inner_v1(&self, frame: SubmitFrame, connection_id: u64) -> AdmitDecision {
        let mut decision = self.reinject_core.admit_with_class_owner(
            &frame,
            Some(AdmissionClass::Adjudicated),
            connection_id,
            true,
        );
        if !decision.admitted {
            return decision;
        }

        let refuse = |decision: &mut AdmitDecision, reason: u8, message: &str| {
            let _ = self.reinject_core.refuse_queued_for(
                connection_id,
                &frame.lease,
                message.to_string(),
            );
            self.reinject_core
                .record_class_refused(AdmissionClass::Adjudicated);
            decision.admitted = false;
            decision.reason = reason;
        };

        let pool = self.ipsec_inner_transport.pool();
        let Some(slab_id) = pool.acquire() else {
            refuse(&mut decision, ADMIT_FULL, "ipsec-inner slab exhausted");
            return decision;
        };
        let Some(mut slab) = pool.try_buffer(slab_id) else {
            pool.force_release(slab_id);
            refuse(&mut decision, ADMIT_FULL, "ipsec-inner slab unavailable");
            return decision;
        };
        slab.clear();
        slab.extend_from_slice(&frame.bytes);
        drop(slab);

        let descriptor = ipsec_inner_descriptor(
            &frame,
            slab_id,
            self.ipsec_inner_transport.authority().generation(),
            connection_id,
        );
        if let Err(reason) = self.ipsec_inner_transport.admit_descriptor(descriptor) {
            refuse(
                &mut decision,
                Self::ipsec_inner_admit_reason(reason),
                "ipsec-inner transport refused",
            );
        }
        decision
    }

    pub(crate) fn submit_adjudicated_frame(&self, frame: SubmitFrame) -> AdmitDecision {
        self.submit_adjudicated_frame_for_connection(frame, 0)
    }

    pub(crate) fn submit_adjudicated_frame_for_connection(
        &self,
        frame: SubmitFrame,
        connection_id: u64,
    ) -> AdmitDecision {
        if frame.flags & SUBMIT_FLAG_DRY_RUN != 0 {
            self.reinject_core
                .record_class_refused(AdmissionClass::Adjudicated);
            return self.reinject_core.refuse_non_dry_run(&frame);
        }
        self.submit_ipsec_inner_v1(frame, connection_id)
    }

    /// Pooled V1 submit: the socket decoder has already copied the packet
    /// bytes into `pooled.slab_id`, so this path must not copy them again
    /// into a second slab. On core refusal the slab is released here; on
    /// transport refusal `admit_descriptor` has already released it; on
    /// success the descriptor (and slab) is owned by the worker transport.
    pub(crate) fn submit_ipsec_inner_v1_pooled(
        &self,
        pooled: crate::slowpath_reinject_9506::PooledSubmitFrame,
        connection_id: u64,
    ) -> AdmitDecision {
        let pool = self.ipsec_inner_transport.pool().clone();
        let bytes = pool
            .buffer(pooled.slab_id)
            .map(|slab| slab[..pooled.bytes_len as usize].to_vec())
            .unwrap_or_default();
        let frame = SubmitFrame {
            lease: pooled.lease,
            flow_tag: pooled.flow_tag,
            flags: pooled.flags,
            origin: pooled.origin.clone(),
            bytes,
            snapshot_generation: pooled.snapshot_generation,
            config_generation: pooled.config_generation,
            fib_generation: pooled.fib_generation,
            zone_id: pooled.zone_id,
            if_id: pooled.if_id,
            pmech_inventory_generation: pooled.pmech_inventory_generation,
            pmech_inventory_fib_generation: pooled.pmech_inventory_fib_generation,
            pmech_policy_identity: pooled.pmech_policy_identity,
            deadline_mono_ns: pooled.deadline_mono_ns,
            deadline_clock_id: pooled.deadline_clock_id,
        };
        if frame.flags & SUBMIT_FLAG_DRY_RUN != 0 {
            pool.force_release(pooled.slab_id);
            self.reinject_core
                .record_class_refused(AdmissionClass::Adjudicated);
            return self.reinject_core.refuse_non_dry_run(&frame);
        }
        let mut decision = self.reinject_core.admit_with_class_owner(
            &frame,
            Some(AdmissionClass::Adjudicated),
            connection_id,
            true,
        );
        if !decision.admitted {
            pool.force_release(pooled.slab_id);
            return decision;
        }
        let adjudicated_limiter = &self.limiters[rate_limiter_index(PacketQueue::Adjudicated)];
        let allowed = crate::sync_util::lock_tolerant(adjudicated_limiter).allow(frame.bytes.len());
        if !allowed {
            pool.force_release(pooled.slab_id);
            self.reinject_core.refuse_queued_for(
                connection_id,
                &frame.lease,
                "rate limited".to_string(),
            );
            self.reinject_core
                .record_class_refused(AdmissionClass::Adjudicated);
            decision.admitted = false;
            decision.reason = ADMIT_BAD_LEASE;
            return decision;
        }

        let descriptor = ipsec_inner_descriptor(
            &frame,
            pooled.slab_id,
            self.ipsec_inner_transport.authority().generation(),
            connection_id,
        );
        if let Err(reason) = self.ipsec_inner_transport.admit_descriptor(descriptor) {
            let admit_reason = Self::ipsec_inner_admit_reason(reason);
            let _ = self.reinject_core.refuse_queued_for(
                connection_id,
                &frame.lease,
                "ipsec-inner transport refused".to_string(),
            );
            crate::sync_util::lock_tolerant(adjudicated_limiter).refund(frame.bytes.len());
            self.reinject_core
                .record_class_refused(AdmissionClass::Adjudicated);
            decision.admitted = false;
            decision.reason = admit_reason;
        }
        decision
    }

    #[cfg(test)]
    pub(crate) fn submit_leased(&self, frame: SubmitFrame) -> AdmitDecision {
        self.submit_adjudicated_frame(frame)
    }
    pub(crate) fn publish_reinject_epochs(&self, permit_epoch: u64, queue_epochs: &[(u16, u64)]) {
        self.reinject_core
            .publish_epochs(permit_epoch, queue_epochs);
    }

    pub(crate) fn reinject_core(&self) -> Arc<ReinjectCore> {
        self.reinject_core.clone()
    }

    pub(crate) fn ipsec_inner_transport(&self) -> Arc<IpsecInnerWorkerTransport> {
        self.ipsec_inner_transport.clone()
    }

    pub(crate) fn prepare_ipsec_inner_workers(&self, worker_ids: impl IntoIterator<Item = u32>) {
        for worker_id in worker_ids {
            self.ipsec_inner_transport.prepare_worker(worker_id);
        }
    }

    pub(crate) fn publish_ipsec_inner_workers(&self, worker_ids: impl IntoIterator<Item = u32>) {
        self.ipsec_inner_transport.publish_workers(worker_ids);
    }
    pub(crate) fn complete_ipsec_inner_verdict(&self, verdict: IpsecInnerVerdict) -> bool {
        self.reinject_core.resolve_ipsec_inner_verdict(verdict)
    }

    pub(crate) fn reinject_stats(&self) -> crate::slowpath_reinject_9506::ReinjectStats {
        self.reinject_core.stats_snapshot()
    }
    pub(crate) fn reinject_status(&self) -> Option<ReinjectStatusSnapshot> {
        self.reinject_core.status_snapshot()
    }
    pub fn status(&self) -> SlowPathStatus {
        self.status.snapshot()
    }
    /// #19238: snapshot of the isolated adjudicated outlet's status
    /// (`xpf-usp1` queue 0: live MTU, degraded, active, counters).
    pub fn adjudicated_status(&self) -> SlowPathStatus {
        self.status_adjudicated.snapshot()
    }
    /// Snapshot of the delegated outlet's status (`xpf-usp1` queue 1: live MTU,
    /// degraded, active, counters). Consumed by reconcile_mtu internals, the
    /// partial-failure pin, and the Coordinator's operator-facing status-wire
    /// and metrics projections.
    pub fn delegated_status(&self) -> SlowPathStatus {
        self.status_delegated.snapshot()
    }
    /// #19214: snapshot of the dedicated reply-only outlet's status (`xpf-usp2`).
    pub fn host_reply_status(&self) -> SlowPathStatus {
        self.status_host_reply.snapshot()
    }
    /// Test-only observation of successfully queued packet classes. `true`
    /// means the packet carried `PacketQueue::Delegated`; `false` means
    /// `PacketQueue::Trusted` or `PacketQueue::Adjudicated`. This lets outlet
    /// tests assert the exact sequence of enqueue classes in order.
    #[cfg(test)]
    pub(crate) fn test_enqueued_delegated(&self) -> Vec<bool> {
        self.test_enqueued_delegated
            .lock()
            .expect("test outlet observation")
            .clone()
    }

    /// Enable capture of packet bytes successfully queued by the test
    /// reinjector. Disabled by default so ordinary tests do not clone packets.
    #[cfg(test)]
    pub(crate) fn enable_test_packet_capture(&self) {
        self.test_capture_enqueued_packets
            .store(true, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn test_enqueued_packets(&self) -> Vec<(bool, Vec<u8>)> {
        self.test_enqueued_packets
            .lock()
            .expect("test packet observation")
            .clone()
    }

    /// #19323 test seam: construct a `SlowPathReinjector` backed by 4 real OS
    /// worker threads (including `xpf-slowpath-adjudicated` spawning
    /// `xpf-slowpath-delegated` into `delegated_handle_slot`) running the real
    /// `run_slow_path_loop` against real OS pipe fds (no `CAP_NET_ADMIN`
    /// required). Each thread increments `live_workers` on entry and decrements
    /// it via an RAII guard after `run_slow_path_loop` returns.
    #[cfg(test)]
    pub(crate) fn new_with_pipe_workers_for_test(
        mtu: i32,
        reinject_core: Arc<ReinjectCore>,
        live_workers: Arc<std::sync::atomic::AtomicUsize>,
    ) -> (
        Self,
        std::fs::File,
        std::fs::File,
        std::fs::File,
        std::fs::File,
    ) {
        use std::os::fd::FromRawFd;

        struct LiveWorkerGuard(Arc<std::sync::atomic::AtomicUsize>);
        impl Drop for LiveWorkerGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }

        fn make_pipe() -> (std::fs::File, std::fs::File) {
            let mut fds = [-1i32; 2];
            let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
            assert_eq!(rc, 0, "pipe2 failed: {}", io::Error::last_os_error());
            unsafe {
                (
                    std::fs::File::from_raw_fd(fds[0]),
                    std::fs::File::from_raw_fd(fds[1]),
                )
            }
        }

        let (trusted_r, trusted_w) = make_pipe();
        let (adjudicated_r, adjudicated_w) = make_pipe();
        let (delegated_r, delegated_w) = make_pipe();
        let (reply_r, reply_w) = make_pipe();

        let stop = Arc::new(AtomicBool::new(false));
        let delegated_handle = Arc::new(Mutex::new(None));

        let status = Arc::new(SharedStatus::new());
        let (tx, rx) = mpsc::sync_channel(DEFAULT_QUEUE_DEPTH);
        let status_adjudicated = Arc::new(SharedStatus::new());
        let (tx_adjudicated, rx_adjudicated) = mpsc::sync_channel(DEFAULT_QUEUE_DEPTH);
        let status_delegated = Arc::new(SharedStatus::new());
        let (tx_delegated, rx_delegated) = mpsc::sync_channel(DEFAULT_QUEUE_DEPTH);
        let status_host_reply = Arc::new(SharedStatus::new());
        let (tx_host_reply, rx_host_reply) = mpsc::sync_channel(HOST_REPLY_QUEUE_DEPTH);

        for st in [
            &status,
            &status_adjudicated,
            &status_delegated,
            &status_host_reply,
        ] {
            st.live_mtu.store(mtu as i64, Ordering::Relaxed);
        }

        let reinjector = Self {
            reinject_core: reinject_core.clone(),
            ipsec_inner_transport: Arc::new(IpsecInnerWorkerTransport::new([])),
            tx,
            tx_adjudicated,
            tx_delegated,
            tx_host_reply,
            stop: stop.clone(),
            workers: Mutex::new(SlowPathWorkers {
                handles: Vec::with_capacity(3),
                delegated_handle: delegated_handle.clone(),
            }),
            limiters: std::array::from_fn(|_| {
                Mutex::new(RateLimiter::new(
                    DEFAULT_RATE_LIMIT_PACKETS_PER_SEC,
                    DEFAULT_RATE_LIMIT_BYTES_PER_SEC,
                ))
            }),
            host_reply_limiter: AtomicHostReplyRateLimiter::new(
                HOST_REPLY_RATE_LIMIT_PACKETS_PER_SEC,
                HOST_REPLY_RATE_LIMIT_BYTES_PER_SEC,
            ),
            status: status.clone(),
            status_adjudicated: status_adjudicated.clone(),
            status_delegated: status_delegated.clone(),
            status_host_reply: status_host_reply.clone(),
            mtu_retry: Mutex::new(MtuRetryState::default()),
            mtu: AtomicI64::new(mtu as i64),
            test_enqueued_delegated: Mutex::new(Vec::new()),
            test_capture_enqueued_packets: AtomicBool::new(false),
            test_enqueued_packets: Mutex::new(Vec::new()),
        };

        let st = status.clone();
        let sp = stop.clone();
        let lw = live_workers.clone();
        let h1 = thread::Builder::new()
            .name("xpf-slowpath-t".to_string())
            .spawn(move || {
                lw.fetch_add(1, Ordering::SeqCst);
                let _guard = LiveWorkerGuard(lw);
                st.active.store(true, Ordering::Relaxed);
                st.init_state
                    .store(OutletInit::Live as u8, Ordering::Release);
                run_slow_path_loop(
                    &rx,
                    &st,
                    trusted_w.as_raw_fd(),
                    PacketQueue::Trusted,
                    None,
                    &sp,
                );
                drop(trusted_w);
                drain_pending_on_shutdown(&rx, &st, None);
                drop(rx);
            })
            .expect("spawn test trusted worker");
        crate::sync_util::lock_tolerant(&reinjector.workers)
            .handles
            .push(h1);

        let st_adj = status_adjudicated.clone();
        let st_del = status_delegated.clone();
        let sp_adj = stop.clone();
        let lw_adj = live_workers.clone();
        let core_adj = reinject_core;
        let h2 = thread::Builder::new()
            .name("xpf-slowpath-adj-t".to_string())
            .spawn(move || {
                lw_adj.fetch_add(1, Ordering::SeqCst);
                let _guard = LiveWorkerGuard(lw_adj.clone());
                let sp_del = sp_adj.clone();
                let st_del_thread = st_del.clone();
                let h_del = thread::Builder::new()
                    .name("xpf-slowpath-del-t".to_string())
                    .spawn(move || {
                        lw_adj.fetch_add(1, Ordering::SeqCst);
                        let _del_guard = LiveWorkerGuard(lw_adj);
                        st_del_thread.active.store(true, Ordering::Relaxed);
                        st_del_thread
                            .init_state
                            .store(OutletInit::Live as u8, Ordering::Release);
                        run_slow_path_loop(
                            &rx_delegated,
                            &st_del_thread,
                            delegated_w.as_raw_fd(),
                            PacketQueue::Delegated,
                            None,
                            &sp_del,
                        );
                        drop(delegated_w);
                        drain_pending_on_shutdown(&rx_delegated, &st_del_thread, None);
                        drop(rx_delegated);
                    })
                    .expect("spawn test delegated worker");
                *crate::sync_util::lock_tolerant(&delegated_handle) = Some(h_del);
                st_adj.active.store(true, Ordering::Relaxed);
                st_adj
                    .init_state
                    .store(OutletInit::Live as u8, Ordering::Release);
                run_slow_path_loop(
                    &rx_adjudicated,
                    &st_adj,
                    adjudicated_w.as_raw_fd(),
                    PacketQueue::Adjudicated,
                    Some(&core_adj),
                    &sp_adj,
                );
                drop(adjudicated_w);
                drain_pending_on_shutdown(&rx_adjudicated, &st_adj, Some(&core_adj));
                drop(rx_adjudicated);
            })
            .expect("spawn test adjudicated worker");
        crate::sync_util::lock_tolerant(&reinjector.workers)
            .handles
            .push(h2);

        let st_reply = status_host_reply.clone();
        let sp_reply = stop;
        let lw_reply = live_workers;
        let h3 = thread::Builder::new()
            .name("xpf-slowpath-rep-t".to_string())
            .spawn(move || {
                lw_reply.fetch_add(1, Ordering::SeqCst);
                let _guard = LiveWorkerGuard(lw_reply);
                st_reply.active.store(true, Ordering::Relaxed);
                st_reply
                    .init_state
                    .store(OutletInit::Live as u8, Ordering::Release);
                run_slow_path_loop(
                    &rx_host_reply,
                    &st_reply,
                    reply_w.as_raw_fd(),
                    PacketQueue::HostReply,
                    None,
                    &sp_reply,
                );
                drop(reply_w);
                drain_pending_on_shutdown(&rx_host_reply, &st_reply, None);
                drop(rx_host_reply);
            })
            .expect("spawn test host-reply worker");
        crate::sync_util::lock_tolerant(&reinjector.workers)
            .handles
            .push(h3);

        let deadline = Instant::now() + Duration::from_secs(2);
        while combine_init(
            combine_init(status.init_outcome(), status_adjudicated.init_outcome()),
            combine_init(
                status_delegated.init_outcome(),
                status_host_reply.init_outcome(),
            ),
        ) != OutletInit::Live
        {
            assert!(
                Instant::now() < deadline,
                "pipe test workers failed to reach Live"
            );
            thread::sleep(Duration::from_millis(1));
        }

        (reinjector, trusted_r, adjudicated_r, delegated_r, reply_r)
    }
}

impl Drop for SlowPathReinjector {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn slow_path_single_queue_worker(
    name: &str,
    mtu: i32,
    rx: Receiver<SlowPathMessage>,
    status: Arc<SharedStatus>,
    expected_queue: PacketQueue,
    stop: Arc<AtomicBool>,
) {
    if stop.load(Ordering::SeqCst) {
        status.active.store(false, Ordering::Relaxed);
        drain_pending_on_shutdown(&rx, &status, None);
        drop(rx);
        return;
    }
    let (tun, actual_name) = match open_tun_with_flags(name, false, false) {
        Ok(v) => v,
        Err(err) => {
            status.set_last_error(err);
            status.active.store(false, Ordering::Relaxed);
            status
                .init_state
                .store(OutletInit::Failed as u8, Ordering::Release);
            drain_pending_on_shutdown(&rx, &status, None);
            drop(rx);
            return;
        }
    };
    if stop.load(Ordering::SeqCst) {
        status.active.store(false, Ordering::Relaxed);
        drop(tun);
        drain_pending_on_shutdown(&rx, &status, None);
        drop(rx);
        return;
    }
    // #2408: the kernel creates the TUN at the default 1500 MTU. Raise it to
    // the largest configured data-interface MTU so reinjected jumbo frames
    // are not silently dropped on the TUN egress. A failure here is non-fatal:
    // the TUN is still usable for <=1500 frames, so the path stays active but
    // is marked DEGRADED (#2471).
    status.apply_mtu_status(&actual_name, mtu, set_if_mtu);
    status.set_device_name(&actual_name);
    status.active.store(true, Ordering::Relaxed);
    // #9637 GPT-1: publish initialization only after complete outlet setup.
    status
        .init_state
        .store(OutletInit::Live as u8, Ordering::Release);

    run_slow_path_loop(&rx, &status, tun.as_raw_fd(), expected_queue, None, &stop);
    drop(tun);
    drain_pending_on_shutdown(&rx, &status, None);
    drop(rx);
}

fn fail_usp1_outlets(
    status_adjudicated: &SharedStatus,
    status_delegated: &SharedStatus,
    err: String,
) {
    status_adjudicated.set_last_error(err.clone());
    status_adjudicated.active.store(false, Ordering::Relaxed);
    status_adjudicated
        .init_state
        .store(OutletInit::Failed as u8, Ordering::Release);
    status_delegated.set_last_error(err);
    status_delegated.active.store(false, Ordering::Relaxed);
    status_delegated
        .init_state
        .store(OutletInit::Failed as u8, Ordering::Release);
}

/// #19238 / #19323: isolated writer setup and q0 drain loop for the multi-queue
/// `xpf-usp1` TUN. Opens queue 0 (`Adjudicated`) exclusively (`IFF_TUN_EXCL`)
/// and attaches queue 1 (`Delegated`) immediately after, installs the TC
/// `clsact` queue-mark classifier, programs MTU once for both statuses, spawns
/// the dedicated `xpf-slowpath-delegated` writer (recording its `JoinHandle` in
/// `delegated_handle_slot`), and then drains `rx_adjudicated` onto queue 0 with
/// its own independent `io_uring` / sync write path.
#[expect(
    clippy::too_many_arguments,
    reason = "#19323: worker entrypoint receives per-outlet channels, statuses, core, stop flag, and join slot"
)]
fn slow_path_usp1_adjudicated_worker(
    name: &str,
    mtu: i32,
    rx_adjudicated: Receiver<SlowPathMessage>,
    rx_delegated: Receiver<SlowPathMessage>,
    status_adjudicated: Arc<SharedStatus>,
    status_delegated: Arc<SharedStatus>,
    reinject_core: Arc<ReinjectCore>,
    stop: Arc<AtomicBool>,
    delegated_handle_slot: Arc<Mutex<Option<thread::JoinHandle<()>>>>,
) {
    if stop.load(Ordering::SeqCst) {
        drain_pending_on_shutdown(&rx_adjudicated, &status_adjudicated, Some(&reinject_core));
        drain_pending_on_shutdown(&rx_delegated, &status_delegated, None);
        drop(rx_adjudicated);
        drop(rx_delegated);
        return;
    }
    // #19323: open queue 0 with `IFF_TUN_EXCL` so any pre-existing or stale
    // `xpf-usp1` fails closed with EBUSY rather than silently attaching at a
    // non-zero queue slot.
    let first = match open_tun_with_flags(name, true, true) {
        Ok(v) => v,
        Err(err) => {
            fail_usp1_outlets(&status_adjudicated, &status_delegated, err);
            drain_pending_on_shutdown(&rx_adjudicated, &status_adjudicated, Some(&reinject_core));
            drain_pending_on_shutdown(&rx_delegated, &status_delegated, None);
            drop(rx_adjudicated);
            drop(rx_delegated);
            return;
        }
    };
    if stop.load(Ordering::SeqCst) {
        drop(first);
        drain_pending_on_shutdown(&rx_adjudicated, &status_adjudicated, Some(&reinject_core));
        drain_pending_on_shutdown(&rx_delegated, &status_delegated, None);
        drop(rx_adjudicated);
        drop(rx_delegated);
        return;
    }
    // Queue 1 attaches to the freshly created `xpf-usp1` (no `IFF_TUN_EXCL`).
    let second = match open_tun_with_flags(name, true, false) {
        Ok(v) => v,
        Err(err) => {
            drop(first);
            fail_usp1_outlets(&status_adjudicated, &status_delegated, err);
            drain_pending_on_shutdown(&rx_adjudicated, &status_adjudicated, Some(&reinject_core));
            drain_pending_on_shutdown(&rx_delegated, &status_delegated, None);
            drop(rx_adjudicated);
            drop(rx_delegated);
            return;
        }
    };
    if first.1 != second.1 {
        let err = format!(
            "xpf-usp1 multi-queue TUN name changed from {} to {}",
            first.1, second.1
        );
        drop(second);
        drop(first);
        fail_usp1_outlets(&status_adjudicated, &status_delegated, err);
        drain_pending_on_shutdown(&rx_adjudicated, &status_adjudicated, Some(&reinject_core));
        drain_pending_on_shutdown(&rx_delegated, &status_delegated, None);
        drop(rx_adjudicated);
        drop(rx_delegated);
        return;
    }
    if stop.load(Ordering::SeqCst) {
        drop(second);
        drop(first);
        drain_pending_on_shutdown(&rx_adjudicated, &status_adjudicated, Some(&reinject_core));
        drain_pending_on_shutdown(&rx_delegated, &status_delegated, None);
        drop(rx_adjudicated);
        drop(rx_delegated);
        return;
    }
    let classifier = match install_queue_mark_classifier(&first.1) {
        Ok(classifier) => Arc::new(classifier),
        Err(err) => {
            drop(second);
            drop(first);
            fail_usp1_outlets(&status_adjudicated, &status_delegated, err);
            drain_pending_on_shutdown(&rx_adjudicated, &status_adjudicated, Some(&reinject_core));
            drain_pending_on_shutdown(&rx_delegated, &status_delegated, None);
            drop(rx_adjudicated);
            drop(rx_delegated);
            return;
        }
    };
    let actual_name = second.1;
    let q0_tun = Arc::new(first.0);
    let delegated_guard = DelegatedTunGuard {
        tun: second.0,
        _pin_q0: q0_tun.clone(),
        _classifier: classifier.clone(),
    };
    let adjudicated_guard = AdjudicatedTunGuard {
        tun: q0_tun,
        _classifier: classifier,
    };
    if stop.load(Ordering::SeqCst) {
        drop(delegated_guard);
        drop(adjudicated_guard);
        drain_pending_on_shutdown(&rx_adjudicated, &status_adjudicated, Some(&reinject_core));
        drain_pending_on_shutdown(&rx_delegated, &status_delegated, None);
        drop(rx_adjudicated);
        drop(rx_delegated);
        return;
    }
    // Program MTU ONCE on the shared `xpf-usp1` netdev and mirror onto both
    // queue statuses before publishing Live.
    let live_mtu = status_adjudicated.apply_mtu_status(&actual_name, mtu, set_if_mtu);
    let degraded = status_adjudicated.degraded.load(Ordering::Relaxed);
    status_delegated
        .live_mtu
        .store(live_mtu as i64, Ordering::Relaxed);
    status_delegated.degraded.store(degraded, Ordering::Relaxed);
    if degraded {
        if let Some(err) = status_adjudicated.last_error_if_set() {
            status_delegated.set_last_error(err);
        }
    }
    status_adjudicated.set_device_name(&actual_name);
    status_delegated.set_device_name(&actual_name);

    let delegated_status_for_thread = status_delegated.clone();
    let delegated_stop = stop.clone();
    let spawn_res = thread::Builder::new()
        .name("xpf-slowpath-delegated".to_string())
        .spawn(move || {
            if !delegated_stop.load(Ordering::SeqCst) {
                delegated_status_for_thread
                    .active
                    .store(true, Ordering::Relaxed);
                delegated_status_for_thread
                    .init_state
                    .store(OutletInit::Live as u8, Ordering::Release);
                run_slow_path_loop(
                    &rx_delegated,
                    &delegated_status_for_thread,
                    delegated_guard.tun.as_raw_fd(),
                    PacketQueue::Delegated,
                    None,
                    &delegated_stop,
                );
            } else {
                delegated_status_for_thread
                    .active
                    .store(false, Ordering::Relaxed);
            }
            drop(delegated_guard);
            drain_pending_on_shutdown(&rx_delegated, &delegated_status_for_thread, None);
            drop(rx_delegated);
        });
    let delegated_handle = match spawn_res {
        Ok(handle) => handle,
        Err(err) => {
            // Drop `adjudicated_guard` cleanly; `delegated_guard` was moved into
            // the failed spawn closure and already dropped q1 before q0.
            drop(adjudicated_guard);
            fail_usp1_outlets(
                &status_adjudicated,
                &status_delegated,
                format!("spawn delegated slow-path worker: {err}"),
            );
            drain_pending_on_shutdown(&rx_adjudicated, &status_adjudicated, Some(&reinject_core));
            drop(rx_adjudicated);
            return;
        }
    };
    *crate::sync_util::lock_tolerant(&delegated_handle_slot) = Some(delegated_handle);

    status_adjudicated.active.store(true, Ordering::Relaxed);
    status_adjudicated
        .init_state
        .store(OutletInit::Live as u8, Ordering::Release);

    run_slow_path_loop(
        &rx_adjudicated,
        &status_adjudicated,
        adjudicated_guard.tun.as_raw_fd(),
        PacketQueue::Adjudicated,
        Some(&reinject_core),
        &stop,
    );
    drop(adjudicated_guard);
    drain_pending_on_shutdown(&rx_adjudicated, &status_adjudicated, Some(&reinject_core));
    drop(rx_adjudicated);
}

fn abandon_queued_packet_on_shutdown(
    req: PacketRequest,
    status: &SharedStatus,
    reinject_core: Option<&Arc<ReinjectCore>>,
) {
    status.queued_packets.fetch_sub(1, Ordering::Relaxed);
    status.dropped_packets.fetch_add(1, Ordering::Relaxed);
    status
        .dropped_bytes
        .fetch_add(req.bytes.len() as u64, Ordering::Relaxed);
    if let (Some(lease), Some(core)) = (req.lease, reinject_core) {
        let _ = core.refuse_queued_for(
            req.connection_id,
            &lease,
            "slow-path shutdown".to_string(),
        );
    }
}

fn drain_pending_on_shutdown(
    rx: &Receiver<SlowPathMessage>,
    status: &SharedStatus,
    reinject_core: Option<&Arc<ReinjectCore>>,
) {
    while let Ok(msg) = rx.try_recv() {
        if let SlowPathMessage::Packet(req) = msg {
            abandon_queued_packet_on_shutdown(req, status, reinject_core);
        }
    }
}

fn run_slow_path_loop(
    rx: &Receiver<SlowPathMessage>,
    status: &Arc<SharedStatus>,
    fd: i32,
    expected_queue: PacketQueue,
    reinject_core: Option<&Arc<ReinjectCore>>,
    stop: &AtomicBool,
) {
    if stop.load(Ordering::SeqCst) {
        drain_pending_on_shutdown(rx, status, reinject_core);
        status.active.store(false, Ordering::Relaxed);
        return;
    }
    let mut mode = match crate::io_uring_write::RingWriter::new(256) {
        Ok(ring) => {
            status.set_mode("io_uring");
            WriteMode::IoUring(ring)
        }
        Err(err) => {
            status.set_mode("sync");
            status.set_last_error(format!("slow-path io_uring unavailable: {err}"));
            WriteMode::SyncFallback
        }
    };

    loop {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let msg = match rx.recv() {
            Ok(msg) => msg,
            Err(_) => break,
        };
        let req = match msg {
            SlowPathMessage::Shutdown => break,
            SlowPathMessage::Packet(req) => req,
        };
        if stop.load(Ordering::SeqCst) {
            abandon_queued_packet_on_shutdown(req, status, reinject_core);
            break;
        }
        status.queued_packets.fetch_sub(1, Ordering::Relaxed);
        if req.queue != expected_queue {
            status.dropped_packets.fetch_add(1, Ordering::Relaxed);
            status
                .dropped_bytes
                .fetch_add(req.bytes.len() as u64, Ordering::Relaxed);
            continue;
        }
        // The q0 lease check is the authorization linearization point:
        // immediately before entering the TUN write, never at admission.
        let lease = req.lease;
        if let Some(lease) = lease {
            let pre = reinject_core
                .map(|core| core.pre_write_check_for(req.connection_id, &lease))
                .unwrap_or(crate::slowpath_reinject_9506::PreWrite::Unknown);
            if !matches!(pre, crate::slowpath_reinject_9506::PreWrite::Proceed) {
                status.dropped_packets.fetch_add(1, Ordering::Relaxed);
                status
                    .dropped_bytes
                    .fetch_add(req.bytes.len() as u64, Ordering::Relaxed);
                continue;
            }
        }
        // The owned packet buffer MOVES into the write path. In io_uring mode
        // a deferred outcome moves it into the ring's in-flight registry.
        let bytes_len = req.bytes.len();
        let (outcome, leased_verdict) = if lease.is_some() {
            let (verdict, outcome) = write_packet_with_lease(&mut mode, fd, req.bytes);
            (outcome, Some(verdict))
        } else {
            (write_packet_with_mode(&mut mode, fd, req.bytes), None)
        };
        if let (Some(lease), Some(verdict), Some(core)) =
            (lease, leased_verdict, reinject_core)
        {
            // No post-write epoch check: a definitive full-frame success
            // after WRITE_STARTED is the REINJECT COMMIT point.
            core.resolve_write_for(req.connection_id, &lease, verdict);
        }
        apply_slowpath_outcome(outcome, &mut mode, bytes_len, status);
    }
    // Drain/close io_uring while the caller's TUN guard still holds `fd` open,
    // THEN abandon any remaining buffered packets in memory without writing to
    // the TUN so teardown finishes promptly and armed #9506 leases receive an
    // immediate fail-closed Refused terminal (#19323). The caller performs one
    // final drain after closing `fd` and immediately drops `rx`.
    drop(mode);
    drain_pending_on_shutdown(rx, status, reinject_core);
    status.active.store(false, Ordering::Relaxed);
}

/// The fate of ONE slow-path packet write, separating PACKET-TRANSFER CERTAINTY
/// from io_uring RING HEALTH (#5172).
///
/// The two axes are independent:
///   * `result` — did THIS packet reach the TUN (`Ok`, counted as injected) or
///     was it dropped (`Err`, counted as a write error + drop). This is the
///     #2477 per-call decision: an io_uring failure that put nothing on the
///     device is rescued by a synchronous write; an ambiguous/partial one is
///     dropped (NO-RETRY — re-sending could double-transmit).
///   * `ring_terminal` — is the io_uring ring itself durably broken, so the
///     worker must stop submitting to it for the rest of its life. Set ONLY for
///     a non-`safe_to_retry` io_uring failure (an ambiguous submit/reap — the
///     ring is wedged; a packet-fd short write cannot occur on an atomic TUN
///     write, so this variant means the ring, not the packet). A transient
///     `NothingWritten` failure that the sync fallback rescued does NOT set it
///     (keep io_uring, do not demote on a momentary blip).
struct SlowPathWriteOutcome {
    result: Result<(), String>,
    ring_terminal: bool,
    /// The io_uring error that triggered the demotion, formatted for the status
    /// `last_error` so an operator can see WHY the ring was retired. `Some` iff
    /// `ring_terminal`.
    demotion_cause: Option<String>,
}

/// Write one packet under the current [`WriteMode`], returning a structured
/// outcome (packet fate + ring health). The io_uring arm classifies a runtime
/// ring failure via [`classify_io_uring_write`]; the sync arm can never fail the
/// ring, so it is always healthy.
fn write_packet_with_mode(mode: &mut WriteMode, fd: i32, bytes: Vec<u8>) -> SlowPathWriteOutcome {
    match mode {
        WriteMode::IoUring(ring) => {
            // Move the owned buffer into the ring. A stream write to the packet
            // TUN (no file offset). On a Deferred outcome the ring KEEPS the
            // buffer in its in-flight registry (never freed while an SQE may
            // reference it, #5800); a NothingWritten hands it back for the
            // synchronous fallback.
            let result = ring.write(fd, bytes, false, "slow-path");
            classify_io_uring_write(result, |b| write_packet_sync(fd, &b))
        }
        WriteMode::SyncFallback => SlowPathWriteOutcome {
            result: write_packet_sync(fd, &bytes),
            ring_terminal: false,
            demotion_cause: None,
        },
    }
}
/// Lease-aware writer preserving the structural io_uring taxonomy. The legacy
/// writer remains untouched for lease=None calls; this arm converts the
/// classifier's verdict to the old status outcome only after classification.
fn write_packet_with_lease(
    mode: &mut WriteMode,
    fd: i32,
    bytes: Vec<u8>,
) -> (TransferVerdict, SlowPathWriteOutcome) {
    match mode {
        WriteMode::IoUring(ring) => {
            let result = ring.write(fd, bytes, false, "slow-path");
            let leased =
                classify_leased_write(result, |buffer| sync_classified_verdict(fd, &buffer));
            let legacy = leased_outcome_to_status(
                &leased.verdict,
                leased.ring_terminal,
                leased.demotion_cause.clone(),
            );
            (leased.verdict, legacy)
        }
        WriteMode::SyncFallback => {
            let classified = write_packet_sync_classified(fd, &bytes);
            let verdict = classified_verdict(&classified);
            let status = classified_outcome_to_status(classified);
            (verdict, status)
        }
    }
}

#[derive(Debug)]
enum SyncWriteOutcome {
    Written(u32),
    NothingWritten(String),
    Transferred(String),
}

fn write_packet_sync_classified(fd: i32, bytes: &[u8]) -> SyncWriteOutcome {
    let len = bytes.len();
    loop {
        let rc = unsafe { libc::write(fd, bytes.as_ptr().cast::<libc::c_void>(), len) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return SyncWriteOutcome::NothingWritten(format!("slow-path write: {err}"));
        }
        let count = rc as usize;
        if count == len {
            return SyncWriteOutcome::Written(len as u32);
        }
        if count == 0 {
            return SyncWriteOutcome::NothingWritten(
                "slow-path short write on packet fd: 0".to_string(),
            );
        }
        return SyncWriteOutcome::Transferred(format!(
            "slow-path short write on packet fd: wrote {count} of {len} bytes"
        ));
    }
}

fn classified_verdict(outcome: &SyncWriteOutcome) -> TransferVerdict {
    match outcome {
        SyncWriteOutcome::Written(bytes) => TransferVerdict::Written { bytes: *bytes },
        SyncWriteOutcome::NothingWritten(reason) => TransferVerdict::Refused {
            reason: reason.clone(),
        },
        SyncWriteOutcome::Transferred(reason) => TransferVerdict::Uncertain {
            reason: reason.clone(),
        },
    }
}

fn sync_classified_verdict(fd: i32, bytes: &[u8]) -> TransferVerdict {
    match write_packet_sync_classified(fd, bytes) {
        SyncWriteOutcome::Written(bytes) => TransferVerdict::Written { bytes },
        SyncWriteOutcome::NothingWritten(reason) => TransferVerdict::Refused { reason },
        SyncWriteOutcome::Transferred(reason) => TransferVerdict::Uncertain { reason },
    }
}

fn classified_outcome_to_status(outcome: SyncWriteOutcome) -> SlowPathWriteOutcome {
    let result = match outcome {
        SyncWriteOutcome::Written(_) => Ok(()),
        SyncWriteOutcome::NothingWritten(reason) => Err(reason),
        SyncWriteOutcome::Transferred(reason) => Err(reason),
    };
    SlowPathWriteOutcome {
        result,
        ring_terminal: false,
        demotion_cause: None,
    }
}

fn leased_outcome_to_status(
    verdict: &TransferVerdict,
    ring_terminal: bool,
    demotion_cause: Option<String>,
) -> SlowPathWriteOutcome {
    let result = match verdict {
        TransferVerdict::Written { .. } => Ok(()),
        TransferVerdict::Refused { reason } | TransferVerdict::Uncertain { reason } => {
            Err(reason.clone())
        }
        TransferVerdict::Fenced => Err("fenced".to_string()),
        TransferVerdict::Denied => Err("denied".to_string()),
        TransferVerdict::Accepted => Ok(()),
        TransferVerdict::WouldReinject | TransferVerdict::WouldPermit => Ok(()),
    };
    SlowPathWriteOutcome {
        result,
        ring_terminal,
        demotion_cause,
    }
}
/// Classify a single io_uring [`WriteResult`] into a [`SlowPathWriteOutcome`]
/// (#5172 + #5800). Separates packet-transfer certainty (the #2477 sync-fallback
/// decision) from ring health, and distinguishes the four outcomes the acceptance
/// criteria require: successful completion, deferred in-flight ownership,
/// cancellation/partial transfer, and fatal ring teardown.
///
///   * `Done` — delivered via io_uring; ring healthy. No sync fallback.
///   * `NothingWritten` — nothing reached the TUN (submit-queue full, a per-packet
///     completion error, a zero-byte completion, or id-space exhaustion). The
///     returned buffer feeds a synchronous retry that rescues THIS packet.
///     TRANSIENT: keep io_uring mode (do not demote on a momentary blip, #2477).
///   * `Transferred` — a packet-fd partial write: `0 < n < len` bytes are already
///     on the TUN and the CQE was REAPED (terminal, buffer safe). Re-sending the
///     whole packet would duplicate it → DROP, no sync retry. The ring reaped
///     cleanly, so it is NOT demoted.
///   * `Deferred` — the op did NOT reach a reaped terminal state, so the buffer
///     has been MOVED into the ring's in-flight registry (retained, not freed) and
///     the packet did not reliably reach the TUN → DROP (no sync retry; the write
///     may be in flight). A FATAL ring (dead fd, `fatal_ring = true`) is TERMINAL
///     — demote to sync so later packets stop hitting a dead ring. A bare
///     retry-ceiling storm (`fatal_ring = false`) keeps io_uring: the ring is
///     otherwise healthy and the parked buffer is reclaimed on a later write's
///     reap.
///
/// The `sync_fallback` thunk receives the handed-back buffer (only the
/// `NothingWritten` arm invokes it). Factored so the classification is
/// unit-testable without a live ring or TUN.
fn classify_io_uring_write<F>(result: WriteResult, sync_fallback: F) -> SlowPathWriteOutcome
where
    F: FnOnce(Vec<u8>) -> Result<(), String>,
{
    match result {
        WriteResult::Done(_bytes) => SlowPathWriteOutcome {
            result: Ok(()),
            ring_terminal: false,
            demotion_cause: None,
        },
        WriteResult::NothingWritten(bytes, _msg) => SlowPathWriteOutcome {
            // Nothing on the fd — the sync fallback rescues this packet from the
            // returned buffer. The ring stays live (transient, not a demotion).
            result: sync_fallback(bytes),
            ring_terminal: false,
            demotion_cause: None,
        },
        WriteResult::Transferred(_bytes, msg) => SlowPathWriteOutcome {
            // Bytes already on the TUN (reaped, terminal). Drop, never re-send.
            // The ring is healthy — not a demotion.
            result: Err(msg),
            ring_terminal: false,
            demotion_cause: None,
        },
        WriteResult::Deferred {
            id,
            message,
            fatal_ring,
        } => {
            // The buffer is parked in the ring's registry (retained, not freed);
            // `id` identifies the parked in-flight write so an operator can
            // correlate it with the teardown drain. Only a FATAL ring demotes; a
            // retry-ceiling storm keeps io_uring.
            let message = format!("{message} (in-flight id {id}, buffer retained)");
            let demotion_cause = fatal_ring
                .then(|| format!("slow-path io_uring ring failure, demoting to sync: {message}"));
            SlowPathWriteOutcome {
                result: Err(message),
                ring_terminal: fatal_ring,
                demotion_cause,
            }
        }
    }
}

/// Apply a [`SlowPathWriteOutcome`] to the worker's shared status and, on a
/// TERMINAL ring failure, demote the write mode ONCE (#5172). This is the
/// runtime-demotion chokepoint, mirroring `state_writer::apply_outcome` (#2958):
///
///   * On `ring_terminal`, if still in io_uring mode, retire the ring
///     ([`retire_ring_to_sync`]) and flip the reported `mode` to `"sync"`. Every
///     later packet then takes the sync branch directly, never re-submitting to
///     the broken ring — the fix for the "every packet retries the broken ring"
///     degradation. The demotion is PERMANENT (no cooldown re-promotion — avoids
///     flapping). Unlike `state_writer`, the slow path's `active` flag tracks
///     TUN/worker liveness (not io_uring), so it is left untouched — the path is
///     still active, just in sync mode.
///   * Counters mirror the pre-#5172 loop exactly: `Ok` → injected; `Err` →
///     write error + drop, with `last_error` set. On a demotion the more useful
///     `demotion_cause` (which embeds the ring error) is recorded last.
///
/// Extracting this lets a unit test drive the exact demotion (fail-on-revert):
/// remove the `*mode = SyncFallback` assignment and the mode stays io_uring.
fn apply_slowpath_outcome(
    outcome: SlowPathWriteOutcome,
    mode: &mut WriteMode,
    bytes_len: usize,
    status: &SharedStatus,
) {
    if outcome.ring_terminal && matches!(mode, WriteMode::IoUring(_)) {
        retire_ring_to_sync(mode);
        status.set_mode("sync");
    }
    match &outcome.result {
        Ok(()) => {
            status.injected_packets.fetch_add(1, Ordering::Relaxed);
            status
                .injected_bytes
                .fetch_add(bytes_len as u64, Ordering::Relaxed);
        }
        Err(err) => {
            status.write_errors.fetch_add(1, Ordering::Relaxed);
            status.dropped_packets.fetch_add(1, Ordering::Relaxed);
            status
                .dropped_bytes
                .fetch_add(bytes_len as u64, Ordering::Relaxed);
            status.set_last_error(err.clone());
        }
    }
    // Record the demotion cause LAST so it overrides the generic drop error as
    // `last_error`: an operator inspecting status sees WHY io_uring was retired.
    if let Some(cause) = outcome.demotion_cause {
        status.set_last_error(cause);
    }
}

/// Retire the io_uring ring to [`WriteMode::SyncFallback`] (#5172 + #5800).
///
/// Overwriting `*mode` DROPS the [`RingWriter`], whose `Drop` runs a bounded
/// teardown drain (submit an AsyncCancel per still-in-flight entry, observe each
/// target write's terminal CQE) and then closes the ring fd. The drain is the
/// synchronous proof: every buffer it releases is provably unreferenced, which
/// is the parked-buffer case the pre-#5800 code could not cover. A straggler the
/// drain could NOT prove terminal is retained and freed only when the in-flight
/// registry drops, which field order puts after the ring fd close — a
/// best-effort narrowing of the window, not a barrier, because the fd close only
/// queues the kernel's asynchronous `io_ring_exit_work` (#6168; see the
/// `io_uring_write` module doc). No re-promotion (avoids flapping).
fn retire_ring_to_sync(mode: &mut WriteMode) {
    *mode = WriteMode::SyncFallback;
}

fn write_packet_sync(fd: i32, bytes: &[u8]) -> Result<(), String> {
    write_packet_atomic(bytes.len(), |buf_len| {
        // SAFETY: `bytes` is a valid slice for `buf_len` bytes; `fd` is the TUN
        // fd owned by the worker. Always writes from offset 0 — a TUN write is
        // one packet, never a partial-offset resubmit.
        unsafe { libc::write(fd, bytes.as_ptr().cast::<libc::c_void>(), buf_len) }
    })
}

/// Write one whole packet to a packet-oriented fd (the TUN device).
///
/// A TUN/TAP fd is datagram-like: each successful `write()` injects exactly one
/// L3 packet. There is no byte-stream resume — re-writing a "remainder" after a
/// short count would inject the leftover bytes as a SECOND, malformed packet
/// (#2407). So this never advances an offset:
///
///   * `EINTR` — the write never started; retry the WHOLE packet.
///   * full count (`rc == len`) — success.
///   * partial (`0 < rc < len`) — the packet is unsendable as written and a
///     resubmit would corrupt the stream; DROP it (return `Err`, which the
///     caller counts as a dropped packet + write error).
///   * `rc == 0` or `rc < 0` (any other errno, incl. `EAGAIN`) — `Err` (drop).
///
/// `writer(len)` performs one `write(fd, buf, len)` and returns its raw result,
/// mirroring `libc::write`: a non-negative byte count on success, or `-1` on
/// error with `errno` set separately (the unit-test seam sets `errno`
/// explicitly). On a `-1` return `write_packet_atomic` reads `errno` via
/// `io::Error::last_os_error()` to distinguish `EINTR` (retry the whole packet)
/// from a hard error (drop). It is a seam so the short-count / EINTR behaviour
/// is unit-testable without a real fd.
fn write_packet_atomic<F>(len: usize, mut writer: F) -> Result<(), String>
where
    F: FnMut(usize) -> isize,
{
    loop {
        let rc = writer(len);
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                // The write was interrupted before transferring any bytes;
                // retry the whole packet from offset 0.
                continue;
            }
            return Err(format!("slow-path write: {err}"));
        }
        let n = rc as usize;
        if n == len {
            return Ok(());
        }
        // A short or zero count on a packet device: the packet cannot be
        // resumed (re-writing bytes[n..] would inject a corrupt packet), so
        // drop it. This is unexpected for a valid TUN write; dropping avoids
        // corrupting the device stream.
        return Err(format!(
            "slow-path short write on packet fd: wrote {n} of {len} bytes (packet dropped)"
        ));
    }
}

/// Bound on the WouldBlock/EAGAIN retry spin for a NON-BLOCKING packet fd
/// (#2438). The WG/GRE local-delivery TUN fds are opened `O_NONBLOCK`, so a
/// transient EAGAIN is normal backpressure, not an anomaly — we retry the
/// WHOLE packet rather than drop it. But the retry must be bounded so a
/// genuinely stuck device (full kernel TUN queue with no drainer) cannot wedge
/// the delivery thread in an unbounded busy-spin. After this many EAGAINs we
/// give up and drop the single packet (counted by the caller); the next packet
/// gets a fresh budget. The TUN egress queue is drained by the kernel routing
/// stack, so in practice EAGAIN clears within a few iterations.
const NONBLOCK_WOULDBLOCK_RETRY_BUDGET: u32 = 1024;

/// Synthetic errno for the exhausted-WouldBlock-budget drop (#2438) so the
/// caller's fatal-errno classifier sees a NON-fatal, per-packet condition
/// (matching how a real transient EAGAIN would be classified) rather than a
/// hard fd-death code. `ENOBUFS` is the natural "queue full, packet dropped"
/// errno and is non-fatal in the WG/GRE write predicates.
const WOULDBLOCK_EXHAUSTED_ERRNO: i32 = libc::ENOBUFS;

/// #7174 M05: how long one WouldBlock wait blocks on POLLOUT, in milliseconds.
///
/// Short on purpose. `NONBLOCK_WOULDBLOCK_RETRY_BUDGET` bounds how MANY waits a
/// single packet may make, so this bounds how long each one costs — and the
/// product is the worst case a genuinely wedged device can hold the delivery
/// thread. A longer slice would swap the CPU-burn this fixes for
/// head-of-line blocking, which is the same defect wearing different clothes.
const NONBLOCK_WOULDBLOCK_POLL_SLICE_MS: i32 = 1;

/// Write one whole packet to a NON-BLOCKING packet-oriented fd (the WG/GRE
/// local-delivery TUN devices, opened `O_NONBLOCK`).
///
/// This is the non-blocking sibling of `write_packet_atomic` (#2438). The
/// packet-device semantics are identical — each `write()` injects exactly one
/// L3 packet, there is NO byte-stream resume, so a "remainder" write of
/// `buf[n..]` after a short count would inject the leftover bytes as a SECOND,
/// malformed packet (the #2407 corruption that std `Write::write_all` causes on
/// a packet fd). The ONE behavioural difference from the blocking helper is the
/// EAGAIN/`WouldBlock` arm:
///
///   * `EINTR` — the write never started; retry the WHOLE packet.
///   * `WouldBlock`/`EAGAIN` — the fd is non-blocking and the TUN queue is
///     momentarily full; this is legitimate backpressure, NOT a per-packet
///     fault. Retry the WHOLE packet (never `buf[n..]`), bounded by
///     `NONBLOCK_WOULDBLOCK_RETRY_BUDGET` so a stuck device cannot wedge the
///     thread. On the (blocking) slow path #2407 dropped here because EAGAIN
///     could not legitimately occur on its blocking fd — dropping here would
///     lose packets under load, which is exactly the #2438 bug.
///   * full count (`rc == len`) — success.
///   * partial (`0 < rc < len`) — the packet is unsendable as written and a
///     resubmit would corrupt the device stream; DROP it (Err — counted as a
///     dropped packet + write error). Never resume `buf[n..]`.
///   * `rc == 0` or any other negative errno — `Err` (drop).
///
/// Returns the underlying `io::Error` on failure so the caller's fatal-errno
/// classifier (`local_tunnel_write_error_is_fatal`) keeps working. The
/// exhausted-budget drop surfaces as `ENOBUFS` (non-fatal — drop the packet,
/// keep the thread).
///
/// `writer(len)` performs one `write(fd, buf, len)` and returns its raw result
/// (mirroring `libc::write`: a byte count on success, `-1` with `errno` set on
/// error). It is a seam so the short-count / EINTR / EAGAIN behaviour is
/// unit-testable without a real non-blocking fd.
fn write_packet_atomic_nonblocking<F, W>(
    len: usize,
    mut writer: F,
    mut wait_writable: W,
) -> io::Result<()>
where
    F: FnMut(usize) -> isize,
    W: FnMut(),
{
    let mut wouldblock_retries: u32 = 0;
    loop {
        let rc = writer(len);
        if rc < 0 {
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::Interrupted => {
                    // Interrupted before any byte transferred; retry the whole
                    // packet from offset 0. Does NOT consume the WouldBlock
                    // budget (a distinct, non-backpressure condition).
                    continue;
                }
                io::ErrorKind::WouldBlock => {
                    // Non-blocking fd backpressure: the TUN queue is full right
                    // now. Retry the WHOLE packet — never a partial offset.
                    // Bounded so a wedged device cannot spin forever.
                    wouldblock_retries += 1;
                    if wouldblock_retries > NONBLOCK_WOULDBLOCK_RETRY_BUDGET {
                        return Err(io::Error::from_raw_os_error(WOULDBLOCK_EXHAUSTED_ERRNO));
                    }
                    // #7174 M05: WAIT for the device instead of asking it again
                    // immediately. This arm used to be a bare `continue`, so a
                    // full TUN queue produced up to
                    // NONBLOCK_WOULDBLOCK_RETRY_BUDGET back-to-back EAGAIN
                    // syscalls before the packet was dropped — a tight spin
                    // burning a core under sustained backpressure, and doing it
                    // once per dropped packet.
                    //
                    // The wait is INJECTED rather than done here because this
                    // function is deliberately fd-free so it can be unit-tested
                    // without a real non-blocking device (#2438). Keeping that
                    // property is why it is a second closure and not a poll()
                    // call: a test supplies a counting no-op and can assert the
                    // wait actually happened, which a poll buried in here could
                    // not be asked about.
                    wait_writable();
                    continue;
                }
                _ => return Err(err),
            }
        }
        let n = rc as usize;
        if n == len {
            return Ok(());
        }
        // A short or zero count on a packet device: the packet cannot be
        // resumed (re-writing bytes[n..] would inject a corrupt packet), so
        // drop it. Unexpected for a valid TUN write — dropping avoids
        // corrupting the device stream (the #2438 / #2407 corruption). Use
        // EMSGSIZE so the caller classifies it as a non-fatal per-packet
        // rejection (drop + count), never as fatal fd death.
        return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
    }
}

/// Write one whole packet to a NON-BLOCKING TUN fd (#2438), wrapping
/// `write_packet_atomic_nonblocking` around a real `libc::write`. Used by the
/// WG decap inner-delivery path (`coordinator/wg_control/dispatch.rs`) and the
/// GRE local-origin delivery path (`tunnel.rs`), both of which open their TUN
/// `O_NONBLOCK`.
/// Replaces std `Write::write_all`, whose stream-resume loop corrupts a packet
/// device on a short count.
pub(crate) fn write_packet_nonblocking(fd: i32, bytes: &[u8]) -> io::Result<()> {
    write_packet_atomic_nonblocking(
        bytes.len(),
        |buf_len| {
            // SAFETY: `bytes` is a valid slice for `buf_len` bytes; `fd` is the
            // TUN fd owned by the caller's thread. Always writes from offset 0
            // — a TUN write is one packet, never a partial-offset resubmit.
            unsafe { libc::write(fd, bytes.as_ptr().cast::<libc::c_void>(), buf_len) }
        },
        || {
            // #7174 M05: block briefly until the device can accept a write,
            // instead of re-asking immediately. POLLOUT is the primitive that
            // answers exactly the question EAGAIN raised.
            //
            // The slice is deliberately SHORT (1 ms). The retry budget bounds
            // the number of waits, so the slice bounds the worst case a wedged
            // device can cost this delivery thread — 1 ms x budget — and a
            // longer slice would trade a CPU-burn problem for a
            // head-of-line-blocking one. Under real backpressure the kernel
            // routing stack drains the TUN in far less than a slice, so the
            // common case returns immediately and adds no latency.
            //
            // A poll error is deliberately ignored: it degrades to the previous
            // immediate-retry behaviour, which is bounded by the same budget, so
            // there is nothing safer to do here than try the write again.
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            // SAFETY: `pfd` is a valid, initialised pollfd for the caller-owned
            // fd; poll does not retain the pointer.
            unsafe { libc::poll(&mut pfd, 1, NONBLOCK_WOULDBLOCK_POLL_SLICE_MS) };
        },
    )
}

pub(crate) fn open_tun(name: &str) -> Result<(std::fs::File, String), String> {
    open_tun_with_flags(name, false, false)
}
/// #10805: determine whether this process can attach to a TUN device.
///
/// Coordinator tests that assert a thread exits because opening its TUN fails
/// are only valid where `TUNSETIFF` is denied. Probe the capability with a
/// uniquely named, non-persistent device; dropping the file closes and removes
/// that temporary device; the probe never brings it up or persists it.
#[cfg(test)]
pub(crate) fn tun_creation_usable() -> bool {
    let Ok(tun) = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC)
        .open("/dev/net/tun")
    else {
        return false;
    };
    static NEXT_PROBE_ID: AtomicU64 = AtomicU64::new(0);
    let probe_id = NEXT_PROBE_ID.fetch_add(1, Ordering::Relaxed) & 0x00ff_ffff;
    let name = format!("x{:x}{probe_id:06x}", std::process::id());
    let Ok(mut ifr) = IfReq::new(&name, IFF_TUN | IFF_NO_PI) else {
        return false;
    };
    let rc = unsafe { libc::ioctl(tun.as_raw_fd(), TUNSETIFF, &mut ifr) };
    rc == 0
}

fn open_tun_with_flags(
    name: &str,
    multi_queue: bool,
    exclusive: bool,
) -> Result<(std::fs::File, String), String> {
    // O_CLOEXEC so the TUN fd is NOT inherited by any child process xpfd execs
    // (frr-reload, ip, sysctl helpers, etc.) — a leaked TUN fd in a child both
    // wastes a descriptor and pins the device open past helper exit (#2480).
    let tun = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC)
        .open("/dev/net/tun")
        .map_err(|e| format!("open /dev/net/tun: {e}"))?;
    let flags = tun_set_iff_flags(multi_queue, exclusive);
    let mut ifr = IfReq::new(name, flags)?;
    let rc = unsafe { libc::ioctl(tun.as_raw_fd(), TUNSETIFF, &mut ifr) };
    if rc < 0 {
        return Err(format!(
            "TUNSETIFF {}: {}",
            name,
            io::Error::last_os_error()
        ));
    }
    let actual_name = ifr.name_string();
    set_if_up(&actual_name)?;
    // Slow-path injected IPv4 replies arrive on the TUN device, but their
    // reverse route still points at the real egress interface. Disable
    // per-device rp_filter so the kernel accepts those packets.
    set_ipv4_sysctl(&actual_name, "rp_filter", "0")?;
    // The kernel computes the effective rp_filter as max(conf/all, conf/dev).
    // Do not mutate the host-global knob; emit the existing bringup warning.
    let all_rpf = read_all_rp_filter(ALL_RP_FILTER_PATH);
    if let Some(line) = rp_filter_all_warning(&actual_name, all_rpf) {
        eprintln!("{line}");
    }
    Ok((tun, actual_name))
}

/// Production default path to the host-global IPv4 reverse-path-filter sysctl.
/// `read_all_rp_filter` takes the path as a parameter, so tests pass their own
/// temp-file path directly; this constant is only the live-`/proc` default that
/// `open_tun` reads.
const ALL_RP_FILTER_PATH: &str = "/proc/sys/net/ipv4/conf/all/rp_filter";

/// Read the integer value of `conf/all/rp_filter` from `path`. Returns `None`
/// if the file is missing or unparsable (treated as "cannot determine, do not
/// warn") so a read failure never produces a spurious warning.
fn read_all_rp_filter(path: &str) -> Option<i32> {
    let raw = std::fs::read_to_string(path).ok()?;
    raw.trim().parse::<i32>().ok()
}

/// Decide whether to warn that a non-zero conf/all/rp_filter will drop
/// slow-path reinjection.
///
/// The kernel uses max(conf/all/rp_filter, conf/<dev>/rp_filter), so a non-zero
/// conf/all/rp_filter defeats reverse-path acceptance on the slow-path TUN
/// regardless of the per-device value. The message states the hazard from the
/// all-knob directly (it does NOT assert that the per-device 0 was written), so
/// it is accurate whether or not the per-device write succeeded. Returns
/// `Some(warning_line)` when `all_rpf` is a known non-zero value, `None` when
/// it is 0 or unknown. Seamed (takes the already-read value) so it is
/// unit-testable without touching live /proc.
fn rp_filter_all_warning(dev: &str, all_rpf: Option<i32>) -> Option<String> {
    match all_rpf {
        Some(v) if v != 0 => Some(format!(
            "xpf-ha: WARNING net.ipv4.conf.all.rp_filter={v} is non-zero; the \
             kernel uses max(all,dev) so slow-path reinjected IPv4 packets on \
             TUN {dev} will be SILENTLY DROPPED until \
             'sysctl -w net.ipv4.conf.all.rp_filter=0' is set (#2378)"
        )),
        _ => None,
    }
}

/// Run an ioctl on `sock`, capture its errno, THEN close `sock` (#2479).
///
/// Returns `(ioctl_rc, ioctl_err, close_rc)`. The ioctl's `io::Error` is
/// captured BEFORE `close()` runs, so a caller reporting `ioctl_err` always
/// sees the ioctl's failure — never the errno a failing `close()` would leave
/// behind. The fd is always closed (no leak) even when the ioctl failed.
///
/// `ioctl_fn` receives the fd and must return the raw ioctl return code; the
/// thread-local errno it leaves is what gets captured.
#[inline]
fn ioctl_then_close(
    sock: libc::c_int,
    ioctl_fn: impl FnOnce(libc::c_int) -> libc::c_int,
) -> (libc::c_int, io::Error, libc::c_int) {
    let rc = ioctl_fn(sock);
    // Capture immediately, before close() can touch errno.
    let err = io::Error::last_os_error();
    let close_rc = unsafe { libc::close(sock) };
    (rc, err, close_rc)
}

fn set_if_up(name: &str) -> Result<(), String> {
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if sock < 0 {
        return Err(format!(
            "open control socket: {}",
            io::Error::last_os_error()
        ));
    }
    let mut ifr = IfReq::new(name, 0)?;
    let get_rc = unsafe { libc::ioctl(sock, libc::SIOCGIFFLAGS, &mut ifr) };
    if get_rc < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(sock) };
        return Err(format!("SIOCGIFFLAGS {}: {err}", name));
    }
    let flags = unsafe { ifr.ifru.flags } | (libc::IFF_UP as libc::c_short);
    ifr.ifru.flags = flags;
    // #2479: capture the ioctl's errno BEFORE close(). close() is a syscall
    // that can overwrite thread-local errno (success leaves it untouched per
    // POSIX, but a failing close sets EBADF), so reading last_os_error() after
    // close risks reporting close's errno, not the ioctl's failure. The seam
    // captures-then-closes in one place; mirrors the SIOCGIFFLAGS
    // capture-before-close above.
    let (set_rc, set_err, close_rc) = ioctl_then_close(sock, |s| unsafe {
        libc::ioctl(s, libc::SIOCSIFFLAGS, &ifr)
    });
    if set_rc < 0 {
        return Err(format!("SIOCSIFFLAGS {}: {}", name, set_err));
    }
    if close_rc < 0 {
        return Err(format!(
            "close control socket: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Program the MTU on a TUN device via `SIOCSIFMTU` (#2408).
///
/// `mtu` must be > 0; a non-positive value is a programming error and is
/// rejected without touching the device. Returns `Err` (caller logs and
/// continues) on socket/ioctl failure.
pub(crate) fn set_if_mtu(name: &str, mtu: i32) -> Result<(), String> {
    if mtu <= 0 {
        return Err(format!("invalid MTU {mtu} for {name}"));
    }
    // Build the ifreq BEFORE opening the socket so an invalid-name early
    // return does not leak the control-socket fd (Copilot #2439).
    let mut ifr = IfReq::new(name, 0)?;
    ifr.ifru.mtu = mtu as libc::c_int;
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if sock < 0 {
        return Err(format!(
            "open control socket: {}",
            io::Error::last_os_error()
        ));
    }
    // #2479: capture the ioctl's errno BEFORE close() via the shared seam
    // (see set_if_up). A failing close() would otherwise clobber errno and we
    // would report close's failure instead of the ioctl's.
    let (set_rc, set_err, close_rc) =
        ioctl_then_close(sock, |s| unsafe { libc::ioctl(s, libc::SIOCSIFMTU, &ifr) });
    if set_rc < 0 {
        return Err(format!("SIOCSIFMTU {} mtu={}: {}", name, mtu, set_err));
    }
    if close_rc < 0 {
        return Err(format!(
            "close control socket: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn set_ipv4_sysctl(iface: &str, key: &str, value: &str) -> Result<(), String> {
    let path = format!("/proc/sys/net/ipv4/conf/{iface}/{key}");
    std::fs::write(&path, value).map_err(|e| format!("write {path}: {e}"))
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IfMap {
    mem_start: libc::c_ulong,
    mem_end: libc::c_ulong,
    base_addr: libc::c_ushort,
    irq: libc::c_uchar,
    dma: libc::c_uchar,
    port: libc::c_uchar,
    _pad: [libc::c_uchar; 3],
}

#[repr(C)]
union Ifru {
    flags: libc::c_short,
    _addr: libc::sockaddr,
    _ifindex: libc::c_int,
    mtu: libc::c_int,
    _map: IfMap,
}

#[repr(C)]
struct IfReq {
    ifr_name: [libc::c_char; libc::IFNAMSIZ],
    ifru: Ifru,
}

impl IfReq {
    fn new(name: &str, flags: libc::c_short) -> Result<Self, String> {
        // Initialize every ioctl input byte, not just the flags field: the
        // kernel ifreq union is 24 bytes because it includes struct ifmap.
        let mut ifr = Self {
            ifr_name: [0; libc::IFNAMSIZ],
            ifru: Ifru {
                _map: IfMap {
                    mem_start: 0,
                    mem_end: 0,
                    base_addr: 0,
                    irq: 0,
                    dma: 0,
                    port: 0,
                    _pad: [0; 3],
                },
            },
        };
        ifr.ifru.flags = flags;
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() >= libc::IFNAMSIZ {
            return Err(format!("invalid interface name {}", name));
        }
        for (idx, byte) in bytes.iter().enumerate() {
            ifr.ifr_name[idx] = *byte as libc::c_char;
        }
        Ok(ifr)
    }

    fn name_string(&self) -> String {
        let len = self
            .ifr_name
            .iter()
            .position(|c| *c == 0)
            .unwrap_or(self.ifr_name.len());
        self.ifr_name[..len]
            .iter()
            .map(|c| *c as u8)
            .collect::<Vec<_>>()
            .into_iter()
            .map(char::from)
            .collect()
    }
}

#[cfg(test)]
#[path = "slowpath_tests.rs"]
mod tests;
