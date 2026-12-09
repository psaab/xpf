use super::{
    BindingStatus, ConfigSnapshot, ExceptionStatus, HAGroupStatus, InjectPacketRequest,
    InterfaceSnapshot, PacketResolution, SessionDeltaInfo, ZoneSnapshot,
};
use crate::nat::{
    DnatTable, NatDecision, SourceNatFailure, SourceNatLookup, SourceNatRule, StaticNatTable,
    parse_source_nat_rules_with_previous, rollback_source_nat_allocation_for_worker,
};
// #9902 review: `match_source_nat` is #[cfg(test)]-gated (Untracked
// allocator) — this import exists only for the test-only
// `match_source_nat_for_flow` helper below it in `forwarding/nat.rs`.
#[cfg(test)]
use crate::nat::match_source_nat;
use crate::nat64::{Nat64ReverseInfo, Nat64State};
use crate::nptv6::Nptv6State;
use crate::policy::{
    AppCatalog, PolicyAction, PolicyCounterStore, PolicyState, parse_policy_state_with_counters_and_functional,
};
#[cfg(test)]
use crate::policy::evaluate_policy;
use crate::prefix::{PrefixV4, PrefixV6};
use crate::screen::{
    UnresolvedProfileRef, ScreenProfile, ScreenState, ScreenVerdict, extract_screen_info,
};
#[cfg(test)]
use crate::session::SessionInstall;
use crate::session::{
    ForwardSessionMatch, SessionDecision, SessionDelta, SessionDeltaKind, SessionKey, SessionLookup, SessionLookupAux, SessionMetadata, SessionOrigin,
    SessionTable, SessionUpdate, forward_wire_key, reverse_canonical_key, reverse_session_key,
};
use crate::slowpath::{EnqueueOutcome, SlowPathReinjector, SlowPathStatus, open_tun};
use crate::xsk_ffi::xdp::XdpDesc;
use crate::xsk_ffi::{BufIdx, SocketConfig, Umem, UmemConfig, User};
use arc_swap::ArcSwap;
use chrono::Utc;
use core::ffi::{c_int, c_void};
use ipnet::{Ipv4Net, Ipv6Net};
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::CString;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::rc::Rc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{
    AtomicBool, AtomicI32, AtomicI64, AtomicU8, AtomicU32, AtomicU64, Ordering,
};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::thread::JoinHandle;
use std::time::Duration;

const USERSPACE_SESSION_ACTION_REDIRECT: u8 = 1;
const USERSPACE_SESSION_ACTION_PASS_TO_KERNEL: u8 = 2;

/// Hot-path debug logging — compiled out unless `debug-log` feature is enabled.
#[allow(unused_macros)]
macro_rules! debug_log {
    ($($arg:tt)*) => {
        #[cfg(feature = "debug-log")]
        eprintln!($($arg)*);
    };
}

/// #17303 (R4-Q10-05): per-packet `DebugPollCounters` update — compiled ONLY
/// when `test` or `debug-log` is enabled. In default release builds
/// `DebugPollCounters` is zero-sized and `dbg_count!` expands to `{}` (zero
/// instructions, zero stack traffic). Callers must not place side-effecting
/// expressions inside `dbg_count!`.
macro_rules! dbg_count {
    ($($body:tt)*) => {{
        #[cfg(any(test, feature = "debug-log"))]
        {
            $($body)*
        }
    }};
}

#[path = "bind.rs"]
mod bind;
#[path = "binding_state/mod.rs"]
mod binding_state;
#[path = "bounded_inbox.rs"]
mod bounded_inbox;
#[path = "bpf_map/mod.rs"]
pub(crate) mod bpf_map;
// #4800: test-only exclusion between readers and movers of the process-global
// new-flow contention counters. The mover side is taken inside the moving
// functions, so the mover set is derived rather than inventoried.
#[cfg(test)]
#[path = "counter_test_lock.rs"]
mod counter_test_lock;
#[path = "ethernet.rs"]
mod ethernet;
#[path = "event_emit.rs"]
mod event_emit;
#[path = "flow_cache.rs"]
mod flow_cache;
#[path = "forwarding/mod.rs"]
pub(crate) mod forwarding;
mod forwarding_build;
#[path = "frame/mod.rs"]
pub(crate) mod frame;
#[path = "gre.rs"]
mod gre;
mod gre_discriminator;
mod gre_reassembly;
mod outer_frag;
mod ha;
pub(crate) mod ipsec_inner;
pub(crate) mod ipsec_inner_queue;
mod ipsec_selector_fence;
mod logical_ingress;
pub(crate) mod wg_uncovered_forward;
// #6785: the control handler needs the synced-import outcome type and its
// #10512: expose the typed conditional-delete result and mutation replay
// outcome to the protocol handler and coordinator wrapper.
pub use ha::HA_REFRESH_NEEDS_CONTROL_SOCKET;
pub(crate) use ha::{
    AsyncClearGuard, HelperMutationBegin, HelperMutationLease, HelperMutationOutcome,
    SYNCED_DELETE_REFUSED_PREFIX, SYNCED_IMPORT_REFUSED_PREFIX, SyncedDeleteMode,
    SyncedDeleteOutcome, SyncedImportOutcome,
};
// #7919: the per-session counter query's wait handle + reply row, used by the
// control-socket handler's two-phase dispatch.
pub(crate) use ha::HaRefreshOutcome;
pub(crate) use ha::SessionDomain;
pub(crate) use ha::SessionCounterQueryWait;
#[path = "icmp.rs"]
mod icmp;
mod icmp_embed;
mod icmp_ptb;
mod icmp_ratelimit;
mod mirror;
#[path = "mpsc_inbox.rs"]
mod mpsc_inbox;
mod neigh_wire;
#[path = "neighbor.rs"]
mod neighbor;
#[path = "parser.rs"]
mod parser;
#[path = "rst.rs"]
mod rst;
#[path = "sharded_neighbor.rs"]
mod sharded_neighbor;
// session_glue is a directory module (afxdp/session_glue/{mod.rs, tests.rs}),
// so the explicit `#[path]` is unnecessary — auto-resolution finds mod.rs.
#[path = "cos/mod.rs"]
mod cos;
// #17207: `worker_commands` / `revalidation` are `pub(in crate::afxdp)`
// (not private) so afxdp/mod.rs can import the six names below from
// their defining leaves, breaking the `use super::*` +
// `pub(super) use child::*` glob cycle that made the `session_glue::*`
// re-exports ambiguous (rust-lang/rust#149145).
pub(in crate::afxdp) mod session_glue;
// #9856: the CommandExport direct conversion (control leg), so the worker
// loop's cursor slice can reach it without naming the private module.
pub(in crate::afxdp) use session_delta::{export_close_direct, export_open_direct};
// #2442: re-export the owner-RG export walk + its chunkable candidate collector
// so the worker loop's loss-of-sync resync path and the session-module resync
// test can reach them without naming the private `session_glue` module.
#[cfg(test)]
pub(crate) use session_glue::revalidation::forward_export_candidates_for_owner_rgs;
// #18780: the paged walk the LossResync resumes with.
pub(crate) use session_glue::revalidation::forward_export_candidates_page;
/// #8586: the DELETE-specific split of `WORKER_COMMAND_QUEUE_DROPS`, re-exported
/// so the coordinator status accessors and their wiring cell can name it
/// without reaching into a private module.
pub(crate) use session_glue::worker_commands::{
    SESSION_DELETE_REPLICA_DROP_REPAIRED, SESSION_DELETE_REPLICA_DROPPED,
};
// #2653: the unbounded "emit all at once" helper is now a test-only fixture
// (the production paths use the chunked drain-as-you-export in worker::loop_body).
#[cfg(test)]
pub(crate) use session_glue::revalidation::export_forward_sessions_for_owner_rgs;
mod shared_ops;
#[path = "shared_umem.rs"]
mod shared_umem;
#[cfg(test)]
#[path = "test_fixtures.rs"]
mod test_fixtures;
#[cfg(test)]
#[path = "testfx.rs"]
mod testfx;
#[path = "tunnel.rs"]
mod tunnel;
#[path = "tx/mod.rs"]
mod tx;
#[path = "types/mod.rs"]
mod types;
#[path = "umem/mod.rs"]
mod umem;
// #1612 step-3 STAGED scaffolding: cold-path latency histogram
// primitives. Every export is intentionally unused at this PR — integration into BindingWorker,
// the poll_descriptor hot path, and the wire protocol is deferred to
// follow-up issues #1620, #1621, #1622 per
// docs/pr/1612-scale-target-measurement/plan.md STAGED form. The
// scaffolding lives in tree to (a) make the 11-finding plan-review
// audit chain reviewable as compiled code and (b) provide the math
// primitives the follow-ups will consume.
#[path = "cold_path_hist.rs"]
pub(crate) mod cold_path_hist;
// #3651: per-zone ingress/egress traffic counters (POPULATE half of #3643).
mod zone_counters;
// #3651: per-zone SYN/ICMP/UDP flood-event counters — the flood half of the
// same POPULATE, accounted on the screen-drop path rather than the forward path.
mod flood_counters;
// #17204: the ONE shared per-zone slot-counter machine (slot map, store,
// pending, fold) both families above are built on.
mod zone_slot_counters;
// Clean-room WireGuard tunnel termination — see
// docs/pr/wireguard-clean/plan.md. Engine + tests only in this PR;
// hot-path activation lands in a follow-up.
#[path = "wg/mod.rs"]
mod wg;

#[cfg(test)]
use self::bind::bind_flag_candidates_for_driver;
use self::bind::{
    AfXdpBindStrategy, BindRetryContext, XskSocketRole, binding_frame_count_for_driver,
    ifinfo_from_binding, interface_driver_name, open_binding_worker_rings, preferred_bind_strategy,
    reserved_tx_frames_for_driver, rx_fill_frames_for_driver, umem_ring_size,
};
#[cfg(test)]
use self::bind::{
    AfXdpBinder, alternate_bind_strategy, bind_flag_candidates_for_socket_role,
    bind_strategy_for_driver, binder_for_strategy, describe_bind_flags,
    shared_umem_group_key_for_device, wait_for_ebusy_retry,
};
use self::binding_state::*;
use self::bpf_map::*;
use self::event_emit::*;
use self::flow_cache::*;
use self::forwarding::*;
pub(crate) use self::forwarding_build::neighbor_family_mismatch;
use self::forwarding_build::*;
use self::frame::*;
use self::gre::encapsulate_native_gre_frame;
#[cfg(test)]
use self::gre::try_native_gre_decap_from_frame;
use self::icmp::{
    FABRIC_INGRESS_FLAG, GRE_DECAP_INGRESS_FLAG, build_local_time_exceeded_request, is_icmp_error,
    packet_ttl_would_expire, zero_hop_limit_local_drop,
};
#[cfg(test)]
use self::icmp::{
    build_local_time_exceeded_v4, build_local_time_exceeded_v6, build_reject_icmp_unreachable,
    can_generate_icmp_error_reply, reject_icmp_reply_suppressed,
};
#[cfg(test)]
use self::icmp_embed::{
    EmbeddedIcmpMatch, try_embedded_icmp_nat_match_from_frame,
    try_embedded_icmp_nat_match_from_frame_with_ingress_zone,
    try_embedded_icmp_nat_match_from_frame_without_ingress_zone,
    try_embedded_icmp_session_match_from_frame,
};
use self::icmp_embed::{
    EmbeddedMatchOutcome,
    Nat64IcmpErrorMatch,
    build_nat_reversed_icmp_error_v4,
    build_nat_reversed_icmp_error_v6,
    build_snat_outbound_icmp_error_v4,
    build_snat_outbound_icmp_error_v6,
    finalize_embedded_icmp_resolution_parts,
    // #8271: production names the frame slice explicitly; it also supplies the
    try_embedded_icmp_nat_match_from_frame_with_owner_indexes,
    try_nat64_icmp_error_match_from_frame,
};
use self::icmp_ptb::{
    EgressMtuDecision, build_frag_needed_v4, build_packet_too_big_v6,
    forwarded_egress_mtu_decision, ptb_reply_suppressed,
};
#[cfg(test)]
use self::icmp_embed::finalize_embedded_icmp_resolution;
use self::icmp_ratelimit::{GeneratedErrorReason, allow_generated_error_zoned};
use self::mirror::*;
use self::mpsc_inbox::MpscInbox;
pub(crate) use self::neighbor::monotonic_nanos;
use self::neighbor::*;
#[cfg(test)]
pub(crate) use self::neighbor::{
    kernel_arp_probe_test_capture_count, start_kernel_arp_probe_test_capture,
    stop_kernel_arp_probe_test_capture,
};
pub use self::neighbor::{neighbor_state_usable_str, parse_mac_str};
pub(crate) use self::rst::remove_kernel_rst_suppression;
use self::rst::*;
use self::session_glue::*;
use self::sharded_neighbor::ShardedNeighborMap;
use self::shared_ops::*;
use self::shared_umem::*;
use self::tunnel::*;
use self::tx::dispatch::*;
use self::tx::*;
use self::types::*;
pub(crate) use self::types::forwarding::{ForwardingDisposition, ForwardingResolution, NeighborEntry};
// #2844: expose the SSOT in-place Ethernet-header writer to the
// top-level `crate::nat64` module. NAT64 lives outside `crate::afxdp`
// (it is `mod nat64;` at the crate root), so it cannot reach the
// `pub(in crate::afxdp)` writer in `frame::headers` directly. This
// `pub(crate)` re-export lets the NAT64 frame builders use the one
// shared writer instead of a private hardcoded copy, so any future
// VLAN/TPID/PCP/DEI/ethertype change in the shared module propagates
// to NAT64 automatically.
pub(crate) use self::frame::write_eth_header_slice;
// #4435: same rationale as the writer above — expose the canonical
// IPv6 ext-header loop bound so `crate::nat64`'s private walkers stay
// in lockstep with the forwarding/screen paths (one const, no skew).
pub(crate) use self::frame::MAX_IPV6_EXT_HEADERS;
// #6435: and now the canonical WALK itself — `crate::nat64`'s
// L4-offset / non-first-fragment / fragment-header resolvers fold this
// one shared walker (declared in `frame/inspect.rs`) instead of
// hand-mirroring the loop, retiring the last private copies the #4435
// bound-share left behind. `afxdp/icmp_embed/parse.rs` reaches the same
// items through this re-export + its `use super::*` chain. Only the two
// items NAT64/icmp_embed NAME are re-exported here — the `ExtChainWalk`
// / `ExtChainFragment` field access needs no import.
pub(crate) use self::frame::{ExtChainOutcome, walk_ipv6_ext_chain};
// #4555/#6923: the walk's own type classification, re-exported on the same
// channel so the HA session-sync IMPORT path (`crate::server::helpers`, outside
// `crate::afxdp`) rejects a peer-supplied key whose protocol is one the walk
// traverses. The shim's over-limit refusal is an invariant about the session
// map, and the map has two writers — the packet path and this import.
pub(crate) use self::frame::ipv6_ext_header_is_traversable;
// #17258: test-only normalized views let the single-tag TPID canary run
// against all six production L2 readers without widening their APIs.
#[cfg(test)]
pub(crate) use self::cos::cos_l2_view_for_test;
#[cfg(test)]
pub(crate) use self::ethernet::L2View;
#[cfg(test)]
pub(crate) use self::frame::forwarding_l2_view_for_test;
#[cfg(test)]
pub(crate) use self::icmp::icmp_l2_view_for_test;
#[cfg(test)]
pub(crate) use self::mirror::mirror_l2_view_for_test;
#[cfg(test)]
pub(crate) use self::parser::parser_l2_view_for_test;
#[cfg(test)]
pub(crate) use crate::nat64::nat64_l2_view_for_test;
use self::umem::*;

// #4435 (test-only): a thin `pub(crate)` wrapper over the canonical
// `pub(in crate::afxdp)` L4/ext-header walker so the NAT64 parity test in
// `crate::nat64` can assert nat64's private walker and the canonical
// forwarding walker agree at the exact-`MAX_IPV6_EXT_HEADERS` boundary
// (both fail closed). A `pub(crate) use` re-export cannot widen the
// walker's `pub(in crate::afxdp)` visibility, and the walker stays
// afxdp-private in production — this wrapper exists only under `cfg(test)`.
#[cfg(test)]
pub(crate) fn packet_rel_l4_offset_and_protocol_for_test(
    packet: &[u8],
    addr_family: u8,
) -> Option<(usize, u8)> {
    self::frame::packet_rel_l4_offset_and_protocol(packet, addr_family)
}

const USERSPACE_META_MAGIC: u32 = 0x4250_5553;
const USERSPACE_META_VERSION: u16 = 4;
const UMEM_FRAME_SIZE: u32 = 4096;
/// #812: log2 of `UMEM_FRAME_SIZE`, used to index the per-binding
/// submit-timestamp sidecar (`BindingWorker::tx_submit_ns`). Paired
/// const-assert below keeps this wired to the frame size so a future
/// resize (e.g. 2 KiB frames) fails the build instead of silently
/// indexing the wrong slot.
const UMEM_FRAME_SHIFT: u32 = 12;
const _: () = assert!(1u32 << UMEM_FRAME_SHIFT == UMEM_FRAME_SIZE);
/// #2443: upper bound on the operator/API-supplied `inject-packet`
/// length. An injected packet is emitted as a single unfragmented frame
/// that must fit in one UMEM frame on the TX path, so the egress
/// single-frame ceiling (`UMEM_FRAME_SIZE`) is the binding constraint.
/// It is also well within the u16 range of the IPv4 total-length / IPv6
/// payload-length wire fields, so the on-wire length can never wrap. A
/// request above this is REJECTED (not clamped) — see
/// `Coordinator::inject_test_packet` and the frame builders.
const MAX_INJECT_PACKET_LENGTH: u32 = UMEM_FRAME_SIZE;
/// Configured UMEM frame headroom (passed as `frame_headroom` at UMEM
/// creation). The kernel ADDS its own `XDP_PACKET_HEADROOM` (256) on top
/// (`xsk_pool_get_headroom`), so native RX descriptors land at frame base +
/// 512 and the fill ring routinely carries post-headroom addrs — any
/// validation of fill/recycle offsets must accept them (GPT-1).
const UMEM_HEADROOM: u32 = 256;
// #920: batch sizes lowered from 256 to 64 to keep the per-batch
// working set within typical 32 KB L1d (~10-14 KB at 64 packets:
// 64 × 96 B `UserspaceDpMeta` + 64 × 64-128 B headers + scratch
// state) and reduce the worst-case head-of-line latency for a
// mouse packet trailing an elephant burst by 4× — at 25 Gb/s and
// 1500-byte MTU each packet is ~480 ns, so 63 packets ahead = 30 µs
// vs 122 µs at the prior batch of 256. Also caps the kernel-side
// NAPI busy-poll budget via SO_BUSY_POLL_BUDGET in bind.rs at 64.
//
// Tradeoff: per-poll throughput drops from
// `MAX_RX_BATCHES_PER_POLL × <pre-#920 RX_BATCH_SIZE = 256>`
// to `MAX_RX_BATCHES_PER_POLL × RX_BATCH_SIZE` packets per binding
// poll cycle (4 × 256 = 1024 → 4 × 64 = 256 at the current
// constants). Kept `MAX_RX_BATCHES_PER_POLL = 4` (rather than
// raising to 16) because the latency goal of #920 directly
// benefits from more frequent yields. Throughput
// regression-checked in cluster smoke.
//
// Future bumps require re-validating: (a) L1d footprint vs
// per-batch allocation; (b) per-poll budget interaction with
// `MAX_RX_BATCHES_PER_POLL`; (c) the guarantee-phase per-visit budget
// tests in `cos/queue_service/tests.rs` (#1630 P2 ties the per-visit
// send cap `cos_guarantee_visit_cap_bytes` to `TX_BATCH_SIZE × frame`).
// The const_asserts below force the change to fail compilation rather
// than silently regress the validation surface.
const RX_BATCH_SIZE: u32 = 64;
const _: () = assert!(
    RX_BATCH_SIZE == 64,
    "changing RX_BATCH_SIZE requires re-validating L1d footprint and per-poll budget"
);
const MIN_RESERVED_TX_FRAMES: u32 = 256;
const MAX_RESERVED_TX_FRAMES: u32 = 8192;
/// #2524: independent backstop ceiling for the AF_XDP `ring-entries` knob.
/// The Go schema rejects out-of-range / non-power-of-two values at commit
/// (pkg/config ValidateRingEntries, MaxRingEntries = 16384); this constant
/// is the helper-side fail-safe so a config or `--ring-entries` flag that
/// bypassed the Go gate still cannot drive an enormous per-binding UMEM
/// preallocation (binding_frame_count_for_driver sizes ~3×ring_entries
/// frames per binding). Bring-up clamps to this ceiling. Must match the
/// Go MaxRingEntries.
pub(crate) const MAX_RING_ENTRIES: u32 = 16384;
const TX_BATCH_SIZE: usize = 64;
const _: () = assert!(
    TX_BATCH_SIZE == 64,
    "changing TX_BATCH_SIZE requires re-validating COS guarantee quantum + snapshot stack bound"
);
const PENDING_TX_LIMIT_MULTIPLIER: usize = 2;
const FILL_BATCH_SIZE: usize = 1024;
const MAX_RX_BATCHES_PER_POLL: usize = 4;

/// #1630 (P1): exact-queue token-bucket burst bank.
///
/// The per-queue token bucket for a hard-cap exact guarantee class was
/// previously watermarked at `lease_bytes` (= `rate × 200 µs`, floored
/// at one frame). For a low-rate class (e.g. 100 Mbps → ~2.5 KB target,
/// floored to 4 KB) the bucket could bank only ~1-2 frames and lost the
/// unspent per-epoch lease cap at every rotation, pinning the class well
/// below its configured rate independent of competition (the
/// small-four-alone SOLO A/B measured 100m/1g far under shape). Banking N
/// frames lets a small class accrue enough to send whole frames at its
/// full average rate and ride out drain-visit cadence jitter.
///
/// The long-run RATE is unchanged: the v8 `acquire_v8` per-epoch grant is
/// still rate-metered (now `rate × elapsed` with the #1630 cause-1 carry)
/// and `consume(sent_bytes)` debits actual bytes
/// (token_bucket.rs / tx_completion.rs). The watermark only widens the
/// burst/accumulation window — it never raises the refill rate, so the
/// hard-cap (Gate 4) holds.
///
/// `COS_EXACT_QUEUE_LEASE_BANK_BYTES` is consumed by
/// `maybe_top_up_cos_queue_lease` (the bucket watermark) AND by
/// `compute_shared_cos_lease_config` (the `max_total_leased`
/// outstanding-credit cap), which MUST rise in lock-step or the v8 lease
/// refuses grants past the old cap and defeats the watermark in low
/// `active_shards` configurations (at active_shards=6, 4096×6=24 KB <
/// the 32 KB bank).
const COS_EXACT_QUEUE_LEASE_BANK_FRAMES: u64 = 8;
const COS_EXACT_QUEUE_LEASE_BANK_BYTES: u64 =
    COS_EXACT_QUEUE_LEASE_BANK_FRAMES * UMEM_FRAME_SIZE as u64;
/*
 * Force XDP_COPY mode for AF_XDP sockets. In zero-copy mode on mlx5, XDP_PASS
 * (used for ARP, host-bound management traffic, and fallback paths) permanently
 * consumes fill ring frames — the kernel holds the UMEM frame in an SKB and
 * never returns it to userspace's fill ring. This drains all 12K+ RX frames
 * within seconds of sustained traffic, causing permanent rx_xsk_buff_alloc_err.
 *
 * In copy mode, XDP_PASS operates on kernel DMA buffers, not UMEM frames, so
 * the fill ring is only consumed by XDP_REDIRECT→XSK (which userspace always
 * recycles). The cost is one memcpy per redirected packet.
 *
 * Zero-copy is now restored (#209): the XDP shim replaces all XDP_PASS paths
 * with cpumap redirect (USERSPACE_CPUMAP), which frees the XSK frame
 * immediately while still delivering the packet to the kernel stack.
 * The bind flags try zero-copy first and fall back to copy mode if the
 * driver doesn't support it.
 */
const XSK_BIND_FLAGS_ZEROCOPY: u16 =
    SocketConfig::XDP_BIND_NEED_WAKEUP | SocketConfig::XDP_BIND_ZEROCOPY;
const XSK_BIND_FLAGS_COPY: u16 = SocketConfig::XDP_BIND_NEED_WAKEUP | SocketConfig::XDP_BIND_COPY;
const IDLE_SPIN_ITERS: u32 = 256;
const IDLE_SLEEP_US: u64 = 1;
const INTERRUPT_POLL_TIMEOUT_MS: i32 = 1;
const RX_WAKE_IDLE_POLLS: u32 = 32;
const RX_WAKE_MIN_INTERVAL_NS: u64 = 200_000;
/// Safety-net interval for fill ring wakes when needs_wakeup is clear.
/// Prevents lost-wakeup stalls from the race: commit() → check needs_wakeup
/// (clear) → kernel exhausts cache → sets needs_wakeup → userspace doesn't see it.
const FILL_WAKE_SAFETY_INTERVAL_NS: u64 = 500_000; // 500µs
/// How often a bound worker stamps its heartbeat slot, from the worker loop
/// (`maybe_touch_heartbeat`, `afxdp/bpf_map/ha.rs`).
///
/// The shim reads that slot and treats it as STALE past
/// `USERSPACE_DEFAULT_HEARTBEAT_TIMEOUT_MS` (5 s, `userspace-xdp/src/lib.rs`),
/// so this cadence carries 20x headroom. A worker that stops stamping —
/// because the helper died, or because the loop is wedged — therefore has its
/// transit DROPPED by the shim within 5 s, not passed to the kernel.
const HEARTBEAT_UPDATE_INTERVAL_NS: u64 = 250_000_000;
const TX_WAKE_MIN_INTERVAL_NS: u64 = 50_000;
const HEARTBEAT_STALE_AFTER: Duration = Duration::from_secs(5);
/// #5468: upper bound on the worker-loop lossless session-delta send
/// (`flush_session_deltas` -> `EventStreamWorkerHandle::push_delta_lossless_within`).
///
/// `flush_session_deltas` runs on the packet worker loop, so a connected-but-
/// unread peer (a slow/stalled reader whose lossless queue is full) must not be
/// able to block the loop for the full 5 s `LOSSLESS_QUEUE_TIMEOUT`: that
/// exceeds `HEARTBEAT_STALE_AFTER`, so the loop stops stamping its heartbeat,
/// the peer marks this node stale, and a spurious failover fires. Bounding the
/// worker-side wait to one fifth of the stale threshold leaves 5x headroom for
/// the rest of the loop iteration plus the heartbeat map write, while still
/// tolerating realistic transient reader pauses (a healthy consumer drains the
/// channel in microseconds). On timeout the caller latches loss-of-sync (a full
/// owner-RG resync via `take_delta_loss`), so the #2874 losslessness contract is
/// preserved (deliver-or-resync, never a silent drop). The off-worker-loop bulk
/// export/purge paths keep the longer `LOSSLESS_QUEUE_TIMEOUT`.
const WORKER_LOSSLESS_QUEUE_BUDGET: Duration =
    Duration::from_nanos((HEARTBEAT_STALE_AFTER.as_nanos() / 5) as u64);
// Compile-time invariant: the worker-side lossless budget must stay well below
// the heartbeat-stale threshold, or the fix regresses into the #5468 stall.
// One drain cycle (worker-loop iteration) can wait at most one budget per
// delta kind — incremental (#5468 `worker_lossless_wedged`) and bulk LossResync
// (#18780 `bulk_lossless_wedged`) — so the factor 2 below is that worst case.
const _: () = assert!(
    WORKER_LOSSLESS_QUEUE_BUDGET.as_nanos() * 2 <= HEARTBEAT_STALE_AFTER.as_nanos(),
    "WORKER_LOSSLESS_QUEUE_BUDGET must be well below HEARTBEAT_STALE_AFTER (#5468)"
);
// #18780 (review cycle 3) / #19225: how long a worker waits before probing a
// connected-but-stalled event stream again (shared by owed LossResync retries
// and incremental session-delta flushes). Probes are zero-wait pushes, so this
// bounds how often a stalled consumer is asked, not how long a worker blocks;
// 10 ms keeps busy-polling workers from hammering `producer_seq_lock` or
// allocating frames every tick while bounding recovery lag to <= 10 ms.
pub(in crate::afxdp) const LOSS_RESYNC_RETRY_INTERVAL_NS: u64 = 10_000_000;
// #19048 / #19225: stream-scoped probe-first horizon after a connected lossless
// timeout (incremental or bulk). A stalled first iteration can spend up to
// `WORKER_LOSSLESS_QUEUE_BUDGET` (1 s, or 2 s across legacy 2-budget paths)
// before the next iteration samples `loop_now_ns`, so the horizon must exceed
// both the retry interval and two budgets. Tying it to `HEARTBEAT_STALE_AFTER`
// (5 s) keeps every consecutive stalled iteration — incremental flushes,
// fresh loss episodes, and post-RG-flip restarts — in zero-wait probe mode
// (each refused probe refreshes the horizon), while expiring cleanly after a
// quiet pause.
pub(in crate::afxdp) const LOSS_RESYNC_PROBE_HORIZON_NS: u64 =
    HEARTBEAT_STALE_AFTER.as_nanos() as u64;
const _: () = assert!(
    LOSS_RESYNC_PROBE_HORIZON_NS > LOSS_RESYNC_RETRY_INTERVAL_NS
        && LOSS_RESYNC_PROBE_HORIZON_NS >= (WORKER_LOSSLESS_QUEUE_BUDGET.as_nanos() as u64) * 2,
    "LOSS_RESYNC_PROBE_HORIZON_NS must exceed retry interval and one 2-budget stalled iteration (#19048)"
);
const MAX_RECENT_EXCEPTIONS: usize = 32;
const MAX_RECENT_SESSION_DELTAS: usize = 64;
const MAX_PENDING_SESSION_DELTAS: usize = 4096;
/// #9856: one export page per worker. Sized to the Go page
/// (`ownerRGExportPageDeltas = 8192`): the measured worst-case delta is 1605
/// bytes of JSON, so a full buffer is ~12.5 MiB against the 64 MiB response cap.
/// Deliberately far below DEFAULT_MAX_SESSIONS: the worker pauses without
/// advancing when full and the control thread drains incrementally, so no
/// bound on sessions-per-worker is implied here.
const EXPORT_BUFFER_CAP_ENTRIES: usize = 8192;
/// #9856: bounded session-side tombstone retention. Included in the
/// process-wide export-state assertion below.
const EXPORT_TOMBSTONE_CAP_ENTRIES: usize = crate::session::MAX_TOMBSTONES_FOR_EXPORT;
/// #9856 (G-F3): documented worker-buffer cap. The Go data-page bound is 512
/// pages × 8192 = 4,194,304 deltas: 16 full workers ×
/// DEFAULT_MAX_SESSIONS × two records per kick-visible incarnation (open plus
/// terminal tombstone). The binding planner structurally caps each interface's
/// queue ids at the same 16-slot stride, so distinct worker buffers cannot
/// exceed this cap; Go permits one additional terminal probe.
const EXPORT_WORKER_CAP: usize = 16;
// The worker planner caps each interface's queue ids at this same stride, so
// the number of distinct worker buffers is structurally bounded by this cap.
const _: () = assert!(
    EXPORT_WORKER_CAP == crate::server::helpers::BINDING_QUEUES_PER_IFACE,
    "export worker cap must match the planner's queue stride (#9856)"
);
/// Worst-case JSON bytes for one SessionDeltaInfo (full-width IPv6
/// literals, max numerics — same measured figure the Go pager derives from).
const EXPORT_WORST_CASE_DELTA_JSON_BYTES: usize = 1605;
/// Process-wide export-state byte bound (all worker FIFOs and tombstone logs
/// full at once, using the conservative per-delta JSON sizing).
const EXPORT_PROCESS_BYTE_BOUND: usize = 512 * 1024 * 1024;
const _: () = assert!(
    EXPORT_WORKER_CAP
        * (EXPORT_BUFFER_CAP_ENTRIES + EXPORT_TOMBSTONE_CAP_ENTRIES)
        * EXPORT_WORST_CASE_DELTA_JSON_BYTES
        <= EXPORT_PROCESS_BYTE_BOUND,
    "export state must fit the process byte bound (#9856)"
);

#[cfg(test)]
pub(crate) fn transfer_tombstone_drops_for_export_test(drops: u64) -> u64 {
    let buffer = ExportBufferState::new();
    buffer.note_export_tombstone_drops(drops);
    buffer.export_dropped()
}
const BIND_RETRY_ATTEMPTS: usize = 20;
const BIND_RETRY_DELAY: Duration = Duration::from_millis(250);
/// #19312: total EBUSY retry budget shared across all bindings a single worker
/// binds sequentially during `worker_loop_setup` (including private fallback
/// after a shared-UMEM group failure). Sized to one single-binding retry ladder
/// (`(BIND_RETRY_ATTEMPTS - 1) * BIND_RETRY_DELAY` = 4.75 s) so transient
/// teardown EBUSY across all queues gets the full ~5 s recovery window while
/// durable EBUSY on >=2 sequential bindings still finishes well inside
/// `WORKER_STARTUP_BARRIER_TIMEOUT_NS` (10 s) and reports its explicit cause.
const WORKER_EBUSY_RETRY_BUDGET: Duration = Duration::from_millis(
    BIND_RETRY_DELAY.as_millis() as u64 * (BIND_RETRY_ATTEMPTS.saturating_sub(1) as u64),
);
const DEFAULT_SLOW_PATH_TUN: &str = "xpf-usp0";
/// #9637-D4 / #11326: delegated TUN for fallback reinjects that remain
/// eligible for generic TUN copying. Because IFF_NO_PI loses original iif,
/// non-tunnel MissingNeighbor and table-stamped NoRoute/ForwardCandidate
/// dispositions are refused before this outlet. Remaining delegated copies
/// use unmarked q1 and stay under the armed FORWARD fence's default DROP; the
/// xpf-usp1 pinhole is exact-marked q0 only, not a device-wide accept. Must
/// stay equal to Go `HostInboundDelegatedIfname` (pinned by test, same as
/// DEFAULT_SLOW_PATH_TUN ↔ HostInboundReinjectIfname).
pub(crate) const DELEGATED_SLOW_PATH_TUN: &str = "xpf-usp1";
/// #19214: dedicated reply-only slow-path TUN for untranslated interface-SNAT
/// session-miss TCP/UDP reply candidates. Kernel `inet xpf_hostinbound` `chain
/// host_reply_guard` (`hook input priority -5`, ahead of `xpf_lo0` at 0 and
/// `chain input` at 10) admits only `ct state established,related ct direction
/// reply` on this device and drops every other packet. Isolated channel, worker
/// thread, and lock-free pre-allocation rate limiter prevent WAN floods from
/// starving `xpf-usp1` (`Adjudicated`/`Delegated`) or `xpf-usp0` (`Trusted`).
/// Must stay equal to Go `HostInboundReplyIfname` (pinned by test).
pub(crate) const HOST_REPLY_SLOW_PATH_TUN: &str = "xpf-usp2";
const LOCAL_TUNNEL_DELIVERY_QUEUE_DEPTH: usize = 4096;
const HA_WATCHDOG_STALE_AFTER_SECS: u64 = 10;
const FABRIC_ZONE_MAC_MAGIC: u8 = 0xfe;
/// #11337: V2 fabric source-MAC marker followed by a stable 24-bit NAT-scope id.
const FABRIC_NAT_SCOPE_MAC_PREFIX: [u8; 3] = [0x02, 0xbf, 0x73];
use crate::ip_proto::{
    PROTO_AH, PROTO_ESP, PROTO_GRE, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP,
};
// #2151: TCP flag bits now live in the shared crate::tcp_flags SSOT.
// Re-exported here under the historical TCP_FLAG_* spellings (and made
// visible to `super::*` consumers: event_emit, tx/tcp_segmentation,
// frame/tcp_segmentation, frame/*) so the move is value-identical.
use crate::tcp_flags::{
    TCP_CWR as TCP_FLAG_CWR, TCP_FIN as TCP_FLAG_FIN, TCP_PSH as TCP_FLAG_PSH,
    TCP_RST as TCP_FLAG_RST, TCP_SYN as TCP_FLAG_SYN, TCP_URG as TCP_FLAG_URG,
};
const TUNNEL_HA_STARTUP_GRACE_SECS: u64 = 10;
const SOL_XDP: c_int = 283;
const XDP_OPTIONS: c_int = 8;
const XDP_OPTIONS_ZEROCOPY: u32 = 1;

const PENDING_NEIGH_TIMEOUT_NS: u64 = 2_000_000_000; // 2 seconds
// #1771 §2.2: `pending_neigh` is a FastMap keyed by `(egress_ifindex,
// next_hop)` holding ONE representative packet per unresolved next-hop —
// not a packet FIFO. Admission keeps the OLDEST packet for a key (it
// drives the probe/dwell clock); later packets to the same hop are
// dropped + recycled and counted via `pending_neigh_duplicate_drops`
// (the #1782 H5 sibling-drop signal). This cap therefore bounds DISTINCT
// unresolved next-hops per binding, and pins at most one UMEM frame per
// hop — a SYN flood to one dead host holds 1 entry, not 4096.
// PendingNeighPacket is 304 B on x86_64 after #11411 added selected-route and
// tunnel-transport MTUs to the forwarding decision. The map is lazily allocated
// (FastMap::default() at worker init — see worker/mod.rs), keeping idle-binding
// RSS near zero.
// History: pre-#1771 this was a per-packet VecDeque whose cap was bumped
// 64 → 4096 (GEMINI-NEXT.md Section 3) so failback connect storms didn't
// drop frames; post-#1771 sibling drops are by design and counted.
const MAX_PENDING_NEIGH: usize = 4096;

/// #15096: per-binding pending-neighbor cap, derived at bind time in
/// `BindingWorker`. `MAX_PENDING_NEIGH` alone ignores the binding's RX
/// frame budget: at the default ring-entries 1024 the whole RX fill
/// pool is 2048 frames (2*ring for every driver, since total =
/// reserved + 2*ring), so an uncapped 4096-entry park could pin twice
/// the pool and stall all RX on the affected queues while an ingress
/// sweep probes distinct next hops.
/// The per-binding cap keeps at most one quarter of the fill pool
/// parked, so three quarters always remain for RX/TX circulation.
/// Refusals past the derived cap are counted in
/// `pending_neigh_capacity_drops` (the existing #2375 counter), never
/// silently parked.
pub(super) fn pending_neigh_cap_for_rx_fill(rx_fill_frames: u32) -> usize {
    MAX_PENDING_NEIGH.min((rx_fill_frames / 4).max(1) as usize)
}

// #1651 B3: dead-host negative neighbor cache (per binding). When a
// pending_neigh entry times out after best-effort ARP/NDP probes without
// resolving, its (egress_ifindex, next_hop) is recorded here so subsequent
// cold packets to the same dead host fast-fail immediately (recycle, no
// pending_neigh slot consumed) instead of each buffering a SYN for the full
// PENDING_NEIGH_TIMEOUT. This is the AGY-r1 HIGH starvation defense: a
// dead-host SYN storm can no longer saturate the bounded pending_neigh queue
// and drop LIVE cold connects at the full-queue gate.
//
// NEG_NEIGH_TTL_NS = 3 s: (a) > the 800 ms fast drop so each storm packet is
// suppressed across many connection attempts; (b) short enough that a
// recovered-but-silent host is penalized at most one TTL window. A host that
// actually recovers AND receives traffic is evicted immediately by the
// resolved-neighbor-wins check in poll_descriptor (RTM_NEWNEIGH populates the
// shared dynamic_neighbors), so the TTL only governs recovered-but-silent
// destinations.
const NEG_NEIGH_TTL_NS: u64 = 3_000_000_000; // 3 seconds
// Per-binding cap on the negative cache. A /24 scan touches 254 distinct
// dsts; 256 covers a full subnet sweep without unbounded growth.
//
// #6905: on overflow ONE entry is reclaimed — expired first, else the oldest —
// not the whole map. The previous wholesale `clear()` made the eviction victim
// set a function of the ARRIVING key: a host sweeping distinct next-hops chose
// when the clear fired and discarded unrelated suppression at will, partially
// undoing the defence this cache exists to provide. Note how little headroom
// the sizing leaves for that: 256 is deliberately one /24, so a single subnet
// sweep plus two other dead hosts reaches the overflow. Losing suppression is
// still never a correctness problem — it costs one more
// PENDING_NEIGH_TIMEOUT drop — but it should cost that for ONE dst, not for
// every dst on the box.
//
// Still allocation-free (retain/remove reuse the buckets) and still O(len) in
// the worst case, which is what `clear()` already was: clearing a map is
// O(capacity), not O(1). The work also lands on the COLD path —
// `neg_neigh_record` runs once per (ifindex, next_hop) per pending-neighbour
// timeout, while `neg_neigh_active` is the per-packet one. That asymmetry is
// why an LRU is the wrong instrument: it would pay bookkeeping on every hot
// -path HIT to improve a decision made only on the cold path.
const MAX_NEG_NEIGH_CACHE: usize = 256;

#[inline]
const fn tx_frame_capacity() -> usize {
    UMEM_FRAME_SIZE as usize
}

#[path = "coordinator/mod.rs"]
mod coordinator;
/// #7413: see `coordinator/mod.rs` — the `neigh-monitor` test serial guard,
/// re-exported so every spawner across both test modules takes the SAME lock.
#[cfg(test)]
pub(crate) use coordinator::neigh_monitor_test_serial;
/// #10512 T2: test-only worker bundle for server-level policy-list
/// cells (lets server tests drive a populated coordinator).
#[cfg(test)]
pub(crate) use coordinator::register_list_test_worker;
// #8121 part 2: idle persistent-NAT lease sync records.
pub(crate) use coordinator::{
    IdleLeaseImportCounts, LeasePoolId, LeasePoolMode, PoolDisplayLease, PoolIdleLease,
};
#[cfg(test)]
pub(crate) use coordinator::{
    LEASE_EXPORT_CAPTURE_IDLE_TTL_NS, LeaseExportCaptureCache, MAX_LEASE_EXPORT_CAPTURES_PER_KIND,
    serialized_json_len,
};
// afxdp/tests.rs (14k-LOC catch-all) was split into cohesive per-subsystem
// sibling test modules plus a shared support module in #4840. Pure test
// code-motion; each file carries the union use-block and reaches production
// items through `super::*`, identical to the pre-split single module.
#[cfg(test)]
#[path = "tests_9782.rs"]
mod tests_9782;
#[cfg(test)]
#[path = "tests_bind_forward.rs"]
mod tests_bind_forward;
#[cfg(test)]
#[path = "tests_gre_session_sync_7188.rs"]
mod tests_gre_session_sync_7188;
#[cfg(test)]
#[path = "tests_icmp_reject_reversal.rs"]
mod tests_icmp_reject_reversal;
#[cfg(test)]
#[path = "tests_icmp_te.rs"]
mod tests_icmp_te;
#[cfg(test)]
#[path = "tests_icmp_zero_hop_15707.rs"]
mod tests_icmp_zero_hop_15707;
// #18174: traceroute/mtr through SNAT + RETH, end to end on the poll path.
#[cfg(test)]
#[path = "tests_mtr_icmp_errors_18174.rs"]
mod tests_mtr_icmp_errors_18174;
// #19236: split-RG fabric-redirect PMTUD end-to-end tests.
#[cfg(test)]
#[path = "tests_fabric_redirect_pmtud_19236.rs"]
mod tests_fabric_redirect_pmtud_19236;

#[cfg(test)]
#[path = "tests_neighbor_learn_fresh_18533.rs"]
mod tests_neighbor_learn_fresh_18533;

#[cfg(test)]
#[path = "tests_hit_path_cost_18533.rs"]
mod tests_hit_path_cost_18533;
// #19173: a same-key replacement must not leave the flow cache serving the
// decision seeded from the old row.
#[cfg(test)]
#[path = "tests_flow_cache_incarnation_19173.rs"]
mod tests_flow_cache_incarnation_19173;
#[cfg(test)]
#[path = "tests_flow_cache_incarnation_19173_arm.rs"]
mod tests_flow_cache_incarnation_19173_arm;
#[cfg(test)]
#[path = "tests_flow_cache_hit_bench_19173.rs"]
mod tests_flow_cache_hit_bench_19173;
// #19173 fold (r24 P3-1) MEASUREMENT: identical re-import churn.
#[cfg(test)]
#[path = "tests_flow_cache_reimport_churn_19173.rs"]
mod tests_flow_cache_reimport_churn_19173;
// #19191: split-RG liveness re-imports keep cached redirected flows (the
// identical-except-HA-resolution carry), its true twin, and the HA cells.
#[cfg(test)]
#[path = "tests_flow_cache_ha_resolution_carry_19191.rs"]
mod tests_flow_cache_ha_resolution_carry_19191;
#[cfg(test)]
#[path = "tests_named_pre_l3_10498.rs"]
mod tests_named_pre_l3_10498;
#[cfg(test)]
#[path = "tests_support.rs"]
mod tests_support;
// #18560: matched-view grace (park + held pass).
#[cfg(test)]
#[path = "tests_matched_view_18560.rs"]
mod tests_matched_view_18560;
// #19536: held-pass zone/flood counter view isolation and cold-path slot guard.
#[cfg(test)]
#[path = "tests_held_pass_zone_counters_19536.rs"]
mod tests_held_pass_zone_counters_19536;
// #19034: a neighbor epoch advances exactly on a resolution change.
#[cfg(test)]
#[path = "tests_neighbor_epoch_refresh_19034.rs"]
mod tests_neighbor_epoch_refresh_19034;
// #8486: the peer-supplied owner_rg_id filing bound.
#[cfg(test)]
#[path = "owner_rg_bound_8486_tests.rs"]
mod owner_rg_bound_8486_tests;
// #18530: slow-path 3-way TCP handshake conntrack mirror timeout refresh.
#[cfg(test)]
#[path = "tests_slow_path_conntrack_timeout_18530.rs"]
mod tests_slow_path_conntrack_timeout_18530;
#[cfg(test)]
#[path = "tests_embedded_poll_filter.rs"]
mod tests_embedded_poll_filter;
// #7212: end-to-end static input-filter revocation through the real poll path.
#[cfg(test)]
#[path = "tests_filter_revocation_7212.rs"]
mod tests_filter_revocation_7212;
#[cfg(test)]
#[path = "tests_policy_revocation_8356.rs"]
mod tests_policy_revocation_8356;
// #12644: synced shared-session writes wait for the poll-site Owner verdict.
#[cfg(test)]
#[path = "tests_probe_12644_kill.rs"]
mod tests_probe_12644_kill;
// #9519: session-hit ingress AUTHORITY through the real poll path.
#[cfg(test)]
#[path = "tests_session_hit_authority_9519.rs"]
mod tests_session_hit_authority_9519;
// #10591: production-window sweep quantification for the #10509 rename matrix.
#[cfg(test)]
#[path = "tests_session_hit_authority_window_10591.rs"]
mod tests_session_hit_authority_window_10591;
// #9529: host-bound gates judge the post-destination-translation tuple.
#[cfg(test)]
#[path = "tests_host_bound_post_dnat_9529.rs"]
mod tests_host_bound_post_dnat_9529;
// #15951: host-inbound install-failure fail-closed + junos-host deny credit.
#[cfg(test)]
#[path = "tests_host_inbound_15951.rs"]
mod tests_host_inbound_15951;
// #19240: functional-zone management host-bound traffic exempt from junos-host policies.
#[cfg(test)]
#[path = "tests_functional_zone_host_exempt_19240.rs"]
mod tests_functional_zone_host_exempt_19240;
// #10981: secondary policy-deny sites preserve evaluated application attribution.
#[cfg(test)]
#[path = "tests_policy_deny_app_10981.rs"]
mod tests_policy_deny_app_10981;
// #9563: the #8356 re-derivation declines host-bound (LocalDelivery) sessions.
#[cfg(test)]
#[path = "tests_host_bound_revalidation_9563.rs"]
mod tests_host_bound_revalidation_9563;
// #7160 (#2387): the routing-domain stamp on the REAL poll path — the WIRING,
// which no unit-level cell can reach.
#[cfg(test)]
#[path = "tests_directed_broadcast_14654.rs"]
mod tests_directed_broadcast_14654;
#[cfg(test)]
#[path = "tests_fabric_zone_stamp.rs"]
mod tests_fabric_zone_stamp;
#[cfg(test)]
#[path = "tests_split_rg_failback_18531.rs"]
mod tests_split_rg_failback_18531;
#[cfg(test)]
#[path = "tests_split_new_flow_19178.rs"]
mod tests_split_new_flow_19178;
#[cfg(test)]
#[path = "tests_pbr_peer_owned_19171.rs"]
mod tests_pbr_peer_owned_19171;
#[cfg(test)]
#[path = "tests_wg_selected_peer_ha_19171.rs"]
mod tests_wg_selected_peer_ha_19171;
#[cfg(test)]
#[path = "raw_lookup_census_19171.rs"]
mod raw_lookup_census_19171;
#[cfg(test)]
#[path = "tests_more_specific_route_19171.rs"]
mod tests_more_specific_route_19171;
#[cfg(test)]
#[path = "tests_icmp_reply_equivalence_19164.rs"]
mod tests_icmp_reply_equivalence_19164;
#[cfg(test)]
#[path = "tests_lan_owner_idle_import_18691.rs"]
mod tests_lan_owner_idle_import_18691;
#[cfg(test)]
#[path = "tests_demotion_window_fib_18637.rs"]
mod tests_demotion_window_fib_18637;
#[cfg(test)]
#[path = "tests_fresh_flow_first_reply.rs"]
mod tests_fresh_flow_first_reply;
#[cfg(test)]
#[path = "tests_punt_seed_shadow_18620.rs"]
mod tests_punt_seed_shadow_18620;
#[cfg(test)]
#[path = "tests_gre_local_delivery.rs"]
mod tests_gre_local_delivery;
#[cfg(test)]
mod tests_gre_outer_bound_6748;
#[cfg(test)]
#[path = "tests_iface_nat64_14367.rs"]
mod tests_iface_nat64_14367;
#[cfg(test)]
#[path = "tests_martian_destination_11413.rs"]
mod tests_martian_destination_11413;
#[cfg(test)]
#[path = "tests_martian_source_10689.rs"]
mod tests_martian_source_10689;
#[cfg(test)]
#[path = "tests_nat64_local_10685.rs"]
mod tests_nat64_local_10685;
#[cfg(test)]
#[path = "tests_nat64_overlap_8115.rs"]
mod tests_nat64_overlap_8115;
#[cfg(test)]
#[path = "tests_nat64_protocol_ineligible_8670.rs"]
mod tests_nat64_protocol_ineligible_8670;
#[cfg(test)]
#[path = "tests_nat64_tunnel.rs"]
mod tests_nat64_tunnel;
#[cfg(test)]
#[path = "tests_nptv6_pool_overlap_16015.rs"]
mod tests_nptv6_pool_overlap_16015;
#[cfg(test)]
#[path = "tests_static_iface_overlap_16034.rs"]
mod tests_static_iface_overlap_16034;
#[cfg(test)]
#[path = "tests_routing_domain_7160.rs"]
mod tests_routing_domain_7160;
#[cfg(test)]
#[path = "tests_session_ingress_identity.rs"]
mod tests_session_ingress_identity;
#[cfg(test)]
#[path = "tests_slow_path_disposition.rs"]
mod tests_slow_path_disposition;
#[cfg(test)]
#[path = "tests_static_pool_overlap_14368.rs"]
mod tests_static_pool_overlap_14368;
#[cfg(test)]
#[path = "tests_synced_iface_15146.rs"]
mod tests_synced_iface_15146;
#[cfg(test)]
#[path = "tests_synced_static_nptv6_15191.rs"]
mod tests_synced_static_nptv6_15191;
#[cfg(test)]
#[path = "tests_txn_flow_cache.rs"]
mod tests_txn_flow_cache;
#[cfg(test)]
#[path = "tests_tcp_close_seq_flow_cache_19211.rs"]
mod tests_tcp_close_seq_flow_cache_19211;
#[cfg(test)]
#[path = "tests_tcp_rst_sequence_check_19298.rs"]
mod tests_tcp_rst_sequence_check_19298;
#[cfg(test)]
#[path = "tests_late_synced_publish_18550.rs"]
mod tests_late_synced_publish_18550;
// #18552: a worker promotion and a late peer import of the same tuple
// serialize on the worker install permit.
#[cfg(test)]
#[path = "tests_promote_permit_18552.rs"]
mod tests_promote_permit_18552;
// #19153 fold 3: a translated fabric packet resolved through a lagging shared
// wire alias is captured as the current canonical row and never dropped.
#[cfg(test)]
#[path = "tests_wire_alias_lag_19153.rs"]
mod tests_wire_alias_lag_19153;
// #19175: a FIN/RST that materializes a session half from the shared map
// carries its close to the companion, the HA peer and the sibling workers
// exactly as the same packet on a local row does.
#[cfg(test)]
#[path = "tests_materialize_close_19175.rs"]
mod tests_materialize_close_19175;

// #18722: the opening-replica GC retention reads the shared row's
// ct-slice-restamped counts as its recency proof.
#[cfg(test)]
#[path = "tests_idle_served_keepalive_18722.rs"]
mod tests_idle_served_keepalive_18722;
// #19300: two-worker production evidence chain for non-TCP sibling keepalive.
#[cfg(test)]
#[path = "tests_non_tcp_sibling_keepalive_19300.rs"]
mod tests_non_tcp_sibling_keepalive_19300;
// #7541: the same bound with an IPv6 OUTER. Separate module rather than added to
// the file above so the v4 cells' file-level docstring stays true about itself.
#[cfg(test)]
mod pkt_len_fixture_drift_6883_tests;
#[cfg(test)]
#[path = "tests_9950.rs"]
mod tests_9950;
#[cfg(test)]
#[path = "tests_bindless_fence_ordering_12904.rs"]
mod tests_bindless_fence_ordering_12904;
#[cfg(test)]
#[path = "tests_decap_dnat_table.rs"]
mod tests_decap_dnat_table;
#[cfg(test)]
#[path = "tests_fragment.rs"]
mod tests_fragment;
#[cfg(test)]
mod tests_gre_outer_bound_v6_7541;
#[cfg(test)]
#[path = "tests_gre_outer_frag_14645.rs"]
mod tests_gre_outer_frag_14645;
#[cfg(test)]
#[path = "tests_gre_outer_unverified_14652.rs"]
mod tests_gre_outer_unverified_14652;
#[cfg(test)]
#[path = "tests_gre_reserved0_13662.rs"]
mod tests_gre_reserved0_13662;
#[cfg(test)]
#[path = "tests_gre_transit_frag_15095.rs"]
mod tests_gre_transit_frag_15095;
#[cfg(test)]
#[path = "tests_gre_frag_pool_16028.rs"]
mod tests_gre_frag_pool_16028;
#[cfg(test)]
#[path = "tests_gre_version_6842.rs"]
mod tests_gre_version_6842;
#[cfg(test)]
#[path = "tests_ipsec_selector_fence_10683.rs"]
mod tests_ipsec_selector_fence_10683;
#[cfg(test)]
#[path = "tests_missing_neighbor_probe_gate_14661.rs"]
mod tests_missing_neighbor_probe_gate_14661;
#[cfg(test)]
#[path = "tests_neighbor_probe_budget_19232.rs"]
mod tests_neighbor_probe_budget_19232;
#[cfg(test)]
#[path = "tests_snat_failure_terminates_19132.rs"]
mod tests_snat_failure_terminates_19132;
#[cfg(test)]
#[path = "tests_policy_inbound_nat.rs"]
mod tests_policy_inbound_nat;
#[cfg(test)]
#[path = "tests_session_delta_json.rs"]
mod tests_session_delta_json;
#[cfg(test)]
#[path = "tests_session_hit_guards_13638.rs"]
mod tests_session_hit_guards_13638;
#[cfg(test)]
#[path = "tests_wg_outer_frag_15102.rs"]
mod tests_wg_outer_frag_15102;
#[path = "worker/mod.rs"]
mod worker;
// #1807: shared poison-recovery helpers (lock_recover /
// try_lock_recover) for every Mutex<VecDeque<WorkerCommand>> access.
#[path = "worker_queue.rs"]
// #17152: `pub(crate)` kept for the production queue helpers reached
// crate-wide (`lock_recover`, `push_bounded`, counters); the test-only
// source-scan helpers formerly shared through `worker_queue::tests`
// now live in `crate::test_support::source_scan`.
pub(crate) mod worker_queue;
#[path = "worker_runtime.rs"]
mod worker_runtime;
pub use self::coordinator::Coordinator;
#[cfg(test)]
pub(crate) use self::coordinator::{UserspaceCtrlValue, EXPECTED_CTRL_METADATA_VERSION};
// #3789: re-export the full-reconcile abort outcome into afxdp scope so
// the control-plane server (`server/helpers.rs` + `handlers/snapshot.rs`)
// can name `afxdp::ReconcileError` on `reconcile_status_bindings`.
pub(crate) use self::coordinator::ReconcileError;
// #6244: the typed reconcile progress / failure identity, named by the
// control-plane server tests and any consumer that inspects the stage.
pub(crate) use self::coordinator::{MandatoryPin, ReconcileStage, WorkerBindShortfall};
// #6242: the per-worker transactional runtime record, re-exported into afxdp
// scope so the HA modules' `#[path]`-included test child (`ha_tests.rs`, via
// `use super::*`) can seed `workers.records` — mirroring how `WorkerHandle`
// resolves for the same tests.
#[cfg(test)]
pub(in crate::afxdp) use self::coordinator::WorkerRuntimeRecord;
// #2962: the lock-free owner-RG export wait handle. The control-socket
// dispatcher (server/handlers) names this as the return type of
// kick_owner_rg_export_unpaged so it can run the blocking ack-wait off the
// global ServerState lock.
pub(crate) use self::ha::OwnerRgExportWait;
// #4054: re-export the two-phase all-sessions bulk export handle so the
// control-socket dispatcher can run the lossless push loop off the global
// ServerState lock (mirrors the OwnerRgExportWait split, #2962).
pub(crate) use self::ha::AllSessionsExport;
// #1636: re-export the warmer types/consts into afxdp scope so the
// neighbor-warmer loop in neighbor.rs (which uses `use super::*`) and
// the unit tests can name them without a fully-qualified path.
pub(crate) use self::coordinator::WarmItem;
pub(in crate::afxdp) use self::coordinator::{
    WARM_GC_INTERVAL_NS, WARM_GC_MAX_AGE_NS, WARM_PER_KEY_RATE_LIMIT_NS, WARM_QUEUE_DEPTH,
};
#[cfg(test)]
pub(crate) use self::worker::fabric_queue_hash_seeded;
pub(crate) use self::worker::{
    BindingLiveSnapshot, BindingWorker, SyncedSessionEntry, WorkerCoSState, WorkerControlChannels,
    WorkerLaunchPlan, WorkerPublishedTelemetry, WorkerSharedDataplane, XskBindMode,
    fabric_queue_hash, push_recent_exception, push_recent_session_delta, worker_loop,
};

// Lifted from `poll_binding` so the per-descriptor batch function
// (`poll_binding_process_descriptor`) can take `&mut BatchCounters`.
// Originally byte-for-byte identical to the previous nested definition
// (#678 poll_binding split). #1187 adds 8 disposition-path counters.
#[derive(Default)]
pub(in crate::afxdp) struct BatchCounters {
    touched: bool,
    rx_packets: u64,
    rx_bytes: u64,
    rx_batches: u64,
    metadata_packets: u64,
    validated_packets: u64,
    validated_bytes: u64,
    forward_candidate_packets: u64,
    // #9956 F-051: flowless-forwarded packets/bytes — forwarded and counted
    // globally + per zone, but charged to no session (no flow exists to key
    // `account_packet` on). Session + flowless reconciles with the zone/global
    // totals; without this family the gap is silent.
    flowless_forward_packets: u64,
    flowless_forward_bytes: u64,
    session_hits: u64,
    session_misses: u64,
    session_creates: u64,
    snat_packets: u64,
    dnat_packets: u64,
    // #2161: per-translation NAT64 (v6<->v4) tally, batched like snat/dnat
    // and flushed to BindingLiveState.nat64_translations.
    nat64_translations: u64,
    // #2291: fail-closed drop counter — a NAT64 prefix matched but no IPv4
    // source could be allocated (empty/exhausted pool), so the synthetic
    // IPv6 destination was DROPPED rather than route-looked-up as ordinary
    // IPv6 (the pre-fix fail-open). Flushed to
    // BindingLiveState.nat64_no_source_pool.
    //
    // #4520: this slot now covers ONLY the config/empty/missing pool case
    // (the classify-time `MatchUnavailable`, and any non-exhaustion
    // `allocate_source` error). Transient port exhaustion under load is
    // split out into `nat64_pool_exhausted` below so a full pool (add
    // capacity) is distinguishable from a misconfigured/empty pool (fix
    // config) — mirroring source-NAT's `pool_empty`/`pool_exhausted` split.
    nat64_no_source_pool: u64,
    // #4520: transient NAT64 pool-exhaustion drops — a NAT64 prefix matched
    // and its pool was non-empty, but `allocate_source` returned
    // `AllocatorExhausted` (no free translated port). Flushed to
    // BindingLiveState.nat64_pool_exhausted and surfaced as the
    // `NAT64 pool-exhausted drops` operator counter, the transient sibling
    // of `nat64_no_source_pool` (config/empty).
    nat64_pool_exhausted: u64,
    // #2562: fail-closed NAT64 FRAGMENT drops — a datagram was dropped because
    // it is a fragment NAT64 cannot safely translate: a non-first fragment
    // (offset > 0, any protocol — no L4 header to translate) or a real fragment
    // (MF=1 or offset > 0) carrying ICMP/ICMPv6 (the ICMP checksum covers the
    // whole datagram and cannot be recomputed from a single fragment). Bumped
    // from the TX dispatcher when `build_nat64_forwarded_frame` returns `None`
    // and `nat64::frame_is_nat64_fragment_drop` attributes it. Flushed to
    // BindingLiveState.nat64_frag_dropped and surfaced as the `NAT64 fragment
    // drops` operator counter. The stateful frag-association cache that would
    // let real fragments traverse end-to-end (#3291 stage 4) is deferred, so
    // this is the observable-drop half of #2562.
    nat64_frag_dropped: u64,
    // #7054: first-fragment installs that reach a source's live quota evict
    // that source's oldest association. If a shard is full while an incoming
    // source is below quota, its install is refused rather than evicting a
    // foreign association. This count separates live source-quota eviction
    // from ordinary reorder/orphan drops.
    nat64_frag_assoc_evicted: u64,
    // #5623: fail-closed NAT64 SOURCE-ineligibility drops — an incoming IPv6
    // packet whose SOURCE lies within a configured Pref64 (a looping/synthesized
    // "already-translated" source, the RFC 6146 §5 hairpin construction — plus
    // the lower/upper Pref64 boundary and any embedded non-global v4) is dropped
    // BEFORE route lookup, policy, or `allocate_source`, per RFC 6146 §3.5.
    // Distinct from the pool counters above (those are a config/capacity issue on
    // an ELIGIBLE flow; this is an input-validation reject). Flushed to
    // BindingLiveState.nat64_ineligible_source and surfaced as the `NAT64
    // ineligible-source drops` operator counter.
    nat64_ineligible_source: u64,
    // #6475: fail-closed NAT64 DESTINATION-ineligibility drops — an incoming
    // IPv6 packet whose NAT64-prefix-matched destination embeds a non-global
    // IPv4 per RFC 6052 §3.1 (0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16,
    // 224.0.0.0/4, 240.0.0.0/4 — e.g. `64:ff9b::127.0.0.1`, which would
    // otherwise resolve LocalDelivery to the localhost-only control plane once
    // lo0 lands in `state.local_v4`) is dropped BEFORE route lookup, policy, or
    // `allocate_source`. Distinct from the source gate above and from the pool
    // counters (config/capacity on an ELIGIBLE flow) — this is a destination
    // input-validation reject. Flushed to BindingLiveState.nat64_ineligible_dest
    // and surfaced as the `NAT64 ineligible-destination drops` operator counter.
    nat64_ineligible_dest: u64,
    // #5625: fail-closed NAT64 EXTENSION-HEADER ineligibility drops — a v6→v4
    // forward translation was rejected BEFORE it proceeded because the IPv6
    // packet carried an Authentication Header (51), an ACTIVE Routing header
    // (43, Segments Left > 0), or a Mobility (135) / HIP (139) / Shim6 (140)
    // header, none of which a stateless NAT64 translation can carry to IPv4
    // (RFC 7915 §5.1 / §5.1.1) — translating would strip the active extension
    // semantics or break AH authentication. Bumped from the TX dispatcher when
    // `build_nat64_forwarded_frame` returns `None` and
    // `nat64::frame_is_nat64_exthdr_ineligible` attributes it. Flushed to
    // BindingLiveState.nat64_exthdr_ineligible and surfaced as the `NAT64
    // ext-header ineligible drops` operator counter. Distinct from the
    // source/pool/fragment counters — this is an ext-header input reject.
    nat64_exthdr_ineligible: u64,
    // #8890: fail-closed NAT64 TUNNEL-ENCAPSULATION drops — a
    // NAT64-translated packet whose decision carries a non-zero
    // `resolution.tunnel_endpoint_id`. The NAT64 builder cannot
    // encapsulate and the copy path picks it exclusively on `is_nat64`,
    // so emitting would put the inner packet on the underlay in
    // plaintext. Bumped from the TX dispatcher when
    // `build_nat64_forwarded_frame` returns `None` and the decision is
    // tunnel-marked — checked FIRST, mirroring the builder's own guard
    // order. Flushed to BindingLiveState.nat64_tunnel_encap_unsupported.
    nat64_tunnel_encap_unsupported: u64,
    // #8670: fail-closed NAT64 PROTOCOL-ineligibility drops — an IPv6 packet
    // addressed to a Pref64 destination whose IP protocol stateful NAT64 does
    // not translate. RFC 6146 specifies stateful NAT64 for TCP, UDP and ICMP
    // only; everything else (GRE 47, ESP 50, OSPF 89, SCTP 132, IPIP 4, PIM
    // 103 — measured) has no L4 identity the shim can resolve, so it stays
    // flowless and reaches the Pref64-destination gate on the flowless transit
    // arm untranslated. A Pref64 is a translation namespace, not a forwardable
    // destination, so refusing is correct; what was WRONG is that the refusal
    // was attributed to `nat64_frag_dropped`. These packets are not fragments,
    // and that counter is surfaced to operators as `NAT64 fragment drops`, so a
    // broken IPsec (ESP) or GRE tunnel across a NAT64 prefix reported a
    // FRAGMENTATION problem and sent the operator to PMTU. Flushed to
    // BindingLiveState.nat64_ineligible_protocol and surfaced as the `NAT64
    // ineligible-protocol drops` operator counter. Distinct from the
    // fragment counter (that one is a real fragment) and from the ext-header
    // counter (AH/Routing/Mobility, attributed first at both sites).
    nat64_ineligible_protocol: u64,
    // #4477: source-NAT allocation failures — a source-NAT rule matched but no
    // translated mapping could be allocated (missing/empty/invalid pool,
    // exhausted port allocator, wrong family, or a non-first fragment on a
    // port-translating rule). The packet is dropped. Bumped at the cold
    // `record_source_nat_failure` site and flushed to
    // BindingLiveState.nat_alloc_fail; the Go control plane bridges it into the
    // `GlobalCtrNATAllocFail` counter that `show security flow statistics`
    // ("NAT allocation failures"), the REST/Prometheus surfaces, and the CLI
    // read — dead-counter fix for the observability lie.
    nat_alloc_fail: u64,
    // #6122: fail-closed drops of an ordinary same-family NAT'd (SNAT /
    // static-NAT / DNAT / NPTv6) NON-FIRST fragment that MISSED the
    // fragment-association cache. Forwarding it untranslated would leak the
    // internal source (SNAT / NPTv6) or the pre-NAT destination (DNAT); the
    // flow WOULD be translated (a matching NAT rule exists on its L3 identity)
    // but no association is present (reorder / eviction / TTL straddle /
    // config-generation bump / a first fragment that never forwarded), so the
    // fragment is DROPPED. The same-family sibling of `nat64_frag_dropped`.
    // Bumped at the flowless miss path (`record_nat_frag_untranslated_dropped`)
    // and flushed to BindingLiveState.nat_frag_untranslated_dropped.
    nat_frag_untranslated_dropped: u64,
    // #10679: fail-closed drops of an UNFRAGMENTED flowless packet (ESP/GRE/AH/
    // sibling port-less protocols, or any other flowless shape that is not a
    // non-first fragment) whose L3 identity matches an ordinary same-family NAT
    // rule (SNAT / static-NAT / DNAT / NPTv6). The flowless arm applies no NAT
    // (`NatDecision::default()`), so forwarding it would leak the internal
    // source (SNAT / NPTv6) or the pre-NAT destination (DNAT) — the permitted-
    // but-untranslatable packet is DROPPED instead. Split from
    // `nat_frag_untranslated_dropped` (a REAL non-first fragment) per the #8670
    // lesson: the two populations need opposite next actions, and counting a
    // whole ESP datagram as a fragment drop would send the operator to PMTU.
    // Bumped at the flowless fence (`record_nat_flowless_untranslated_dropped`)
    // and flushed to BindingLiveState.nat_flowless_untranslated_dropped.
    nat_flowless_untranslated_dropped: u64,
    // #11066: permitted flow-backed NoRoute packets dropped because their
    // recorded NAT decision was unavailable to the kernel FIB slow path.
    nat_flowbacked_no_route_untranslated_dropped: u64,
    // #10131: fragment-overlap drops, split by the same reasons as the global
    // alerting atomics. These are owner-local batch slots; the global atomics
    // remain authoritative for process-wide alerts.
    frag_overlap_dropped: u64,
    frag_overlap_overflow_dropped: u64,
    frag_overlap_shard_full_dropped: u64,
    frag_overlap_post_nat_dropped: u64,
    frag_overlap_max_lifetime_evictions: u64,
    // #1187: 8 disposition-path counters added to eliminate per-packet
    // MESI thrash on BindingLiveState atomics during DDoS / config-
    // reload windows. See docs/pr/1187-telemetry-double-buffer/plan.md
    // (v7 PLAN-READY).
    screen_drops: u64,
    // #3343: per-screen-reason DROP tally, indexed by
    // `screen::screen_reason_drop_index`. Batched alongside the aggregate
    // `screen_drops` (same MESI-thrash rationale) and flushed element-wise into
    // `BindingLiveState.screen_reason_drops`. Reasons without a published
    // ordinal (e.g. "syn-cookie") bump only the aggregate above.
    screen_reason_drops: [u64; crate::screen::SCREEN_REASON_DROP_COUNT],
    syn_cookie_challenges: u64,
    syn_cookie_secret_unavailable: u64,
    syn_cookie_syn_ack_sent: u64,
    syn_cookie_ack_rst_sent: u64,
    syn_cookie_reply_budget_drops: u64,
    syn_cookie_ack_valid: u64,
    syn_cookie_ack_invalid: u64,
    syn_cookie_active_budget_drops: u64,
    syn_cookie_bypass: u64,
    // #2089: policy `reject` reply synthesis. policy_reject_sent counts
    // RST/ICMP-unreachable replies enqueued; policy_reject_reply_budget_drops
    // counts replies suppressed because the TX-frame budget was exhausted
    // (the packet is still dropped — fail-closed).
    policy_reject_sent: u64,
    // #2521: firewall-filter `then reject` reply synthesis. Counts the
    // RST/ICMP-unreachable replies enqueued for a filter (not policy)
    // reject; mirrors `policy_reject_sent`. The budget-exhaustion,
    // output-filter, and parse-error drop legs are SHARED with policy
    // reject (`policy_reject_reply_budget_drops`,
    // `policy_reject_output_filter_drops`,
    // `generated_reply_classify_parse_errors`) because both run the same
    // synthesis + #2238 output-classification path.
    filter_reject_sent: u64,
    policy_reject_reply_budget_drops: u64,
    // #3615 (L04): FILTER-`reject` reply TX-frame-budget suppression, split
    // from `policy_reject_reply_budget_drops` so filter-reject troubleshooting
    // is precise (both still share the same budget gate).
    filter_reject_reply_budget_drops: u64,
    // #3661: explicit policy-`reject` replies dropped because the shared
    // per-reason rate-limit token bucket was empty. The aggregate
    // `reject_rate_limited_total` is source-neutral and also includes zone
    // `tcp-rst` session-miss resets. This source split contains only explicit
    // policy/filter rejects, so its sum may be below the aggregate.
    policy_reject_rate_limit_drops: u64,
    // #3661: FILTER-`reject` reply rate-limit drop — the source-split sibling
    // of `policy_reject_rate_limit_drops` (both share the one REJECT_BUCKET).
    filter_reject_rate_limit_drops: u64,
    // #2238: locally-generated reply output-classification drops. A reply
    // (Time Exceeded, policy-reject RST/ICMP-unreachable, SYN-cookie
    // SYN-ACK/ACK-RST) is now classified by its OWN egress 5-tuple +
    // egress interface, so an output firewall filter terminal
    // `discard`/`reject` (or a three-color policer) on the egress interface
    // drops it. Counted per-leg so the (intended, operator-installed) drop
    // is attributable. `generated_reply_classify_parse_errors` counts the
    // fail-CLOSED drops when the generated bytes could not be re-parsed
    // (§6.2) — a builder/parser logic bug, never silent.
    time_exceeded_output_filter_drops: u64,
    policy_reject_output_filter_drops: u64,
    // #3615 (L05): FILTER-`reject` reply egress-output-filter suppression,
    // split from `policy_reject_output_filter_drops`.
    filter_reject_output_filter_drops: u64,
    syn_cookie_output_filter_drops: u64,
    // #2328: egress-MTU PTB / Frag-Needed (the #2301 PMTUD generator) is now
    // classified by its OWN egress tuple like the siblings above, so an
    // output firewall filter terminal `discard`/`reject` on the egress
    // interface drops it. Counted per-leg.
    ptb_output_filter_drops: u64,
    generated_reply_classify_parse_errors: u64,
    policy_denied_packets: u64,
    // #3326: host-inbound admission denies on the LocalDelivery path. Bumped
    // in the two `host_inbound_gated_lo0_action == None` branches in
    // poll_descriptor and flushed into BindingLiveState below.
    host_inbound_denied_packets: u64,
    route_miss_packets: u64,
    // #4743/#11413: martian-destination drops, including NoRoute
    // classifications and post-FIB transit rejections. The latter do not
    // increment `route_miss_packets`.
    martian_dropped: u64,
    // #14668: Junos-default drop of a first UDP packet to port 53 whose
    // parseable DNS header has QR=1, when `allow-dns-reply` is unset.
    // Batched like the sibling drop counters and flushed to
    // BindingLiveState.dns_illegal_reply_dropped.
    dns_illegal_reply_dropped: u64,
    // #4743: fail-closed drops of an over-limit IPv6 extension-header chain
    // (still on an ext header after MAX_IPV6_EXT_HEADERS iterations). Bumped at
    // the flow-parse stage when the helper walkers fail closed.
    ipv6_ext_header_dropped: u64,
    // #10686: IPv6 ingress drops of v4-mapped or v4-compatible src/dst.
    v4_mapped_ipv6_dropped: u64,
    // #11061: fabric trust-boundary drops, batched to per-binding status.
    // Observability contract (R3 reconcile): these are AGGREGATE batch
    // counters only — flood-correct by construction (no per-packet log,
    // no per-zone breakout). Per-zone attribution is deliberately absent:
    // a quarantine event's zone is visible in the packet (the stamp) for
    // capture-based triage, not in the counter plane. Do not claim
    // per-zone logging for these counters.
    invalid_fabric_stamp_drops: u64,
    unstamped_fabric_ingress_drops: u64,
    ambiguous_fabric_zone_drops: u64,
    // #10498: named pre-L3 drops, kept distinct from downstream dispositions.
    umem_slice_dropped: u64,
    unknown_vlan_dropped: u64,
    dst_mac_dropped: u64,
    // #15243 (A60-01): native GRE/WG-decapsulated reverse packets refused
    // at the PMech hold site (recycled, not held) because the held
    // descriptor still references the outer UMEM frame while `meta`
    // already describes the inner packet; replay would mis-parse it.
    // Batched here like the sibling named drops; pending decapsulated
    // packets are bounded (at most 4 per token, 512 per binding).
    pmech_decap_hold_refused: u64,
    // #15941: terminal transit drops that previously wrote only dbg.* or
    // nothing. Each is batched here and flushed to the same-named
    // BindingLiveState atomic, then exported through status/Prometheus.
    transit_output_filter_drops: u64,
    transit_source_martian_drops: u64,
    transit_ipsec_fence_drops: u64,
    transit_l2_group_drops: u64,
    forward_build_failures: u64,
    no_egress_binding_drops: u64,
    neighbor_miss_packets: u64,
    discard_route_packets: u64,
    next_table_packets: u64,
    table_unavailable_packets: u64,
    local_delivery_packets: u64,
    exception_packets: u64,
}

impl BatchCounters {
    /// #3343: record one screen/IDS DROP. Bumps the aggregate `screen_drops`
    /// and, when `reason` maps to a published per-reason ordinal, the matching
    /// `screen_reason_drops` slot. Reasons without an ordinal (e.g.
    /// "syn-cookie") are surfaced only through
    /// the aggregate. Centralizing here keeps the aggregate and per-reason
    /// tallies from drifting at the many drop sites.
    ///
    /// #3651: also feeds the PER-ZONE flood tally (`flood_counters`) for the
    /// three flood checks, which is why `zone_id` and the flood slot map are
    /// parameters. Routing it through this one method rather than a second call
    /// at each drop site extends the same anti-drift property: a new screen drop
    /// site cannot bump the aggregate while forgetting the per-zone counters.
    /// `zone_id` is the packet's INGRESS zone (0 = unzoned, uncounted); a
    /// non-flood reason or a zone with no hot-path slot contributes nothing.
    #[inline]
    pub(in crate::afxdp) fn record_screen_drop(
        &mut self,
        reason: &str,
        zone_id: u32,
        flood_slots: &crate::afxdp::zone_slot_counters::ZoneSlotMap,
    ) {
        self.touched = true;
        self.screen_drops += 1;
        if let Some(i) = crate::screen::screen_reason_drop_index(reason) {
            self.screen_reason_drops[i] += 1;
        }
        crate::afxdp::flood_counters::record_zone_flood_drop(flood_slots, zone_id, reason);
    }

    /// #11413: record a post-FIB transit drop for a martian destination.
    /// NoRoute martian destinations use the disposition recorder, which also
    /// increments `route_miss_packets`.
    #[inline]
    pub(in crate::afxdp) fn record_martian_drop(&mut self) {
        self.touched = true;
        self.martian_dropped += 1;
    }
    /// #15941: record a transit output-filter/policer drop (cos.drop at the
    /// forward-request build or deferred neighbor retry).
    #[inline]
    pub(in crate::afxdp) fn record_transit_output_filter_drop(&mut self) {
        self.touched = true;
        self.transit_output_filter_drops += 1;
    }

    /// #15941: record a #11074 transit source-martian refusal.
    #[inline]
    pub(in crate::afxdp) fn record_transit_source_martian_drop(&mut self) {
        self.touched = true;
        self.transit_source_martian_drops += 1;
    }

    /// #15941: record a #10683 bindless IPsec selector-fence refusal.
    #[inline]
    pub(in crate::afxdp) fn record_transit_ipsec_fence_drop(&mut self) {
        self.touched = true;
        self.transit_ipsec_fence_drops += 1;
    }

    /// #15941: record a #10691 L2-group unicast-IP transit refusal.
    #[inline]
    pub(in crate::afxdp) fn record_transit_l2_group_drop(&mut self) {
        self.touched = true;
        self.transit_l2_group_drops += 1;
    }

    /// #15941: record a forward build failure (release-visible mirror of
    /// dbg.build_fail).
    #[inline]
    pub(in crate::afxdp) fn record_forward_build_failure(&mut self) {
        self.touched = true;
        self.forward_build_failures += 1;
    }

    /// #15941: record a missing-egress-binding drop (release-visible mirror
    /// of dbg.no_egress_binding).
    #[inline]
    pub(in crate::afxdp) fn record_no_egress_binding_drop(&mut self) {
        self.touched = true;
        self.no_egress_binding_drops += 1;
    }

    /// #14668: record one Junos-default illegal DNS-reply drop (first UDP
    /// packet to port 53 with QR=1, `allow-dns-reply` unset).
    #[inline]
    pub(in crate::afxdp) fn record_dns_illegal_reply_drop(&mut self) {
        self.touched = true;
        self.dns_illegal_reply_dropped += 1;
    }

    #[inline]
    pub(in crate::afxdp) fn record_invalid_fabric_stamp_drop(&mut self) {
        self.touched = true;
        self.invalid_fabric_stamp_drops += 1;
    }

    #[inline]
    pub(in crate::afxdp) fn record_unstamped_fabric_ingress_drop(&mut self) {
        self.touched = true;
        self.unstamped_fabric_ingress_drops += 1;
    }

    #[inline]
    pub(in crate::afxdp) fn record_ambiguous_fabric_zone_drop(&mut self) {
        self.touched = true;
        self.ambiguous_fabric_zone_drops += 1;
    }

    /// #4520: attribute a NAT64 forward-flow source-allocation failure to the
    /// right drop counter. Transient port exhaustion (`AllocatorExhausted` —
    /// the pool is full, add capacity) bumps `nat64_pool_exhausted`; every
    /// other reason (missing/empty/invalid pool, wrong family — fix config)
    /// bumps `nat64_no_source_pool`. Mirrors source-NAT's
    /// `pool_empty`/`pool_exhausted` split so a full pool under load is
    /// distinguishable on the dashboard from a misconfigured one — opposite
    /// remedies.
    #[inline]
    pub(in crate::afxdp) fn record_nat64_source_failure(
        &mut self,
        reason: crate::nat::SourceNatFailureReason,
    ) {
        self.touched = true;
        match reason {
            crate::nat::SourceNatFailureReason::AllocatorExhausted => {
                self.nat64_pool_exhausted += 1;
            }
            _ => {
                self.nat64_no_source_pool += 1;
            }
        }
    }

    /// #2562: record a fail-closed NAT64 fragment drop (a non-first fragment or
    /// a real ICMP/ICMPv6 fragment that cannot be safely translated). Bumped
    /// from the TX dispatcher when `build_nat64_forwarded_frame` returns `None`
    /// and `nat64::frame_is_nat64_fragment_drop` attributes the `None` to a
    /// fragment. Batched like the sibling nat64 drop counters and flushed to
    /// `BindingLiveState.nat64_frag_dropped`.
    #[inline]
    pub(in crate::afxdp) fn record_nat64_frag_dropped(&mut self) {
        self.touched = true;
        self.nat64_frag_dropped += 1;
    }

    /// #7054: record one first-fragment install that evicted a still-LIVE
    /// association. Flushed to `BindingLiveState.nat64_frag_assoc_evicted`.
    pub(in crate::afxdp) fn record_nat64_frag_assoc_evicted(&mut self) {
        self.touched = true;
        self.nat64_frag_assoc_evicted += 1;
    }

    /// #6122: record a fail-closed drop of an ordinary same-family NAT'd
    /// non-first fragment that missed the fragment-association cache. The
    /// flowless miss path uses `flowless_requires_nat_translation` to confirm a
    /// matching SNAT / static-NAT / DNAT / NPTv6 rule for the fragment's L3
    /// identity but no association is present, so forwarding untranslated
    /// would leak the internal source / pre-NAT destination. Batched like the
    /// sibling NAT drop counters and flushed to
    /// `BindingLiveState.nat_frag_untranslated_dropped`.
    #[inline]
    pub(in crate::afxdp) fn record_nat_frag_untranslated_dropped(&mut self) {
        self.touched = true;
        self.nat_frag_untranslated_dropped += 1;
    }

    /// #10679: record a fail-closed drop of an UNFRAGMENTED flowless packet
    /// (ESP/GRE/AH/sibling port-less protocols) whose L3 identity matches an
    /// ordinary same-family NAT rule. Bumped on the flowless fence when
    /// `flowless_requires_nat_translation` confirms a matching SNAT /
    /// static-NAT / DNAT / NPTv6 rule but the flowless arm carries no
    /// translation, so forwarding it untranslated would leak the internal
    /// source / pre-NAT destination. Batched like the sibling NAT drop
    /// counters and flushed to
    /// `BindingLiveState.nat_flowless_untranslated_dropped`. Never bumped for
    /// a real non-first fragment — that population keeps
    /// `record_nat_frag_untranslated_dropped` (#6122).
    #[inline]
    pub(in crate::afxdp) fn record_nat_flowless_untranslated_dropped(&mut self) {
        self.touched = true;
        self.nat_flowless_untranslated_dropped += 1;
    }

    /// #11066: batch a flow-backed NoRoute drop when a matching NAT
    /// translation cannot be applied before delegated kernel-FIB reinjection.
    #[inline]
    pub(in crate::afxdp) fn record_nat_flowbacked_no_route_untranslated_dropped(&mut self) {
        self.touched = true;
        self.nat_flowbacked_no_route_untranslated_dropped += 1;
    }

    /// #10131: batch one fragment-overlap result while preserving the global
    /// atomic alert path maintained by `OverlapTracker`.
    #[inline]
    pub(in crate::afxdp) fn record_frag_overlap_result(
        &mut self,
        result: crate::fragment_overlap::OverlapCheckResult,
        post_nat: bool,
    ) {
        self.touched |= result.dropped || result.lifetime_evictions != 0;
        if let Some(reason) = result.reason {
            match reason {
                crate::fragment_overlap::OverlapDropReason::Overlap => {
                    if post_nat {
                        self.frag_overlap_post_nat_dropped += 1;
                    } else {
                        self.frag_overlap_dropped += 1;
                    }
                }
                crate::fragment_overlap::OverlapDropReason::Overflow => {
                    self.frag_overlap_overflow_dropped += 1;
                }
                crate::fragment_overlap::OverlapDropReason::ShardFull => {
                    self.frag_overlap_shard_full_dropped += 1;
                }
            }
        }
        self.frag_overlap_max_lifetime_evictions += result.lifetime_evictions;
    }

    /// #5623: record a fail-closed NAT64 SOURCE-ineligibility drop — an incoming
    /// IPv6 packet whose source lies within a configured Pref64 (looping /
    /// synthesized, the RFC 6146 §3.5 mandatory drop). Bumped at the pre-routing
    /// NAT64 classification (`classify_ipv6_packet` → `Nat64Match::IneligibleSource`)
    /// before any route lookup, policy, or `allocate_source`, so no session/BIB/
    /// allocation state is minted. Batched like the sibling nat64 drop counters
    /// and flushed to `BindingLiveState.nat64_ineligible_source`.
    #[inline]
    pub(in crate::afxdp) fn record_nat64_ineligible_source(&mut self) {
        self.touched = true;
        self.nat64_ineligible_source += 1;
    }

    /// #6475: record a fail-closed NAT64 DESTINATION-ineligibility drop — an
    /// incoming IPv6 packet whose NAT64-prefix-matched destination embeds a
    /// non-global IPv4 per RFC 6052 §3.1 (e.g. `64:ff9b::127.0.0.1`, which
    /// would otherwise LocalDeliver to the localhost-only control plane).
    /// Bumped at the pre-routing NAT64 classification
    /// (`classify_ipv6_packet`/`classify_ipv6_dest` →
    /// `Nat64Match::IneligibleDestination`) before any route lookup, policy, or
    /// `allocate_source`, so no session/BIB/allocation state is minted. Batched
    /// like the sibling nat64 drop counters and flushed to
    /// `BindingLiveState.nat64_ineligible_dest`.
    #[inline]
    pub(in crate::afxdp) fn record_nat64_ineligible_dest(&mut self) {
        self.touched = true;
        self.nat64_ineligible_dest += 1;
    }

    /// #5625: record a fail-closed NAT64 extension-header ineligibility drop —
    /// a v6→v4 forward translation rejected because the IPv6 packet carried an
    /// Authentication Header, an active Routing header (Segments Left > 0), or a
    /// Mobility / HIP / Shim6 header (RFC 7915 §5.1 / §5.1.1). Bumped from the
    /// TX dispatcher when `build_nat64_forwarded_frame` returns `None` and
    /// `nat64::frame_is_nat64_exthdr_ineligible` attributes the `None`. Batched
    /// like the sibling nat64 drop counters and flushed to
    /// `BindingLiveState.nat64_exthdr_ineligible`.
    #[inline]
    pub(in crate::afxdp) fn record_nat64_exthdr_ineligible(&mut self) {
        self.touched = true;
        self.nat64_exthdr_ineligible += 1;
    }

    /// #8890: record one fail-closed NAT64 tunnel-encapsulation drop — a
    /// NAT64-translated packet whose route resolved through a GRE or
    /// WireGuard endpoint. The NAT64 builder has no encapsulation path and
    /// the copy fallback selects it exclusively on `is_nat64`, so the
    /// alternative to this drop is emitting the inner packet as plaintext
    /// on the underlay. Batched like the sibling nat64 drop counters and
    /// flushed to `BindingLiveState.nat64_tunnel_encap_unsupported`.
    #[inline]
    pub(in crate::afxdp) fn record_nat64_tunnel_encap_unsupported(&mut self) {
        self.touched = true;
        self.nat64_tunnel_encap_unsupported += 1;
    }

    /// #8670: record one fail-closed NAT64 protocol-ineligibility drop — a
    /// packet addressed to a Pref64 destination carrying an IP protocol
    /// stateful NAT64 does not translate (RFC 6146 covers TCP, UDP and ICMP
    /// only). Bumped from the Pref64-destination gate on the flowless transit
    /// arm, which attributes by reason in the same order the TX dispatcher
    /// does: ext-header first, then fragment, then protocol. Batched like the
    /// sibling nat64 drop counters and flushed to
    /// `BindingLiveState.nat64_ineligible_protocol`.
    #[inline]
    pub(in crate::afxdp) fn record_nat64_ineligible_protocol(&mut self) {
        self.touched = true;
        self.nat64_ineligible_protocol += 1;
    }

    fn flush(&mut self, live: &BindingLiveState) {
        if !self.touched {
            return;
        }
        if self.rx_packets != 0 {
            live.rx_packets
                .fetch_add(self.rx_packets, Ordering::Relaxed);
            self.rx_packets = 0;
        }
        if self.rx_bytes != 0 {
            live.rx_bytes.fetch_add(self.rx_bytes, Ordering::Relaxed);
            self.rx_bytes = 0;
        }
        if self.rx_batches != 0 {
            live.rx_batches
                .fetch_add(self.rx_batches, Ordering::Relaxed);
            self.rx_batches = 0;
        }
        if self.metadata_packets != 0 {
            live.metadata_packets
                .fetch_add(self.metadata_packets, Ordering::Relaxed);
            self.metadata_packets = 0;
        }
        if self.validated_packets != 0 {
            live.validated_packets
                .fetch_add(self.validated_packets, Ordering::Relaxed);
            self.validated_packets = 0;
        }
        if self.validated_bytes != 0 {
            live.validated_bytes
                .fetch_add(self.validated_bytes, Ordering::Relaxed);
            self.validated_bytes = 0;
        }
        if self.forward_candidate_packets != 0 {
            live.forward_candidate_packets
                .fetch_add(self.forward_candidate_packets, Ordering::Relaxed);
            self.forward_candidate_packets = 0;
        }
        if self.flowless_forward_packets != 0 {
            live.flowless_forward_packets
                .fetch_add(self.flowless_forward_packets, Ordering::Relaxed);
            self.flowless_forward_packets = 0;
        }
        if self.flowless_forward_bytes != 0 {
            live.flowless_forward_bytes
                .fetch_add(self.flowless_forward_bytes, Ordering::Relaxed);
            self.flowless_forward_bytes = 0;
        }
        if self.session_hits != 0 {
            live.session_hits
                .fetch_add(self.session_hits, Ordering::Relaxed);
            self.session_hits = 0;
        }
        if self.session_misses != 0 {
            live.session_misses
                .fetch_add(self.session_misses, Ordering::Relaxed);
            self.session_misses = 0;
        }
        if self.session_creates != 0 {
            live.session_creates
                .fetch_add(self.session_creates, Ordering::Relaxed);
            self.session_creates = 0;
        }
        if self.snat_packets != 0 {
            live.snat_packets
                .fetch_add(self.snat_packets, Ordering::Relaxed);
            self.snat_packets = 0;
        }
        if self.dnat_packets != 0 {
            live.dnat_packets
                .fetch_add(self.dnat_packets, Ordering::Relaxed);
            self.dnat_packets = 0;
        }
        if self.nat64_translations != 0 {
            live.nat64_translations
                .fetch_add(self.nat64_translations, Ordering::Relaxed);
            self.nat64_translations = 0;
        }
        if self.nat64_no_source_pool != 0 {
            live.nat64_no_source_pool
                .fetch_add(self.nat64_no_source_pool, Ordering::Relaxed);
            self.nat64_no_source_pool = 0;
        }
        // #4520: transient NAT64 pool-exhaustion tally, batched like its
        // config/empty sibling above.
        if self.nat64_pool_exhausted != 0 {
            live.nat64_pool_exhausted
                .fetch_add(self.nat64_pool_exhausted, Ordering::Relaxed);
            self.nat64_pool_exhausted = 0;
        }
        // #2562: fail-closed NAT64 fragment-drop tally, batched like the sibling
        // nat64 drop counters above.
        if self.nat64_frag_assoc_evicted != 0 {
            live.nat64_frag_assoc_evicted
                .fetch_add(self.nat64_frag_assoc_evicted, Ordering::Relaxed);
            self.nat64_frag_assoc_evicted = 0;
        }
        if self.nat64_frag_dropped != 0 {
            live.nat64_frag_dropped
                .fetch_add(self.nat64_frag_dropped, Ordering::Relaxed);
            self.nat64_frag_dropped = 0;
        }
        // #5623: fail-closed NAT64 source-ineligibility tally, batched like the
        // sibling nat64 drop counters above.
        if self.nat64_ineligible_source != 0 {
            live.nat64_ineligible_source
                .fetch_add(self.nat64_ineligible_source, Ordering::Relaxed);
            self.nat64_ineligible_source = 0;
        }
        // #6475: fail-closed NAT64 destination-ineligibility tally, batched
        // like the sibling nat64 drop counters above.
        if self.nat64_ineligible_dest != 0 {
            live.nat64_ineligible_dest
                .fetch_add(self.nat64_ineligible_dest, Ordering::Relaxed);
            self.nat64_ineligible_dest = 0;
        }
        // #5625: fail-closed NAT64 ext-header-ineligibility tally, batched like
        // the sibling nat64 drop counters above.
        if self.nat64_exthdr_ineligible != 0 {
            live.nat64_exthdr_ineligible
                .fetch_add(self.nat64_exthdr_ineligible, Ordering::Relaxed);
            self.nat64_exthdr_ineligible = 0;
        }
        // #8890: fail-closed NAT64 tunnel-encap tally, batched like the
        // sibling nat64 drop counters above.
        if self.nat64_tunnel_encap_unsupported != 0 {
            live.nat64_tunnel_encap_unsupported
                .fetch_add(self.nat64_tunnel_encap_unsupported, Ordering::Relaxed);
            self.nat64_tunnel_encap_unsupported = 0;
        }
        // #8670: fail-closed NAT64 protocol-ineligibility tally, batched like
        // the sibling nat64 drop counters above.
        if self.nat64_ineligible_protocol != 0 {
            live.nat64_ineligible_protocol
                .fetch_add(self.nat64_ineligible_protocol, Ordering::Relaxed);
            self.nat64_ineligible_protocol = 0;
        }
        if self.frag_overlap_dropped != 0 {
            live.frag_overlap_dropped
                .fetch_add(self.frag_overlap_dropped, Ordering::Relaxed);
            self.frag_overlap_dropped = 0;
        }
        if self.frag_overlap_overflow_dropped != 0 {
            live.frag_overlap_overflow_dropped
                .fetch_add(self.frag_overlap_overflow_dropped, Ordering::Relaxed);
            self.frag_overlap_overflow_dropped = 0;
        }
        if self.frag_overlap_shard_full_dropped != 0 {
            live.frag_overlap_shard_full_dropped
                .fetch_add(self.frag_overlap_shard_full_dropped, Ordering::Relaxed);
            self.frag_overlap_shard_full_dropped = 0;
        }
        if self.frag_overlap_post_nat_dropped != 0 {
            live.frag_overlap_post_nat_dropped
                .fetch_add(self.frag_overlap_post_nat_dropped, Ordering::Relaxed);
            self.frag_overlap_post_nat_dropped = 0;
        }
        if self.frag_overlap_max_lifetime_evictions != 0 {
            live.frag_overlap_max_lifetime_evictions
                .fetch_add(self.frag_overlap_max_lifetime_evictions, Ordering::Relaxed);
            self.frag_overlap_max_lifetime_evictions = 0;
        }
        // #4477: source-NAT allocation-failure tally.
        if self.nat_alloc_fail != 0 {
            live.nat_alloc_fail
                .fetch_add(self.nat_alloc_fail, Ordering::Relaxed);
            self.nat_alloc_fail = 0;
        }
        // #6122: fail-closed NAT'd non-first-fragment miss-drop tally, batched
        // like the sibling NAT drop counters above.
        if self.nat_frag_untranslated_dropped != 0 {
            live.nat_frag_untranslated_dropped
                .fetch_add(self.nat_frag_untranslated_dropped, Ordering::Relaxed);
            self.nat_frag_untranslated_dropped = 0;
        }
        // #10679: fail-closed unfragmented-flowless NAT-fence tally, batched
        // like the sibling NAT drop counters above.
        if self.nat_flowless_untranslated_dropped != 0 {
            live.nat_flowless_untranslated_dropped
                .fetch_add(self.nat_flowless_untranslated_dropped, Ordering::Relaxed);
            self.nat_flowless_untranslated_dropped = 0;
        }
        // #11066: flow-backed NoRoute NAT-fence drops are distinct from
        // flowless/fragment populations and are attributed per binding.
        if self.nat_flowbacked_no_route_untranslated_dropped != 0 {
            live.nat_flowbacked_no_route_untranslated_dropped.fetch_add(
                self.nat_flowbacked_no_route_untranslated_dropped,
                Ordering::Relaxed,
            );
            self.nat_flowbacked_no_route_untranslated_dropped = 0;
        }
        // #1187 disposition-path counters
        if self.screen_drops != 0 {
            live.screen_drops
                .fetch_add(self.screen_drops, Ordering::Relaxed);
            self.screen_drops = 0;
        }
        // #3343: flush each non-zero per-reason screen-drop slot.
        for i in 0..crate::screen::SCREEN_REASON_DROP_COUNT {
            if self.screen_reason_drops[i] != 0 {
                live.screen_reason_drops[i]
                    .fetch_add(self.screen_reason_drops[i], Ordering::Relaxed);
                self.screen_reason_drops[i] = 0;
            }
        }
        if self.syn_cookie_challenges != 0 {
            live.syn_cookie_challenges
                .fetch_add(self.syn_cookie_challenges, Ordering::Relaxed);
            self.syn_cookie_challenges = 0;
        }
        if self.syn_cookie_secret_unavailable != 0 {
            live.syn_cookie_secret_unavailable
                .fetch_add(self.syn_cookie_secret_unavailable, Ordering::Relaxed);
            self.syn_cookie_secret_unavailable = 0;
        }
        if self.syn_cookie_syn_ack_sent != 0 {
            live.syn_cookie_syn_ack_sent
                .fetch_add(self.syn_cookie_syn_ack_sent, Ordering::Relaxed);
            self.syn_cookie_syn_ack_sent = 0;
        }
        if self.syn_cookie_ack_rst_sent != 0 {
            live.syn_cookie_ack_rst_sent
                .fetch_add(self.syn_cookie_ack_rst_sent, Ordering::Relaxed);
            self.syn_cookie_ack_rst_sent = 0;
        }
        if self.syn_cookie_reply_budget_drops != 0 {
            live.syn_cookie_reply_budget_drops
                .fetch_add(self.syn_cookie_reply_budget_drops, Ordering::Relaxed);
            self.syn_cookie_reply_budget_drops = 0;
        }
        if self.syn_cookie_ack_valid != 0 {
            live.syn_cookie_ack_valid
                .fetch_add(self.syn_cookie_ack_valid, Ordering::Relaxed);
            self.syn_cookie_ack_valid = 0;
        }
        if self.syn_cookie_ack_invalid != 0 {
            live.syn_cookie_ack_invalid
                .fetch_add(self.syn_cookie_ack_invalid, Ordering::Relaxed);
            self.syn_cookie_ack_invalid = 0;
        }
        if self.syn_cookie_active_budget_drops != 0 {
            live.syn_cookie_active_budget_drops
                .fetch_add(self.syn_cookie_active_budget_drops, Ordering::Relaxed);
            self.syn_cookie_active_budget_drops = 0;
        }
        if self.syn_cookie_bypass != 0 {
            live.syn_cookie_bypass
                .fetch_add(self.syn_cookie_bypass, Ordering::Relaxed);
            self.syn_cookie_bypass = 0;
        }
        if self.policy_reject_sent != 0 {
            live.policy_reject_sent
                .fetch_add(self.policy_reject_sent, Ordering::Relaxed);
            self.policy_reject_sent = 0;
        }
        if self.filter_reject_sent != 0 {
            live.filter_reject_sent
                .fetch_add(self.filter_reject_sent, Ordering::Relaxed);
            self.filter_reject_sent = 0;
        }
        if self.policy_reject_reply_budget_drops != 0 {
            live.policy_reject_reply_budget_drops
                .fetch_add(self.policy_reject_reply_budget_drops, Ordering::Relaxed);
            self.policy_reject_reply_budget_drops = 0;
        }
        if self.filter_reject_reply_budget_drops != 0 {
            live.filter_reject_reply_budget_drops
                .fetch_add(self.filter_reject_reply_budget_drops, Ordering::Relaxed);
            self.filter_reject_reply_budget_drops = 0;
        }
        if self.policy_reject_rate_limit_drops != 0 {
            live.policy_reject_rate_limit_drops
                .fetch_add(self.policy_reject_rate_limit_drops, Ordering::Relaxed);
            self.policy_reject_rate_limit_drops = 0;
        }
        if self.filter_reject_rate_limit_drops != 0 {
            live.filter_reject_rate_limit_drops
                .fetch_add(self.filter_reject_rate_limit_drops, Ordering::Relaxed);
            self.filter_reject_rate_limit_drops = 0;
        }
        if self.time_exceeded_output_filter_drops != 0 {
            live.time_exceeded_output_filter_drops
                .fetch_add(self.time_exceeded_output_filter_drops, Ordering::Relaxed);
            self.time_exceeded_output_filter_drops = 0;
        }
        if self.policy_reject_output_filter_drops != 0 {
            live.policy_reject_output_filter_drops
                .fetch_add(self.policy_reject_output_filter_drops, Ordering::Relaxed);
            self.policy_reject_output_filter_drops = 0;
        }
        if self.filter_reject_output_filter_drops != 0 {
            live.filter_reject_output_filter_drops
                .fetch_add(self.filter_reject_output_filter_drops, Ordering::Relaxed);
            self.filter_reject_output_filter_drops = 0;
        }
        if self.syn_cookie_output_filter_drops != 0 {
            live.syn_cookie_output_filter_drops
                .fetch_add(self.syn_cookie_output_filter_drops, Ordering::Relaxed);
            self.syn_cookie_output_filter_drops = 0;
        }
        if self.ptb_output_filter_drops != 0 {
            live.ptb_output_filter_drops
                .fetch_add(self.ptb_output_filter_drops, Ordering::Relaxed);
            self.ptb_output_filter_drops = 0;
        }
        if self.generated_reply_classify_parse_errors != 0 {
            live.generated_reply_classify_parse_errors.fetch_add(
                self.generated_reply_classify_parse_errors,
                Ordering::Relaxed,
            );
            self.generated_reply_classify_parse_errors = 0;
        }
        if self.policy_denied_packets != 0 {
            live.policy_denied_packets
                .fetch_add(self.policy_denied_packets, Ordering::Relaxed);
            self.policy_denied_packets = 0;
        }
        if self.host_inbound_denied_packets != 0 {
            live.host_inbound_denied_packets
                .fetch_add(self.host_inbound_denied_packets, Ordering::Relaxed);
            self.host_inbound_denied_packets = 0;
        }
        if self.route_miss_packets != 0 {
            live.route_miss_packets
                .fetch_add(self.route_miss_packets, Ordering::Relaxed);
            self.route_miss_packets = 0;
        }
        // #4743/#11413: aggregate martian-destination drops.
        if self.martian_dropped != 0 {
            live.martian_dropped
                .fetch_add(self.martian_dropped, Ordering::Relaxed);
            self.martian_dropped = 0;
        }
        // #14668: Junos-default illegal DNS-reply drops.
        if self.dns_illegal_reply_dropped != 0 {
            live.dns_illegal_reply_dropped
                .fetch_add(self.dns_illegal_reply_dropped, Ordering::Relaxed);
            self.dns_illegal_reply_dropped = 0;
        }
        // #4743: over-limit IPv6 ext-header fail-closed-drop tally.
        if self.ipv6_ext_header_dropped != 0 {
            live.ipv6_ext_header_dropped
                .fetch_add(self.ipv6_ext_header_dropped, Ordering::Relaxed);
            self.ipv6_ext_header_dropped = 0;
        }
        if self.v4_mapped_ipv6_dropped != 0 {
            live.v4_mapped_ipv6_dropped
                .fetch_add(self.v4_mapped_ipv6_dropped, Ordering::Relaxed);
            self.v4_mapped_ipv6_dropped = 0;
        }
        if self.umem_slice_dropped != 0 {
            live.umem_slice_dropped
                .fetch_add(self.umem_slice_dropped, Ordering::Relaxed);
            self.umem_slice_dropped = 0;
        }
        if self.unknown_vlan_dropped != 0 {
            live.unknown_vlan_dropped
                .fetch_add(self.unknown_vlan_dropped, Ordering::Relaxed);
            self.unknown_vlan_dropped = 0;
        }
        if self.dst_mac_dropped != 0 {
            live.dst_mac_dropped
                .fetch_add(self.dst_mac_dropped, Ordering::Relaxed);
            self.dst_mac_dropped = 0;
        }
        if self.pmech_decap_hold_refused != 0 {
            live.pmech_decap_hold_refused
                .fetch_add(self.pmech_decap_hold_refused, Ordering::Relaxed);
            self.pmech_decap_hold_refused = 0;
        }
        if self.transit_output_filter_drops != 0 {
            live.transit_output_filter_drops
                .fetch_add(self.transit_output_filter_drops, Ordering::Relaxed);
            self.transit_output_filter_drops = 0;
        }
        if self.transit_source_martian_drops != 0 {
            live.transit_source_martian_drops
                .fetch_add(self.transit_source_martian_drops, Ordering::Relaxed);
            self.transit_source_martian_drops = 0;
        }
        if self.transit_ipsec_fence_drops != 0 {
            live.transit_ipsec_fence_drops
                .fetch_add(self.transit_ipsec_fence_drops, Ordering::Relaxed);
            self.transit_ipsec_fence_drops = 0;
        }
        if self.transit_l2_group_drops != 0 {
            live.transit_l2_group_drops
                .fetch_add(self.transit_l2_group_drops, Ordering::Relaxed);
            self.transit_l2_group_drops = 0;
        }
        if self.forward_build_failures != 0 {
            live.forward_build_failures
                .fetch_add(self.forward_build_failures, Ordering::Relaxed);
            self.forward_build_failures = 0;
        }
        if self.no_egress_binding_drops != 0 {
            live.no_egress_binding_drops
                .fetch_add(self.no_egress_binding_drops, Ordering::Relaxed);
            self.no_egress_binding_drops = 0;
        }
        if self.neighbor_miss_packets != 0 {
            live.neighbor_miss_packets
                .fetch_add(self.neighbor_miss_packets, Ordering::Relaxed);
            self.neighbor_miss_packets = 0;
        }
        if self.discard_route_packets != 0 {
            live.discard_route_packets
                .fetch_add(self.discard_route_packets, Ordering::Relaxed);
            self.discard_route_packets = 0;
        }
        if self.next_table_packets != 0 {
            live.next_table_packets
                .fetch_add(self.next_table_packets, Ordering::Relaxed);
            self.next_table_packets = 0;
        }
        if self.table_unavailable_packets != 0 {
            live.table_unavailable_packets
                .fetch_add(self.table_unavailable_packets, Ordering::Relaxed);
            self.table_unavailable_packets = 0;
        }
        if self.invalid_fabric_stamp_drops != 0 {
            live.invalid_fabric_stamp_drops
                .fetch_add(self.invalid_fabric_stamp_drops, Ordering::Relaxed);
            self.invalid_fabric_stamp_drops = 0;
        }
        if self.unstamped_fabric_ingress_drops != 0 {
            live.unstamped_fabric_ingress_drops
                .fetch_add(self.unstamped_fabric_ingress_drops, Ordering::Relaxed);
            self.unstamped_fabric_ingress_drops = 0;
        }
        if self.ambiguous_fabric_zone_drops != 0 {
            live.ambiguous_fabric_zone_drops
                .fetch_add(self.ambiguous_fabric_zone_drops, Ordering::Relaxed);
            self.ambiguous_fabric_zone_drops = 0;
        }
        if self.local_delivery_packets != 0 {
            live.local_delivery_packets
                .fetch_add(self.local_delivery_packets, Ordering::Relaxed);
            self.local_delivery_packets = 0;
        }
        if self.exception_packets != 0 {
            live.exception_packets
                .fetch_add(self.exception_packets, Ordering::Relaxed);
            self.exception_packets = 0;
        }
        self.touched = false;
    }
}

pub(in crate::afxdp) mod poll_descriptor;
#[cfg(test)]
use poll_descriptor::poll_binding_process_descriptor;

// #946 Phase 1: per-packet pipeline stages extracted from the
// while-let body in `poll_binding_process_descriptor`. See
// `docs/pr/946-pipeline-phase1/plan.md` for the full plan.
mod poll_stages;

// Issue 67.1: session-delta processing (flush_session_deltas et al.)
// extracted into afxdp/session_delta.rs.
mod session_delta;
#[cfg(test)]
use session_delta::flush_session_deltas;
use session_delta::{
    flush_session_deltas_with_local_invalidations, purge_queued_flows_for_closed_deltas,
};

// #1651 B3: dead-host negative neighbor cache helpers.
mod neg_neigh;
use neg_neigh::{neg_neigh_gate, neg_neigh_record};

// #5288: bounded, per-worker rate limiter for kernel neighbor-table
// programming on the data-path ARP/NDP learn. Skips the netlink
// socket()/sendto()/close() + allocations for same-key/same-MAC repeats and
// rate-caps a changed-flood so an accepted-advert flood cannot starve the XSK
// worker.
mod neighbor_program_limiter;
use neighbor_program_limiter::KernelNeighborProgramLimiter;
mod neighbor_probe_budget;
use neighbor_probe_budget::{
    NeighborProbeBudget, ProbeAttemptOutcome, populate_priority_neighbor_keys,
    try_trigger_budgeted_kernel_probe,
};

// #1769: shared, per-key, rate-limited on-demand neighbor resolver. On a
// negative-cache fast-fail the worker enqueues the dst here; the resolver
// thread issues a single-key RTM_GETNEIGH, caches a confirmed lladdr
// (epoch-guarded) or probes to force kernel revalidation on a stale one.
mod neighbor_resolver;
use neighbor_resolver::{
    NeighborResolver, NeighborResolverCounters, RESOLVER_ENQUEUE_THROTTLE_NS, ResolveItem,
    neighbor_resolver_loop,
};

// #1772: neighbor/ARP resolution LATENCY histograms (observability-only).
// Cheap fixed-bucket aggregate histograms for pending-dwell + resolver
// GETNEIGH RTT, plus timeout-drop / max-depth counters.
mod neighbor_latency;
use neighbor_latency::NeighborLatencyTelemetry;

// Issue 67.2: neighbor-dispatch helpers extracted into
// afxdp/neighbor_dispatch.rs.
mod neigh_schedule;
mod neighbor_dispatch;
use neighbor_dispatch::{
    PendingNeighAdmission, learn_dynamic_neighbor_after_admission,
    learn_dynamic_neighbor_from_packet, pending_neigh_admission, pending_neigh_flow_key,
    record_pending_neigh_admission_drop, retry_pending_neigh,
};
// `learn_dynamic_neighbor` / `pair_write_needed` are only referenced
// by tests in afxdp/forwarding/tests.rs and afxdp/tests.rs; gate the
// imports behind cfg(test) so non-test builds don't trip
// `unused_imports`.
#[cfg(test)]
use neighbor_dispatch::{learn_dynamic_neighbor, pair_write_needed};

// Issue 67.3: disposition / telemetry recording extracted into
// afxdp/disposition.rs.
mod disposition;
use disposition::{
    DispositionCounters, ExceptionEvent, ExceptionEventRing, ResolutionEvent, control_notice_event,
    record_disposition, record_exception, record_exception_owned, record_exception_suffixed,
    record_forwarding_disposition, record_source_nat_exception,
};

// Issue 67.4: forward-request builders extracted into
// afxdp/forward_request.rs.
mod forward_request;
use forward_request::{
    ForwardRejectReply, build_live_forward_request_from_frame_with_dynamic,
    evaluate_lladdrless_egress_output_filter, should_install_local_reverse_session,
};
#[cfg(test)]
use forward_request::build_live_forward_request_from_frame;
// `build_live_forward_request` is only referenced by tests in
// afxdp/frame/tests.rs; gate its import behind cfg(test).
#[cfg(test)]
use forward_request::build_live_forward_request;

#[derive(Clone, Copy, Debug, Default)]
struct PendingForwardHints {
    expected_ports: Option<(u16, u16)>,
    target_binding_index: Option<usize>,
}

// Superseded by inline logic in build_live_forward_request() that reads ports
// from the live UMEM area before .to_vec() copy (fixes #199).  Retained for
// its unit test and potential future use.

fn binding_by_index_mut<'a>(
    left: &'a mut [BindingWorker],
    current_index: usize,
    current: &'a mut BindingWorker,
    right: &'a mut [BindingWorker],
    target_index: usize,
) -> Option<&'a mut BindingWorker> {
    if target_index == current_index {
        return Some(current);
    }
    if target_index < current_index {
        return left.get_mut(target_index);
    }
    right.get_mut(target_index.saturating_sub(current_index + 1))
}

fn find_target_binding_mut<'a>(
    left: &'a mut [BindingWorker],
    current_index: usize,
    ingress_binding: &'a mut BindingWorker,
    ingress_queue_id: u32,
    right: &'a mut [BindingWorker],
    binding_lookup: &WorkerBindingLookup,
    egress_ifindex: i32,
) -> Option<&'a mut BindingWorker> {
    let target_index = binding_lookup.target_index(
        current_index,
        ingress_binding.ifindex,
        ingress_queue_id,
        egress_ifindex,
    )?;
    binding_by_index_mut(left, current_index, ingress_binding, right, target_index)
}
#[cfg(test)]
#[path = "tests_owner_replay_filter_19226.rs"]
mod tests_owner_replay_filter_19226;
#[cfg(test)]
#[path = "tests_zone_counter_12865.rs"]
mod tests_zone_counter_12865;
#[cfg(test)]
#[path = "tests_tunnel_outer_frag_filter_19528.rs"]
mod tests_tunnel_outer_frag_filter_19528;
#[cfg(test)]
#[path = "tests_tcp_mss_slow_path_19467.rs"]
mod tests_tcp_mss_slow_path_19467;
#[cfg(test)]
#[path = "tests_ipsec_inner_ttl_19440.rs"]
mod tests_ipsec_inner_ttl_19440;
#[cfg(test)]
#[path = "tests_conntrack_state_19372.rs"]
mod tests_conntrack_state_19372;
#[cfg(test)]
#[path = "tests_dnat_embedded_icmp_19316.rs"]
mod tests_dnat_embedded_icmp_19316;
