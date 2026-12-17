// #1776 — cfg(debug-log) verbose periodic report + stall dump,
// extracted from loop_body/mod.rs (pure code motion per the converged
// v3.1 plan on research/1776-loop-body-decomp).
//
// This module holds ONLY the `debug-log`-feature subset of the
// per-second report block: the `DbgCounters` per-interval counter
// struct, the giant `DBG w{N}: ...` summary eprintln + degraded-path
// dump, and the stall detector + per-binding stall dump. The whole
// module is `#[cfg(feature = "debug-log")]`-gated at its `mod`
// declaration, so release builds compile none of it — zero release-
// path risk by construction.
//
// The ALWAYS-ON release parts of the original report block stay
// inline in mod.rs (Codex r2-3 partition): the per-second
// `BindingLiveState` publish/reset loop and the always-on
// `dbg_last_report_ns` report-cadence timestamp.
//
// #5189 (A1-b8-F5) narrowed that partition: the per-report-tick
// `binding_summary` diagnostics build (a heap String plus a
// `statistics_v2()` and an `SO_ERROR` getsockopt per binding) was NOT
// an always-on release part at all — nothing reads it unless
// `emit_periodic_report` is compiled in — so it moved here as
// `build_binding_summary`. Only the `BindingLiveState` publish loop,
// which stores fixed scalar atomics operators actually read
// (#802/#878), stays inline.
//
// PERSISTENT debug state (plan v3.1 AGY CORRECTNESS-1): the report
// timestamp `dbg_last_report_ns` and the cross-interval stall
// baselines `stall_prev_fwd` / `stall_reported` are deliberately NOT
// fields of `DbgCounters` — they stay plain locals in `worker_loop`
// so the interval `DbgCounters::default()` reset cannot wipe them.
// `prev_rx_total` / `prev_fwd_total` are same-interval snapshots,
// taken in mod.rs from `dbg` BEFORE the interval reset and consumed
// by `check_and_dump_stall` in the same report tick.

use super::*;

/// Per-interval debug counters, zeroed each ~1s report tick via a
/// single `DbgCounters::default()` assignment (replaces the old
/// 40-line manual `dbg_* = 0` reset, which was a forget-a-counter
/// hazard). Accumulated from `DebugPollCounters` once per loop tick
/// by [`DbgCounters::accumulate`]; `tx_tcp_rst` is additionally fed
/// from per-binding `WorkerTelemetry` inside [`build_binding_summary`]
/// (#5189 moved that build out of mod.rs into this module).
///
/// Field order mirrors the original `dbg_*` local declaration order.
#[derive(Default)]
pub(super) struct DbgCounters {
    pub(super) rx_total: u64,
    pub(super) tx_total: u64,
    pub(super) forward_total: u64,
    pub(super) local_total: u64,
    pub(super) session_hit: u64,
    pub(super) session_miss: u64,
    pub(super) session_create: u64,
    pub(super) no_route: u64,
    pub(super) missing_neigh: u64,
    /// #1651 B3: dead-host negative-cache fast-fail count.
    pub(super) neg_neigh_fast_fail: u64,
    pub(super) policy_deny: u64,
    /// #3610/M07: host-inbound-traffic admission denies, distinct from
    /// `policy_deny` (transit security-policy denies).
    pub(super) host_inbound_deny: u64,
    /// #7212: established sessions REVOKED by a static interface INPUT filter
    /// revalidation, distinct from `policy_deny` (a security-policy verdict on a
    /// NEW flow) and from the #1430/#2362 per-packet re-eval drops, which drop a
    /// packet without revoking the session. Counted once per revoked SESSION,
    /// not per dropped packet.
    pub(super) filter_revoked_sessions: u64,
    /// #8356: established sessions REVOKED because the live ZONE POLICY denies
    /// the flow. Counted once per revoked session, not per dropped packet.
    pub(super) policy_revoked_sessions: u64,
    /// #16215: established sessions REVOKED by stale source-NAT
    /// revalidation. Counted once per revoked session, not per packet.
    pub(super) snat_revoked_sessions: u64,
    pub(super) ha_inactive: u64,
    pub(super) no_egress_binding: u64,
    pub(super) build_fail: u64,
    pub(super) tx_err: u64,
    pub(super) metadata_err: u64,
    pub(super) disposition_other: u64,
    pub(super) enqueue_ok: u64,
    pub(super) enqueue_inplace: u64,
    pub(super) enqueue_direct: u64,
    pub(super) enqueue_copy: u64,
    pub(super) nat_snat: u64,
    pub(super) nat_dnat: u64,
    pub(super) nat_none: u64,
    pub(super) frame_build_none: u64,
    pub(super) rx_tcp_rst: u64,
    pub(super) tx_tcp_rst: u64,
    pub(super) rx_tcp_fin: u64,
    pub(super) rx_tcp_synack: u64,
    pub(super) rx_tcp_zero_window: u64,
    pub(super) fwd_tcp_fin: u64,
    pub(super) fwd_tcp_rst: u64,
    pub(super) fwd_tcp_zero_window: u64,
    pub(super) rx_bytes_total: u64,
    pub(super) tx_bytes_total: u64,
    /// Mirror of the binding counter. See `afxdp::types::runtime` for what
    /// this counts and what it does NOT mean: it is a fixed >1514-byte frame
    /// census, not an MTU-violation count, so tagged full-MTU and jumbo
    /// frames land in it as ordinary traffic (#5190 A1-b1-F7).
    pub(super) rx_over_1514: u64,
    pub(super) rx_max_frame: u32,
    pub(super) tx_max_frame: u32,
    pub(super) seg_needed_but_none: u64,
}

impl DbgCounters {
    /// Fold one tick's `DebugPollCounters` into the running interval
    /// counters (moved verbatim from the post-poll `dbg_* +=
    /// dbg_poll.*` blocks).
    pub(super) fn accumulate(&mut self, dbg_poll: &DebugPollCounters) {
        self.rx_total += dbg_poll.rx;
        self.tx_total += dbg_poll.tx;
        self.forward_total += dbg_poll.forward;
        self.local_total += dbg_poll.local;
        self.session_hit += dbg_poll.session_hit;
        self.session_miss += dbg_poll.session_miss;
        self.session_create += dbg_poll.session_create;
        self.no_route += dbg_poll.no_route;
        self.missing_neigh += dbg_poll.missing_neigh;
        self.neg_neigh_fast_fail += dbg_poll.neg_neigh_fast_fail;
        self.policy_deny += dbg_poll.policy_deny;
        self.host_inbound_deny += dbg_poll.host_inbound_deny;
        self.filter_revoked_sessions += dbg_poll.filter_revoked_sessions;
        self.policy_revoked_sessions += dbg_poll.policy_revoked_sessions;
        self.snat_revoked_sessions += dbg_poll.snat_revoked_sessions;
        self.ha_inactive += dbg_poll.ha_inactive;
        self.no_egress_binding += dbg_poll.no_egress_binding;
        self.build_fail += dbg_poll.build_fail;
        self.tx_err += dbg_poll.tx_err;
        self.metadata_err += dbg_poll.metadata_err;
        self.disposition_other += dbg_poll.disposition_other;
        self.enqueue_ok += dbg_poll.enqueue_ok;
        self.enqueue_inplace += dbg_poll.enqueue_inplace;
        self.enqueue_direct += dbg_poll.enqueue_direct;
        self.enqueue_copy += dbg_poll.enqueue_copy;
        self.nat_snat += dbg_poll.nat_applied_snat;
        self.nat_dnat += dbg_poll.nat_applied_dnat;
        self.nat_none += dbg_poll.nat_applied_none;
        self.frame_build_none += dbg_poll.frame_build_none;
        self.rx_tcp_rst += dbg_poll.rx_tcp_rst;
        self.rx_tcp_fin += dbg_poll.rx_tcp_fin;
        self.rx_tcp_synack += dbg_poll.rx_tcp_synack;
        self.rx_tcp_zero_window += dbg_poll.rx_tcp_zero_window;
        self.fwd_tcp_fin += dbg_poll.fwd_tcp_fin;
        self.fwd_tcp_rst += dbg_poll.fwd_tcp_rst;
        self.fwd_tcp_zero_window += dbg_poll.fwd_tcp_zero_window;
        self.rx_bytes_total += dbg_poll.rx_bytes_total;
        self.tx_bytes_total += dbg_poll.tx_bytes_total;
        self.rx_over_1514 += dbg_poll.rx_over_1514;
        if dbg_poll.rx_max_frame > self.rx_max_frame {
            self.rx_max_frame = dbg_poll.rx_max_frame;
        }
        if dbg_poll.tx_max_frame > self.tx_max_frame {
            self.tx_max_frame = dbg_poll.tx_max_frame;
        }
        self.seg_needed_but_none += dbg_poll.seg_needed_but_none;
    }
}

/// The per-second verbose summary eprintln + retained-shim degraded-
/// path dump (moved verbatim; `dbg_X` locals became `dbg.X` fields).
/// Called once per report interval, before the interval-counter
/// reset in mod.rs.
#[inline(never)]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn emit_periodic_report(
    worker_id: u32,
    elapsed: u64,
    dbg: &DbgCounters,
    session_count: usize,
    bindings: &[BindingWorker],
    binding_summary: &str,
) {
    let secs = elapsed as f64 / 1_000_000_000.0;
    eprintln!(
        "DBG w{}: {:.1}s rx={} tx={} fwd={} local={} sess_hit={} sess_miss={} sess_create={} \
         no_route={} miss_neigh={} neg_ff={} pol_deny={} hib_deny={} filt_revoked={} pol_revoked={} snat_revoked={} ha_inact={} no_egress={} build_fail={} \
         tx_err={} meta_err={} other={} enq_ok={} enq_ip={} enq_dir={} enq_cp={} sessions={} \
         NAT:snat={}/dnat={}/none={}/bld_none={} RST:rx={}/tx={} \
         SIZE:rx_avg={}/rx_max={}/tx_avg={}/tx_max={}/rx_over_1514={}/seg_miss={} \
         TCP_RX:fin={}/synack={}/zwin={} TCP_FWD:fin={}/rst={}/zwin={} \
         CSUM:verified={}/bad_ip={}/bad_l4={} \
         SESS_BPF:verify_ok={}/verify_fail={}/bpf_entries={} bindings:{}",
        worker_id,
        secs,
        dbg.rx_total,
        dbg.tx_total,
        dbg.forward_total,
        dbg.local_total,
        dbg.session_hit,
        dbg.session_miss,
        dbg.session_create,
        dbg.no_route,
        dbg.missing_neigh,
        dbg.neg_neigh_fast_fail,
        dbg.policy_deny,
        dbg.host_inbound_deny,
        dbg.filter_revoked_sessions,
        dbg.policy_revoked_sessions,
        dbg.snat_revoked_sessions,
        dbg.ha_inactive,
        dbg.no_egress_binding,
        dbg.build_fail,
        dbg.tx_err,
        dbg.metadata_err,
        dbg.disposition_other,
        dbg.enqueue_ok,
        dbg.enqueue_inplace,
        dbg.enqueue_direct,
        dbg.enqueue_copy,
        session_count,
        dbg.nat_snat,
        dbg.nat_dnat,
        dbg.nat_none,
        dbg.frame_build_none,
        dbg.rx_tcp_rst,
        dbg.tx_tcp_rst,
        if dbg.rx_total > 0 {
            dbg.rx_bytes_total / dbg.rx_total
        } else {
            0
        },
        dbg.rx_max_frame,
        if dbg.enqueue_ok > 0 {
            dbg.tx_bytes_total / dbg.enqueue_ok
        } else {
            0
        },
        dbg.tx_max_frame,
        dbg.rx_over_1514,
        dbg.seg_needed_but_none,
        dbg.rx_tcp_fin,
        dbg.rx_tcp_synack,
        dbg.rx_tcp_zero_window,
        dbg.fwd_tcp_fin,
        dbg.fwd_tcp_rst,
        dbg.fwd_tcp_zero_window,
        CSUM_VERIFIED_TOTAL.swap(0, Ordering::Relaxed),
        CSUM_BAD_IP_TOTAL.swap(0, Ordering::Relaxed),
        CSUM_BAD_L4_TOTAL.swap(0, Ordering::Relaxed),
        SESSION_PUBLISH_VERIFY_OK.swap(0, Ordering::Relaxed),
        SESSION_PUBLISH_VERIFY_FAIL.swap(0, Ordering::Relaxed),
        if let Some(b) = bindings.first() {
            count_bpf_session_entries(b.bpf_maps.session_map.fd)
        } else {
            crate::afxdp::bpf_map::BpfEntryCount::exact(0)
        },
        binding_summary,
    );
    // Non-debug builds: no per-second stats dump (use debug-log feature for verbose output).
    // Print retained-shim degraded-path stats — tells us WHY
    // packets stop being redirected to XSK.
    if let Some(stats) = read_degraded_path_stats() {
        if !stats.is_empty() {
            let s: Vec<String> = stats.iter().map(|(n, v)| format!("{n}={v}")).collect();
            eprintln!("DBG w{}: XDP_DEGRADED: {}", worker_id, s.join(" "));
        }
    }
    // #16241: per-arm dispatch hits — which XDP arms plain traffic
    // actually takes (TRACE-gated in the shim; empty means off).
    if let Some(stats) = read_xdp_branch_stats() {
        if !stats.is_empty() {
            let s: Vec<String> = stats.iter().map(|(n, v)| format!("{n}={v}")).collect();
            eprintln!("DBG w{}: XDP_BRANCH: {}", worker_id, s.join(" "));
        }
    }
}

/// Stall detector + per-binding stall dump (moved verbatim from the
/// `if cfg!(feature = "debug-log")` stall block; the persistent
/// cross-interval baselines `stall_prev_fwd` / `stall_reported` stay
/// locals in `worker_loop` and are threaded through as `&mut`).
///
/// `prev_rx_total` / `prev_fwd_total` are THIS interval's totals
/// (snapshotted in mod.rs before the interval-counter reset);
/// `stall_prev_fwd` is the PREVIOUS interval's fwd count.
#[inline(never)]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn check_and_dump_stall(
    worker_id: u32,
    prev_rx_total: u64,
    prev_fwd_total: u64,
    stall_prev_fwd: &mut u64,
    stall_reported: &mut bool,
    session_count: usize,
    bindings: &[BindingWorker],
    sessions: &SessionTable,
) {
    if *stall_prev_fwd > 10 && prev_fwd_total == 0 && !*stall_reported {
        *stall_reported = true;
        eprintln!(
            "DBG STALL_DETECTED: w{} two_ago_fwd={} this_interval_fwd={} this_interval_rx={} sessions={}",
            worker_id, stall_prev_fwd, prev_fwd_total, prev_rx_total, session_count
        );
        // Dump comprehensive per-binding state at stall moment
        for stall_line in build_stall_binding_lines(bindings) {
            eprintln!("{stall_line}");
        }
        // Dump all session keys for this worker
        let mut sess_dump = String::new();
        let mut count = 0;
        sessions.iter_with_origin(|key, decision, metadata, origin| {
            if count < 20 {
                use std::fmt::Write;
                let _ = write!(
                    sess_dump,
                    "\n  SESS: {}:{} -> {}:{} proto={} nat=({:?},{:?}) is_rev={} origin={}",
                    key.src_ip,
                    key.src_port,
                    key.dst_ip,
                    key.dst_port,
                    key.protocol,
                    decision.nat.rewrite_src,
                    decision.nat.rewrite_dst,
                    metadata.is_reverse,
                    origin.as_str(),
                );
                count += 1;
            }
        });
        if !sess_dump.is_empty() {
            eprintln!("DBG STALL_SESSIONS:{sess_dump}");
        }
        // Dump degraded-path stats at stall time.
        if let Some(stats) = read_degraded_path_stats() {
            if !stats.is_empty() {
                let s: Vec<String> = stats.iter().map(|(n, v)| format!("{n}={v}")).collect();
                eprintln!("DBG STALL_DEGRADED: {}", s.join(" "));
            }
        }
        // Also dump BPF session count
        if let Some(b) = bindings.first() {
            eprintln!(
                "DBG STALL_BPF_SESSIONS: entries={}",
                count_bpf_session_entries(b.bpf_maps.session_map.fd)
            );
        }
    } else if prev_fwd_total > 0 {
        *stall_reported = false;
    }
    *stall_prev_fwd = prev_fwd_total;
}

/// Format per-binding stall-dump lines using shared-UMEM-aware frame
/// accounting (#19419). Extracted from [`check_and_dump_stall`] so unit tests
/// can verify private and shared-UMEM `total=.../...` / `umem_grp=.../...`
/// output directly. Ring occupancy (`fring`, `rxring`) and `total` come from
/// the single pre-syscall snapshot captured by
/// [`umem_accounting::debug_frame_verdicts_for_bindings`].
pub(super) fn build_stall_binding_lines(bindings: &[BindingWorker]) -> Vec<String> {
    let verdicts = umem_accounting::debug_frame_verdicts_for_bindings(bindings);
    let mut lines = Vec::with_capacity(bindings.len());
    for (si, sb) in bindings.iter().enumerate() {
        use std::fmt::Write;
        let verdict = verdicts[si];
        let ifl = sb.tx_pipeline.in_flight_prepared_recycles.len() as u32;
        let ptxp = sb.tx_pipeline.pending_tx_prepared.len() as u32;
        let ptxl = sb.tx_pipeline.pending_tx_local.len() as u32;
        let raw = diagnose_raw_ring_state(sb.xsk.rx.as_raw_fd());
        let mut stall_line = format!(
            "DBG STALL_BINDING[{}]: if={} q={} pfill={} fring={} rxring={} free_tx={} otx={} ifl={} ptxp={} ptxl={} total={}/{}",
            si,
            sb.ifindex,
            sb.queue_id,
            sb.tx_pipeline.pending_fill_frames.len(),
            verdict.fill_pending,
            verdict.rx_avail,
            sb.tx_pipeline.free_tx_frames.len(),
            sb.tx_pipeline.outstanding_tx,
            ifl,
            ptxp,
            ptxl,
            verdict.binding_accounted,
            verdict.binding_expected,
        );
        if verdict.group_members > 1 {
            let _ = write!(
                stall_line,
                " umem_grp={}/{}",
                verdict.group_accounted, verdict.group_expected,
            );
        }
        if verdict.group_leak != 0 {
            let _ = write!(stall_line, " FRAME_LEAK:{}", verdict.group_leak);
        }
        if let Some((rxp, rxc, frp, frc, txp, txc, crp, crc)) = raw {
            let _ = write!(
                stall_line,
                " RAW:rxP={rxp}/rxC={rxc}/frP={frp}/frC={frc}/txP={txp}/txC={txc}/crP={crp}/crC={crc}"
            );
        }
        if let Ok(Some(stats)) = sb.xsk.device.statistics_v2().map(Some) {
            let _ = write!(
                stall_line,
                " xsk:drop={}/rfull={}/fempty={}/tempty={}",
                stats.rx_dropped,
                stats.rx_ring_full,
                stats.rx_fill_ring_empty_descs,
                stats.tx_ring_empty_descs
            );
        }
        lines.push(stall_line);
    }
    lines
}

/// #5189 (A1-b8-F5): the per-report-tick per-binding diagnostics string.
///
/// #1776 moved only the `eprintln!` half of the ~1 s report tick into this
/// `cfg(debug-log)`-only module and deliberately left this build INLINE in
/// `mod.rs` ("the ALWAYS-ON release parts stay inline", Codex r2-3 partition)
/// to keep that code-motion PR free of release-path risk. The consequence is
/// that a RELEASE build — where nothing ever reads the result — still paid, per
/// worker per second: a heap `String` plus every `write!` that grows it, one
/// `statistics_v2()` (an `XDP_STATISTICS` `getsockopt`) per binding, and one
/// `SO_ERROR` `getsockopt` per binding. Building the whole thing here makes the
/// cost structural: the module is `#[cfg(feature = "debug-log")]`-gated at its
/// `mod` declaration, so release builds compile none of it.
///
/// Release health does NOT come from this string: the always-on publish loop
/// that follows the report tick in `mod.rs` stores the ring-pressure counters,
/// its own `statistics_v2()` `rx_fill_ring_empty_descs` sample, the
/// `outstanding_tx` gauge and the `umem_inflight_frames` gauge into
/// `BindingLiveState` as fixed scalar atomics (#802/#878), which is what
/// `show chassis forwarding` and the Prometheus surface read.
///
/// `dbg.tx_tcp_rst` is accumulated here (it is fed from per-binding
/// `WorkerTelemetry`, not from `DebugPollCounters`), so the caller passes
/// `&mut DbgCounters`. Otherwise this is verbatim the block that was inline.
pub(super) fn build_binding_summary(bindings: &[BindingWorker], dbg: &mut DbgCounters) -> String {
    let verdicts = umem_accounting::debug_frame_verdicts_for_bindings(bindings);
    let mut binding_summary = String::new();
    for (i, b) in bindings.iter().enumerate() {
        use std::fmt::Write;
        let verdict = verdicts[i];
        let xsk_stats = b.xsk.device.statistics_v2().ok();
        let inflight_recycles = b.tx_pipeline.in_flight_prepared_recycles.len() as u32;
        let scratch_recycle_len = b.scratch.scratch_recycle.len() as u32;
        let ptx_prepared = b.tx_pipeline.pending_tx_prepared.len() as u32;
        let ptx_local = b.tx_pipeline.pending_tx_local.len() as u32;
        let _ = write!(
            binding_summary,
            " [{}:if{}q{} pfill={} fring={} rxring={} free_tx={} otx={} ifl={} scr={} ptxp={} ptxl={} total={}/{}",
            i,
            b.ifindex,
            b.queue_id,
            b.tx_pipeline.pending_fill_frames.len(),
            verdict.fill_pending,
            verdict.rx_avail,
            b.tx_pipeline.free_tx_frames.len(),
            b.tx_pipeline.outstanding_tx,
            inflight_recycles,
            scratch_recycle_len,
            ptx_prepared,
            ptx_local,
            verdict.binding_accounted,
            verdict.binding_expected,
        );
        if verdict.group_members > 1 {
            let _ = write!(
                binding_summary,
                " umem_grp={}/{}",
                verdict.group_accounted, verdict.group_expected,
            );
        }
        let _ = write!(
            binding_summary,
            " fill_ok={} polls={} bp={} rx_empty={} wake={}",
            b.telemetry.dbg_fill_submitted,
            b.telemetry.dbg_poll_cycles,
            b.telemetry.dbg_backpressure,
            b.telemetry.dbg_rx_empty,
            b.telemetry.dbg_rx_wakeups,
        );
        // TX pipeline debug counters
        #[cfg(feature = "debug-log")]
        {
            dbg.tx_tcp_rst += b.telemetry.dbg_tx_tcp_rst;
        }
        let _ = write!(
            binding_summary,
            " TX:ring_sub={}/ring_full={}/compl={}/sendto={}/err={}/eagain={}/enobufs={}/bp_overflow={}/cos_overflow={}",
            b.telemetry.dbg_tx_ring_submitted,
            b.telemetry.dbg_tx_ring_full,
            b.telemetry.dbg_completions_reaped,
            b.telemetry.dbg_sendto_calls,
            b.telemetry.dbg_sendto_err,
            b.telemetry.dbg_sendto_eagain,
            b.telemetry.dbg_sendto_enobufs,
            b.telemetry.dbg_bound_pending_overflow,
            b.telemetry.dbg_cos_queue_overflow,
        );
        #[cfg(feature = "debug-log")]
        let _ = write!(binding_summary, "/rst={}", b.telemetry.dbg_tx_tcp_rst);
        if let Some(s) = xsk_stats {
            let _ = write!(
                binding_summary,
                " xsk:drop={}/inv={}/rfull={}/fempty={}/tinv={}/tempty={}",
                s.rx_dropped,
                s.rx_invalid_descs,
                s.rx_ring_full,
                s.rx_fill_ring_empty_descs,
                s.tx_invalid_descs,
                s.tx_ring_empty_descs,
            );
        }
        // Socket error check (SO_ERROR) — detect kernel-side errors
        {
            let fd = b.xsk.rx.as_raw_fd();
            let mut so_err: c_int = 0;
            let mut so_err_len: libc::socklen_t = core::mem::size_of::<c_int>() as _;
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    &mut so_err as *mut c_int as *mut c_void,
                    &mut so_err_len,
                )
            };
            if rc == 0 && so_err != 0 {
                let _ = write!(binding_summary, " SO_ERR={so_err}");
            }
        }
        // Ring diagnostics from xsk_ffi API
        if cfg!(feature = "debug-log") {
            let _ = write!(
                binding_summary,
                " RING:rx_nz={}/rx_max={}/fill_pend={}/dev_avail={}",
                b.telemetry.dbg_rx_avail_nonzero,
                b.telemetry.dbg_rx_avail_max,
                b.telemetry.dbg_fill_pending,
                b.telemetry.dbg_device_avail,
            );
            write_rx_wake_diag(&mut binding_summary, &b.telemetry);
            // Direct mmap diagnosis: read raw ring producer/consumer
            if let Some((rxp, rxc, frp, frc, txp, txc, crp, crc)) =
                diagnose_raw_ring_state(b.xsk.rx.as_raw_fd())
            {
                let _ = write!(
                    binding_summary,
                    " RAW:rxP={rxp}/rxC={rxc}/frP={frp}/frC={frc}/txP={txp}/txC={txc}/crP={crp}/crC={crc}"
                );
            }
        }
        // Frame leak detection (#19419: evaluated over the backing UMEM
        // allocation so shared-UMEM groups do not false-positive against the
        // group-wide region total or cross-NIC in-flight frames).
        if verdict.group_leak != 0 {
            let _ = write!(binding_summary, " FRAME_LEAK:{}", verdict.group_leak);
        }
        binding_summary.push(']');
    }
    binding_summary
}

pub(super) fn write_rx_wake_diag(
    out: &mut String,
    t: &crate::afxdp::worker::WorkerTelemetry,
) {
    use std::fmt::Write as _;
    let _ = write!(
        out,
        " RX_WAKE_POLL:to={}/rd={}/fault={}/fault_rev={:#x}/eintr={}/err={}/errno={} RX_WAKE_TX_KICK:ok={}/err={}/errno={}",
        t.dbg_rx_wake_poll_timeout,
        t.dbg_rx_wake_poll_readable,
        t.dbg_rx_wake_poll_fault,
        t.dbg_rx_wake_poll_fault_revents,
        t.dbg_rx_wake_poll_eintr,
        t.dbg_rx_wake_poll_err,
        t.dbg_rx_wake_poll_errno,
        t.dbg_rx_wake_tx_kick_ok,
        t.dbg_rx_wake_tx_kick_err,
        t.dbg_rx_wake_tx_kick_errno,
    );
}

/// #10021: the debug fold must carry `policy_revoked_sessions` — the sibling
/// `filter_revoked_sessions` has been folded since #7212, but the policy
/// revocation counter was omitted, so the per-second `DBG` report never
/// showed it. RED-on-revert: dropping the field or the `accumulate` line
/// fails to compile (surface absent) or asserts here. Enforced by
/// `make test-rust` Leg 3 (#16439), the only leg that builds with
/// `--features debug-log`.
#[cfg(test)]
mod policy_revoked_sessions_fold_tests {
    use super::*;

    #[test]
    fn accumulate_carries_policy_revoked_sessions_10021() {
        let mut poll = DebugPollCounters::default();
        poll.policy_revoked_sessions = 7;
        poll.filter_revoked_sessions = 3;
        let mut interval = DbgCounters::default();
        interval.accumulate(&poll);
        assert_eq!(
            interval.policy_revoked_sessions, 7,
            "the fold must carry policy revocations into the interval counters"
        );
        assert_eq!(
            interval.filter_revoked_sessions, 3,
            "control: the sibling fold still carries filter revocations"
        );
    }
}

/// #16215: the debug fold must carry `snat_revoked_sessions`, the
/// StaleSourceNat sibling of the #10021 policy fold above.
#[cfg(test)]
mod snat_revoked_sessions_fold_tests {
    use super::*;

    #[test]
    fn accumulate_carries_snat_revoked_sessions_16215() {
        let mut poll = DebugPollCounters::default();
        poll.snat_revoked_sessions = 5;
        poll.policy_revoked_sessions = 7;
        let mut interval = DbgCounters::default();
        interval.accumulate(&poll);
        assert_eq!(
            interval.snat_revoked_sessions, 5,
            "the fold must carry SNAT revocations into the interval counters"
        );
        assert_eq!(
            interval.policy_revoked_sessions, 7,
            "control: the sibling fold still carries policy revocations"
        );
    }
}

/// #19419: `build_binding_summary` and `build_stall_binding_lines` must use
/// per-binding carve-outs for `total=.../...` and group-wide conservation for
/// `FRAME_LEAK` so idle and active cross-NIC shared-UMEM groups do not emit
/// false frame-leak diagnostics while genuine leaks still fire.
#[cfg(test)]
mod shared_umem_debug_report_19419_tests {
    use super::*;

    fn make_shared_test_bindings(per_binding: &[(u32, i32, u32, u32)]) -> Vec<BindingWorker> {
        let group_total: u32 = per_binding.iter().map(|t| t.2).sum();
        let shared_umem = WorkerUmem::new_for_test(group_total).expect("shared group test umem");
        let mut next_idx = 0u32;
        per_binding
            .iter()
            .map(|&(slot, ifindex, carve_out, free_count)| {
                let mut b = BindingWorker::new_for_mirror_test(slot, 0, ifindex, 0);
                b.umem = shared_umem.clone();
                b.live
                    .umem_total_frames
                    .store(carve_out, Ordering::Relaxed);
                b.tx_pipeline.free_tx_frames = (next_idx..next_idx + free_count)
                    .map(|idx| (idx as u64) << UMEM_FRAME_SHIFT)
                    .collect();
                b.tx_pipeline.pending_fill_frames.clear();
                next_idx += carve_out;
                b
            })
            .collect()
    }

    #[test]
    fn shared_umem_idle_and_cross_nic_emit_no_false_frame_leak_19419() {
        // 2-NIC shared-UMEM (64 each = 128 total): 4 frames from binding 0 are
        // in flight on binding 1 (2 in pending_tx_prepared, 2 in TX ring with
        // matching in_flight_prepared_recycles).
        let mut bindings = make_shared_test_bindings(&[(0, 5, 64, 60), (1, 6, 64, 64)]);
        for i in 0..2u64 {
            bindings[1]
                .tx_pipeline
                .pending_tx_prepared
                .push_back(PreparedTxRequest {
                    offset: (60 + i) << UMEM_FRAME_SHIFT,
                    len: 64,
                    recycle: PreparedTxRecycle::FillOnSlot(0),
                    expected_ports: None,
                    expected_addr_family: libc::AF_INET as u8,
                    expected_protocol: PROTO_TCP,
                    flow_key: None,
                    egress_ifindex: 6,
                    cos_queue_id: None,
                    dscp_rewrite: None,
                    mirror_clone: false,
                    overlap_admissions: None,
                    enqueue_ns: 0,
                });
        }
        bindings[1].tx_pipeline.outstanding_tx = 2;
        for i in 2..4u64 {
            bindings[1].tx_pipeline.in_flight_prepared_recycles.insert(
                (60 + i) << UMEM_FRAME_SHIFT,
                PreparedTxRecycle::FillOnSlot(0),
            );
        }

        let mut dbg = DbgCounters::default();
        let summary = build_binding_summary(&bindings, &mut dbg);
        assert!(
            !summary.contains("FRAME_LEAK"),
            "balanced shared-UMEM group with cross-NIC in-flight frames must not emit FRAME_LEAK: {summary}"
        );
        assert!(
            summary.contains("total=60/64 umem_grp=128/128"),
            "binding 0 summary must show carve-out 60/64 and shared group 128/128: {summary}"
        );
        assert!(
            summary.contains("total=68/64 umem_grp=128/128"),
            "binding 1 summary must show 68/64 and shared group 128/128: {summary}"
        );

        let stall_lines = build_stall_binding_lines(&bindings);
        assert_eq!(stall_lines.len(), 2);
        assert!(
            stall_lines[0].contains("total=60/64 umem_grp=128/128")
                && !stall_lines[0].contains("FRAME_LEAK"),
            "stall line 0 mismatch: {}",
            stall_lines[0]
        );
        assert!(
            stall_lines[1].contains("total=68/64 umem_grp=128/128")
                && !stall_lines[1].contains("FRAME_LEAK"),
            "stall line 1 mismatch: {}",
            stall_lines[1]
        );
    }

    #[test]
    fn shared_umem_and_private_real_leak_emit_exact_frame_leak_19419() {
        let mut bindings = make_shared_test_bindings(&[(0, 5, 64, 59), (1, 6, 64, 62)]);
        // Add a private binding with 3 leaked frames (253/256).
        let mut priv_b = BindingWorker::new_for_mirror_test(2, 0, 4, 0);
        for _ in 0..3 {
            priv_b.tx_pipeline.free_tx_frames.pop_back();
        }
        bindings.push(priv_b);

        let mut dbg = DbgCounters::default();
        let summary = build_binding_summary(&bindings, &mut dbg);
        assert!(
            summary.contains("total=59/64 umem_grp=121/128")
                && summary.contains("FRAME_LEAK:7"),
            "shared group leak of 7 frames must be reported accurately: {summary}"
        );
        assert!(
            summary.contains("total=253/256") && summary.contains("FRAME_LEAK:3"),
            "private binding leak of 3 frames must be reported accurately: {summary}"
        );

        let stall_lines = build_stall_binding_lines(&bindings);
        assert_eq!(stall_lines.len(), 3);
        assert!(
            stall_lines[0].contains("total=59/64 umem_grp=121/128 FRAME_LEAK:7"),
            "shared stall line must report group leak: {}",
            stall_lines[0]
        );
        assert!(
            stall_lines[2].contains("total=253/256 FRAME_LEAK:3")
                && !stall_lines[2].contains("umem_grp="),
            "private stall line must omit umem_grp and report leak: {}",
            stall_lines[2]
        );
    }
}

#[cfg(test)]
mod rx_wake_diag_19854_tests {
    use super::*;

    #[test]
    fn rx_wake_poll_classifier_and_rendered_diag_cover_all_outcomes_19854() {
        use crate::afxdp::worker::telemetry::{RxWakePollOutcome, WorkerTelemetry};

        // 1. Timeout (rc == 0)
        let mut t = WorkerTelemetry::default();
        assert_eq!(
            t.record_rx_wake_poll_outcome(0, 0, 0),
            RxWakePollOutcome::Timeout
        );
        let mut rendered = String::new();
        write_rx_wake_diag(&mut rendered, &t);
        assert_eq!(
            rendered,
            " RX_WAKE_POLL:to=1/rd=0/fault=0/fault_rev=0x0/eintr=0/err=0/errno=0 RX_WAKE_TX_KICK:ok=0/err=0/errno=0"
        );

        // 2. Readable (POLLIN only)
        let mut t = WorkerTelemetry::default();
        assert_eq!(
            t.record_rx_wake_poll_outcome(1, 0, libc::POLLIN),
            RxWakePollOutcome::Readable
        );
        let mut rendered = String::new();
        write_rx_wake_diag(&mut rendered, &t);
        assert_eq!(
            rendered,
            " RX_WAKE_POLL:to=0/rd=1/fault=0/fault_rev=0x0/eintr=0/err=0/errno=0 RX_WAKE_TX_KICK:ok=0/err=0/errno=0"
        );

        // 3. Fault-only outcomes (POLLERR, POLLHUP, POLLNVAL, defensive empty revents)
        for rev in [libc::POLLERR, libc::POLLHUP, libc::POLLNVAL, 0] {
            let mut t = WorkerTelemetry::default();
            assert_eq!(
                t.record_rx_wake_poll_outcome(1, 0, rev),
                RxWakePollOutcome::Fault(rev)
            );
            assert_eq!(t.dbg_rx_wake_poll_timeout, 0);
            assert_eq!(t.dbg_rx_wake_poll_readable, 0);
            assert_eq!(t.dbg_rx_wake_poll_fault, 1);
            assert_eq!(t.dbg_rx_wake_poll_fault_revents, rev);
            assert_eq!(t.dbg_rx_wake_poll_err, 0);
            let mut rendered = String::new();
            write_rx_wake_diag(&mut rendered, &t);
            assert_eq!(
                rendered,
                format!(
                    " RX_WAKE_POLL:to=0/rd=0/fault=1/fault_rev={rev:#x}/eintr=0/err=0/errno=0 RX_WAKE_TX_KICK:ok=0/err=0/errno=0"
                )
            );
        }

        // 4. Mixed readable + fault (POLLIN | POLLERR)
        let mut t = WorkerTelemetry::default();
        assert_eq!(
            t.record_rx_wake_poll_outcome(1, 0, libc::POLLIN | libc::POLLERR),
            RxWakePollOutcome::ReadableWithFault(libc::POLLERR)
        );
        let mut rendered = String::new();
        write_rx_wake_diag(&mut rendered, &t);
        assert_eq!(
            rendered,
            format!(
                " RX_WAKE_POLL:to=0/rd=1/fault=1/fault_rev={:#x}/eintr=0/err=0/errno=0 RX_WAKE_TX_KICK:ok=0/err=0/errno=0",
                libc::POLLERR
            )
        );

        // 5. EINTR vs hard poll error + distinct TX kick accounting
        let mut t = WorkerTelemetry::default();
        assert_eq!(
            t.record_rx_wake_poll_outcome(-1, libc::EINTR, 0),
            RxWakePollOutcome::Interrupted
        );
        assert_eq!(
            t.record_rx_wake_poll_outcome(-1, libc::EBADF, 0),
            RxWakePollOutcome::Error(libc::EBADF)
        );
        t.record_rx_wake_tx_kick_outcome(0, 0);
        t.record_rx_wake_tx_kick_outcome(-1, libc::EAGAIN);
        let mut rendered = String::new();
        write_rx_wake_diag(&mut rendered, &t);
        assert_eq!(
            rendered,
            format!(
                " RX_WAKE_POLL:to=0/rd=0/fault=0/fault_rev=0x0/eintr=1/err=1/errno={} RX_WAKE_TX_KICK:ok=1/err=1/errno={}",
                libc::EBADF,
                libc::EAGAIN
            )
        );

        // 6. Reset clears all RX wake diagnostic fields.
        t.reset_rx_wake_diag();
        let mut rendered = String::new();
        write_rx_wake_diag(&mut rendered, &t);
        assert_eq!(
            rendered,
            " RX_WAKE_POLL:to=0/rd=0/fault=0/fault_rev=0x0/eintr=0/err=0/errno=0 RX_WAKE_TX_KICK:ok=0/err=0/errno=0"
        );
    }
}
