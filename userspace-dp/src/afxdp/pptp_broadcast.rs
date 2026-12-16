// PPTP ALG control-channel association broadcast (#7699), extracted
// from worker_queue.rs (#13076, source finding D4-15).
//
// The generic worker command queue (worker_queue.rs) owns bounded
// enqueue/drain and the HA/session-import debt state machines. The
// PPTP broadcast/inbox subsystem only borrows its primitives
// (`lock_recover`, `push_bounded`) - it accesses no private debt
// internals - so it lives here as a sibling module. Pure code motion:
// no logic changed. worker_queue.rs re-exports the entry points so
// every existing `crate::afxdp::worker_queue::{broadcast_pptp_*,
// drain_pptp_control_inbox*}` call site resolves unchanged.

use std::sync::Arc;

use super::super::types::{WorkerCommand, WorkerCommandQueues};
use super::super::worker_queue::{lock_recover, push_bounded, try_lock_recover};

/// #7699: broadcast a PPTP association install to EVERY worker.
///
/// The control channel (TCP/1723) and the GRE data channel are not reliably
/// co-located — RSS hashes the flow tuple, so they share a worker only by
/// chance — which is why this is a broadcast rather than a send to one worker.
///
/// Returns the number of queues that ACCEPTED the command and the identities of
/// queues that refused it. The control inbox retries refused recipients on a
/// later drain. A short count is not an error but it is not nothing either: a
/// worker that missed the install resolves that call's packets as UNASSOCIATED
/// until it is re-published, which is the forward-and-count path rather than a
/// drop.
#[cfg(test)]
pub(in crate::afxdp) fn broadcast_pptp_install(
    queues: &[Arc<crate::afxdp::WorkerCommandQueue>],
    call: crate::session::pptp::PptpCall,
    control: crate::session::pptp::ControlChannelId,
    learned_ns: u64,
) -> (usize, Vec<usize>) {
    broadcast_pptp_install_with_liveness(queues, None, call, control, learned_ns, None)
}

pub(in crate::afxdp) fn broadcast_pptp_install_with_liveness(
    queues: &[Arc<crate::afxdp::WorkerCommandQueue>],
    worker_command_queues: Option<&WorkerCommandQueues>,
    call: crate::session::pptp::PptpCall,
    control: crate::session::pptp::ControlChannelId,
    learned_ns: u64,
    reply_sender: Option<std::net::IpAddr>,
) -> (usize, Vec<usize>) {
    let mut accepted = 0;
    let mut unsent_queue_ids = Vec::new();
    for q in queues {
        if worker_command_queues.is_some_and(|wq| wq.shed_if_dead(q)) {
            continue;
        }
        let mut pending = lock_recover(q);
        if push_bounded(
            &mut pending,
            WorkerCommand::InstallPptpCall {
                call,
                control,
                learned_ns,
                reply_sender,
            },
        ) {
            accepted += 1;
        } else {
            unsent_queue_ids.push(Arc::as_ptr(q) as usize);
        }
    }
    (accepted, unsent_queue_ids)
}

/// #16609: retain a self-retry after a failed DIRECT local install
/// only while its refusal is transient. Transient iff a queued or
/// pending forget (per-call CDN / channel close, in the inbox or as
/// a not-yet-applied worker command) will retire the colliding
/// association, or the owner was learned strictly before the retry
/// (a replacement whose freeing CDN is in flight — the
/// #15251/#12133 shape). When the owner is already gone with no
/// pending forget, or none of the above holds, the collision is
/// permanent: drop the retry. The inbox hard cap + TTL
/// (association idle timeout) bound every retained retry, and the
/// retry walk probes without counting so a retained refusal is
/// never re-counted per tick.
fn install_collision_is_transient(
    sessions: &crate::session::SessionTable,
    inbox: &crate::session::pptp_control::PptpControlInbox,
    retry: &crate::session::pptp_control::PendingCallInstall,
    self_worker_commands: Option<&Arc<crate::afxdp::WorkerCommandQueue>>,
    peer_worker_commands: &[Arc<crate::afxdp::WorkerCommandQueue>],
) -> bool {
    use crate::session::pptp::PptpInstallError;
    let err = match sessions
        .pptp()
        .install_error_for_control(retry.call, retry.control, retry.learned_ns)
    {
        Some(e) => e,
        None => return true,
    };
    if matches!(err, PptpInstallError::ChannelCallLimitReached { .. }) {
        // #19304: a per-channel cap refusal on THIS worker is transient ONLY
        // if a channel close or ANY per-call CDN for `retry.control` is still
        // awaiting delivery/application to THIS worker (`self_worker_commands`,
        // never `peer_worker_commands`).
        let self_qid = self_worker_commands.map(|q| Arc::as_ptr(q) as usize);
        if inbox.has_pending_forget_on_control_for_queue(retry.control, self_qid) {
            return true;
        }
        return self_worker_commands.is_some_and(|q| {
            let Some(guard) = try_lock_recover(q) else {
                return false;
            };
            guard.iter().any(|cmd| match cmd {
                WorkerCommand::ForgetPptpCallByControl(d) => d.control == retry.control,
                WorkerCommand::ForgetPptpControlChannel { control, .. } => {
                    *control == retry.control
                }
                _ => false,
            })
        });
    }
    let owner_still_present = match err {
        PptpInstallError::AllocatorCollision { owner, .. } => {
            sessions.pptp().has_handle(owner)
        }
        PptpInstallError::HandleCollision { handle, .. } => {
            sessions.pptp().has_handle(handle)
        }
        PptpInstallError::ChannelCallLimitReached { .. } => unreachable!(),
    };
    if !owner_still_present {
        return inbox.has_pending_forget_touching(retry);
    }
    if inbox.has_pending_forget_touching(retry) {
        return true;
    }
    let owner_alias_pending = match err {
        PptpInstallError::AllocatorCollision { allocator, call_id, .. } => {
            inbox.has_pending_forget_for_alias(retry.control, allocator, call_id)
        }
        PptpInstallError::HandleCollision { .. }
        | PptpInstallError::ChannelCallLimitReached { .. } => false,
    };
    if owner_alias_pending {
        return true;
    }
    let owner_learned_before_retry = match err {
        PptpInstallError::AllocatorCollision { owner, .. } => sessions
            .pptp()
            .learned_ns_for_handle(owner)
            .is_some_and(|ns| ns < retry.learned_ns),
        PptpInstallError::HandleCollision { handle, .. } => sessions
            .pptp()
            .learned_ns_for_handle(handle)
            .is_some_and(|ns| ns < retry.learned_ns),
        PptpInstallError::ChannelCallLimitReached { .. } => false,
    };
    if owner_learned_before_retry {
        return true;
    }
    let mut queues: Vec<&Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();
    if let Some(q) = self_worker_commands {
        queues.push(q);
    }
    queues.extend(peer_worker_commands.iter());
    // Non-blocking: the retry walk may hold the self queue.
    queues.iter().any(|q| {
        let Some(guard) = try_lock_recover(q) else {
            return false;
        };
        guard.iter().any(|cmd| match cmd {
            WorkerCommand::ForgetPptpCallByControl(d) => {
                d.control == retry.control
                    && retry.call.has_alias(d.allocator, d.call_id)
            }
            WorkerCommand::ForgetPptpControlChannel { control, .. } => {
                *control == retry.control
            }
            WorkerCommand::ForgetPptpCall(handle) => {
                match err {
                    PptpInstallError::AllocatorCollision { owner, .. } => *handle == owner,
                    PptpInstallError::HandleCollision { handle: h, .. } => *handle == h,
                    PptpInstallError::ChannelCallLimitReached { .. } => false,
                }
            }
            _ => false,
        })
    })
}

fn retry_pending_pptp_call_installs(
    inbox: &crate::session::pptp_control::PptpControlInbox,
    sessions: &mut crate::session::SessionTable,
    self_worker_commands: Option<&Arc<crate::afxdp::WorkerCommandQueue>>,
    peer_worker_commands: &[Arc<crate::afxdp::WorkerCommandQueue>],
    worker_command_queues: Option<&WorkerCommandQueues>,
    now_ns: u64,
    current_epoch: u64,
) {
    let self_worker_queue_id = self_worker_commands.map(|queue| Arc::as_ptr(queue) as usize);
    for retry in inbox.take_call_install_retries_at(now_ns, current_epoch) {
        if let Some(queue) = self_worker_commands
            && let Some(queue_id) = self_worker_queue_id
            && retry.unsent_queue_ids.contains(&queue_id)
        {
            if worker_command_queues.is_some_and(|wq| wq.shed_if_dead(queue)) {
                inbox.mark_call_install_sent(retry.call, retry.control, retry.learned_ns, queue_id);
            } else {
                let mut pending = lock_recover(queue);
                if pending.is_empty() {
                    // #16609 / #19304: probe WITHOUT counting; only call the
                    // counting install when the alias/slot has actually freed.
                    if sessions
                        .pptp()
                        .install_error_for_control(retry.call, retry.control, retry.learned_ns)
                        .is_some()
                    {
                        if install_collision_is_transient(
                            sessions,
                            inbox,
                            &retry,
                            self_worker_commands,
                            peer_worker_commands,
                        ) {
                            debug_log!("PPTP association still refused; retaining retry");
                        } else {
                            debug_log!("PPTP association permanently refused; dropping retry");
                            inbox.drop_call_install(retry.call, retry.control, retry.learned_ns);
                        }
                    } else {
                        let res = match retry.reply_sender {
                            Some(sender) => sessions.pptp_mut().install_from_sender(
                                retry.call,
                                retry.control,
                                sender,
                                retry.learned_ns,
                            ),
                            None => sessions.pptp_mut().install(
                                retry.call,
                                retry.control,
                                retry.learned_ns,
                            ),
                        };
                        match res {
                            Ok(_) => inbox.mark_call_install_sent(
                                retry.call,
                                retry.control,
                                retry.learned_ns,
                                queue_id,
                            ),
                            Err(e) => {
                                if install_collision_is_transient(
                                    sessions,
                                    inbox,
                                    &retry,
                                    self_worker_commands,
                                    peer_worker_commands,
                                ) {
                                    debug_log!(
                                        "PPTP association refused; retaining retry: {:?}",
                                        e
                                    );
                                } else {
                                    inbox.drop_call_install(
                                        retry.call,
                                        retry.control,
                                        retry.learned_ns,
                                    );
                                }
                                let _ = &e;
                            }
                        }
                    }
                } else if push_bounded(
                    &mut pending,
                    WorkerCommand::InstallPptpCall {
                        call: retry.call,
                        control: retry.control,
                        learned_ns: retry.learned_ns,
                        reply_sender: retry.reply_sender,
                    },
                ) {
                    inbox.mark_call_install_sent(
                        retry.call,
                        retry.control,
                        retry.learned_ns,
                        queue_id,
                    );
                }
            }
        }
        for queue in peer_worker_commands {
            let queue_id = Arc::as_ptr(queue) as usize;
            if Some(queue_id) == self_worker_queue_id || !retry.unsent_queue_ids.contains(&queue_id)
            {
                continue;
            }
            if worker_command_queues.is_some_and(|wq| wq.shed_if_dead(queue)) {
                inbox.mark_call_install_sent(retry.call, retry.control, retry.learned_ns, queue_id);
                continue;
            }
            let mut pending = lock_recover(queue);
            if push_bounded(
                &mut pending,
                WorkerCommand::InstallPptpCall {
                    call: retry.call,
                    control: retry.control,
                    learned_ns: retry.learned_ns,
                    reply_sender: retry.reply_sender,
                },
            ) {
                inbox.mark_call_install_sent(retry.call, retry.control, retry.learned_ns, queue_id);
            }
        }
        if let Some(wq) = worker_command_queues
            && !wq.is_empty()
        {
            for &qid in &retry.unsent_queue_ids {
                if qid == usize::MAX
                    || Some(qid) == self_worker_queue_id
                    || peer_worker_commands
                        .iter()
                        .any(|q| Arc::as_ptr(q) as usize == qid)
                {
                    continue;
                }
                if wq.shed_dead_queue_id(qid, 1) || !wq.contains_queue_id(qid) {
                    inbox.mark_call_install_sent(retry.call, retry.control, retry.learned_ns, qid);
                }
            }
        }
    }
}

/// #19303: retry pending channel and per-call forgets (also invoked while the
/// PPTP ALG is disabled so pre-disable or in-flight teardowns still deliver or
/// expire instead of leaking permanently).
///
/// Acquires each target peer queue mutex AT MOST ONCE per retry tick, stops
/// pushing to a full queue on its first refusal (avoiding drop-counter
/// amplification), sheds dead workers immediately without locking their queues,
/// and acknowledges all delivered/shed entries in a single batch lock on the
/// inbox instead of O(P^2) per-delivery `retain_mut` rescans.
pub(in crate::afxdp) fn retry_pending_pptp_control_forgets_only(
    inbox: &crate::session::pptp_control::PptpControlInbox,
    sessions: &mut crate::session::SessionTable,
    self_worker_commands: Option<&Arc<crate::afxdp::WorkerCommandQueue>>,
    peer_worker_commands: &[Arc<crate::afxdp::WorkerCommandQueue>],
    worker_command_queues: Option<&WorkerCommandQueues>,
    now_ns: u64,
) {
    retry_pending_pptp_control_forgets(
        inbox,
        sessions,
        self_worker_commands,
        peer_worker_commands,
        worker_command_queues,
        now_ns,
    );
}

fn retry_pending_pptp_control_forgets(
    inbox: &crate::session::pptp_control::PptpControlInbox,
    sessions: &mut crate::session::SessionTable,
    self_worker_commands: Option<&Arc<crate::afxdp::WorkerCommandQueue>>,
    peer_worker_commands: &[Arc<crate::afxdp::WorkerCommandQueue>],
    worker_command_queues: Option<&WorkerCommandQueues>,
    now_ns: u64,
) {
    if !inbox.has_pending_forgets() {
        return;
    }
    let channel_retries = inbox.take_channel_forget_retries(now_ns);
    let call_retries = inbox.take_call_forget_retries(now_ns);
    if channel_retries.is_empty() && call_retries.is_empty() {
        return;
    }

    let self_worker_queue_id = self_worker_commands.map(|queue| Arc::as_ptr(queue) as usize);
    let mut acked_channels: Vec<(crate::session::pptp::ControlChannelId, u64, usize)> = Vec::new();
    let mut acked_calls: Vec<(
        crate::session::pptp::ControlChannelId,
        std::net::IpAddr,
        u16,
        u64,
        usize,
    )> = Vec::new();

    if let Some(queue) = self_worker_commands
        && let Some(queue_id) = self_worker_queue_id
    {
        let self_count = channel_retries
            .iter()
            .filter(|r| r.unsent_queue_ids.contains(&queue_id))
            .count()
            + call_retries
                .iter()
                .filter(|r| r.unsent_queue_ids.contains(&queue_id))
                .count();
        if self_count > 0 {
            if worker_command_queues.is_some_and(|wq| wq.shed_dead_queue_id(queue_id, self_count)) {
                for retry in &channel_retries {
                    if retry.unsent_queue_ids.contains(&queue_id) {
                        acked_channels.push((retry.control, u64::MAX, queue_id));
                    }
                }
                for retry in &call_retries {
                    if retry.unsent_queue_ids.contains(&queue_id) {
                        acked_calls.push((
                            retry.disconnect.control,
                            retry.disconnect.allocator,
                            retry.disconnect.call_id,
                            u64::MAX,
                            queue_id,
                        ));
                    }
                }
            } else {
                let mut pending = lock_recover(queue);
                let mut self_full = false;
                for retry in &channel_retries {
                    if !retry.unsent_queue_ids.contains(&queue_id) {
                        continue;
                    }
                    if pending.is_empty() {
                        sessions
                            .pptp_mut()
                            .forget_control_channel_learned_by(retry.control, retry.closed_ns);
                        acked_channels.push((retry.control, retry.closed_ns, queue_id));
                    } else if push_bounded(
                        &mut pending,
                        WorkerCommand::ForgetPptpControlChannel {
                            control: retry.control,
                            closed_ns: retry.closed_ns,
                        },
                    ) {
                        acked_channels.push((retry.control, retry.closed_ns, queue_id));
                    } else {
                        self_full = true;
                        break;
                    }
                }
                if !self_full {
                    for retry in &call_retries {
                        if !retry.unsent_queue_ids.contains(&queue_id) {
                            continue;
                        }
                        if pending.is_empty() {
                            sessions
                                .pptp_mut()
                                .forget_call_disconnected_by(retry.disconnect);
                            acked_calls.push((
                                retry.disconnect.control,
                                retry.disconnect.allocator,
                                retry.disconnect.call_id,
                                retry.disconnect.disconnected_ns,
                                queue_id,
                            ));
                        } else if push_bounded(
                            &mut pending,
                            WorkerCommand::ForgetPptpCallByControl(retry.disconnect),
                        ) {
                            acked_calls.push((
                                retry.disconnect.control,
                                retry.disconnect.allocator,
                                retry.disconnect.call_id,
                                retry.disconnect.disconnected_ns,
                                queue_id,
                            ));
                        } else {
                            break;
                        }
                    }
                }
            }
        }
    }

    for queue in peer_worker_commands {
        let queue_id = Arc::as_ptr(queue) as usize;
        if Some(queue_id) == self_worker_queue_id {
            continue;
        }
        let peer_count = channel_retries
            .iter()
            .filter(|r| r.unsent_queue_ids.contains(&queue_id))
            .count()
            + call_retries
                .iter()
                .filter(|r| r.unsent_queue_ids.contains(&queue_id))
                .count();
        if peer_count == 0 {
            continue;
        }
        if worker_command_queues.is_some_and(|wq| wq.shed_dead_queue_id(queue_id, peer_count)) {
            for retry in &channel_retries {
                if retry.unsent_queue_ids.contains(&queue_id) {
                    acked_channels.push((retry.control, u64::MAX, queue_id));
                }
            }
            for retry in &call_retries {
                if retry.unsent_queue_ids.contains(&queue_id) {
                    acked_calls.push((
                        retry.disconnect.control,
                        retry.disconnect.allocator,
                        retry.disconnect.call_id,
                        u64::MAX,
                        queue_id,
                    ));
                }
            }
            continue;
        }
        let mut pending = lock_recover(queue);
        let mut peer_full = false;
        for retry in &channel_retries {
            if !retry.unsent_queue_ids.contains(&queue_id) {
                continue;
            }
            if push_bounded(
                &mut pending,
                WorkerCommand::ForgetPptpControlChannel {
                    control: retry.control,
                    closed_ns: retry.closed_ns,
                },
            ) {
                acked_channels.push((retry.control, retry.closed_ns, queue_id));
            } else {
                peer_full = true;
                break;
            }
        }
        if !peer_full {
            for retry in &call_retries {
                if !retry.unsent_queue_ids.contains(&queue_id) {
                    continue;
                }
                if push_bounded(
                    &mut pending,
                    WorkerCommand::ForgetPptpCallByControl(retry.disconnect),
                ) {
                    acked_calls.push((
                        retry.disconnect.control,
                        retry.disconnect.allocator,
                        retry.disconnect.call_id,
                        retry.disconnect.disconnected_ns,
                        queue_id,
                    ));
                } else {
                    break;
                }
            }
        }
    }

    // #19303: prune any dead or prior-generation queue IDs not in self/peers.
    if let Some(wq) = worker_command_queues
        && !wq.is_empty()
    {
        for retry in &channel_retries {
            for &qid in &retry.unsent_queue_ids {
                if Some(qid) == self_worker_queue_id
                    || peer_worker_commands
                        .iter()
                        .any(|q| Arc::as_ptr(q) as usize == qid)
                {
                    continue;
                }
                if wq.shed_dead_queue_id(qid, 1) || !wq.contains_queue_id(qid) {
                    acked_channels.push((retry.control, u64::MAX, qid));
                }
            }
        }
        for retry in &call_retries {
            for &qid in &retry.unsent_queue_ids {
                if Some(qid) == self_worker_queue_id
                    || peer_worker_commands
                        .iter()
                        .any(|q| Arc::as_ptr(q) as usize == qid)
                {
                    continue;
                }
                if wq.shed_dead_queue_id(qid, 1) || !wq.contains_queue_id(qid) {
                    acked_calls.push((
                        retry.disconnect.control,
                        retry.disconnect.allocator,
                        retry.disconnect.call_id,
                        u64::MAX,
                        qid,
                    ));
                }
            }
        }
    }

    inbox.ack_channel_forgets(&acked_channels);
    inbox.ack_call_forgets(&acked_calls);
}

#[cfg(test)]
pub(in crate::afxdp) fn drain_pptp_control_inbox(
    inbox: &crate::session::pptp_control::PptpControlInbox,
    sessions: &mut crate::session::SessionTable,
    peer_worker_commands: &[Arc<crate::afxdp::WorkerCommandQueue>],
    now_ns: u64,
) -> usize {
    drain_pptp_control_inbox_for_worker(inbox, sessions, None, peer_worker_commands, now_ns)
}

/// #7699: drain the PPTP control inbox — parse, install locally, publish.
///
/// Returns how many associations were learned on this pass.
///
/// **This is the production join.** Every other piece of #7699 works in
/// isolation: the parser parses, the table resolves, the broadcast fans out,
/// the drain applies. Until this function existed nothing chained them, and
/// each end's cells stayed green against a build where the middle was missing.
///
/// # It is safe to call every poll iteration, and that is a property of the
/// callee
///
/// The interval gate lives inside [`PptpControlInbox::take_pending`], not here
/// and not at the call site. The caller is the worker poll loop, which runs at
/// packet rate; a gate written at the call site would be one edit away from
/// running per-poll — the defect that shipped in #8399, where the association
/// expiry landed ABOVE `expire_stale_entries_ha`'s gc-interval gate and scanned
/// the whole map on every call.
///
/// # Why it installs locally AND broadcasts
///
/// `peer_worker_commands` EXCLUDES this worker (built with a
/// `filter(|(id, _)| **id != worker_id)` at the coordinator's bring-up). A
/// broadcast alone would therefore teach every worker but the one that saw the
/// segment — and since RSS does not co-locate the control and data channels,
/// that worker is as likely as any to be the one the call's GRE data lands on.
/// A refused retry for this worker uses its own queue when present, preserving
/// command order behind an existing backlog. Only an empty queue permits a
/// direct local install.
pub(in crate::afxdp) fn drain_pptp_control_inbox_for_worker(
    inbox: &crate::session::pptp_control::PptpControlInbox,
    sessions: &mut crate::session::SessionTable,
    self_worker_commands: Option<&Arc<crate::afxdp::WorkerCommandQueue>>,
    peer_worker_commands: &[Arc<crate::afxdp::WorkerCommandQueue>],
    now_ns: u64,
) -> usize {
    drain_pptp_control_inbox_at_epoch(
        inbox,
        sessions,
        self_worker_commands,
        peer_worker_commands,
        None,
        now_ns,
        0,
    )
}
pub(in crate::afxdp) fn drain_pptp_control_inbox_at_epoch(
    inbox: &crate::session::pptp_control::PptpControlInbox,
    sessions: &mut crate::session::SessionTable,
    self_worker_commands: Option<&Arc<crate::afxdp::WorkerCommandQueue>>,
    peer_worker_commands: &[Arc<crate::afxdp::WorkerCommandQueue>],
    worker_command_queues: Option<&WorkerCommandQueues>,
    now_ns: u64,
    current_epoch: u64,
) -> usize {
    // Deliver older teardown retries before replacement installs. The retry
    // gate snapshots are separate, but this order makes a single drainer's
    // accepted commands preserve the old-call -> replacement-call sequence.
    retry_pending_pptp_control_forgets(
        inbox,
        sessions,
        self_worker_commands,
        peer_worker_commands,
        worker_command_queues,
        now_ns,
    );
    retry_pending_pptp_call_installs(
        inbox,
        sessions,
        self_worker_commands,
        peer_worker_commands,
        worker_command_queues,
        now_ns,
        current_epoch,
    );
    use crate::session::pptp_control::DrainedPptpControlAction;

    let mut learned = 0;
    let mut recorded_install_in_batch = false;
    for action in inbox.take_drained_control_actions_in_domain(now_ns, current_epoch) {
        match action {
            DrainedPptpControlAction::PairedCallReply {
                call,
                control,
                reply_sender,
                captured_ns,
                epoch,
            }
            | DrainedPptpControlAction::RetransmitCandidateCallReply {
                call,
                control,
                reply_sender,
                captured_ns,
                epoch,
                matches_pending_install: true,
            } => {
                // Paired (or matching an already-paired in-flight install retry
                // from the exact same original reply sender).
                let local_install = sessions.pptp_mut().install_from_sender(
                    call,
                    control,
                    reply_sender,
                    captured_ns,
                );
                let local_install_failed = local_install.is_err();
                let channel_limit_reached = matches!(
                    local_install,
                    Err(crate::session::pptp::PptpInstallError::ChannelCallLimitReached { .. })
                );
                let probe = crate::session::pptp_control::PendingCallInstall {
                    call,
                    control,
                    learned_ns: captured_ns,
                    epoch,
                    reply_sender: Some(reply_sender),
                    unsent_queue_ids: Vec::new(),
                };
                if channel_limit_reached
                    && !install_collision_is_transient(
                        sessions,
                        inbox,
                        &probe,
                        self_worker_commands,
                        peer_worker_commands,
                    )
                {
                    // #19304: over per-channel cap with no freeing teardown in
                    // flight for this worker — fail closed without broadcasting
                    // or retaining a retry.
                    debug_log!(
                        "PPTP association refused by per-channel call cap; dropping without broadcast"
                    );
                    continue;
                }
                if let Err(e) = &local_install {
                    debug_log!(
                        "PPTP association refused on the local worker; \
                         broadcasting and recording retry: {:?}",
                        e
                    );
                    let _ = e;
                }
                let (accepted, mut unsent) = broadcast_pptp_install_with_liveness(
                    peer_worker_commands,
                    worker_command_queues,
                    call,
                    control,
                    captured_ns,
                    Some(reply_sender),
                );
                if local_install_failed {
                    // #16609: permanent first-learn refusals are
                    // broadcast to peers but do NOT retain a
                    // self-retry; transient ones keep it below.
                    let permanent = !install_collision_is_transient(
                        sessions,
                        inbox,
                        &probe,
                        self_worker_commands,
                        peer_worker_commands,
                    );
                    if !permanent {
                        if let Some(queue) = self_worker_commands {
                            let self_queue_id = Arc::as_ptr(queue) as usize;
                            if !unsent.contains(&self_queue_id) {
                                unsent.push(self_queue_id);
                            }
                        } else {
                            // No self queue identity (test-only drain):
                            // sentinel no real queue matches.
                            if !unsent.contains(&usize::MAX) {
                                unsent.push(usize::MAX);
                            }
                        }
                    }
                }
                if !local_install_failed && accepted == peer_worker_commands.len() {
                    inbox.complete_call_install_broadcast(call, control, captured_ns);
                } else if !unsent.is_empty() {
                    inbox.record_call_install_at(
                        call,
                        control,
                        captured_ns,
                        epoch,
                        Some(reply_sender),
                        unsent,
                    );
                    recorded_install_in_batch = true;
                } else {
                    inbox.complete_call_install_broadcast(call, control, captured_ns);
                }
                if !local_install_failed {
                    learned += 1;
                }
            }
            DrainedPptpControlAction::RetransmitCandidateCallReply {
                call,
                control,
                reply_sender,
                captured_ns,
                epoch,
                matches_pending_install: false,
            } => {
                // #19304: accept ONLY if this worker already holds the exact
                // `(call, control)` learned from the exact same `reply_sender`
                // (legitimate same-sender TCP retransmission).
                if !sessions
                    .pptp()
                    .has_call_on_control_from(call, control, reply_sender)
                {
                    debug_log!(
                        "PPTP CallReply rejected: no matching opposite-direction CallRequest"
                    );
                    continue;
                }
                let local_install = sessions.pptp_mut().install_from_sender(
                    call,
                    control,
                    reply_sender,
                    captured_ns,
                );
                if local_install.is_ok() {
                    let (accepted, unsent) = broadcast_pptp_install_with_liveness(
                        peer_worker_commands,
                        worker_command_queues,
                        call,
                        control,
                        captured_ns,
                        Some(reply_sender),
                    );
                    if accepted == peer_worker_commands.len() || unsent.is_empty() {
                        inbox.complete_call_install_broadcast(call, control, captured_ns);
                    } else {
                        inbox.record_call_install_at(
                            call,
                            control,
                            captured_ns,
                            epoch,
                            Some(reply_sender),
                            unsent,
                        );
                        recorded_install_in_batch = true;
                    }
                    learned += 1;
                }
            }
            DrainedPptpControlAction::CallDisconnect {
                disconnect,
                mut cancelled_installs,
                was_taught,
            } => {
                // #19304: cancel any same-batch install retry recorded earlier
                // in this drain pass (e.g. [Request, Reply, CDN] under peer
                // queue backlog) so a later retry tick cannot resurrect the call.
                if recorded_install_in_batch {
                    cancelled_installs += inbox.forget_call_installs_for_disconnect(disconnect);
                }
                let local_has = sessions.pptp().has_control_channel(disconnect.control);
                // #19303: do not fan out or record CDN retries for a channel
                // that never taught any association on any worker.
                if !local_has && cancelled_installs == 0 && !was_taught {
                    continue;
                }
                let self_worker_queue_id =
                    self_worker_commands.map(|queue| Arc::as_ptr(queue) as usize);
                let mut unsent_self = Vec::new();
                if let Some(queue) = self_worker_commands {
                    if !worker_command_queues.is_some_and(|wq| wq.shed_if_dead(queue)) {
                        let queue_id = self_worker_queue_id.expect("queue id");
                        let mut pending = lock_recover(queue);
                        if pending.is_empty() {
                            let _ = sessions.pptp_mut().forget_call_disconnected_by(disconnect);
                        } else if !push_bounded(
                            &mut pending,
                            WorkerCommand::ForgetPptpCallByControl(disconnect),
                        ) {
                            unsent_self.push(queue_id);
                        }
                    }
                } else {
                    let _ = sessions.pptp_mut().forget_call_disconnected_by(disconnect);
                }
                let mut unsent = broadcast_pptp_call_forget_with_liveness(
                    peer_worker_commands,
                    worker_command_queues,
                    disconnect,
                );
                unsent.extend(unsent_self);
                inbox.record_call_forget(disconnect, unsent);
            }
            DrainedPptpControlAction::StopControl {
                control,
                closed_ns,
                was_taught,
                mut cancelled_installs,
            } => {
                // #19304: cancel any same-batch install retry recorded earlier
                // in this drain pass (e.g. [Request, Reply, StopControl] under
                // peer queue backlog) so a later retry tick cannot resurrect it.
                if recorded_install_in_batch {
                    cancelled_installs += inbox.forget_call_installs_for_channel(control, closed_ns);
                }
                // #15950 / #19303 / #19304: inbox close already ran atomically
                // inside `take_drained_control_actions_in_domain`; skip peer
                // fan-out if this channel never taught any association.
                let local_has = sessions.pptp().has_control_channel(control);
                if !local_has && !was_taught && cancelled_installs == 0 {
                    continue;
                }
                let _ = sessions
                    .pptp_mut()
                    .forget_control_channel_learned_by(control, closed_ns);
                let mut unsent: Vec<usize> = Vec::new();
                for queue in peer_worker_commands {
                    if worker_command_queues.is_some_and(|wq| wq.shed_if_dead(queue)) {
                        continue;
                    }
                    let mut pending = lock_recover(queue);
                    if !push_bounded(
                        &mut pending,
                        WorkerCommand::ForgetPptpControlChannel {
                            control,
                            closed_ns,
                        },
                    ) {
                        unsent.push(Arc::as_ptr(queue) as usize);
                    }
                }
                if let Some(queue) = self_worker_commands
                    && !worker_command_queues.is_some_and(|wq| wq.shed_if_dead(queue))
                {
                    let mut pending = lock_recover(queue);
                    if !pending.is_empty()
                        && !push_bounded(
                            &mut pending,
                            WorkerCommand::ForgetPptpControlChannel {
                                control,
                                closed_ns,
                            },
                        )
                    {
                        unsent.push(Arc::as_ptr(queue) as usize);
                    }
                }
                if !unsent.is_empty() {
                    inbox.record_channel_forget(control, closed_ns, unsent);
                }
            }
        }
    }
    learned
}

/// #7699: broadcast a PPTP association teardown to every worker.
///
/// Same broadcast reasoning as the install, and a stronger reason to notice a
/// shortfall: a worker that misses a teardown keeps a stale association, and
/// PPTP call IDs are 16-bit and REUSED — so a later call can pair onto the dead
/// handle. That is a mis-attribution, not a leak, which is why the association
/// must also expire on its own rather than relying on this reaching everyone.
pub(in crate::afxdp) fn broadcast_pptp_forget(
    queues: &[Arc<crate::afxdp::WorkerCommandQueue>],
    handle: u32,
) -> usize {
    let mut accepted = 0;
    for q in queues {
        let mut pending = lock_recover(q);
        if push_bounded(&mut pending, WorkerCommand::ForgetPptpCall(handle)) {
            accepted += 1;
        }
    }
    accepted
}

/// Broadcast a per-call CDN. Return only live queues that refused it so the
/// shared inbox can retry those recipients without duplicating accepted
/// commands or targeting dead workers.
pub(in crate::afxdp) fn broadcast_pptp_call_forget_with_liveness(
    queues: &[Arc<crate::afxdp::WorkerCommandQueue>],
    worker_command_queues: Option<&WorkerCommandQueues>,
    disconnect: crate::session::pptp::PptpCallDisconnect,
) -> Vec<usize> {
    let mut unsent = Vec::new();
    for queue in queues {
        if worker_command_queues.is_some_and(|wq| wq.shed_if_dead(queue)) {
            continue;
        }
        let queue_id = Arc::as_ptr(queue) as usize;
        let mut pending = lock_recover(queue);
        if !push_bounded(
            &mut pending,
            WorkerCommand::ForgetPptpCallByControl(disconnect),
        ) {
            unsent.push(queue_id);
        }
    }
    unsent
}

#[cfg(test)]
pub(in crate::afxdp) fn retry_pending_pptp_call_installs_for_test(
    inbox: &crate::session::pptp_control::PptpControlInbox,
    sessions: &mut crate::session::SessionTable,
    self_worker_commands: Option<&Arc<crate::afxdp::WorkerCommandQueue>>,
    peer_worker_commands: &[Arc<crate::afxdp::WorkerCommandQueue>],
    now_ns: u64,
) {
    retry_pending_pptp_call_installs(
        inbox,
        sessions,
        self_worker_commands,
        peer_worker_commands,
        None,
        now_ns,
        0,
    )
}
