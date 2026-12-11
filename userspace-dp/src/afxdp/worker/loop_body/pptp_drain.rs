// #13075 (D4-12) — PPTP control-inbox drain, extracted from `worker_loop`
// in loop_body/mod.rs (pure code motion; see housekeeping.rs).
//
// The #7699 placement contract is preserved by construction: the caller
// invokes this immediately after the session-expiry housekeeping (its
// counterpart, on the same clock) and before the conntrack-refresh slice
// and the binding poll — the exact in-loop position. The drain-interval
// gate stays inside `PptpControlInbox::take_pending`; do not name the
// interval constant here or at the call site (see the in-body comment).

use super::*;

#[inline(never)]
pub(super) fn run_pptp_control_drain(
    pptp_control: &crate::session::pptp_control::PptpControlInbox,
    mut sessions: &mut crate::session::SessionTable,
    commands: &Arc<crate::afxdp::WorkerCommandQueue>,
    peer_worker_commands: &[Arc<crate::afxdp::WorkerCommandQueue>],
    worker_command_queues: &crate::afxdp::types::WorkerCommandQueues,
    loop_now_ns: u64,
    pptp_enabled: bool,
    pptp_epoch: u64,
) {
    // #15950: when the PPTP ALG is disabled, do not install associations
    // from segments buffered before the disable.
    // #19303: still retry/TTL-prune any pending forget retries while disabled
    // (teardowns only, never installs; lock-free fast-path when empty) so
    // closes observed while disabled never permanently leak retry rows.
    if !pptp_enabled {
        crate::afxdp::worker_queue::retry_pending_pptp_control_forgets_only(
            pptp_control,
            sessions,
            Some(commands),
            peer_worker_commands,
            Some(worker_command_queues),
            loop_now_ns,
        );
        return;
    }
    crate::afxdp::worker_queue::drain_pptp_control_inbox_at_epoch(
        &pptp_control,
        &mut sessions,
        Some(&commands),
        &peer_worker_commands,
        Some(worker_command_queues),
        loop_now_ns,
        pptp_epoch,
    );
}

#[cfg(test)]
mod tests_19303 {
    use super::*;

    /// #19303: `run_pptp_control_drain` with `pptp_enabled = false` must still
    /// deliver/expire pending forget retries (and shed dead workers) while
    /// refusing to install buffered `CallReply` segments (#15950).
    #[test]
    fn disabled_run_pptp_control_drain_retries_and_expires_forgets_19303() {
        use std::net::IpAddr;
        use crate::session::pptp::ControlChannelId;
        use crate::session::pptp_control::{
            FORGET_RETRY_TTL_NS, PendingControlSegment, PptpControlInbox,
            fixtures_7699::outgoing_call_reply,
        };

        let pac: IpAddr = "198.51.100.7".parse().unwrap();
        let pns: IpAddr = "203.0.113.9".parse().unwrap();
        let self_q = Arc::new(crate::afxdp::WorkerCommandQueue::new());
        let live_peer_q = Arc::new(crate::afxdp::WorkerCommandQueue::new());
        let full_peer_q = Arc::new(crate::afxdp::WorkerCommandQueue::new());
        {
            let mut full = full_peer_q.lock().expect("full peer queue");
            for _ in 0..crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS {
                full.push_back(WorkerCommand::VacateAllSharedExactSlots);
            }
        }
        let wq = crate::afxdp::types::WorkerCommandQueues::new(BTreeMap::from([
            (0, self_q.clone()),
            (1, live_peer_q.clone()),
            (2, full_peer_q.clone()),
        ]));
        let peers = [live_peer_q.clone(), full_peer_q.clone()];
        let inbox = PptpControlInbox::default();
        let mut sessions = crate::session::SessionTable::new();

        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pac,
            dst: pns,
            src_port: 1723,
            dst_port: 46_001,
            captured_ns: 10,
            payload: outgoing_call_reply(0x1111, 0x2222, 1),
        }));
        let c0 = ControlChannelId::new(pac, 1723, pns, 46_002);
        let c1 = ControlChannelId::new(pac, 1723, pns, 46_003);
        inbox.record_channel_forget(c0, 20, vec![Arc::as_ptr(&live_peer_q) as usize]);
        inbox.record_channel_forget(c1, 20, vec![Arc::as_ptr(&full_peer_q) as usize]);

        run_pptp_control_drain(
            &inbox,
            &mut sessions,
            &self_q,
            &peers,
            &wq,
            1_000_000_000,
            false,
            0,
        );
        assert_eq!(live_peer_q.lock().expect("live peer").len(), 1);
        assert_eq!(inbox.pending_forgets_len(), 1);
        assert_eq!(sessions.pptp().resolve(pac, 0x1111), None);

        let past_ttl = 20 + FORGET_RETRY_TTL_NS + 2_000_000_000;
        run_pptp_control_drain(
            &inbox,
            &mut sessions,
            &self_q,
            &peers,
            &wq,
            past_ttl,
            false,
            0,
        );
        assert_eq!(inbox.pending_forgets_len(), 0);
        assert_eq!(sessions.pptp().resolve(pac, 0x1111), None);
    }
}
