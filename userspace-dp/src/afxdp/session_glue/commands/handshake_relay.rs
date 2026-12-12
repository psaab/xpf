use super::worker_command_dispatch::WorkerCommandDispatchContext;

/// #18520/#18530/#19372/#18792: apply a sibling's cross-worker handshake,
/// close, or non-TCP reply-promotion relay and refresh the forward BPF
/// conntrack mirror row. Falls back to `relay.reverse_key` when `forward_key`
/// is absent locally on a reverse-only split-RSS worker.
pub(in crate::afxdp::session_glue) fn handle_handshake_relay_command(
    ctx: &mut WorkerCommandDispatchContext<'_>,
    relay: crate::session::HandshakeRelay,
) {
    if ctx.sessions.apply_handshake_relay(&relay, ctx.now_ns) {
        let timeout_secs = match relay.stage {
            crate::session::HandshakeRelayStage::Promoted => 0,
            crate::session::HandshakeRelayStage::Completed
            | crate::session::HandshakeRelayStage::Closed
            | crate::session::HandshakeRelayStage::NonTcpPromoted => {
                match ctx.sessions.timeout_secs_for(&relay.forward_key) {
                    0 => ctx.sessions.timeout_secs_for(&relay.reverse_key),
                    secs => secs,
                }
            }
        };
        let state = match relay.stage {
            crate::session::HandshakeRelayStage::NonTcpPromoted => {
                crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED
            }
            _ => match ctx.sessions.conntrack_state_for(&relay.forward_key) {
                crate::afxdp::bpf_map::SESS_STATE_NONE => {
                    ctx.sessions.conntrack_state_for(&relay.reverse_key)
                }
                state => state,
            },
        };
        crate::afxdp::bpf_map::restamp_bpf_conntrack_timeout_and_state(
            ctx.conntrack_v4_fd,
            ctx.conntrack_v6_fd,
            &relay.forward_key,
            timeout_secs,
            state,
        );
    }
}
