use super::super::*;
use super::worker_command_dispatch::WorkerCommandDispatchContext;

/// #19145: apply an RG-activation prewarm restore only while the shared map
/// still holds its exact [`crate::afxdp::types::SharedIncarnation`] (and, for
/// a synthesized reverse, `forward_guard`'s forward key and incarnation too)
/// under ONE `shared_sessions` lock hold. Checking both halves atomically
/// closes the split-lock removal window against `DeleteSyncedConditional`
/// (`mirror_delete_scoped`), which removes forward and reverse in separate
/// shared-lock holds and skips companion teardown if forward is already absent
/// from the worker. The check takes and releases the shared lock before the
/// install. A delete that removes the row after the check pushes its delete
/// behind this command in the same queue, so the install it races is still
/// removed.
pub(in crate::afxdp::session_glue) fn handle_prewarm_synced_command(
    ctx: &mut WorkerCommandDispatchContext<'_>,
    entry: SyncedSessionEntry,
    shared: &crate::afxdp::types::SharedSessionsHandle,
    forward_guard: Option<&(SessionKey, crate::afxdp::types::SharedIncarnation)>,
) {
    let expected = crate::afxdp::types::SharedIncarnation::of(&entry);
    let still_shared = {
        let shared = crate::afxdp::shared_ops::lock_shared_recover(&shared.0);
        crate::afxdp::shared_ops::shared_holds_incarnation(&shared, &entry.key, expected)
            && forward_guard.is_none_or(|(fwd_key, fwd_inc)| {
                crate::afxdp::shared_ops::shared_holds_incarnation(&shared, fwd_key, *fwd_inc)
            })
    };
    if still_shared {
        super::handle_upsert_synced_command(ctx, entry);
    }
}
