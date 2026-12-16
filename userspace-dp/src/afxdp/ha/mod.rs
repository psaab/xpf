// Re-export the `afxdp` namespace into `ha` so the `#[path]`-included
// `ha_tests` child module (which uses `use super::*`) resolves the shared HA
// types exactly as it did before this module was split into submodules. The
// per-owner submodules import `crate::afxdp::*` directly and do not rely on
// this. rustc's unused-import lint does not see the child-module re-import,
// hence the allow.
#[allow(unused_imports)]
use super::*;

mod deferred_prewarm;
mod shared_sweeper;
mod state;
pub(in crate::afxdp) use deferred_prewarm::DeferredPrewarmExecutor;
#[cfg(test)]
#[allow(unused_imports)]
pub(in crate::afxdp) use deferred_prewarm::DeferredPrewarmJob;
pub(in crate::afxdp) use shared_sweeper::{
    SharedSessionSweeper, SharedSweepReport, SweeperResyncLatch, sweep_shared_sessions_once_at,
};
#[cfg(test)]
#[allow(unused_imports)]
pub(in crate::afxdp) use shared_sweeper::{
    MAX_DEFERRED_SWEEPER_CLOSES, SHARED_SWEEP_BACKLOG_INTERVAL, SHARED_SWEEP_INTERVAL,
    SHARED_SWEEP_MAX_SLICE_BUDGET, SHARED_SWEEP_REAP_BUDGET, sweep_shared_sessions_slice,
    sweeper_next_wait_interval, sweeper_slice_budget,
};
mod counter_query;
mod export;
mod policy_capture;
mod session_domain;
mod session_import;
// #6785/#11360: typed import outcomes and their distinct refusal/repair wire
// prefixes are read by the control handler, so they escape this private module.
pub use session_import::{
    SyncedImportOutcome, SYNCED_DELETE_REFUSED_PREFIX, SYNCED_IMPORT_REFUSED_PREFIX,
};
#[cfg(test)]
pub use session_import::SYNCED_IMPORT_REPAIR_PREFIX;
pub(crate) use session_import::{SyncedDeleteMode, SyncedDeleteOutcome};
pub use self::session_domain::HA_REFRESH_NEEDS_CONTROL_SOCKET;
mod tunnel_purge;

pub(crate) use self::session_domain::{
    policy_match_from_parts, policy_tuple_from_key, policy_wire_family, AsyncClearGuard,
    HaRefreshOutcome, HelperMutationBegin, HelperMutationLease, HelperMutationOutcome,
    SessionDomain,
};
pub(crate) use self::export::{AllSessionsExport, OwnerRgExportWait};
#[cfg(test)]
pub(crate) use self::export::drain_export_deltas_from_workers;

#[cfg(test)]
#[allow(unused_must_use)] // #17144: fixture setup discards; dedicated cells assert outcomes.
#[path = "../ha_tests.rs"]
mod tests;

#[cfg(test)]
mod shared_sweeper_lifecycle_20074_tests;
#[cfg(test)]
mod ha_lease_owner_gate_19994_tests;

pub(crate) use counter_query::SessionCounterQueryWait;