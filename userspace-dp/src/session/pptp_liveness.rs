//! #20076 / #20296: Node-wide PPTP association liveness sharing and post-failover
//! control-less synced association retirement/eviction.
//!
//! Extracted alongside `pptp.rs` so `pptp.rs` stays well under the 2000-LOC
//! modularity floor.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rustc_hash::FxHashMap;

use super::pptp::{
    AssociationRecord, ControlChannelId, LearnedFrom, PptpAssociations, PptpCall,
    PptpCallDisconnect,
};

/// Minimum interval between cross-core `fetch_max` updates to a PPTP call's
/// shared node-wide activity clock (1 s << 15-minute `ASSOCIATION_IDLE_TIMEOUT_NS`).
pub(super) const PPTP_SHARED_LIVENESS_THROTTLE_NS: u64 = 1_000_000_000;

const PPTP_LIVENESS_SHARDS: usize = 16;

/// #20296: Lock-free-on-read/write node-wide PPTP association activity clocks.
///
/// Each active `PptpCall` shares one `Arc<AtomicU64>` across every worker
/// replica on this node:
/// - Cold-path `install_with_control` attaches the `Arc<AtomicU64>` once under
///   a sharded leaf mutex.
/// - Hot-path GRE `resolve_and_touch_in_domain` does ZERO locks and ZERO
///   allocations — at most one relaxed/release `fetch_max` per second per call.
/// - Once-per-second `expire_idle` checks `rec.last_seen_ns.max(clock.load())`,
///   so non-GRE workers never prematurely expire a live call after 15 minutes,
///   while all replicas expire together once genuinely node-wide idle.
#[derive(Debug)]
pub(crate) struct PptpSharedLiveness {
    shards: [Mutex<FxHashMap<PptpCall, Arc<AtomicU64>>>; PPTP_LIVENESS_SHARDS],
}

impl Default for PptpSharedLiveness {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(FxHashMap::default())),
        }
    }
}

impl PptpSharedLiveness {
    #[inline]
    fn shard_idx(call: &PptpCall) -> usize {
        (call.handle() as usize) & (PPTP_LIVENESS_SHARDS - 1)
    }

    pub(crate) fn attach(&self, call: PptpCall, now_ns: u64) -> Arc<AtomicU64> {
        let mut shard = self.shards[Self::shard_idx(&call)]
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let clock = shard
            .entry(call)
            .or_insert_with(|| Arc::new(AtomicU64::new(now_ns)));
        clock.fetch_max(now_ns, Ordering::Release);
        Arc::clone(clock)
    }

    /// Prune a call's shared clock once no worker replica still references it
    /// (called after a worker removes its `AssociationRecord`).
    pub(crate) fn prune_if_unused(&self, call: &PptpCall) {
        let mut shard = self.shards[Self::shard_idx(call)]
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let should_remove = shard
            .get(call)
            .is_some_and(|clock| Arc::strong_count(clock) <= 1);
        if should_remove {
            shard.remove(call);
        }
    }

    #[cfg(test)]
    pub(crate) fn tracked_count(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(|p| p.into_inner()).len())
            .sum()
    }
}

impl PptpAssociations {
    /// #20296: attach the node-wide shared PPTP liveness registry so GRE
    /// traffic on any worker keeps all sibling worker replicas alive.
    pub(crate) fn set_shared_liveness(&mut self, liveness: Arc<PptpSharedLiveness>) {
        for rec in self.by_handle.values_mut() {
            rec.shared_last_seen = Some(liveness.attach(rec.call, rec.last_seen_ns));
            rec.last_shared_publish_ns = rec.last_seen_ns;
        }
        self.shared_liveness = Some(liveness);
    }

    /// #20076: true iff `rec` is an HA-imported control-less association
    /// (`control == None && learned_from == LearnedFrom::Unknown`) that can be
    /// cleanly superseded by a live control-bound replacement call or retired
    /// by a timestamp-fenced CDN / control-channel close between the same peers.
    #[inline]
    pub(super) fn is_control_less_synced(rec: &AssociationRecord) -> bool {
        rec.control.is_none() && rec.learned_from == LearnedFrom::Unknown
    }

    /// #20076: when a live control-bound call (`control.is_some()`) collides on
    /// one of its `(domain, allocator, peer, call_id)` aliases with a stale
    /// control-less HA-synced record learned at or before `now_ns`, evict that
    /// stale synced record so one-sided call-ID reuse after failover succeeds.
    pub(super) fn evict_stale_synced_collision_owners(
        &mut self,
        call: PptpCall,
        handle: u32,
        control: Option<ControlChannelId>,
        now_ns: u64,
    ) {
        if control.is_none() {
            return;
        }
        let mut stale_owners: [Option<u32>; 2] = [None, None];
        let mut count = 0usize;
        for (allocator, peer, call_id) in [
            (call.lo, call.hi, call.lo_call_id),
            (call.hi, call.lo, call.hi_call_id),
        ] {
            if let Some(&owner) = self
                .by_allocator
                .get(&(call.routing_domain, allocator, peer, call_id))
                && owner != handle
                && self.by_handle.get(&owner).is_some_and(|rec| {
                    Self::is_control_less_synced(rec) && rec.learned_ns <= now_ns
                })
            {
                if !stale_owners[..count].contains(&Some(owner)) {
                    stale_owners[count] = Some(owner);
                    count += 1;
                }
            }
        }
        for owner in stale_owners[..count].iter().flatten() {
            self.remove(*owner);
        }
    }

    /// #20076: check whether a control channel `(routing_domain, lo.0, hi.0)`
    /// connects the exact same peer pair and routing domain as `call`.
    #[inline]
    fn control_matches_call_peers(control: ControlChannelId, call: PptpCall) -> bool {
        if control.routing_domain != call.routing_domain {
            return false;
        }
        let (a, b) = control.peer_ips();
        (a == call.lo && b == call.hi) || (a == call.hi && b == call.lo)
    }

    /// Drop every association idle longer than `timeout_ns` across ALL workers
    /// on this node (#20296). Returns how many were removed locally.
    pub(crate) fn expire_idle(&mut self, now_ns: u64, timeout_ns: u64) -> usize {
        let mut stale = Vec::new();
        for (&handle, rec) in self.by_handle.iter_mut() {
            if let Some(shared) = rec.shared_last_seen.as_ref() {
                let shared_ts = shared.load(Ordering::Acquire);
                if shared_ts > rec.last_seen_ns {
                    rec.last_seen_ns = shared_ts;
                }
            }
            if now_ns.saturating_sub(rec.last_seen_ns) > timeout_ns {
                stale.push(handle);
            }
        }
        for handle in &stale {
            self.remove(*handle);
        }
        self.expired_idle = self.expired_idle.saturating_add(stale.len() as u64);
        stale.len()
    }

    /// Drop every association learned on a control channel, plus any
    /// control-less HA-synced association between the exact same peer pair and
    /// routing domain (#20076). Returns how many.
    pub(crate) fn forget_control_channel(&mut self, control: ControlChannelId) -> usize {
        let mut doomed: Vec<u32> = self.by_control.remove(&control).unwrap_or_default();
        for (&handle, rec) in self.by_handle.iter() {
            if Self::is_control_less_synced(rec)
                && Self::control_matches_call_peers(control, rec.call)
                && !doomed.contains(&handle)
            {
                doomed.push(handle);
            }
        }
        let mut removed = 0;
        for handle in doomed {
            if self.remove(handle) {
                removed += 1;
            }
        }
        removed
    }

    /// Drop associations on this channel (or control-less HA-synced records
    /// between the same peers, #20076) learned no later than `closed_ns`.
    pub(crate) fn forget_control_channel_learned_by(
        &mut self,
        control: ControlChannelId,
        closed_ns: u64,
    ) -> usize {
        let mut doomed: Vec<u32> = self
            .by_control
            .get(&control)
            .into_iter()
            .flatten()
            .copied()
            .filter(|handle| {
                self.by_handle.get(handle).is_some_and(|rec| {
                    rec.control == Some(control) && rec.learned_ns <= closed_ns
                })
            })
            .collect();
        for (&handle, rec) in self.by_handle.iter() {
            if Self::is_control_less_synced(rec)
                && Self::control_matches_call_peers(control, rec.call)
                && rec.learned_ns <= closed_ns
                && !doomed.contains(&handle)
            {
                doomed.push(handle);
            }
        }
        for handle in &doomed {
            self.remove(*handle);
        }
        doomed.len()
    }

    /// Forget a call named by a CDN from its allocator and control channel.
    ///
    /// #20076: also retires a control-less HA-synced record matching the same
    /// `(routing_domain, allocator, peer, call_id)` when `learned_ns <=
    /// disconnected_ns`, preserving the timestamp fence so delayed stale CDNs
    /// cannot delete a newly learned reused call.
    pub(crate) fn forget_call_disconnected_by(&mut self, disconnect: PptpCallDisconnect) -> bool {
        let Some(peer) = disconnect.control.peer_of(disconnect.allocator) else {
            return false;
        };
        let Some(&handle) = self.by_allocator.get(&(
            disconnect.control.routing_domain,
            disconnect.allocator,
            peer,
            disconnect.call_id,
        )) else {
            return false;
        };
        let matches_notice = self.by_handle.get(&handle).is_some_and(|record| {
            record.learned_ns <= disconnect.disconnected_ns
                && (record.control == Some(disconnect.control)
                    || Self::is_control_less_synced(record))
        });
        matches_notice && self.remove(handle)
    }
}

/// Expose peer IP pair on `ControlChannelId` for `#20076` peer-pair matching.
pub(super) fn control_channel_peer_ips(lo: IpAddr, hi: IpAddr) -> (IpAddr, IpAddr) {
    (lo, hi)
}
