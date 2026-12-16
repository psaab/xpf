//! #19585 / #20064: Per-packet (PPS) policer metering and worker credit leases.
//!
//! Dedicated AF_XDP workers lease small batches (2..=4 packets when
//! `burst_packets >= 32`) into their cache-line-isolated `PpsWorkerLeaseShard`
//! so sustained floods avoid cross-core cache-line bouncing on `self.hot`.
//!
//! #20064 fixes two sparse/multi-worker token-loss hazards:
//! 1. **Hot-worker lease activation:** a worker takes exact `1` token when cold
//!    (arrival gap > `full_batch / pps_limit`) and only leases `batch > 1` once
//!    it observes back-to-back arrivals within that window. Sparse multi-worker
//!    traffic therefore never hoards unused credits across workers.
//! 2. **Cap-epoch-guarded expiry refund with leased-credit accounting:** if a
//!    worker was hot, leased `batch`, and then went quiet until `expiry_ns`
//!    passed, its unused `remaining` credits are atomically refunded into
//!    `self.hot.credits` (clamped to `committed_burst_bytes`) inside the next
//!    consume CAS *if and only if* the shared bucket's `cap_epoch` (packed with
//!    `leased_upper` in the unused low 32 bits of `credits` in PPS mode and
//!    incremented whenever `committed + added + leased_upper` or a refund
//!    reaches `committed_burst_bytes`) has not advanced since the lease was
//!    granted. This conserves 100% of tokens below burst saturation while
//!    guaranteeing zero stale-credit burst inflation after full or sub-cap idle
//!    refills.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use super::policer::{
    NANOS_PER_SEC, PPS_CAP_EPOCH_MASK, PacketColor, ThreeColorDecision, ThreeColorPolicerState,
    pack_pps_credits, unpack_pps_credits,
};

/// #19585 / #20064: Cache-line-isolated per-worker PPS credit lease shard.
/// All fields fit in 36 bytes inside one 64-byte cache line.
#[repr(C, align(64))]
#[derive(Debug, Default)]
pub(super) struct PpsWorkerLeaseShard {
    remaining: AtomicU64,
    expiry_ns: AtomicU64,
    /// Exclusive deadline (`last_grant_ns + full_batch_window_ns + 1`, 0 = cold)
    /// gating when this worker is considered hot enough to lease `batch > 1`.
    hot_until_ns: AtomicU64,
    /// Upper bound of unreturned credits currently accounted in `hot.credits`'s
    /// `leased_upper` field for this shard.
    leased_upper: AtomicU64,
    /// Shared bucket `cap_epoch` observed when `remaining` was leased.
    cap_epoch: AtomicU32,
}

#[inline(always)]
pub(super) fn pps_lease_batch_for(burst_packets: u64) -> u64 {
    (burst_packets / 16).min(4)
}

pub(super) fn alloc_pps_worker_leases(
    per_packet: bool,
    burst_packets: u64,
) -> Option<Box<[PpsWorkerLeaseShard; crate::afxdp::MAX_COUNTER_SHARDS]>> {
    if per_packet && pps_lease_batch_for(burst_packets) > 1 {
        Some(crate::afxdp::alloc_sharded_array())
    } else {
        None
    }
}

impl ThreeColorPolicerState {
    #[inline]
    fn pps_lease_batch(&self) -> u64 {
        pps_lease_batch_for(self.config.committed_burst_bytes)
    }

    #[inline]
    pub(super) fn meter_pps(&self, now_ns: u64) -> ThreeColorDecision {
        let (slot_idx, single_writer) = crate::afxdp::current_worker_counter_slot();
        if single_writer {
            if let Some(leases) = self.pps_worker_leases.as_deref() {
                let shard = &leases[slot_idx];
                let local = shard.remaining.load(Ordering::Relaxed);
                let mut expired_refund = 0u64;
                let mut expired_epoch = 0u32;
                if local > 0 {
                    if now_ns <= shard.expiry_ns.load(Ordering::Relaxed) {
                        shard.remaining.store(local - 1, Ordering::Relaxed);
                        let treatment = self.config.treatments.green;
                        return ThreeColorDecision {
                            color: PacketColor::Green,
                            dscp_rewrite: treatment.dscp_rewrite,
                            drop: treatment.drop,
                        };
                    }
                    // #20064: Stale lease from an earlier window. Clear local
                    // remaining and pass it with its recorded `cap_epoch` to
                    // `consume_pps_lease` for saturation-guarded refund.
                    shard.remaining.store(0, Ordering::Relaxed);
                    expired_refund = local;
                    expired_epoch = shard.cap_epoch.load(Ordering::Relaxed);
                }
                self.refill(now_ns);
                let is_hot =
                    expired_refund == 0 && now_ns < shard.hot_until_ns.load(Ordering::Relaxed);
                let batch = if is_hot { self.pps_lease_batch() } else { 1 };
                let color = self.consume_pps_lease(
                    batch,
                    expired_refund,
                    expired_epoch,
                    now_ns,
                    shard,
                );
                let treatment = self.config.treatments.treatment_for(color);
                return ThreeColorDecision {
                    color,
                    dscp_rewrite: treatment.dscp_rewrite,
                    drop: treatment.drop,
                };
            }
        }
        self.refill(now_ns);
        let color = self.consume_pps_exact();
        let treatment = self.config.treatments.treatment_for(color);
        ThreeColorDecision {
            color,
            dscp_rewrite: treatment.dscp_rewrite,
            drop: treatment.drop,
        }
    }

    #[inline]
    fn consume_pps_lease(
        &self,
        batch: u64,
        expired_refund: u64,
        expired_epoch: u32,
        now_ns: u64,
        shard: &PpsWorkerLeaseShard,
    ) -> PacketColor {
        let rate = self.config.committed_rate_bytes_per_sec.max(1);
        let full_batch = self.pps_lease_batch();
        let hot_window_ns = ((u128::from(full_batch) * NANOS_PER_SEC) / u128::from(rate))
            .min(u128::from(u64::MAX)) as u64;
        let prev_leased = shard.leased_upper.load(Ordering::Relaxed);
        loop {
            let credits = self.hot.credits.load(Ordering::Acquire);
            let (committed, leased_upper, cap_epoch) = unpack_pps_credits(credits);
            let base_leased = leased_upper.saturating_sub(prev_leased);
            let refund = if expired_refund > 0 && cap_epoch == expired_epoch {
                expired_refund
            } else {
                0
            };
            let unclamped = committed.saturating_add(refund);
            let available = unclamped.min(self.config.committed_burst_bytes);
            if available == 0 {
                if prev_leased == 0 {
                    // Zero-write MESI-Shared fast reject during floods.
                    return PacketColor::Red;
                }
                let new = pack_pps_credits(0, base_leased, cap_epoch);
                if self
                    .hot
                    .credits
                    .compare_exchange_weak(credits, new, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    shard.leased_upper.store(0, Ordering::Relaxed);
                    return PacketColor::Red;
                }
                continue;
            }
            let take = available.min(batch);
            let new_parked = take - 1;
            let new_leased = base_leased.saturating_add(new_parked);
            let new_epoch = if refund > 0
                && unclamped.saturating_add(base_leased) >= self.config.committed_burst_bytes
            {
                cap_epoch.wrapping_add(1) & (PPS_CAP_EPOCH_MASK as u32)
            } else {
                cap_epoch
            };
            let new = pack_pps_credits(available - take, new_leased, new_epoch);
            if self
                .hot
                .credits
                .compare_exchange_weak(credits, new, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                shard.leased_upper.store(new_parked, Ordering::Relaxed);
                shard.hot_until_ns.store(
                    now_ns.saturating_add(hot_window_ns).saturating_add(1),
                    Ordering::Relaxed,
                );
                if take > 1 {
                    let ttl_ns = ((u128::from(take) * NANOS_PER_SEC) / u128::from(rate))
                        .min(u128::from(u64::MAX)) as u64;
                    shard
                        .expiry_ns
                        .store(now_ns.saturating_add(ttl_ns), Ordering::Relaxed);
                    shard.cap_epoch.store(new_epoch, Ordering::Relaxed);
                    shard.remaining.store(new_parked, Ordering::Relaxed);
                }
                return PacketColor::Green;
            }
        }
    }

    #[inline]
    fn consume_pps_exact(&self) -> PacketColor {
        loop {
            let credits = self.hot.credits.load(Ordering::Acquire);
            let (committed, leased_upper, cap_epoch) = unpack_pps_credits(credits);
            if committed == 0 {
                return PacketColor::Red;
            }
            let new = pack_pps_credits(committed - 1, leased_upper, cap_epoch);
            if self
                .hot
                .credits
                .compare_exchange_weak(credits, new, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return PacketColor::Green;
            }
        }
    }
}
