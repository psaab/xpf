// 2-generation 4 ms sliding-window active-flow bucket tracker on
// `Box<FlowFairState>`.
//
// Low-sojourn TCP (0.06-0.30 ms) routinely drains `active_flow_buckets` to
// 0 between bursts, causing 4-flow workers to flicker down to 1-2 active flows
// and receive half their fair share. This 2-generation bitmap (2 ms half-window
// -> 2-4 ms sliding window) preserves the true active flow count across brief
// inter-burst drains while decaying cleanly to 0 after >= 4 ms idle, with a
// single-read fast path per enqueue and zero heap allocations.

use super::{
    COS_FLOW_BUCKET_CACHE_SLOTS, COS_FLOW_FAIR_BUCKETS, COS_FLOW_FAIR_BUCKET_MASK,
    CoSFlowBucketCacheSlot, FlowFairState,
};
use crate::session::{SessionKey, TunnelDiscriminator};
use std::net::IpAddr;

/// Half-window duration (2 ms) for the 2-generation sliding active-flow bitmap
/// (effective window: 2-4 ms).
pub(in crate::afxdp) const COS_RECENT_FLOW_HALF_WINDOW_NS: u64 = 2_000_000;

impl FlowFairState {
    #[cold]
    #[inline(never)]
    fn rotate_recent_window_slow(&mut self, now_ns: u64) {
        if self.recent_window_start_ns == 0 {
            self.recent_window_start_ns = now_ns;
            return;
        }
        let elapsed = now_ns.saturating_sub(self.recent_window_start_ns);
        if elapsed >= 2 * COS_RECENT_FLOW_HALF_WINDOW_NS {
            self.recent_cur_bits = [0; COS_FLOW_FAIR_BUCKETS / 64];
            self.recent_prev_bits = [0; COS_FLOW_FAIR_BUCKETS / 64];
            self.recent_active_flows = 0;
            self.recent_window_start_ns = now_ns;
        } else if elapsed >= COS_RECENT_FLOW_HALF_WINDOW_NS {
            self.recent_prev_bits = self.recent_cur_bits;
            self.recent_cur_bits = [0; COS_FLOW_FAIR_BUCKETS / 64];
            let mut count = 0u32;
            for w in self.recent_prev_bits {
                count += w.count_ones();
            }
            self.recent_active_flows = count as u16;
            self.recent_window_start_ns = now_ns;
        }
    }

    #[inline]
    pub(in crate::afxdp) fn rotate_recent_window_if_due(&mut self, now_ns: u64) {
        if now_ns == 0 {
            return;
        }
        let start = self.recent_window_start_ns;
        if start == 0 || now_ns.saturating_sub(start) >= COS_RECENT_FLOW_HALF_WINDOW_NS {
            self.rotate_recent_window_slow(now_ns);
        }
    }

    /// Direct-mapped per-queue flow-bucket cache for IPv4 default-domain
    /// 5-tuples (`routing_domain == 0`, `TunnelDiscriminator::None`).
    /// Always verifies `self.bucket_cache_seed == self.flow_hash_seed` and
    /// exact 5-tuple equality, guaranteeing bit-exact parity with
    /// `cos_flow_bucket_index` (#15099/#9645).
    #[inline]
    pub(in crate::afxdp) fn cached_flow_bucket_index_with(
        &mut self,
        flow_key: Option<&SessionKey>,
        compute: impl FnOnce(u64, Option<&SessionKey>) -> usize,
    ) -> usize {
        if let Some(key) = flow_key
            && key.routing_domain == 0
            && matches!(key.discriminator, TunnelDiscriminator::None)
            && let (IpAddr::V4(src), IpAddr::V4(dst)) = (key.src_ip, key.dst_ip)
        {
            const _: () = assert!(COS_FLOW_FAIR_BUCKETS <= (1 << 12));
            // Mask covering key bits (0..48) + valid bit (63), excluding the
            // 12-bit bucket payload stored in bits 48..60.
            const W1_KEY_MASK: u64 = 0x8000_ffff_ffff_ffff;
            let src_u32 = u32::from(src);
            let dst_u32 = u32::from(dst);
            let w0 = (src_u32 as u64) | ((dst_u32 as u64) << 32);
            let w1_key = (key.src_port as u64)
                | ((key.dst_port as u64) << 16)
                | ((key.addr_family as u64) << 32)
                | ((key.protocol as u64) << 40)
                | (1u64 << 63);
            let slot_idx = ((key.src_port as usize)
                ^ (key.dst_port as usize)
                ^ ((src_u32 >> 16) as usize)
                ^ (dst_u32 as usize))
                & (COS_FLOW_BUCKET_CACHE_SLOTS - 1);
            if self.bucket_cache_seed == self.flow_hash_seed {
                let slot = self.bucket_cache[slot_idx];
                if slot.w0 == w0 && (slot.w1 & W1_KEY_MASK) == w1_key {
                    return ((slot.w1 >> 48) as usize) & COS_FLOW_FAIR_BUCKET_MASK;
                }
            } else {
                self.bucket_cache = [CoSFlowBucketCacheSlot::default(); COS_FLOW_BUCKET_CACHE_SLOTS];
                self.bucket_cache_seed = self.flow_hash_seed;
            }
            let bucket = compute(self.flow_hash_seed, Some(key));
            self.bucket_cache[slot_idx] = CoSFlowBucketCacheSlot {
                w0,
                w1: w1_key | (((bucket & COS_FLOW_FAIR_BUCKET_MASK) as u64) << 48),
            };
            return bucket;
        }
        compute(self.flow_hash_seed, flow_key)
    }

    #[inline]
    pub(in crate::afxdp) fn note_recent_flow_bucket(&mut self, bucket: usize, now_ns: u64) {
        if now_ns == 0 {
            return;
        }
        self.rotate_recent_window_if_due(now_ns);
        let b = bucket & COS_FLOW_FAIR_BUCKET_MASK;
        let word = b >> 6;
        let mask = 1u64 << (b & 63);
        if (self.recent_cur_bits[word] & mask) == 0 {
            self.recent_cur_bits[word] |= mask;
            if (self.recent_prev_bits[word] & mask) == 0 {
                self.recent_active_flows = self.recent_active_flows.saturating_add(1);
            }
        }
    }

    #[inline]
    pub(in crate::afxdp) fn recent_active_flows_at(&mut self, now_ns: u64) -> u16 {
        if now_ns == 0 {
            return self.active_flow_buckets;
        }
        self.rotate_recent_window_if_due(now_ns);
        self.recent_active_flows.max(self.active_flow_buckets)
    }

    #[inline]
    pub(in crate::afxdp) fn clear_recent_flow_window(&mut self) {
        self.recent_cur_bits = [0; COS_FLOW_FAIR_BUCKETS / 64];
        self.recent_prev_bits = [0; COS_FLOW_FAIR_BUCKETS / 64];
        self.recent_window_start_ns = 0;
        self.recent_active_flows = 0;
    }
}
