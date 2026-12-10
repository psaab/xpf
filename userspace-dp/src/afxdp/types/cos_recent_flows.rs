// 2-generation 4 ms sliding-window active-flow bucket tracker on
// `Box<FlowFairState>`.
//
// Low-sojourn TCP (0.06-0.30 ms) routinely drains `active_flow_buckets` to
// 0 between bursts, causing 4-flow workers to flicker down to 1-2 active flows
// and receive half their fair share. This 2-generation bitmap (2 ms half-window
// -> 2-4 ms sliding window) preserves the true active flow count across brief
// inter-burst drains while decaying cleanly to 0 after >= 4 ms idle, with a
// single-read fast path per enqueue and zero heap allocations.

use super::{COS_FLOW_FAIR_BUCKETS, COS_FLOW_FAIR_BUCKET_MASK, FlowFairState};

/// Half-window duration (2 ms) for the 2-generation sliding active-flow bitmap
/// (effective window: 2-4 ms).
pub(in crate::afxdp) const COS_RECENT_FLOW_HALF_WINDOW_NS: u64 = 2_000_000;

impl FlowFairState {
    #[inline]
    pub(in crate::afxdp) fn rotate_recent_window_if_due(&mut self, now_ns: u64) {
        if now_ns == 0 {
            return;
        }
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
