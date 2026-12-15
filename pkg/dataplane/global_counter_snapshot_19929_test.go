package dataplane

import (
	"errors"
	"math"
	"testing"
)

type partialFailCounterReader struct {
	vals map[uint32]uint64
	errs map[uint32]error
}

func (r *partialFailCounterReader) ReadGlobalCounter(idx uint32) (uint64, error) {
	if err, ok := r.errs[idx]; ok {
		return 0, err
	}
	return r.vals[idx], nil
}

func TestGlobalCounterSnapshotDerivedHelpers_19929(t *testing.T) {
	t.Run("misses read failure makes hit rate unavailable while preserving warning", func(t *testing.T) {
		r := &partialFailCounterReader{
			vals: map[uint32]uint64{
				GlobalCtrFlowCacheHit: 40,
			},
			errs: map[uint32]error{
				GlobalCtrFlowCacheMiss: errors.New("bpf lookup failed"),
			},
		}
		snap := ReadGlobalCounters(r, GlobalCtrFlowCacheHit, GlobalCtrFlowCacheMiss)
		if snap.Err == nil {
			t.Fatal("expected non-nil snap.Err for misses read failure")
		}
		if !snap.ShowFlowCache() {
			t.Fatal("ShowFlowCache() = false, want true when hits > 0")
		}
		if rate, ok := snap.FlowCacheHitRate(); ok {
			t.Fatalf("FlowCacheHitRate() = (%.1f, true), want unavailable", rate)
		}
		if got := snap.FormatValue(GlobalCtrFlowCacheMiss); got != "unavailable" {
			t.Fatalf("FormatValue(misses) = %q, want unavailable", got)
		}
	})

	t.Run("closes read failure makes local session delta unavailable", func(t *testing.T) {
		r := &partialFailCounterReader{
			vals: map[uint32]uint64{
				GlobalCtrSessionsNew: 12,
			},
			errs: map[uint32]error{
				GlobalCtrSessionsClosed: errors.New("bpf lookup failed"),
			},
		}
		snap := ReadGlobalCounters(r, GlobalCtrSessionsNew, GlobalCtrSessionsClosed)
		if snap.Err == nil {
			t.Fatal("expected non-nil snap.Err for closes read failure")
		}
		if delta, ok := snap.LocalForwardingSessions(); ok {
			t.Fatalf("LocalForwardingSessions() = (%d, true), want unavailable", delta)
		}
		if got := snap.FormatValue(GlobalCtrSessionsClosed); got != "unavailable" {
			t.Fatalf("FormatValue(closed) = %q, want unavailable", got)
		}
	})

	t.Run("valid zero operands compute normal derived values", func(t *testing.T) {
		r := &partialFailCounterReader{
			vals: map[uint32]uint64{
				GlobalCtrSessionsNew:    12,
				GlobalCtrSessionsClosed: 0,
				GlobalCtrFlowCacheHit:   40,
				GlobalCtrFlowCacheMiss:  0,
			},
		}
		snap := ReadGlobalCounters(r,
			GlobalCtrSessionsNew, GlobalCtrSessionsClosed,
			GlobalCtrFlowCacheHit, GlobalCtrFlowCacheMiss,
		)
		if snap.Err != nil {
			t.Fatalf("unexpected snap.Err: %v", snap.Err)
		}
		if delta, ok := snap.LocalForwardingSessions(); !ok || delta != 12 {
			t.Fatalf("LocalForwardingSessions() = (%d, %v), want (12, true)", delta, ok)
		}
		if rate, ok := snap.FlowCacheHitRate(); !ok || rate != 100.0 {
			t.Fatalf("FlowCacheHitRate() = (%.1f, %v), want (100.0, true)", rate, ok)
		}
		if got := snap.FormatValue(GlobalCtrSessionsClosed); got != "0" {
			t.Fatalf("FormatValue(closed=0) = %q, want 0", got)
		}
	})

	t.Run("uint64 hit+miss overflow does not wrap to zero or NaN and closed>created clamps to zero", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			hits   uint64
			misses uint64
		}{
			{name: "MaxUint64_plus_1", hits: math.MaxUint64, misses: 1},
			{name: "MaxUint64_plus_2", hits: math.MaxUint64, misses: 2},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r := &partialFailCounterReader{
					vals: map[uint32]uint64{
						GlobalCtrFlowCacheHit:  tc.hits,
						GlobalCtrFlowCacheMiss: tc.misses,
					},
				}
				snap := ReadGlobalCounters(r, GlobalCtrFlowCacheHit, GlobalCtrFlowCacheMiss)
				rate, ok := snap.FlowCacheHitRate()
				if !ok || math.IsNaN(rate) || math.IsInf(rate, 0) || rate < 99.9 || rate > 100.0 {
					t.Fatalf("FlowCacheHitRate(%d, %d) = (%v, %v), want (~100.0, true)", tc.hits, tc.misses, rate, ok)
				}
			})
		}

		rUnderflow := &partialFailCounterReader{
			vals: map[uint32]uint64{
				GlobalCtrSessionsNew:    5,
				GlobalCtrSessionsClosed: 12,
			},
		}
		snap := ReadGlobalCounters(rUnderflow, GlobalCtrSessionsNew, GlobalCtrSessionsClosed)
		if delta, ok := snap.LocalForwardingSessions(); !ok || delta != 0 {
			t.Fatalf("LocalForwardingSessions(5, 12) = (%d, %v), want (0, true)", delta, ok)
		}
	})
}
