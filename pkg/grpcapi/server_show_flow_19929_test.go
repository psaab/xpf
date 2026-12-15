package grpcapi

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
)

type partialCounterErrGRPCDP struct {
	dataplane.DataPlane
	counters map[uint32]uint64
	ctrErrs  map[uint32]error
}

func (d *partialCounterErrGRPCDP) IsLoaded() bool { return true }

func (d *partialCounterErrGRPCDP) SessionCountContext(context.Context) (int, int, error) {
	return 3, 2, nil
}

func (d *partialCounterErrGRPCDP) ReadGlobalCounter(idx uint32) (uint64, error) {
	if err, ok := d.ctrErrs[idx]; ok {
		return 0, err
	}
	return d.counters[idx], nil
}

func TestGRPCShowFlowStatisticsDerivedCountersUnavailableOnError_19929(t *testing.T) {
	t.Run("failed misses and closes render unavailable with warning", func(t *testing.T) {
		s := &Server{
			dp: &partialCounterErrGRPCDP{
				counters: map[uint32]uint64{
					dataplane.GlobalCtrSessionsNew:  12,
					dataplane.GlobalCtrFlowCacheHit: 40,
				},
				ctrErrs: map[uint32]error{
					dataplane.GlobalCtrSessionsClosed: errors.New("closes lookup failed"),
					dataplane.GlobalCtrFlowCacheMiss:  errors.New("misses lookup failed"),
				},
			},
		}
		var buf strings.Builder
		if err := s.showFlowStatistics(context.Background(), &buf); err != nil {
			t.Fatalf("showFlowStatistics: %v", err)
		}
		out := buf.String()
		if !strings.Contains(out, "Local forwarding sessions (created-closed): unavailable") {
			t.Fatalf("expected unavailable local forwarding sessions:\n%s", out)
		}
		if !strings.Contains(out, "Flow cache hit rate:           unavailable") {
			t.Fatalf("expected unavailable hit rate:\n%s", out)
		}
		if strings.Contains(out, "100.0%") {
			t.Fatalf("must not fabricate 100.0%% hit rate on failed misses read:\n%s", out)
		}
		if !strings.Contains(out, "warning: global counter read failed") {
			t.Fatalf("expected global counter read warning:\n%s", out)
		}
	})

	t.Run("valid zero closes and misses retain derived output", func(t *testing.T) {
		s := &Server{
			dp: &partialCounterErrGRPCDP{
				counters: map[uint32]uint64{
					dataplane.GlobalCtrSessionsNew:    12,
					dataplane.GlobalCtrSessionsClosed: 0,
					dataplane.GlobalCtrFlowCacheHit:   40,
					dataplane.GlobalCtrFlowCacheMiss:  0,
				},
			},
		}
		var buf strings.Builder
		if err := s.showFlowStatistics(context.Background(), &buf); err != nil {
			t.Fatalf("showFlowStatistics: %v", err)
		}
		out := buf.String()
		if !strings.Contains(out, "Local forwarding sessions (created-closed): 12") {
			t.Fatalf("expected local forwarding sessions 12:\n%s", out)
		}
		if !strings.Contains(out, "Flow cache hit rate:           100.0%") {
			t.Fatalf("expected 100.0%% hit rate:\n%s", out)
		}
		if strings.Contains(out, "warning:") {
			t.Fatalf("unexpected warning on clean zero reads:\n%s", out)
		}
	})
}
