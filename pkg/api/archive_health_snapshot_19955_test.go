package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/psaab/xpf/pkg/configstore"
)

// TestArchiveHealthAtomicPairSnapshot_19955 pins #19955 on both /health and
// Prometheus metrics: each response/scrape must sample archive_degraded and
// archive_failure_count from ONE atomic ArchiveHealthFn call so a first failure
// landing concurrently can never yield the torn pair {degraded: false, count: 1}.
func TestArchiveHealthAtomicPairSnapshot_19955(t *testing.T) {
	t.Run("/health samples archive health atomically in one call", func(t *testing.T) {
		var calls atomic.Int32
		s := &Server{
			archiveHealthFn: func() configstore.ArchiveHealth {
				n := calls.Add(1)
				if n == 1 {
					return configstore.ArchiveHealth{Degraded: false, FailureCount: 0}
				}
				return configstore.ArchiveHealth{Degraded: true, FailureCount: 1}
			},
		}

		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/health", nil)
		s.healthHandler(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rr.Code)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("/health invoked archiveHealthFn %d times, want 1 (single atomic snapshot)", got)
		}
		var resp Response
		if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		data := resp.Data.(map[string]any)
		degraded, _ := data["archive_degraded"].(bool)
		count, _ := data["archive_failure_count"].(float64)
		if degraded || count != 0 {
			t.Fatalf("first /health snapshot = {degraded=%v count=%v}, want {false 0}", degraded, count)
		}

		rr2 := httptest.NewRecorder()
		s.healthHandler(rr2, httptest.NewRequest(http.MethodGet, "/health", nil))
		if got := calls.Load(); got != 2 {
			t.Fatalf("second /health invoked archiveHealthFn %d times total, want 2", got)
		}
		var resp2 Response
		if err := json.Unmarshal(rr2.Body.Bytes(), &resp2); err != nil {
			t.Fatalf("unmarshal2: %v", err)
		}
		data2 := resp2.Data.(map[string]any)
		degraded2, _ := data2["archive_degraded"].(bool)
		count2, _ := data2["archive_failure_count"].(float64)
		if !degraded2 || count2 != 1 {
			t.Fatalf("second /health snapshot = {degraded=%v count=%v}, want {true 1}", degraded2, count2)
		}
	})

	t.Run("metrics collector samples archive health atomically in one call", func(t *testing.T) {
		var calls atomic.Int32
		s := &Server{
			archiveHealthFn: func() configstore.ArchiveHealth {
				n := calls.Add(1)
				if n == 1 {
					return configstore.ArchiveHealth{Degraded: false, FailureCount: 0}
				}
				return configstore.ArchiveHealth{Degraded: true, FailureCount: 1}
			},
		}

		reg := prometheus.NewPedanticRegistry()
		reg.MustRegister(newCollector(s))

		gatherPair := func() (float64, float64) {
			t.Helper()
			mfs, err := reg.Gather()
			if err != nil {
				t.Fatalf("Gather: %v", err)
			}
			var gauge, counter float64
			var foundGauge, foundCounter bool
			for _, mf := range mfs {
				switch mf.GetName() {
				case "xpf_config_archive_degraded":
					foundGauge = true
					gauge = mf.GetMetric()[0].GetGauge().GetValue()
				case "xpf_config_archive_failures_total":
					foundCounter = true
					counter = mf.GetMetric()[0].GetCounter().GetValue()
				}
			}
			if !foundGauge || !foundCounter {
				t.Fatalf("missing archive metrics: gauge=%v counter=%v", foundGauge, foundCounter)
			}
			return gauge, counter
		}

		g1, c1 := gatherPair()
		if got := calls.Load(); got != 1 {
			t.Fatalf("first scrape invoked archiveHealthFn %d times, want 1", got)
		}
		if g1 != 0 || c1 != 0 {
			t.Fatalf("first scrape = {gauge=%v counter=%v}, want {0 0}", g1, c1)
		}

		g2, c2 := gatherPair()
		if got := calls.Load(); got != 2 {
			t.Fatalf("second scrape invoked archiveHealthFn %d times total, want 2", got)
		}
		if g2 != 1 || c2 != 1 {
			t.Fatalf("second scrape = {gauge=%v counter=%v}, want {1 1}", g2, c2)
		}
	})
}
