package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/flowexport"
	"github.com/psaab/xpf/pkg/nicstats"
	"github.com/vishvananda/netlink"
)

func TestRateHistoryRingsAndMinuteRollup_19588(t *testing.T) {
	h := NewRateHistory()
	t0 := time.Unix(1_730_000_040, 0) // aligned to :40

	// Baseline tick: primes prev counters, produces 0 samples.
	h.Observe(t0, []RateCounters{
		{Name: "ge-0/0/0", Source: RateSourceNetlink, RxPackets: 100, RxBytes: 10000, TxPackets: 50, TxBytes: 5000, Drops: 1},
	}, 10)
	res0 := h.Query(10*time.Minute, "")
	if !res0.Sampled || len(res0.Total) != 0 {
		t.Fatalf("after baseline: sampled=%v total=%d, want sampled=true total=0", res0.Sampled, len(res0.Total))
	}

	// Feed 650 seconds of steady traffic (1000 bytes/s RX = 8000 bps, 500 bytes/s TX = 4000 bps, 2 drops/s).
	rxP, rxB, txP, txB, drops := uint64(100), uint64(10000), uint64(50), uint64(5000), uint64(1)
	for sec := 1; sec <= 650; sec++ {
		rxP += 10
		rxB += 1000
		txP += 5
		txB += 500
		drops += 2
		h.Observe(t0.Add(time.Duration(sec)*time.Second), []RateCounters{
			{Name: "ge-0/0/0", Source: RateSourceNetlink, RxPackets: rxP, RxBytes: rxB, TxPackets: txP, TxBytes: txB, Drops: drops},
		}, 10+sec)
	}

	// 10m window caps at 600 samples @ 1s (bounded constant memory).
	res10m := h.Query(10*time.Minute, "")
	if res10m.StepSec != 1 {
		t.Fatalf("10m step_sec = %d, want 1", res10m.StepSec)
	}
	if len(res10m.Total) != RateSecondSamples {
		t.Fatalf("10m total len = %d, want %d", len(res10m.Total), RateSecondSamples)
	}
	last := res10m.Total[len(res10m.Total)-1]
	if last.RxBps != 8000 || last.TxBps != 4000 || last.RxPps != 10 || last.TxPps != 5 || last.DropPps != 2 {
		t.Errorf("unexpected latest 1s sample: %+v", last)
	}
	if last.ActiveSessions != 660 {
		t.Errorf("ActiveSessions = %d, want 660", last.ActiveSessions)
	}

	// 24h window uses 1-minute ring (at least 10 full minutes rolled up from 650s).
	res24h := h.Query(24*time.Hour, "ge-0/0/0")
	if res24h.StepSec != 60 {
		t.Fatalf("24h step_sec = %d, want 60", res24h.StepSec)
	}
	if len(res24h.Interfaces["ge-0/0/0"]) < 10 {
		t.Fatalf("24h minute samples = %d, want >= 10", len(res24h.Interfaces["ge-0/0/0"]))
	}
	m0 := res24h.Interfaces["ge-0/0/0"][0]
	if m0.RxBps != 8000 || m0.TxBps != 4000 || m0.DropPps != 2 {
		t.Errorf("unexpected 1m mean sample: %+v", m0)
	}

	// Counter reset (wrap backwards) is skipped cleanly without negative/huge rate or zero-cliff in Total.
	h.Observe(t0.Add(651*time.Second), []RateCounters{
		{Name: "ge-0/0/0", Source: RateSourceNetlink, RxPackets: 1, RxBytes: 64, TxPackets: 1, TxBytes: 64, Drops: 0},
	}, 5)
	resAfterReset := h.Query(5*time.Second, "ge-0/0/0")
	for _, s := range resAfterReset.Interfaces["ge-0/0/0"] {
		if s.RxBps < 0 || s.RxBps > 1e12 {
			t.Errorf("counter reset produced bogus rate: %+v", s)
		}
	}
	if got := resAfterReset.Total[len(resAfterReset.Total)-1].RxBps; got != 8000 {
		t.Errorf("counter reset injected zero-cliff into Total: last RxBps=%v, want 8000", got)
	}
}

func TestRateHistoryCardinalityGraceSourceFlipAndRollup_19588(t *testing.T) {
	// 1. Cardinality cap at MaxRateInterfaces.
	h := NewRateHistory()
	t0 := time.Unix(1_730_000_000, 0)
	rows := make([]RateCounters, 0, MaxRateInterfaces+50)
	for i := 0; i < MaxRateInterfaces+50; i++ {
		rows = append(rows, RateCounters{Name: fmt.Sprintf("vlan.%d", i), Source: RateSourceNetlink})
	}
	h.Observe(t0, rows, 0)
	res := h.Query(10*time.Minute, "")
	if len(res.Interfaces) != MaxRateInterfaces {
		t.Fatalf("tracked interfaces = %d, want capped at %d", len(res.Interfaces), MaxRateInterfaces)
	}

	// 2. Transient empty ticks preserve history until rateInterfaceGraceTicks.
	h2 := NewRateHistory()
	h2.Observe(t0, []RateCounters{{Name: "ge-0/0/0", Source: RateSourceDataplane, RxBytes: 1000, HWDrops: 50, HWDropsSupported: true}}, 1)
	h2.Observe(t0.Add(time.Second), []RateCounters{{Name: "ge-0/0/0", Source: RateSourceDataplane, RxBytes: 2000, HWDrops: 52, HWDropsSupported: true}}, 1)
	for i := 2; i < 2+rateInterfaceGraceTicks-1; i++ {
		h2.Observe(t0.Add(time.Duration(i)*time.Second), nil, 0)
	}
	if _, ok := h2.Query(10*time.Minute, "").Interfaces["ge-0/0/0"]; !ok {
		t.Fatalf("transient empty ticks prematurely deleted ge-0/0/0 history")
	}
	// One more missing tick crosses the grace threshold and evicts it.
	h2.Observe(t0.Add(time.Duration(2+rateInterfaceGraceTicks)*time.Second), nil, 0)
	if _, ok := h2.Query(10*time.Minute, "").Interfaces["ge-0/0/0"]; ok {
		t.Fatalf("ge-0/0/0 should be evicted after %d missing ticks", rateInterfaceGraceTicks)
	}

	// 3. Counter-source flip (DP -> netlink) and HW drop toggle must never spike or drop valid RX/TX.
	h3 := NewRateHistory()
	h3.Observe(t0, []RateCounters{{Name: "ge-0/0/0", Source: RateSourceDataplane, RxBytes: 1000, HWDrops: 100000, HWDropsSupported: true}}, 1)
	h3.Observe(t0.Add(1*time.Second), []RateCounters{{Name: "ge-0/0/0", Source: RateSourceDataplane, RxBytes: 2000, HWDrops: 100003, HWDropsSupported: true}}, 1)
	// Transient ethtool failure: HWDropsSupported=false -> RX/TX rate still recorded, DropPps=0 (no spike).
	h3.Observe(t0.Add(2*time.Second), []RateCounters{{Name: "ge-0/0/0", Source: RateSourceDataplane, RxBytes: 3000, HWDrops: 0, HWDropsSupported: false}}, 1)
	// Ethtool recovers with lifetime count 100005 -> re-baselines HW drops cleanly (DropPps=0, RX=8000 bps).
	h3.Observe(t0.Add(3*time.Second), []RateCounters{{Name: "ge-0/0/0", Source: RateSourceDataplane, RxBytes: 4000, HWDrops: 100005, HWDropsSupported: true}}, 1)
	// Source flips DP -> Netlink with completely different lifetime byte counter (9000000) -> no spike!
	h3.Observe(t0.Add(4*time.Second), []RateCounters{{Name: "ge-0/0/0", Source: RateSourceNetlink, RxBytes: 9000000, HWDrops: 100006, HWDropsSupported: true}}, 1)
	// Next tick on netlink resumes cleanly.
	h3.Observe(t0.Add(5*time.Second), []RateCounters{{Name: "ge-0/0/0", Source: RateSourceNetlink, RxBytes: 9001000, HWDrops: 100008, HWDropsSupported: true}}, 1)
	samples := h3.Query(10*time.Minute, "ge-0/0/0").Interfaces["ge-0/0/0"]
	if len(samples) != 4 {
		t.Fatalf("expected 4 valid samples across HW toggle + source flip, got %d (%+v)", len(samples), samples)
	}
	for i, s := range samples {
		if s.RxBps != 8000 {
			t.Errorf("sample[%d].RxBps = %v, want 8000", i, s.RxBps)
		}
		if s.DropPps > 10 {
			t.Errorf("sample[%d].DropPps = %v (lifetime spike!)", i, s.DropPps)
		}
	}
	if samples[3].DropPps != 2 {
		t.Errorf("post-recovery DropPps = %v, want 2", samples[3].DropPps)
	}

	// 4. dt-weighted 1m rollup & backward NTP wall-clock monotonicity.
	h4 := NewRateHistory()
	mStart := time.Unix(1_730_000_085, 0) // :45 so +15s lands on :60 before flushing at :61 (#20644)
	h4.Observe(mStart, []RateCounters{{Name: "ge-0/0/0", Source: RateSourceNetlink, RxBytes: 0}}, 0)
	// 10s interval at 100 B/s (= 800 bps) -> 1000 bytes
	h4.Observe(mStart.Add(10*time.Second), []RateCounters{{Name: "ge-0/0/0", Source: RateSourceNetlink, RxBytes: 1000}}, 0)
	// 5s interval at 400 B/s (= 3200 bps) -> +2000 bytes (total 3000 bytes over 15s => 1600 bps weighted mean, vs 2000 unweighted)
	h4.Observe(mStart.Add(15*time.Second), []RateCounters{{Name: "ge-0/0/0", Source: RateSourceNetlink, RxBytes: 3000}}, 0)
	// Advance strictly into the next minute (:60..:61) to flush minute without adding 0-bps overlap to minute 0.
	h4.Observe(mStart.Add(16*time.Second), []RateCounters{{Name: "ge-0/0/0", Source: RateSourceNetlink, RxBytes: 3000}}, 0)
	mins := h4.Query(24*time.Hour, "ge-0/0/0").Interfaces["ge-0/0/0"]
	if len(mins) != 1 {
		t.Fatalf("expected 1 flushed minute bucket, got %d", len(mins))
	}
	if math.Abs(mins[0].RxBps-1600) > 1e-6 {
		t.Errorf("dt-weighted 1m RxBps = %v, want 1600", mins[0].RxBps)
	}

	// Backward wall-clock step on rateSeries.add must stay strictly monotonic.
	se := newRateSeries()
	se.add(RateSample{Time: 120, RxBps: 100}, 1)
	se.add(RateSample{Time: 65, RxBps: 200}, 1) // NTP step backwards!
	secOut := se.seconds.last(2)
	if len(secOut) != 2 || secOut[1].Time <= secOut[0].Time {
		t.Errorf("backward wall-clock produced non-monotonic timestamps: %+v", secOut)
	}
}

func TestStartRateSamplerNilAndCancelled_19588(t *testing.T) {
	srv := &Server{rateHistory: NewRateHistory()}
	// Nil context must be a safe no-op.
	srv.startRateSampler(nil)
	// Cancelled context must exit cleanly without hanging Wait().
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	srv.startRateSampler(ctx)
	srv.Wait()
}

func TestRatesAndFlowExportTestHandlers_19588(t *testing.T) {
	srv := &Server{
		rateHistory: NewRateHistory(),
		flowExportTestFn: func() ([]flowexport.TestExportResult, error) {
			return []flowexport.TestExportResult{
				{Protocol: "ipfix", Instance: "default", Family: "inet", Collectors: 1, Sent: true},
			}, nil
		},
	}

	// Invalid window returns 400.
	rec := httptest.NewRecorder()
	srv.ratesHandler(rec, httptest.NewRequest(http.MethodGet, "/api/v1/rates?window=bogus", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bogus window status = %d, want 400", rec.Code)
	}

	// Out-of-range window returns 400.
	rec = httptest.NewRecorder()
	srv.ratesHandler(rec, httptest.NewRequest(http.MethodGet, "/api/v1/rates?window=48h", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("48h window status = %d, want 400", rec.Code)
	}

	// Valid window returns 200.
	rec = httptest.NewRecorder()
	srv.ratesHandler(rec, httptest.NewRequest(http.MethodGet, "/api/v1/rates?window=10m", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("10m window status = %d, want 200", rec.Code)
	}

	// POST /api/v1/flows/export/test returns 200 with Sent=true result.
	rec = httptest.NewRecorder()
	srv.flowExportTestHandler(rec, httptest.NewRequest(http.MethodPost, "/api/v1/flows/export/test", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("flow export test status = %d, want 200", rec.Code)
	}
	var env struct {
		Success bool `json:"success"`
		Data    struct {
			Results []flowexport.TestExportResult `json:"results"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if !env.Success || len(env.Data.Results) != 1 || !env.Data.Results[0].Sent {
		t.Fatalf("unexpected flow export test body: %s", rec.Body.String())
	}
}

func TestFlowExportTestHandlerDistinguishesFailedAndPartial_19706(t *testing.T) {
	srv := &Server{
		rateHistory: NewRateHistory(),
		flowExportTestFn: func() ([]flowexport.TestExportResult, error) {
			return []flowexport.TestExportResult{
				{
					Protocol:   "ipfix",
					Instance:   "ha-sec",
					Template:   "t-fail",
					Family:     "inet",
					Collectors: 1,
					Sent:       false,
					Status:     "failed",
					Error:      "bind: cannot assign requested address",
				},
				{
					Protocol:   "ipfix",
					Instance:   "ha-sec",
					Template:   "t-mix",
					Family:     "inet",
					Collectors: 2,
					Sent:       false,
					Partial:    true,
					Status:     "partial",
					Error:      "1/2 collectors delivered; 1 skipped",
				},
			}, nil
		},
	}
	rec := httptest.NewRecorder()
	srv.flowExportTestHandler(rec, httptest.NewRequest(http.MethodPost, "/api/v1/flows/export/test", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var env struct {
		Success bool `json:"success"`
		Data    struct {
			Results []flowexport.TestExportResult `json:"results"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !env.Success || len(env.Data.Results) != 2 {
		t.Fatalf("unexpected results: %+v", env.Data.Results)
	}
	if env.Data.Results[0].Status != "failed" || env.Data.Results[0].Error == "" {
		t.Fatalf("result[0] = %+v, want failed with constructor error", env.Data.Results[0])
	}
	if env.Data.Results[1].Status != "partial" || !env.Data.Results[1].Partial {
		t.Fatalf("result[1] = %+v, want partial", env.Data.Results[1])
	}
}

func TestRateHistoryReturningInterfaceUsesPerInterfaceDt_19771(t *testing.T) {
	for _, missedTicks := range []int{1, rateInterfaceGraceTicks - 1} {
		t.Run(fmt.Sprintf("missed_%d_ticks", missedTicks), func(t *testing.T) {
			h := NewRateHistory()
			t0 := time.Unix(1_730_000_080, 0) // :40 inside minute (1730000080 % 60 == 40)

			mkRow := func(name string, sec int) RateCounters {
				return RateCounters{
					Name:      name,
					Source:    RateSourceDataplane,
					RxBytes:   uint64(1000 + sec*1000), // steady 1000 B/s = 8000 bps
					TxBytes:   uint64(500 + sec*500),   // steady 500 B/s = 4000 bps
					RxPackets: uint64(10 + sec*10),     // steady 10 pps
					TxPackets: uint64(5 + sec*5),       // steady 5 pps
					Drops:     uint64(2 + sec*2),       // steady 2 drops/s
				}
			}

			// Baseline tick with both returning interface and continuous control.
			h.Observe(t0, []RateCounters{mkRow("ge-0/0/0", 0), mkRow("ge-0/0/1", 0)}, 2)

			// Intervening ticks where ge-0/0/0 is absent while ge-0/0/1 stays present.
			for sec := 1; sec <= missedTicks; sec++ {
				h.Observe(t0.Add(time.Duration(sec)*time.Second), []RateCounters{mkRow("ge-0/0/1", sec)}, 2)
			}

			// Return tick: ge-0/0/0 returns after (missedTicks+1) seconds of traffic.
			retSec := missedTicks + 1
			h.Observe(t0.Add(time.Duration(retSec)*time.Second), []RateCounters{
				mkRow("ge-0/0/0", retSec),
				mkRow("ge-0/0/1", retSec),
			}, 2)

			res := h.Query(10*time.Minute, "")
			retSamples := res.Interfaces["ge-0/0/0"]
			if len(retSamples) != 1 {
				t.Fatalf("ge-0/0/0 samples = %d, want 1 (%+v)", len(retSamples), retSamples)
			}
			got := retSamples[0]
			if math.Abs(got.RxBps-8000) > 1e-6 || math.Abs(got.TxBps-4000) > 1e-6 ||
				math.Abs(got.RxPps-10) > 1e-6 || math.Abs(got.TxPps-5) > 1e-6 ||
				math.Abs(got.DropPps-2) > 1e-6 {
				t.Fatalf("returning sample inflated after %d missed ticks: got %+v, want rx=8000 tx=4000 rxPps=10 txPps=5 drop=2", missedTicks, got)
			}

			// Continuous control remains exact across all ticks.
			ctrlSamples := res.Interfaces["ge-0/0/1"]
			if len(ctrlSamples) != retSec {
				t.Fatalf("control samples = %d, want %d", len(ctrlSamples), retSec)
			}
			for i, s := range ctrlSamples {
				if math.Abs(s.RxBps-8000) > 1e-6 || math.Abs(s.DropPps-2) > 1e-6 {
					t.Errorf("control sample[%d] = %+v, want rx=8000 drop=2", i, s)
				}
			}

			// Flush minute rollup by advancing into the next minute and verify no inflated rollup.
			nextMin := t0.Add(30 * time.Second)
			h.Observe(nextMin, []RateCounters{mkRow("ge-0/0/0", 30), mkRow("ge-0/0/1", 30)}, 2)
			mins := h.Query(24*time.Hour, "ge-0/0/0").Interfaces["ge-0/0/0"]
			if len(mins) != 1 {
				t.Fatalf("expected 1 flushed minute bucket, got %d", len(mins))
			}
			if math.Abs(mins[0].RxBps-8000) > 1e-6 || math.Abs(mins[0].DropPps-2) > 1e-6 {
				t.Errorf("flushed 1m rollup inflated: got %+v, want rx=8000 drop=2", mins[0])
			}
		})
	}
}

func TestRateHistoryUnknownSourceEmitsNoZeroAndMarksUnavailable_19772(t *testing.T) {
	h := NewRateHistory()
	t0 := time.Unix(1_730_000_080, 0)

	// Tick 0: ge-0/0/0 active, ge-0/0/1 genuinely idle (valid netlink), ge-0/0/2 missing link (unknown).
	h.Observe(t0, []RateCounters{
		{Name: "ge-0/0/0", Source: RateSourceDataplane, RxBytes: 1000, TxBytes: 500, RxPackets: 10, TxPackets: 5},
		{Name: "ge-0/0/1", Source: RateSourceNetlink, RxBytes: 5000, TxBytes: 5000, RxPackets: 50, TxPackets: 50},
		{Name: "ge-0/0/2", Source: RateSourceUnknown},
	}, 3)

	// Tick 1: ge-0/0/0 active (8000 bps), ge-0/0/1 measured idle (0 bps), ge-0/0/2 still unknown.
	h.Observe(t0.Add(1*time.Second), []RateCounters{
		{Name: "ge-0/0/0", Source: RateSourceDataplane, RxBytes: 2000, TxBytes: 1000, RxPackets: 20, TxPackets: 10},
		{Name: "ge-0/0/1", Source: RateSourceNetlink, RxBytes: 5000, TxBytes: 5000, RxPackets: 50, TxPackets: 50},
		{Name: "ge-0/0/2", Source: RateSourceUnknown},
	}, 3)

	// Ticks 2 & 3: consecutive missing-link/unknown reads on ge-0/0/0 and ge-0/0/2; ge-0/0/1 stays valid idle.
	for _, sec := range []int{2, 3} {
		h.Observe(t0.Add(time.Duration(sec)*time.Second), []RateCounters{
			{Name: "ge-0/0/0", Source: RateSourceUnknown},
			{Name: "ge-0/0/1", Source: RateSourceNetlink, RxBytes: 5000, TxBytes: 5000, RxPackets: 50, TxPackets: 50},
			{Name: "ge-0/0/2", Source: RateSourceUnknown},
		}, 3)
	}

	res := h.Query(10*time.Minute, "")
	// ge-0/0/0 must retain its 1 prior valid sample and MUST NOT gain bogus zero samples during unknown ticks.
	if got := len(res.Interfaces["ge-0/0/0"]); got != 1 {
		t.Fatalf("ge-0/0/0 samples during outage = %d, want 1 (prior history preserved, no bogus zero samples): %+v", got, res.Interfaces["ge-0/0/0"])
	}
	// ge-0/0/2 never had a valid read: must emit 0 samples (not measured zeros!).
	if got := len(res.Interfaces["ge-0/0/2"]); got != 0 {
		t.Fatalf("ge-0/0/2 samples = %d, want 0 for unknown-only interface: %+v", got, res.Interfaces["ge-0/0/2"])
	}
	// ge-0/0/1 is a valid idle link: must have 3 measured zero samples!
	if got := len(res.Interfaces["ge-0/0/1"]); got != 3 {
		t.Fatalf("ge-0/0/1 valid idle samples = %d, want 3", got)
	}
	for i, s := range res.Interfaces["ge-0/0/1"] {
		if s.RxBps != 0 || s.TxBps != 0 {
			t.Errorf("valid idle sample[%d] = %+v, want measured 0", i, s)
		}
	}
	// UnavailableInterfaces must list ge-0/0/0 and ge-0/0/2 (NOT ge-0/0/1), and PartialTotal must be true.
	wantUnavail := []string{"ge-0/0/0", "ge-0/0/2"}
	if fmt.Sprint(res.UnavailableInterfaces) != fmt.Sprint(wantUnavail) {
		t.Fatalf("UnavailableInterfaces = %v, want %v", res.UnavailableInterfaces, wantUnavail)
	}
	if !res.PartialTotal {
		t.Fatalf("PartialTotal = false while interfaces are RateSourceUnknown, want true")
	}

	// All-interfaces-unknown tick (len(rows)>0, validIfaces==0) must NOT emit a fabricated all-zero Total sample.
	totalBeforeAllUnknown := len(res.Total)
	h.Observe(t0.Add(3500*time.Millisecond), []RateCounters{
		{Name: "ge-0/0/0", Source: RateSourceUnknown},
		{Name: "ge-0/0/1", Source: RateSourceUnknown},
		{Name: "ge-0/0/2", Source: RateSourceUnknown},
	}, 3)
	resAllUnk := h.Query(10*time.Minute, "")
	if len(resAllUnk.Total) != totalBeforeAllUnknown {
		t.Fatalf("all-unknown tick appended fabricated zero Total: len=%d, want %d", len(resAllUnk.Total), totalBeforeAllUnknown)
	}

	// Transient empty rows while interfaces remain in grace must NOT inject a 0-bps cliff in Total.
	h.Observe(t0.Add(3800*time.Millisecond), nil, 3)
	resEmptyGrace := h.Query(10*time.Minute, "")
	if len(resEmptyGrace.Total) != totalBeforeAllUnknown || !resEmptyGrace.PartialTotal {
		t.Fatalf("transient empty rows during grace altered Total (%d -> %d) or cleared PartialTotal (%v)",
			totalBeforeAllUnknown, len(resEmptyGrace.Total), resEmptyGrace.PartialTotal)
	}

	// Tick 4: ge-0/0/0 recovers with much higher lifetime counters -> must re-baseline cleanly (no spike, leaves unavailable).
	h.Observe(t0.Add(4*time.Second), []RateCounters{
		{Name: "ge-0/0/0", Source: RateSourceDataplane, RxBytes: 900000, TxBytes: 400000, RxPackets: 9000, TxPackets: 4000},
		{Name: "ge-0/0/1", Source: RateSourceNetlink, RxBytes: 5000, TxBytes: 5000, RxPackets: 50, TxPackets: 50},
	}, 3)
	// Tick 5: steady 1000 B/s after recovery -> exact 8000 bps.
	h.Observe(t0.Add(5*time.Second), []RateCounters{
		{Name: "ge-0/0/0", Source: RateSourceDataplane, RxBytes: 901000, TxBytes: 400500, RxPackets: 9010, TxPackets: 4005},
		{Name: "ge-0/0/1", Source: RateSourceNetlink, RxBytes: 5000, TxBytes: 5000, RxPackets: 50, TxPackets: 50},
	}, 3)

	resRec := h.Query(10*time.Minute, "ge-0/0/0")
	if len(resRec.UnavailableInterfaces) != 0 {
		t.Fatalf("ge-0/0/0 still marked unavailable after recovery: %v", resRec.UnavailableInterfaces)
	}
	gotSamples := resRec.Interfaces["ge-0/0/0"]
	if len(gotSamples) != 2 {
		t.Fatalf("ge-0/0/0 samples after recovery = %d, want 2 (%+v)", len(gotSamples), gotSamples)
	}
	if math.Abs(gotSamples[1].RxBps-8000) > 1e-6 {
		t.Fatalf("ge-0/0/0 post-recovery RxBps = %v, want 8000", gotSamples[1].RxBps)
	}
}

func TestRateHistoryQueryEnforcesWindowCutoff_19773(t *testing.T) {
	h := NewRateHistory()
	t0 := time.Unix(1_730_000_080, 0)

	// t=0 baseline, t=1 valid sample on ge-0/0/0.
	h.Observe(t0, []RateCounters{
		{Name: "ge-0/0/0", Source: RateSourceDataplane, RxBytes: 1000},
	}, 1)
	h.Observe(t0.Add(1*time.Second), []RateCounters{
		{Name: "ge-0/0/0", Source: RateSourceDataplane, RxBytes: 2000},
	}, 1)
	// t=2 counter reset skips emitting a new sample for ge-0/0/0.
	h.Observe(t0.Add(2*time.Second), []RateCounters{
		{Name: "ge-0/0/0", Source: RateSourceDataplane, RxBytes: 100},
	}, 1)
	// t=3 source flip skips emitting a new sample for ge-0/0/0.
	h.Observe(t0.Add(3*time.Second), []RateCounters{
		{Name: "ge-0/0/0", Source: RateSourceNetlink, RxBytes: 50000},
	}, 1)

	// A 1-second window at t=3 must NOT return the stale t=1 sample.
	res1s := h.Query(1*time.Second, "ge-0/0/0")
	if len(res1s.Interfaces["ge-0/0/0"]) != 0 {
		t.Fatalf("Query(1s) returned stale sample outside 1s window: %+v", res1s.Interfaces["ge-0/0/0"])
	}
	if res1s.AsOf != t0.Add(3*time.Second).Unix() {
		t.Fatalf("AsOf = %d, want %d", res1s.AsOf, t0.Add(3*time.Second).Unix())
	}

	// A longer 10-second window at t=3 still covers the t=1 sample.
	res10s := h.Query(10*time.Second, "ge-0/0/0")
	if len(res10s.Interfaces["ge-0/0/0"]) != 1 || res10s.Interfaces["ge-0/0/0"][0].Time != t0.Add(1*time.Second).Unix() {
		t.Fatalf("Query(10s) = %+v, want single sample from t=1", res10s.Interfaces["ge-0/0/0"])
	}

	// When sampling stops completely, QueryAt with a later wall-clock time expires old samples.
	resExpired := h.QueryAt(t0.Add(15*time.Minute), 10*time.Minute, "ge-0/0/0")
	if len(resExpired.Interfaces["ge-0/0/0"]) != 0 || len(resExpired.Total) != 0 {
		t.Fatalf("QueryAt(t0+15m, 10m) returned expired samples: iface=%+v total=%+v",
			resExpired.Interfaces["ge-0/0/0"], resExpired.Total)
	}

	// Verify minute-ring cutoff too: flush a minute bucket, then query past 24h.
	h.Observe(t0.Add(30*time.Second), []RateCounters{
		{Name: "ge-0/0/0", Source: RateSourceNetlink, RxBytes: 51000},
	}, 1)
	res24hFresh := h.QueryAt(t0.Add(2*time.Hour), 24*time.Hour, "ge-0/0/0")
	if len(res24hFresh.Interfaces["ge-0/0/0"]) != 1 {
		t.Fatalf("QueryAt(+2h, 24h) = %+v, want 1 flushed minute", res24hFresh.Interfaces["ge-0/0/0"])
	}
	res24hExpired := h.QueryAt(t0.Add(26*time.Hour), 24*time.Hour, "ge-0/0/0")
	if len(res24hExpired.Interfaces["ge-0/0/0"]) != 0 {
		t.Fatalf("QueryAt(+26h, 24h) returned expired minute sample: %+v", res24hExpired.Interfaces["ge-0/0/0"])
	}

	// Verify startRateSampler installs time.Now clock so Query() expires stale historical samples.
	srvLive := &Server{rateHistory: NewRateHistory()}
	srvLive.rateHistory.Observe(t0, []RateCounters{{Name: "ge-0/0/0", Source: RateSourceNetlink, RxBytes: 100}}, 1)
	srvLive.rateHistory.Observe(t0.Add(time.Second), []RateCounters{{Name: "ge-0/0/0", Source: RateSourceNetlink, RxBytes: 200}}, 1)
	ctxLive, cancelLive := context.WithCancel(context.Background())
	cancelLive() // pre-cancelled so goroutine exits immediately after startRateSampler installs time.Now clock
	srvLive.startRateSampler(ctxLive)
	srvLive.Wait()
	resLive := srvLive.RatesSnapshot(10*time.Minute, "ge-0/0/0")
	if len(resLive.Interfaces["ge-0/0/0"]) != 0 || len(resLive.Total) != 0 {
		t.Fatalf("startRateSampler did not install time.Now cutoff clock: got %+v", resLive)
	}
}

type rateSamplerStubDP19774 struct {
	*dataplane.Manager
	scope     dpuserspace.BindingIfindexScope
	stale     bool
	dpRxBytes map[int]uint64
}

func (*rateSamplerStubDP19774) IsLoaded() bool { return true }

func (d *rateSamplerStubDP19774) BindingIfindexScope() dpuserspace.BindingIfindexScope {
	return d.scope
}

func (d *rateSamplerStubDP19774) ReadInterfaceCounters(ifindex int) (dataplane.InterfaceCounterValue, error) {
	if d.stale {
		return dataplane.InterfaceCounterValue{}, errors.New("userspace interface counters unavailable: helper status stale")
	}
	if _, child := d.scope.ChildParentByIfindex[ifindex]; child {
		return dataplane.InterfaceCounterValue{}, fmt.Errorf("%w: logical child ifindex %d", dataplane.ErrInterfaceCountersNotApplicable, ifindex)
	}
	if rx, ok := d.dpRxBytes[ifindex]; ok {
		return dataplane.InterfaceCounterValue{RxBytes: rx, RxPackets: rx / 100}, nil
	}
	return dataplane.InterfaceCounterValue{}, fmt.Errorf("%w: non-AF_XDP ifindex %d", dataplane.ErrInterfaceCountersNotApplicable, ifindex)
}

func TestRateSamplerDoesNotSubstituteNetlinkForAFXDP_19774(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0":     {Name: "ge-0/0/0"},
				"ge-0/0/0.100": {Name: "ge-0/0/0.100"},
				"fxp0":         {Name: "fxp0"},
			},
		},
	}
	dp := &rateSamplerStubDP19774{
		Manager: dataplane.New(),
		scope: dpuserspace.BindingIfindexScope{
			BoundParents:         map[int]struct{}{10: {}},
			ChildParentByIfindex: map[int]int{11: 10},
		},
		dpRxBytes: map[int]uint64{10: 1000},
	}
	srv := &Server{
		dp:          dp,
		rateHistory: NewRateHistory(),
		nicStatsFn:  func(string) nicstats.HWDrops { return nicstats.HWDrops{} },
	}

	mkLinks := func(fxpRx, childRx uint64) []netlink.Link {
		parentName := cfg.ResolveKernelIfName("ge-0/0/0")
		childName := cfg.ResolveKernelIfName("ge-0/0/0.100")
		mgmtName := cfg.ResolveKernelIfName("fxp0")
		return []netlink.Link{
			&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
				Index: 10, Name: parentName,
				Statistics: &netlink.LinkStatistics{RxBytes: 99, RxPackets: 1}, // stationary host-stack counters
			}},
			&netlink.Vlan{LinkAttrs: netlink.LinkAttrs{
				Index: 11, ParentIndex: 10, Name: childName,
				Statistics: &netlink.LinkStatistics{RxBytes: childRx, RxPackets: childRx / 100},
			}, VlanId: 100},
			&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
				Index: 20, Name: mgmtName,
				Statistics: &netlink.LinkStatistics{RxBytes: fxpRx, RxPackets: fxpRx / 100},
			}},
		}
	}

	t0 := time.Unix(1_730_000_080, 0)
	// Ticks 0..1: healthy helper. Parent uses DP (8000 bps), VLAN child stays unavailable, fxp0 uses netlink (4000 bps).
	srv.rateHistory.Observe(t0, srv.collectRateRows(cfg, mkLinks(1000, 100)), 0)
	dp.dpRxBytes[10] = 2000
	srv.rateHistory.Observe(t0.Add(1*time.Second), srv.collectRateRows(cfg, mkLinks(1500, 200)), 0)

	resHealthy := srv.rateHistory.Query(10*time.Minute, "")
	if got := resHealthy.Interfaces["ge-0/0/0"]; len(got) != 1 || math.Abs(got[0].RxBps-8000) > 1e-6 {
		t.Fatalf("healthy AF_XDP parent = %+v, want 1 sample at 8000 bps", got)
	}
	if got := resHealthy.Interfaces["ge-0/0/0.100"]; len(got) != 0 {
		t.Fatalf("AF_XDP VLAN child substituted netlink counters: got %+v, want 0 samples", got)
	}
	if got := resHealthy.Interfaces["fxp0"]; len(got) != 1 || math.Abs(got[0].RxBps-4000) > 1e-6 {
		t.Fatalf("kernel-only fxp0 = %+v, want 1 sample at 4000 bps", got)
	}
	if fmt.Sprint(resHealthy.UnavailableInterfaces) != "[ge-0/0/0.100]" {
		t.Fatalf("healthy UnavailableInterfaces = %v, want [ge-0/0/0.100]", resHealthy.UnavailableInterfaces)
	}

	// Ticks 2..3: helper status goes STALE. Parent must NOT fall back to stationary kernel counters; fxp0 continues working.
	dp.stale = true
	srv.rateHistory.Observe(t0.Add(2*time.Second), srv.collectRateRows(cfg, mkLinks(2000, 300)), 0)
	srv.rateHistory.Observe(t0.Add(3*time.Second), srv.collectRateRows(cfg, mkLinks(2500, 400)), 0)

	resStale := srv.rateHistory.Query(10*time.Minute, "")
	if got := resStale.Interfaces["ge-0/0/0"]; len(got) != 1 {
		t.Fatalf("stale helper substituted host-stack netlink counters for AF_XDP parent: got %d samples (%+v), want 1 prior sample only", len(got), got)
	}
	if fmt.Sprint(resStale.UnavailableInterfaces) != "[ge-0/0/0 ge-0/0/0.100]" {
		t.Fatalf("stale UnavailableInterfaces = %v, want [ge-0/0/0 ge-0/0/0.100]", resStale.UnavailableInterfaces)
	}
	if got := resStale.Interfaces["fxp0"]; len(got) != 3 || math.Abs(got[2].RxBps-4000) > 1e-6 {
		t.Fatalf("kernel-only fxp0 during stale helper = %+v, want 3 samples at 4000 bps", got)
	}

	// Snapshot not ready (empty scope) with non-sentinel DP error must fail closed (no netlink fallback).
	dp.scope = dpuserspace.BindingIfindexScope{}
	rowsNoScope := srv.collectRateRows(cfg, mkLinks(3000, 500))
	for _, r := range rowsNoScope {
		if r.Source != RateSourceUnknown {
			t.Errorf("without binding scope on DP read error, %s got source=%v, want RateSourceUnknown", r.Name, r.Source)
		}
	}

	// ParentIndex chain walk: a VLAN child absent from ChildParentByIfindex whose
	// kernel ParentIndex (or grandparent) is in BoundParents must still be
	// classified as AF_XDP-owned and never fall back to netlink.
	dp.stale = false
	dp.scope = dpuserspace.BindingIfindexScope{
		BoundParents: map[int]struct{}{10: {}},
		// ChildParentByIfindex intentionally empty!
	}
	rowsChain := srv.collectRateRows(cfg, mkLinks(3500, 600))
	for _, r := range rowsChain {
		if r.Name == "ge-0/0/0.100" && r.Source != RateSourceUnknown {
			t.Fatalf("ParentIndex-only AF_XDP child fell back to %v, want RateSourceUnknown", r.Source)
		}
		if r.Name == "fxp0" && r.Source != RateSourceNetlink {
			t.Fatalf("kernel-only fxp0 got %v, want RateSourceNetlink", r.Source)
		}
	}
}

type rateSamplerSessionDP19775 struct {
	*dataplane.Manager
	errOnCount  error
	blockUntilC bool
	entered     chan struct{}
	legacyCalls int
}

func (*rateSamplerSessionDP19775) IsLoaded() bool { return true }

func (d *rateSamplerSessionDP19775) SessionCount() (int, int) {
	d.legacyCalls++
	return 999, 999
}

func (d *rateSamplerSessionDP19775) SessionCountContext(ctx context.Context) (int, int, error) {
	if d.blockUntilC {
		if d.entered != nil {
			select {
			case <-d.entered:
			default:
				close(d.entered)
			}
		}
		<-ctx.Done()
		return 0, 0, ctx.Err()
	}
	if d.errOnCount != nil {
		return 17, 4, d.errOnCount // partial counts accompanying an iterator error
	}
	return 25, 10, nil
}

func TestRateSamplerUsesSessionCountContextAndRejectsPartialScans_19775(t *testing.T) {
	t0 := time.Unix(1_730_000_080, 0)

	// 1. Mid-walk iterator failure must NEVER publish the partial count (17+4=21).
	dpErr := &rateSamplerSessionDP19775{
		Manager:    dataplane.New(),
		errOnCount: errors.New("bpf map iteration interrupted"),
	}
	srv := &Server{dp: dpErr, rateHistory: NewRateHistory()}
	srv.sampleRatesTick(context.Background(), t0)
	srv.sampleRatesTick(context.Background(), t0.Add(time.Second))

	if dpErr.legacyCalls != 0 {
		t.Fatalf("sampler called legacy uncancellable SessionCount() %d times", dpErr.legacyCalls)
	}
	res := srv.rateHistory.Query(10*time.Minute, "")
	if len(res.Total) != 1 {
		t.Fatalf("expected 1 Total sample, got %d (%+v)", len(res.Total), res.Total)
	}
	if !res.Total[0].ActiveSessionsUnavailable || res.Total[0].ActiveSessions != 0 {
		t.Fatalf("iterator error published bogus active sessions: %+v, want unavailable=true active=0", res.Total[0])
	}

	// 1b. Per-tick timeout: hung SessionCountContext times out in rateSessionCountTimeout
	// while caller ctx stays live, marking ActiveSessionsUnavailable=true and still
	// publishing fresh interface rates.
	dpHung := &rateSamplerSessionDP19775{
		Manager:     dataplane.New(),
		blockUntilC: true,
	}
	srvHung := &Server{dp: dpHung, rateHistory: NewRateHistory()}
	// Prime baseline tick so second tick produces a Total sample.
	srvHung.rateHistory.Observe(t0, nil, 10)
	start := time.Now()
	srvHung.sampleRatesTick(context.Background(), t0.Add(time.Second))
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("per-tick SessionCountContext timeout took %v, want ~%v", elapsed, rateSessionCountTimeout)
	}
	resHung := srvHung.rateHistory.Query(10*time.Minute, "")
	if len(resHung.Total) != 1 || !resHung.Total[0].ActiveSessionsUnavailable || resHung.Total[0].ActiveSessions != 0 {
		t.Fatalf("hung scan Total = %+v, want 1 sample with ActiveSessionsUnavailable=true active=0", resHung.Total)
	}

	// 1c. 1m rollup preserves ActiveSessionsUnavailable when all ticks in the minute failed,
	// and preserves valid session count when mixed with a failed tick.
	hRoll := NewRateHistory()
	hRoll.Observe(t0, nil, 0)
	hRoll.Observe(t0.Add(1*time.Second), nil, RateActiveSessionsUnavailable)
	hRoll.Observe(t0.Add(30*time.Second), nil, 42) // crosses minute boundary -> flushes first minute (all unavailable)
	hRoll.Observe(t0.Add(31*time.Second), nil, RateActiveSessionsUnavailable)
	hRoll.Observe(t0.Add(95*time.Second), nil, 10) // flushes second minute (mixed valid 42 + unavailable)
	mins := hRoll.Query(24*time.Hour, "").Total
	if len(mins) != 2 {
		t.Fatalf("expected 2 flushed minute buckets, got %d (%+v)", len(mins), mins)
	}
	if !mins[0].ActiveSessionsUnavailable || mins[0].ActiveSessions != 0 {
		t.Errorf("all-unavailable minute = %+v, want ActiveSessionsUnavailable=true active=0", mins[0])
	}
	if mins[1].ActiveSessionsUnavailable || mins[1].ActiveSessions != 42 {
		t.Errorf("mixed valid+unavailable minute = %+v, want ActiveSessionsUnavailable=false active=42", mins[1])
	}

	// 2. Cancellation during an in-flight scan must abort promptly so Server.Wait() does not hang.
	// Verify both unprimed (!Sampled) and primed (first==false, zero new Total published) cases.
	dpBlock := &rateSamplerSessionDP19775{
		Manager:     dataplane.New(),
		blockUntilC: true,
		entered:     make(chan struct{}),
	}
	srvWait := &Server{dp: dpBlock, rateHistory: NewRateHistory()}
	ctx, cancel := context.WithCancel(context.Background())
	srvWait.startRateSampler(ctx)

	select {
	case <-dpBlock.entered:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("rate sampler never entered SessionCountContext")
	}

	done := make(chan struct{})
	go func() {
		srvWait.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("Server.Wait() blocked on uncancellable session scan")
	}
	cancel()

	resAborted := srvWait.rateHistory.Query(10*time.Minute, "")
	if resAborted.Sampled || len(resAborted.Total) != 0 {
		t.Fatalf("unprimed cancelled tick mutated history: sampled=%v total=%+v, want false/empty", resAborted.Sampled, resAborted.Total)
	}

	// 3. Cancellation during either v4 or v6 walk (with primed baseline so first==false!)
	// stops within sessionWalkCancelInterval and publishes NO new Total sample.
	for _, cancelV6 := range []bool{false, true} {
		name := "cancel_v4"
		if cancelV6 {
			name = "cancel_v6"
		}
		t.Run(name, func(t *testing.T) {
			ctxWalk, cancelWalk := context.WithCancel(context.Background())
			dpWalk := &cancelStatusDP12609{Manager: dataplane.New(), cancel: cancelWalk, cancelV6: cancelV6}
			srvWalk := &Server{dp: dpWalk, rateHistory: NewRateHistory()}
			// Prime baseline tick so first == false on the cancelled tick (fails on revert!).
			srvWalk.rateHistory.Observe(t0, nil, 5)
			srvWalk.sampleRatesTick(ctxWalk, t0.Add(time.Second))
			if !cancelV6 {
				if dpWalk.v4 != sessionWalkCancelInterval || dpWalk.v6Walks != 0 {
					t.Fatalf("v4=%d v6Walks=%d, want stop at %d in v4 with 0 v6 walks", dpWalk.v4, dpWalk.v6Walks, sessionWalkCancelInterval)
				}
			} else {
				if dpWalk.v4 != sessionCountCancelRows12609 || dpWalk.v6Walks != 1 {
					t.Fatalf("v4=%d v6Walks=%d, want full v4 and 1 aborted v6 walk", dpWalk.v4, dpWalk.v6Walks)
				}
			}
			if got := srvWalk.rateHistory.Query(10*time.Minute, "").Total; len(got) != 0 {
				t.Fatalf("primed cancelled %s published %+v, want 0 samples", name, got)
			}
		})
	}
}

func TestRateHistoryOverflowCapAggregatesIntoTotalAndSignalsOmission_19776(t *testing.T) {
	h := NewRateHistory()
	t0 := time.Unix(1_730_000_080, 0)

	// 513 distinct interfaces in sorted order: first 512 idle, 513th carries traffic + drops.
	n := MaxRateInterfaces + 1
	rows0 := make([]RateCounters, 0, n)
	rows1 := make([]RateCounters, 0, n)
	rows2 := make([]RateCounters, 0, n)
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("vlan.%04d", i)
		r0 := RateCounters{Name: name, Source: RateSourceNetlink, RxBytes: 100, TxBytes: 100, RxPackets: 1, TxPackets: 1, Drops: 1}
		r1 := r0
		r2 := r0
		if i == MaxRateInterfaces {
			r1.RxBytes += 1000 // 8000 bps
			r1.TxBytes += 500  // 4000 bps
			r1.RxPackets += 10 // 10 pps
			r1.TxPackets += 5  // 5 pps
			r1.Drops += 3      // 3 drops/s
			r2.RxBytes = r1.RxBytes + 29*1000
			r2.TxBytes = r1.TxBytes + 29*500
			r2.RxPackets = r1.RxPackets + 29*10
			r2.TxPackets = r1.TxPackets + 29*5
			r2.Drops = r1.Drops + 29*3
		}
		rows0 = append(rows0, r0)
		rows1 = append(rows1, r1)
		rows2 = append(rows2, r2)
	}

	h.Observe(t0, rows0, 7)
	h.Observe(t0.Add(time.Second), rows1, 7)

	res := h.Query(10*time.Minute, "")
	if len(res.Interfaces) != MaxRateInterfaces {
		t.Fatalf("tracked detailed interfaces = %d, want capped at %d", len(res.Interfaces), MaxRateInterfaces)
	}
	if res.OmittedInterfaces != 1 {
		t.Fatalf("OmittedInterfaces = %d, want 1", res.OmittedInterfaces)
	}
	if res.PartialTotal {
		t.Fatalf("PartialTotal = true, want false when all 513 interfaces are aggregated")
	}
	if len(res.Total) != 1 {
		t.Fatalf("Total len = %d, want 1", len(res.Total))
	}
	tot := res.Total[0]
	if math.Abs(tot.RxBps-8000) > 1e-6 || math.Abs(tot.TxBps-4000) > 1e-6 ||
		math.Abs(tot.RxPps-10) > 1e-6 || math.Abs(tot.TxPps-5) > 1e-6 ||
		math.Abs(tot.DropPps-3) > 1e-6 {
		t.Fatalf("Total dropped 513th interface traffic: got %+v, want rx=8000 tx=4000 rxPps=10 txPps=5 drop=3", tot)
	}

	// Verify 1m rollup (24h window) includes the 513th interface's traffic.
	h.Observe(t0.Add(30*time.Second), rows2, 7)
	res24h := h.Query(24*time.Hour, "")
	if len(res24h.Total) != 1 || math.Abs(res24h.Total[0].RxBps-8000) > 1e-6 {
		t.Fatalf("24h 1m Total missing 513th interface traffic: %+v", res24h.Total)
	}

	// Overflow -> detailed promotion: evict vlan.0000 after grace ticks so vlan.0512
	// promotes into h.ifs; preserving overflowPrev must prevent any 1-tick dip in Total.
	promoTime := t0.Add(30 * time.Second)
	curRx := rows2[MaxRateInterfaces].RxBytes
	for tick := 1; tick <= rateInterfaceGraceTicks; tick++ {
		promoTime = promoTime.Add(time.Second)
		curRx += 1000
		tickRows := make([]RateCounters, 0, MaxRateInterfaces)
		for i := 1; i < MaxRateInterfaces; i++ {
			tickRows = append(tickRows, rows2[i])
		}
		tickRows = append(tickRows, RateCounters{
			Name:      fmt.Sprintf("vlan.%04d", MaxRateInterfaces),
			Source:    RateSourceNetlink,
			RxBytes:   curRx,
			TxBytes:   rows2[MaxRateInterfaces].TxBytes,
			RxPackets: rows2[MaxRateInterfaces].RxPackets,
			TxPackets: rows2[MaxRateInterfaces].TxPackets,
			Drops:     rows2[MaxRateInterfaces].Drops,
		})
		h.Observe(promoTime, tickRows, 7)
	}
	// One tick after vlan.0000 eviction, vlan.0512 promotes into h.ifs with ZERO dip!
	promoTime = promoTime.Add(time.Second)
	curRx += 1000
	promoRows := make([]RateCounters, 0, MaxRateInterfaces)
	for i := 1; i < MaxRateInterfaces; i++ {
		promoRows = append(promoRows, rows2[i])
	}
	promoRows = append(promoRows, RateCounters{
		Name:      fmt.Sprintf("vlan.%04d", MaxRateInterfaces),
		Source:    RateSourceNetlink,
		RxBytes:   curRx,
		TxBytes:   rows2[MaxRateInterfaces].TxBytes,
		RxPackets: rows2[MaxRateInterfaces].RxPackets,
		TxPackets: rows2[MaxRateInterfaces].TxPackets,
		Drops:     rows2[MaxRateInterfaces].Drops,
	})
	h.Observe(promoTime, promoRows, 7)
	resPromo := h.Query(10*time.Minute, "")
	if _, ok := resPromo.Interfaces[fmt.Sprintf("vlan.%04d", MaxRateInterfaces)]; !ok {
		t.Fatalf("vlan.%04d was not promoted into detailed Interfaces after eviction", MaxRateInterfaces)
	}
	lastPromoTot := resPromo.Total[len(resPromo.Total)-1]
	if math.Abs(lastPromoTot.RxBps-8000) > 1e-6 {
		t.Fatalf("overflow->detailed promotion caused dip in Total: got %+v, want rx=8000", lastPromoTot)
	}

	// Overflow grace eviction + overflow RateSourceUnknown.
	hOv := NewRateHistory()
	baseRows := make([]RateCounters, MaxRateInterfaces)
	for i := range MaxRateInterfaces {
		baseRows[i] = RateCounters{Name: fmt.Sprintf("eth.%04d", i), Source: RateSourceNetlink}
	}
	withExtra := append(append([]RateCounters(nil), baseRows...), RateCounters{Name: "eth.9999", Source: RateSourceNetlink, RxBytes: 500})
	hOv.Observe(t0, withExtra, 0)
	if len(hOv.overflowPrev) != 1 {
		t.Fatalf("overflowPrev len = %d, want 1", len(hOv.overflowPrev))
	}
	// Overflow RateSourceUnknown sets PartialTotal=true and deletes overflow baseline.
	withUnk := append(append([]RateCounters(nil), baseRows...), RateCounters{Name: "eth.9999", Source: RateSourceUnknown})
	hOv.Observe(t0.Add(time.Second), withUnk, 0)
	if !hOv.Query(10*time.Minute, "").PartialTotal || len(hOv.overflowPrev) != 0 {
		t.Fatalf("overflow RateSourceUnknown did not set PartialTotal or clear overflowPrev (len=%d)", len(hOv.overflowPrev))
	}
	// Re-add eth.9999 then drop it for rateInterfaceGraceTicks -> evicted from overflowPrev.
	hOv.Observe(t0.Add(2*time.Second), withExtra, 0)
	for tick := 3; tick < 3+rateInterfaceGraceTicks; tick++ {
		hOv.Observe(t0.Add(time.Duration(tick)*time.Second), baseRows, 0)
	}
	if len(hOv.overflowPrev) != 0 || len(hOv.overflowMissed) != 0 {
		t.Fatalf("overflow grace eviction leaked entries: prev=%d missed=%d", len(hOv.overflowPrev), len(hOv.overflowMissed))
	}

	// Beyond MaxRateInterfaces + MaxRateAggregateInterfaces with busy traffic on the excess row:
	// PartialTotal must turn true and OmittedInterfaces must reflect the excess.
	hBig := NewRateHistory()
	capTotal := MaxRateInterfaces + MaxRateAggregateInterfaces + 1
	bigRows0 := make([]RateCounters, capTotal)
	bigRows1 := make([]RateCounters, capTotal)
	for i := range capTotal {
		bigRows0[i] = RateCounters{Name: fmt.Sprintf("vlan.%05d", i), Source: RateSourceNetlink, RxBytes: 100}
		bigRows1[i] = bigRows0[i]
		if i == capTotal-1 {
			bigRows1[i].RxBytes += 5000 // busy traffic beyond aggregate cap
		}
	}
	hBig.Observe(t0, bigRows0, 0)
	hBig.Observe(t0.Add(time.Second), bigRows1, 0)
	resBig := hBig.Query(10*time.Minute, "")
	if !resBig.PartialTotal {
		t.Fatalf("PartialTotal = false when exceeding aggregate cap %d, want true", MaxRateInterfaces+MaxRateAggregateInterfaces)
	}
	if resBig.OmittedInterfaces != MaxRateAggregateInterfaces+1 {
		t.Fatalf("OmittedInterfaces = %d, want %d", resBig.OmittedInterfaces, MaxRateAggregateInterfaces+1)
	}
}
