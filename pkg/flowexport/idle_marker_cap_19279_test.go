package flowexport

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/psaab/xpf/pkg/logging"
)

// flowKeyForIndex builds a unique FlowKey for arbitrarily large i without
// wrapping uint16 ports (distinct src/dst ports across >65k flows).
func flowKeyForIndex19279(i int) FlowKey {
	return FlowKey{
		SrcIP:    fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff),
		DstIP:    "198.51.100.1",
		SrcPort:  uint16(1024 + (i % 60000)),
		DstPort:  uint16(443 + (i/60000)%1000),
		Protocol: 6,
	}
}

type warnCaptureHandler19279 struct {
	warns atomic.Int64
}

func (h *warnCaptureHandler19279) Enabled(_ context.Context, lvl slog.Level) bool {
	return lvl >= slog.LevelWarn
}

func (h *warnCaptureHandler19279) Handle(_ context.Context, r slog.Record) error {
	if r.Level >= slog.LevelWarn {
		h.warns.Add(1)
	}
	return nil
}

func (h *warnCaptureHandler19279) WithAttrs(_ []slog.Attr) slog.Handler { return h }
func (h *warnCaptureHandler19279) WithGroup(_ string) slog.Handler      { return h }

// #19279: pin default caps to DEFAULT_MAX_SESSIONS (131072) and keep
// rejectedFlowNode within one 64B cache line.
func TestDefaultCapsMatchSessionTableCeiling19279(t *testing.T) {
	if idleMarkerMax != 131072 {
		t.Fatalf("idleMarkerMax = %d, want 131072 (DEFAULT_MAX_SESSIONS)", idleMarkerMax)
	}
	if rejectedFlowsMax != 131072 {
		t.Fatalf("rejectedFlowsMax = %d, want 131072 (DEFAULT_MAX_SESSIONS)", rejectedFlowsMax)
	}
	if sz := unsafe.Sizeof(rejectedFlowNode{}); sz > 64 {
		t.Fatalf("sizeof(rejectedFlowNode) = %d bytes, want <= 64 (one cache line)", sz)
	}
}

// #19279 primary acceptance test: open and idle-expire >8192 tracked flows
// (10,000 flows, 100 pkts each). Under the pre-fix idleMarkerMax=8192
// wholesale clear(t.idle), entry 8193 wiped all 8192 markers, dropping
// TrackedKeys polling and causing CloseFlowOrSample to fall back to zero
// baselines and re-export the full 100 lifetime packets (2x double-count).
func TestIdleMarkerExceeding8192NoWholesaleClear19279(t *testing.T) {
	cfg := &ExportConfig{
		FlowActiveTimeout:   60 * time.Second,
		FlowInactiveTimeout: 15 * time.Second,
	}
	ie, err := NewIPFIXExporter(cfg)
	if err != nil {
		t.Fatalf("NewIPFIXExporter: %v", err)
	}
	defer ie.Close()

	const totalFlows = 10000
	start := time.Unix(1_700_000_000, 0)
	keys := make([]FlowKey, totalFlows)

	for i := range totalFlows {
		k := flowKeyForIndex19279(i)
		keys[i] = k
		ie.TrackFlowOpen(k, start)
		ie.TouchFlowBidirectional(k, start.Add(5*time.Second), 100, 10000, 40, 4000)
	}

	due := ie.CollectDueExports(start.Add(21 * time.Second))
	if len(due) != totalFlows {
		t.Fatalf("inactive finals emitted = %d, want %d", len(due), totalFlows)
	}
	ie.batch.drain()

	if got := ie.tracker.IdleLen(); got != totalFlows {
		t.Fatalf("IdleLen after %d expiries = %d, want %d (wholesale clear regression)", totalFlows, got, totalFlows)
	}
	if got := ie.IdleMarkerEvictions(); got != 0 {
		t.Fatalf("IdleMarkerEvictions = %d, want 0 below 131072 cap", got)
	}
	tracked := ie.TrackedKeys()
	if len(tracked) != totalFlows {
		t.Fatalf("len(TrackedKeys) = %d, want %d (live polling lost markers)", len(tracked), totalFlows)
	}

	// Flow 0 must still be present, pollable, and close with zero remainder
	// (no fallback draw, no 100-pkt double-count).
	first := keys[0]
	if !ie.Tracked(first) || !ie.HasFlowState(first) {
		t.Fatal("flow 0 lost state after 10000 idle expiries")
	}
	fallbackCalls := 0
	sampled, bp, bb, brp, brb := ie.CloseFlowOrSample(first, func() bool {
		fallbackCalls++
		return true
	})
	if !sampled || fallbackCalls != 0 {
		t.Fatalf("flow 0 close: sampled=%v fallbackCalls=%d, want true/0", sampled, fallbackCalls)
	}
	if bp != 100 || bb != 10000 || brp != 40 || brb != 4000 {
		t.Fatalf("flow 0 baselines = %d/%d/%d/%d, want 100/10000/40/4000", bp, bb, brp, brb)
	}
	ie.ExportSessionCloseRemainder(logging.EventRecord{
		Type:            "SESSION_CLOSE",
		ProtocolNum:     6,
		Time:            start.Add(40 * time.Second),
		SessionPkts:     100,
		SessionBytes:    10000,
		RevSessionPkts:  40,
		RevSessionBytes: 4000,
	}, SessionCloseData{
		SrcIP:    net.ParseIP(first.SrcIP),
		DstIP:    net.ParseIP(first.DstIP),
		SrcPort:  first.SrcPort,
		DstPort:  first.DstPort,
		Protocol: 6,
	}, bp, bb, brp, brb)
	v4, _ := ie.batch.drain()
	if len(v4) != 1 || v4[0].Packets != 0 || v4[0].Bytes != 0 || v4[0].RevPackets != 0 || v4[0].RevBytes != 0 {
		t.Fatalf("flow 0 close remainder = %+v, want single zero remainder (no double-count)", v4)
	}

	// Flow 1 resumes traffic after 10,000 idle expiries: must re-arm and
	// export only the 7-packet post-expiry delta on close.
	resumed := keys[1]
	ie.TouchFlowBidirectional(resumed, start.Add(30*time.Second), 107, 10700, 43, 4300)
	if ie.tracker.Len() != 1 {
		t.Fatalf("resumed flow 1 did not re-arm, live len = %d", ie.tracker.Len())
	}
	sampled, bp, bb, brp, brb = ie.CloseFlowOrSample(resumed, func() bool {
		fallbackCalls++
		return true
	})
	if !sampled || fallbackCalls != 0 || bp != 100 || bb != 10000 || brp != 40 || brb != 4000 {
		t.Fatalf("resumed flow 1 close = sampled=%v fallback=%d %d/%d/%d/%d", sampled, fallbackCalls, bp, bb, brp, brb)
	}
}

// #19279: when the true cap IS reached, only the oldest idle markers are
// evicted (never wholesale clear), IdleMarkerEvictions counts every
// eviction, and the warning log is emitted and rate-limited.
func TestIdleMarkerCapEvictsOldestFirstAndWarns19279(t *testing.T) {
	handler := &warnCaptureHandler19279{}
	orig := slog.Default()
	slog.SetDefault(slog.New(handler))
	defer slog.SetDefault(orig)

	cfg := &ExportConfig{
		FlowActiveTimeout:   60 * time.Second,
		FlowInactiveTimeout: 15 * time.Second,
	}
	e, err := NewExporter(cfg)
	if err != nil {
		t.Fatalf("NewExporter: %v", err)
	}
	defer e.Close()

	const testCap = 64
	const overflow = 10
	e.tracker.idleMax = testCap

	start := time.Unix(1_700_000_000, 0)
	keys := make([]FlowKey, testCap+overflow)
	for i := range testCap + overflow {
		k := flowKeyForIndex19279(i)
		keys[i] = k
		tOpen := start.Add(time.Duration(i) * time.Second)
		e.TrackFlowOpen(k, tOpen)
		e.TouchFlowBidirectional(k, tOpen.Add(time.Second), uint64(i+1), uint64((i+1)*100), 0, 0)
		e.CollectDueExports(tOpen.Add(20 * time.Second))
	}

	if got := e.tracker.IdleLen(); got != testCap {
		t.Fatalf("IdleLen = %d, want %d (oldest-first eviction must keep full cap)", got, testCap)
	}
	if got := e.IdleMarkerEvictions(); got != overflow {
		t.Fatalf("IdleMarkerEvictions = %d, want %d", got, overflow)
	}
	// Rate-limited warning: 10 rapid evictions produce exactly 1 warning.
	if got := handler.warns.Load(); got != 1 {
		t.Fatalf("rate-limited warning count = %d, want 1", got)
	}

	// Oldest 10 (0..9) must be evicted; newest 64 (10..73) must survive with
	// their exact baselines intact.
	for i := range overflow {
		if e.HasFlowState(keys[i]) {
			t.Fatalf("oldest flow %d should have been evicted", i)
		}
	}
	for i := overflow; i < testCap+overflow; i++ {
		if !e.HasFlowState(keys[i]) {
			t.Fatalf("surviving flow %d was unexpectedly lost", i)
		}
		sampled, bp, bb, _, _ := e.CloseFlow(keys[i])
		wantPkts := uint64(i + 1)
		if !sampled || bp != wantPkts || bb != wantPkts*100 {
			t.Fatalf("flow %d close = sampled=%v %d/%d, want true %d/%d", i, sampled, bp, bb, wantPkts, wantPkts*100)
		}
	}
	if got := e.tracker.IdleLen(); got != 0 {
		t.Fatalf("IdleLen after closing all survivors = %d, want 0", got)
	}
}

// #19279: live-feed confirmation refreshes an idle marker's LRU recency
// so live idle sessions survive ahead of unconfirmed orphaned markers, and
// CollectDueExports sweeps stale unconfirmed markers past idleMaxAge.
func TestIdleMarkerLRURefreshAndStaleSweep19279(t *testing.T) {
	cfg := &ExportConfig{
		FlowActiveTimeout:   60 * time.Second,
		FlowInactiveTimeout: 15 * time.Second,
	}
	e, err := NewExporter(cfg)
	if err != nil {
		t.Fatalf("NewExporter: %v", err)
	}
	defer e.Close()

	e.tracker.idleMax = 4
	e.tracker.idleMaxAge = 30 * time.Minute

	start := time.Unix(1_700_000_000, 0)
	keys := make([]FlowKey, 5)
	for i := range 4 {
		k := flowKeyForIndex19279(i)
		keys[i] = k
		tOpen := start.Add(time.Duration(i) * time.Second)
		e.TrackFlowOpen(k, tOpen)
		e.TouchFlowBidirectional(k, tOpen.Add(time.Second), 10, 1000, 0, 0)
		e.CollectDueExports(tOpen.Add(20 * time.Second))
	}

	// Confirm key 0 is still alive in the dataplane (no counter progress):
	// moves key 0 to the MRU tail so key 1 becomes the oldest unconfirmed.
	e.TouchFlowBidirectional(keys[0], start.Add(25*time.Second), 10, 1000, 0, 0)
	if e.tracker.Len() != 0 || e.tracker.IdleLen() != 4 {
		t.Fatalf("no-progress confirm altered counts: live=%d idle=%d", e.tracker.Len(), e.tracker.IdleLen())
	}

	// Expire key 4 at cap=4: key 1 (oldest unconfirmed) must be evicted, NOT key 0.
	keys[4] = flowKeyForIndex19279(4)
	e.TrackFlowOpen(keys[4], start.Add(10*time.Second))
	e.TouchFlowBidirectional(keys[4], start.Add(11*time.Second), 10, 1000, 0, 0)
	e.CollectDueExports(start.Add(30 * time.Second))

	if e.HasFlowState(keys[1]) {
		t.Fatal("key 1 (oldest unconfirmed) should have been evicted")
	}
	if !e.HasFlowState(keys[0]) {
		t.Fatal("key 0 (live-confirmed) must survive cap eviction ahead of unconfirmed keys")
	}
	if got := e.IdleMarkerEvictions(); got != 1 {
		t.Fatalf("IdleMarkerEvictions = %d, want 1", got)
	}

	// Keep key 0 confirmed while keys 2, 3, 4 go unconfirmed past idleMaxAge (30m).
	e.TouchFlowBidirectional(keys[0], start.Add(29*time.Minute), 10, 1000, 0, 0)
	e.CollectDueExports(start.Add(32 * time.Minute))

	if got := e.IdleMarkerExpired(); got != 3 {
		t.Fatalf("IdleMarkerExpired = %d, want 3 stale unconfirmed markers swept", got)
	}
	if got := e.IdleMarkerEvictions(); got != 1 {
		t.Fatalf("stale sweep must not increment IdleMarkerEvictions, got %d", got)
	}
	if !e.HasFlowState(keys[0]) || e.tracker.IdleLen() != 1 {
		t.Fatalf("live-confirmed key 0 must survive stale sweep: has=%v idle=%d", e.HasFlowState(keys[0]), e.tracker.IdleLen())
	}
}

// #19279 sibling bug: >8192 concurrent unselected sessions under 1-in-N
// sampling must NOT wholesale-clear rejectedFlows or trigger a second
// close-time sampling draw (which biased effective rate toward 2/N).
func TestRejectedFlowsExceeding8192NoWholesaleClearOrResample19279(t *testing.T) {
	cfg := &ExportConfig{
		FlowActiveTimeout:   60 * time.Second,
		FlowInactiveTimeout: 15 * time.Second,
		SamplingRate:        10,
	}
	e, err := NewExporter(cfg)
	if err != nil {
		t.Fatalf("NewExporter: %v", err)
	}
	defer e.Close()

	const totalOpens = 10000
	var rejectedKeys []FlowKey
	for i := range totalOpens {
		k := flowKeyForIndex19279(i)
		if cfg.SampledForOpen(1, 2, false, "", "") {
			e.TrackFlowOpen(k, time.Unix(1_700_000_000, 0))
		} else {
			e.MarkFlowRejectedAtOpen(k)
			rejectedKeys = append(rejectedKeys, k)
		}
	}
	if len(rejectedKeys) != 9000 {
		t.Fatalf("expected 9000 rejected flows at 1-in-10, got %d", len(rejectedKeys))
	}
	if got := len(e.RejectedKeys()); got != 9000 {
		t.Fatalf("len(RejectedKeys) = %d, want 9000 (wholesale clear regression)", got)
	}
	if got := e.RejectedFlowEvictions(); got != 0 {
		t.Fatalf("RejectedFlowEvictions = %d, want 0 below 131072 cap", got)
	}

	// Closing every rejected flow must NOT invoke the close-time fallback draw.
	fallbackCalls := 0
	for _, k := range rejectedKeys {
		sampled, _, _, _, _ := e.CloseFlowOrSample(k, func() bool {
			fallbackCalls++
			return cfg.SampledForClose(1, 2, false, "", "")
		})
		if sampled {
			t.Fatalf("rejected flow %v was exported on close (sampling bias regression)", k)
		}
	}
	if fallbackCalls != 0 {
		t.Fatalf("close-time fallback invoked %d times for retained rejected flows, want 0", fallbackCalls)
	}
	if got := len(e.RejectedKeys()); got != 0 {
		t.Fatalf("RejectedKeys after all closes = %d, want 0", got)
	}
}

// #19279 sibling bug: when rejectedFlows hits its true cap, only the oldest
// entries are evicted (FIFO), RejectedFlowEvictions counts each eviction,
// the warning log is rate-limited, and AbsorbSampledInto preserves FIFO order.
func TestRejectedFlowsCapEvictsOldestFirstAndWarns19279(t *testing.T) {
	handler := &warnCaptureHandler19279{}
	orig := slog.Default()
	slog.SetDefault(slog.New(handler))
	defer slog.SetDefault(orig)

	e, err := NewExporter(&ExportConfig{})
	if err != nil {
		t.Fatalf("NewExporter: %v", err)
	}
	defer e.Close()

	const testCap = 64
	const overflow = 10
	e.rejectedMax = testCap

	keys := make([]FlowKey, testCap+overflow)
	for i := range testCap + overflow {
		keys[i] = flowKeyForIndex19279(i)
		e.MarkFlowRejectedAtOpen(keys[i])
	}

	if got := len(e.RejectedKeys()); got != testCap {
		t.Fatalf("len(RejectedKeys) = %d, want %d", got, testCap)
	}
	if got := e.RejectedFlowEvictions(); got != overflow {
		t.Fatalf("RejectedFlowEvictions = %d, want %d", got, overflow)
	}
	if got := handler.warns.Load(); got != 1 {
		t.Fatalf("rate-limited warning count = %d, want 1", got)
	}
	for i := range overflow {
		if e.HasFlowState(keys[i]) {
			t.Fatalf("oldest rejected key %d should have been evicted", i)
		}
	}
	for i := overflow; i < testCap+overflow; i++ {
		if !e.HasFlowState(keys[i]) {
			t.Fatalf("surviving rejected key %d lost", i)
		}
	}

	// Verify AbsorbSampledInto transfers rejected keys in FIFO order.
	dst, err := NewExporter(&ExportConfig{})
	if err != nil {
		t.Fatalf("NewExporter dst: %v", err)
	}
	defer dst.Close()
	dst.rejectedMax = testCap
	e.AbsorbSampledInto(dst)
	dstKeys := dst.RejectedKeys()
	if len(dstKeys) != testCap {
		t.Fatalf("dst RejectedKeys = %d, want %d", len(dstKeys), testCap)
	}
	if dstKeys[0] != keys[overflow] || dstKeys[testCap-1] != keys[testCap+overflow-1] {
		t.Fatalf("AbsorbSampledInto did not preserve FIFO order: first=%v last=%v", dstKeys[0], dstKeys[testCap-1])
	}
}

// #19279: high-churn concurrent exercise verifying -race cleanliness across
// open, live touch, inactive expiry, cap eviction, poll snapshot, close,
// and rejected-flow churn simultaneously.
func TestIdleAndRejectedConcurrentChurnRace19279(t *testing.T) {
	cfg := &ExportConfig{
		FlowActiveTimeout:   60 * time.Second,
		FlowInactiveTimeout: 15 * time.Second,
	}
	ie, err := NewIPFIXExporter(cfg)
	if err != nil {
		t.Fatalf("NewIPFIXExporter: %v", err)
	}
	defer ie.Close()

	ie.tracker.idleMax = 64
	ie.rejectedMax = 64

	start := time.Unix(1_700_000_000, 0)
	var wg sync.WaitGroup

	// Producer: opens + touches sampled and rejected flows across >cap keys.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 400 {
			k := flowKeyForIndex19279(i)
			if i%2 == 0 {
				ie.TrackFlowOpen(k, start)
				ie.TouchFlowBidirectional(k, start.Add(time.Second), uint64(i+1), uint64((i+1)*64), 1, 64)
			} else {
				ie.MarkFlowRejectedAtOpen(k)
			}
		}
	}()

	// Collector: repeatedly drives inactive expiry and stale sweeps.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for step := range 80 {
			ie.CollectDueExports(start.Add(time.Duration(20+step) * time.Second))
		}
	}()

	// Poller: repeatedly reads TrackedKeys and touches idle markers.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for step := range 80 {
			for _, k := range ie.TrackedKeys() {
				ie.TouchFlowBidirectional(k, start.Add(time.Duration(25+step)*time.Second), 1, 64, 0, 0)
			}
			_ = ie.IdleMarkerEvictions()
			_ = ie.IdleMarkerExpired()
			_ = ie.RejectedFlowEvictions()
		}
	}()

	// Closer: closes keys via CloseFlowOrSample.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 400 {
			k := flowKeyForIndex19279(i)
			_ = ie.HasFlowState(k)
			ie.CloseFlowOrSample(k, func() bool { return false })
		}
	}()

	wg.Wait()

	if got := ie.tracker.IdleLen(); got > 64 {
		t.Fatalf("IdleLen exceeded cap under concurrent churn: %d > 64", got)
	}
	if got := len(ie.RejectedKeys()); got > 64 {
		t.Fatalf("RejectedKeys exceeded cap under concurrent churn: %d > 64", got)
	}
}

// #19279 R1: AbsorbSampledInto bulk transfer preserves idleMarker LRU/FIFO
// order, lastSeen timestamps, and #17834 destination-wins precedence, and
// Adopt enforces t.flows ∩ t.idle == ∅ so Keys() never yields duplicates.
func TestAbsorbSampledIntoPreservesIdleOrderLastSeenAndDisjointness19279(t *testing.T) {
	cfg := &ExportConfig{
		FlowActiveTimeout:   60 * time.Second,
		FlowInactiveTimeout: 15 * time.Second,
	}
	src, err := NewIPFIXExporter(cfg)
	if err != nil {
		t.Fatalf("NewIPFIXExporter src: %v", err)
	}
	defer src.Close()

	start := time.Unix(1_700_000_000, 0)
	keys := make([]FlowKey, 5)
	for i := range 5 {
		keys[i] = flowKeyForIndex19279(i)
		tOpen := start.Add(time.Duration(i) * time.Minute)
		src.TrackFlowOpen(keys[i], tOpen)
		src.TouchFlowBidirectional(keys[i], tOpen.Add(time.Second), uint64(10*(i+1)), uint64(1000*(i+1)), 0, 0)
		src.CollectDueExports(tOpen.Add(20 * time.Second))
	}
	// Refresh key 0 via unidirectional Touch so order becomes [1, 2, 3, 4, 0].
	src.TouchFlow(keys[0], start.Add(10*time.Minute), 10, 1000)

	dst, err := NewIPFIXExporter(cfg)
	if err != nil {
		t.Fatalf("NewIPFIXExporter dst: %v", err)
	}
	defer dst.Close()

	// Pre-seed dst with an existing idle marker for key 3 with distinct
	// baselines (destination marker must win), and a live entry for key 2
	// (destination live flow must win over src's idle marker).
	dst.TrackFlowOpen(keys[3], start)
	dst.TouchFlowBidirectional(keys[3], start.Add(time.Second), 777, 77700, 0, 0)
	dst.CollectDueExports(start.Add(20 * time.Second))
	dst.TrackFlowOpen(keys[2], start.Add(20*time.Second))
	dst.TouchFlowBidirectional(keys[2], start.Add(21*time.Second), 999, 99900, 0, 0)

	src.AbsorbSampledInto(dst)

	if got := dst.tracker.Len(); got != 1 {
		t.Fatalf("dst live len = %d, want 1 (key 2)", got)
	}
	if got := dst.tracker.IdleLen(); got != 4 {
		t.Fatalf("dst idle len = %d, want 4 (keys 3, 1, 4, 0)", got)
	}
	// Verify destination-wins baselines for key 3.
	if m, ok := dst.tracker.CloneIdleMarker(keys[3]); !ok || m.record.Packets != 777 {
		t.Fatalf("dst key 3 marker = %+v ok=%v, want destination baseline 777", m, ok)
	}
	// Verify transferred key 0 kept its refreshed lastSeen and LRU tail position.
	m0, ok := dst.tracker.CloneIdleMarker(keys[0])
	if !ok || !m0.lastSeen.Equal(start.Add(10*time.Minute)) {
		t.Fatalf("dst key 0 lastSeen = %v ok=%v, want %v", m0.lastSeen, ok, start.Add(10*time.Minute))
	}
	dstKeys := dst.TrackedKeys()
	if len(dstKeys) != 5 {
		t.Fatalf("dst TrackedKeys = %d, want 5", len(dstKeys))
	}
	// Last key in TrackedKeys must be key 0 (MRU tail preserved).
	if dstKeys[len(dstKeys)-1] != keys[0] {
		t.Fatalf("dst TrackedKeys tail = %v, want key 0 (%v)", dstKeys[len(dstKeys)-1], keys[0])
	}

	// Adopt a live flow for key 4 (which currently has an idle marker in dst):
	// Adopt must enforce t.flows ∩ t.idle == ∅ so Keys() has no duplicates.
	if !dst.tracker.Adopt(&trackedFlow{key: keys[4]}) {
		t.Fatal("Adopt(keys[4]) returned false, want true")
	}
	if got := dst.tracker.Len(); got != 2 {
		t.Fatalf("dst live len after Adopt = %d, want 2", got)
	}
	if got := dst.tracker.IdleLen(); got != 3 {
		t.Fatalf("dst idle len after Adopt = %d, want 3 (idle marker removed for disjointness)", got)
	}
	seen := make(map[FlowKey]int)
	for _, k := range dst.TrackedKeys() {
		seen[k]++
		if seen[k] > 1 {
			t.Fatalf("duplicate key %v in TrackedKeys (disjointness violated)", k)
		}
	}
}

// #19279 R1: storeIdleMarkerLocked at capacity reclaims an already-expired
// idleHead into IdleMarkerExpired (NOT IdleMarkerEvictions), and
// CollectDueExports bounds stale sweep steps to maxIdleSweepPerCall per tick.
func TestIdleSweepBoundedAndExpiredHeadReclaimedAtCap19279(t *testing.T) {
	cfg := &ExportConfig{
		FlowActiveTimeout:   60 * time.Second,
		FlowInactiveTimeout: 15 * time.Second,
	}
	e, err := NewExporter(cfg)
	if err != nil {
		t.Fatalf("NewExporter: %v", err)
	}
	defer e.Close()

	// Part 1: bounded per-call sweep (<= maxIdleSweepPerCall per CollectDueExports).
	const totalStale = maxIdleSweepPerCall + 250
	e.tracker.idleMaxAge = 30 * time.Minute
	start := time.Unix(1_700_000_000, 0)
	for i := range totalStale {
		k := flowKeyForIndex19279(i)
		e.TrackFlowOpen(k, start)
		e.TouchFlow(k, start.Add(time.Second), 5, 500)
	}
	e.CollectDueExports(start.Add(20 * time.Second))
	if got := e.tracker.IdleLen(); got != totalStale {
		t.Fatalf("IdleLen = %d, want %d", got, totalStale)
	}

	// First tick past idleMaxAge must sweep at most maxIdleSweepPerCall.
	e.CollectDueExports(start.Add(35 * time.Minute))
	if got := e.IdleMarkerExpired(); got != maxIdleSweepPerCall {
		t.Fatalf("first tick IdleMarkerExpired = %d, want %d (bounded per call)", got, maxIdleSweepPerCall)
	}
	if got := e.tracker.IdleLen(); got != 250 {
		t.Fatalf("IdleLen after first bounded sweep = %d, want 250", got)
	}
	// Second tick sweeps the remaining 250 stale markers.
	e.CollectDueExports(start.Add(35*time.Minute + time.Second))
	if got := e.IdleMarkerExpired(); got != totalStale {
		t.Fatalf("second tick IdleMarkerExpired = %d, want %d", got, totalStale)
	}
	if got := e.tracker.IdleLen(); got != 0 {
		t.Fatalf("IdleLen after second sweep = %d, want 0", got)
	}

	// Part 2: storeIdleMarkerLocked at capacity reclaims an expired head into
	// IdleMarkerExpired (NOT IdleMarkerEvictions).
	e2, err := NewExporter(cfg)
	if err != nil {
		t.Fatalf("NewExporter e2: %v", err)
	}
	defer e2.Close()
	e2.tracker.idleMax = 4
	e2.tracker.idleMaxAge = 30 * time.Minute

	for i := range 4 {
		k := flowKeyForIndex19279(10000 + i)
		e2.TrackFlowOpen(k, start)
		e2.TouchFlow(k, start.Add(time.Second), 5, 500)
	}
	e2.CollectDueExports(start.Add(20 * time.Second))
	// Refresh keys 1..3 at T+25m so only key 0 is stale at T+35m, and call
	// storeIdleMarkerLocked directly at cap without running CollectDueExports sweep.
	for i := 1; i < 4; i++ {
		e2.TouchFlow(flowKeyForIndex19279(10000+i), start.Add(25*time.Minute), 5, 500)
	}
	e2.tracker.mu.Lock()
	ev, ex := e2.tracker.storeIdleMarkerLocked(flowKeyForIndex19279(10004), idleMarker{
		record:   FlowRecord{Packets: 9, Bytes: 900},
		lastSeen: start.Add(35 * time.Minute),
	}, start.Add(35*time.Minute))
	e2.tracker.mu.Unlock()
	if ev != 0 || ex != 1 {
		t.Fatalf("storeIdleMarkerLocked at cap with expired head = (ev=%d, ex=%d), want (0, 1)", ev, ex)
	}
	if e2.HasFlowState(flowKeyForIndex19279(10000)) {
		t.Fatal("expired head key 0 should have been reclaimed")
	}
	if !e2.HasFlowState(flowKeyForIndex19279(10004)) {
		t.Fatal("newly inserted key 4 should be present")
	}
}
