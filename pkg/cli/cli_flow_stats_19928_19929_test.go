package cli

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/diagcmd"
)

type walkStatsCLIDP struct {
	dataplane.DataPlane
	v4Entries  []dataplane.SessionValue
	v4Err      error
	v6Entries  []dataplane.SessionValueV6
	v6Err      error
	counters   map[uint32]uint64
	ctrErrs    map[uint32]error
	onMapStats func()
}

func (d *walkStatsCLIDP) GetMapStats() []dataplane.MapStats {
	if d.onMapStats != nil {
		d.onMapStats()
	}
	return nil
}

func (d *walkStatsCLIDP) IsLoaded() bool { return true }

func (d *walkStatsCLIDP) ReadGlobalCounter(idx uint32) (uint64, error) {
	if err, ok := d.ctrErrs[idx]; ok {
		return 0, err
	}
	return d.counters[idx], nil
}

func (d *walkStatsCLIDP) IterateSessions(fn func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
	for i, val := range d.v4Entries {
		if !fn(dataplane.SessionKey{SrcPort: uint16(i + 1)}, val) {
			return nil
		}
	}
	return d.v4Err
}

func (d *walkStatsCLIDP) IterateSessionsV6(fn func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
	for i, val := range d.v6Entries {
		if !fn(dataplane.SessionKeyV6{SrcPort: uint16(i + 1)}, val) {
			return nil
		}
	}
	return d.v6Err
}

func TestShowFlowStatisticsIncompleteWalkFailsNoCount_19928(t *testing.T) {
	t.Run("mid-walk iterator error fails without printing numeric Current sessions", func(t *testing.T) {
		dp := &walkStatsCLIDP{
			v4Entries: []dataplane.SessionValue{
				{IsReverse: 0},
				{IsReverse: 0},
			},
			v4Err: errors.New("map iteration interrupted"),
		}
		c := &CLI{dp: dp}
		var runErr error
		out := captureStdout(t, func() {
			runErr = c.showFlowStatistics()
		})
		if runErr == nil || !strings.Contains(runErr.Error(), "map iteration interrupted") {
			t.Fatalf("showFlowStatistics() err = %v, want iterator error", runErr)
		}
		if strings.Contains(out, "Current sessions:") {
			t.Fatalf("failed walk must not print numeric Current sessions; got:\n%s", out)
		}
	})

	t.Run("complete two-forward one-reverse walk returns 2", func(t *testing.T) {
		dp := &walkStatsCLIDP{
			v4Entries: []dataplane.SessionValue{
				{IsReverse: 0},
				{IsReverse: 1},
			},
			v6Entries: []dataplane.SessionValueV6{
				{IsReverse: 0},
			},
		}
		c := &CLI{dp: dp}
		var runErr error
		out := captureStdout(t, func() {
			runErr = c.showFlowStatistics()
		})
		if runErr != nil {
			t.Fatalf("showFlowStatistics() err = %v", runErr)
		}
		if !strings.Contains(out, "Current sessions:") || !strings.Contains(out, "Current sessions:              2") {
			t.Fatalf("expected Current sessions: 2, got:\n%s", out)
		}
	})

	t.Run("cancelled context aborts walk visibly", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		dp := &walkStatsCLIDP{
			v4Entries: []dataplane.SessionValue{{IsReverse: 0}},
		}
		c := &CLI{dp: dp}
		var runErr error
		out := captureStdout(t, func() {
			runErr = c.showFlowStatisticsContext(ctx)
		})
		if !errors.Is(runErr, context.Canceled) {
			t.Fatalf("showFlowStatisticsContext(canceled) err = %v, want context.Canceled", runErr)
		}
		if strings.Contains(out, "Current sessions:") {
			t.Fatalf("cancelled walk must not print Current sessions; got:\n%s", out)
		}
	})

	t.Run("bounded by shared session walk limiter", func(t *testing.T) {
		orig := cliSessionWalkLimiter
		cliSessionWalkLimiter = diagcmd.NewLimiter(1)
		t.Cleanup(func() { cliSessionWalkLimiter = orig })
		release, err := cliSessionWalkLimiter.Acquire()
		if err != nil {
			t.Fatalf("Acquire: %v", err)
		}
		defer release()

		c := &CLI{dp: &walkStatsCLIDP{}}
		var runErr error
		out := captureStdout(t, func() {
			runErr = c.showFlowStatistics()
		})
		if runErr == nil || !strings.Contains(runErr.Error(), "concurrency limit") {
			t.Fatalf("expected limiter refusal error, got %v", runErr)
		}
		if strings.Contains(out, "Current sessions:") {
			t.Fatalf("refused walk must not print Current sessions; got:\n%s", out)
		}
	})

	t.Run("showStatistics detail fails on walk error, honors cancellation, and releases limiter before GetMapStats", func(t *testing.T) {
		orig := cliSessionWalkLimiter
		cliSessionWalkLimiter = diagcmd.NewLimiter(1)
		t.Cleanup(func() { cliSessionWalkLimiter = orig })

		dpErr := &walkStatsCLIDP{
			v4Entries: []dataplane.SessionValue{{IsReverse: 0}},
			v4Err:     errors.New("detail walk interrupted"),
		}
		cErr := &CLI{dp: dpErr}
		var runErr error
		out := captureStdout(t, func() {
			runErr = cErr.showStatistics(true)
		})
		if runErr == nil || !strings.Contains(runErr.Error(), "detail walk interrupted") {
			t.Fatalf("showStatistics(true) err = %v, want iterator error", runErr)
		}
		if strings.Contains(out, "Active sessions:") {
			t.Fatalf("failed detail walk must not print Active sessions:\n%s", out)
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		cCancel := &CLI{dp: &walkStatsCLIDP{v4Entries: []dataplane.SessionValue{{IsReverse: 0}}}}
		captureStdout(t, func() {
			runErr = cCancel.showStatisticsContext(ctx, true)
		})
		if !errors.Is(runErr, context.Canceled) {
			t.Fatalf("showStatisticsContext(canceled, true) err = %v, want context.Canceled", runErr)
		}

		// Limiter slot must already be released when GetMapStats executes.
		inFlightDuringMapStats := -1
		dpOK := &walkStatsCLIDP{
			v4Entries: []dataplane.SessionValue{{IsReverse: 0}},
			onMapStats: func() {
				inFlightDuringMapStats = cliSessionWalkLimiter.InFlight()
			},
		}
		cOK := &CLI{dp: dpOK}
		captureStdout(t, func() {
			runErr = cOK.showStatistics(true)
		})
		if runErr != nil {
			t.Fatalf("showStatistics(true) err = %v", runErr)
		}
		if inFlightDuringMapStats != 0 {
			t.Fatalf("session walk limiter still held during GetMapStats (InFlight=%d, want 0)", inFlightDuringMapStats)
		}
	})

	t.Run("cliSessionCountContext discards partial counts when SessionCountContext returns an error", func(t *testing.T) {
		dp := &partialErrCountContextDP{}
		v4, v6, err := cliSessionCountContext(context.Background(), dp)
		if err == nil {
			t.Fatal("expected error from SessionCountContext")
		}
		if v4 != 0 || v6 != 0 {
			t.Fatalf("partial counts leaked on error: got (%d, %d), want (0, 0)", v4, v6)
		}
	})
}

type partialErrCountContextDP struct {
	dataplane.DataPlane
}

func (d *partialErrCountContextDP) IsLoaded() bool { return true }
func (d *partialErrCountContextDP) SessionCountContext(context.Context) (int, int, error) {
	return 7, 3, errors.New("partial walk failed")
}

func TestShowFlowStatisticsDerivedCountersUnavailableOnError_19929(t *testing.T) {
	t.Run("failed misses and closes render unavailable instead of fabricated 100% or inflated delta", func(t *testing.T) {
		dp := &walkStatsCLIDP{
			counters: map[uint32]uint64{
				dataplane.GlobalCtrSessionsNew:  12,
				dataplane.GlobalCtrFlowCacheHit: 40,
			},
			ctrErrs: map[uint32]error{
				dataplane.GlobalCtrSessionsClosed: errors.New("closes lookup failed"),
				dataplane.GlobalCtrFlowCacheMiss:  errors.New("misses lookup failed"),
			},
		}
		c := &CLI{dp: dp}
		out := captureStdout(t, func() {
			if err := c.showFlowStatistics(); err != nil {
				t.Fatalf("showFlowStatistics: %v", err)
			}
		})
		if !strings.Contains(out, "Local forwarding sessions (created-closed): unavailable") {
			t.Fatalf("expected unavailable local forwarding sessions on failed closes read:\n%s", out)
		}
		if !strings.Contains(out, "Flow cache hit rate:           unavailable") {
			t.Fatalf("expected unavailable flow cache hit rate on failed misses read:\n%s", out)
		}
		if strings.Contains(out, "100.0%") {
			t.Fatalf("must not fabricate 100.0%% hit rate when misses read failed:\n%s", out)
		}
		if !strings.Contains(out, "warning: global counter read failed") {
			t.Fatalf("expected trailing global counter read warning:\n%s", out)
		}
	})

	t.Run("valid zero closes and misses retain exact derived values", func(t *testing.T) {
		dp := &walkStatsCLIDP{
			counters: map[uint32]uint64{
				dataplane.GlobalCtrSessionsNew:    12,
				dataplane.GlobalCtrSessionsClosed: 0,
				dataplane.GlobalCtrFlowCacheHit:   40,
				dataplane.GlobalCtrFlowCacheMiss:  0,
			},
		}
		c := &CLI{dp: dp}
		out := captureStdout(t, func() {
			if err := c.showFlowStatistics(); err != nil {
				t.Fatalf("showFlowStatistics: %v", err)
			}
		})
		if !strings.Contains(out, "Local forwarding sessions (created-closed): 12") {
			t.Fatalf("expected valid zero closes delta 12:\n%s", out)
		}
		if !strings.Contains(out, "Flow cache hit rate:           100.0%") {
			t.Fatalf("expected valid zero misses hit rate 100.0%%:\n%s", out)
		}
		if strings.Contains(out, "warning:") {
			t.Fatalf("unexpected warning on clean zero reads:\n%s", out)
		}
	})
}
