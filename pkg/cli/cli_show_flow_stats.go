package cli

import (
	"context"
	"fmt"

	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/dataplane/mgmtview"
	"github.com/psaab/xpf/pkg/diagcmd"
)

// cliSessionWalkLimiter bounds concurrent full-table session walks on the
// daemon-local CLI surface, sharing the process-wide diagcmd.SessionWalkLimiter
// with REST and gRPC (#19928).
var cliSessionWalkLimiter = diagcmd.SessionWalkLimiter

const cliSessionWalkCancelInterval = 1024

// cliSessionCountContext counts forward-only sessions via the context-aware
// management view (SessionCountContext) or an error-returning cancellable
// forward-only fallback walk, discarding partial totals on error or
// cancellation (#19928). It never masks panics to (0, 0).
func cliSessionCountContext(ctx context.Context, dp cliRuntime) (v4, v6 int, err error) {
	if dp == nil {
		return 0, 0, fmt.Errorf("dataplane not loaded")
	}
	if err := ctx.Err(); err != nil {
		return 0, 0, err
	}
	backend := mgmtview.Unwrap(dp)
	if backend == nil {
		return 0, 0, fmt.Errorf("dataplane not loaded")
	}
	if v4, v6, err, ok := mgmtview.SessionCountContext(ctx, backend); ok {
		if err != nil {
			return 0, 0, err
		}
		return v4, v6, nil
	}
	iterDP, ok := backend.(interface {
		IterateSessions(func(dataplane.SessionKey, dataplane.SessionValue) bool) error
		IterateSessionsV6(func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error
	})
	if !ok {
		return 0, 0, fmt.Errorf("dataplane session iteration unavailable")
	}
	visited := 0
	if err := iterDP.IterateSessions(func(_ dataplane.SessionKey, val dataplane.SessionValue) bool {
		visited++
		if visited%cliSessionWalkCancelInterval == 0 && ctx.Err() != nil {
			return false
		}
		if val.IsReverse == 0 {
			v4++
		}
		return true
	}); err != nil {
		if ctx.Err() != nil {
			return 0, 0, ctx.Err()
		}
		return 0, 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, 0, err
	}
	visited = 0
	if err := iterDP.IterateSessionsV6(func(_ dataplane.SessionKeyV6, val dataplane.SessionValueV6) bool {
		visited++
		if visited%cliSessionWalkCancelInterval == 0 && ctx.Err() != nil {
			return false
		}
		if val.IsReverse == 0 {
			v6++
		}
		return true
	}); err != nil {
		if ctx.Err() != nil {
			return 0, 0, ctx.Err()
		}
		return 0, 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, 0, err
	}
	return v4, v6, nil
}

// countSessionsBounded wires c.cmdCancel, acquires a shared session-walk
// limiter slot, executes cliSessionCountContext, and releases both the limiter
// slot and c.cmdCancel before returning so subsequent non-walk calls (such as
// GetMapStats) never pin a scan slot (#19928).
func (c *CLI) countSessionsBounded(parentCtx context.Context) (v4, v6 int, err error) {
	ctx, cancel := context.WithCancel(parentCtx)
	defer cancel()
	c.cmdMu.Lock()
	c.cmdCancel = cancel
	c.cmdMu.Unlock()
	defer func() {
		c.cmdMu.Lock()
		c.cmdCancel = nil
		c.cmdMu.Unlock()
	}()

	release, walkCtx, err := cliSessionWalkLimiter.AcquireCtx(ctx)
	if err != nil {
		return 0, 0, fmt.Errorf("session scan concurrency limit reached; retry shortly")
	}
	defer release()

	v4, v6, err = cliSessionCountContext(walkCtx, c.dp)
	if err != nil {
		return 0, 0, fmt.Errorf("session count failed: %w", err)
	}
	return v4, v6, nil
}

// showFlowStatistics displays flow statistics from BPF global counters.
func (c *CLI) showFlowStatistics() error {
	return c.showFlowStatisticsContext(context.Background())
}

func (c *CLI) showFlowStatisticsContext(parentCtx context.Context) error {
	if c.dp == nil || !c.dp.IsLoaded() {
		fmt.Println("Flow statistics: dataplane not loaded")
		return nil
	}

	// #15236 (A52-05) / #19928: "Current sessions" is table occupancy from
	// a bounded, cancellable, error-returning forward-only walk, not
	// create-minus-expire of locally created sessions. Fail visibly before
	// printing any numeric Current sessions count.
	v4Cur, v6Cur, err := c.countSessionsBounded(parentCtx)
	if err != nil {
		return err
	}

	// #17193 / #19929: one shared snapshot classifies every global counter
	// once and gates derived deltas/ratios on complete operand availability.
	// #3345: genuine read failures still warn below; #13274: known-unsourced
	// counters print "unavailable" without triggering the read-failed warning.
	snap := dataplane.ReadGlobalCounters(c.dp, dataplane.AllGlobalCounterIndexes()...)
	line := func(label string, idx uint32) {
		fmt.Printf("  %-30s %s\n", label, snap.FormatValue(idx))
	}

	screenDrops, screenDropsOK := snap.Value(dataplane.GlobalCtrScreenDrops)

	fmt.Println("Flow statistics:")
	fmt.Printf("  %-30s %d\n", "Current sessions:", v4Cur+v6Cur)
	if localDelta, ok := snap.LocalForwardingSessions(); ok {
		fmt.Printf("  %-30s %d\n", "Local forwarding sessions (created-closed):", localDelta)
	} else {
		fmt.Printf("  %-30s %s\n", "Local forwarding sessions (created-closed):", "unavailable")
	}
	line("Sessions created:", dataplane.GlobalCtrSessionsNew)
	line("Sessions closed:", dataplane.GlobalCtrSessionsClosed)
	fmt.Println()
	line("Packets received:", dataplane.GlobalCtrRxPackets)
	line("Packets transmitted:", dataplane.GlobalCtrTxPackets)
	line("Packets dropped:", dataplane.GlobalCtrDrops)
	line("Unknown VLAN drops:", dataplane.GlobalCtrUnknownVLANDrops)
	line("Destination MAC drops:", dataplane.GlobalCtrDstMACDrops)
	line("TC egress packets:", dataplane.GlobalCtrTCEgressPackets)
	fmt.Println()
	line("Policy deny:", dataplane.GlobalCtrPolicyDeny)
	line("NAT allocation failures:", dataplane.GlobalCtrNATAllocFail)
	line("NAT64 translations:", dataplane.GlobalCtrNAT64Xlate)
	line("Fabric redirects:", dataplane.GlobalCtrFabricRedirect)
	fmt.Println()
	line("Host-inbound allowed:", dataplane.GlobalCtrHostInbound)
	line("Host-inbound denied:", dataplane.GlobalCtrHostInboundDeny)

	// Flow cache (IPv4 + IPv6)
	if snap.ShowFlowCache() {
		fmt.Println()
		line("Flow cache hits:", dataplane.GlobalCtrFlowCacheHit)
		line("Flow cache misses:", dataplane.GlobalCtrFlowCacheMiss)
		line("Flow cache flushes:", dataplane.GlobalCtrFlowCacheFlush)
		line("Flow cache invalidations:", dataplane.GlobalCtrFlowCacheInvalidate)
		if hitRate, ok := snap.FlowCacheHitRate(); ok {
			fmt.Printf("  %-30s %.1f%%\n", "Flow cache hit rate:", hitRate)
		} else {
			fmt.Printf("  %-30s %s\n", "Flow cache hit rate:", "unavailable")
		}
	}

	// Screen drops breakdown
	if screenDropsOK && screenDrops > 0 {
		fmt.Println()
		fmt.Printf("  %-30s %d\n", "Screen drops (total):", screenDrops)

		// #3343: shared screen-reason table — session-limit now appears in the
		// detailed breakdown alongside the rest.
		for i := range dataplane.ScreenReasonCounters {
			rc := &dataplane.ScreenReasonCounters[i]
			if v, ok := snap.Value(rc.Index); ok && v > 0 {
				fmt.Printf("    %-28s %d\n", rc.Label+":", v)
			}
		}
	}

	// #3345: check AFTER all global-counter reads (incl. the screen breakdown
	// loop) so a failure on a late read is surfaced rather than printing a
	// stale 0.
	if snap.Err != nil {
		fmt.Printf("warning: global counter read failed (statistics may be incomplete): %v\n", snap.Err)
	}

	return nil
}
