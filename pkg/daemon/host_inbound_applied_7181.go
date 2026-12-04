package daemon

import (
	"time"

	"github.com/psaab/xpf/pkg/hostinbound"
)

// #15264: the latch is also reconciled against kernel truth by the low-rate
// recheck in host_kernel_truth_15264.go — an out-of-band `nft flush ruleset`
// that removes an established table marks the state stale (LastApplyFailed)
// instead of leaving it Current until the next apply. #16823: that drift
// also clears the day-2 retention latch (hostInboundEnforced) and coverage
// sets so a failed re-apply fences; Established below is therefore backed
// by the separate sticky hostInboundEstablished15264 bit, NOT by
// hostInboundEnforced, and stays true (Stale) until a real install succeeds
// or a daemon teardown clears it.

// HostInboundAppliedState aliases the single presentation-free applied-state
// type in pkg/hostinbound (#7181, #17323) so pkg/daemon, pkg/api, pkg/grpcapi,
// and pkg/cli carry the exact same struct without duplicated snapshot types or
// per-frontend conversion closures.
type HostInboundAppliedState = hostinbound.Applied

// HostInboundApplied returns the applied-state latch for the host-inbound
// nftables surface.
//
// Safe on a nil receiver (returns the zero value with Known==false, i.e.
// "nothing claimed"), because callers reach it from projection paths that run
// before or without a daemon in tests. The zero value is the SAFE default: it
// claims nothing.
func (d *Daemon) HostInboundApplied() hostinbound.Applied {
	if d == nil {
		return hostinbound.Applied{}
	}
	st := hostinbound.Applied{
		Known:           true,
		Established:     d.hostInboundEnforced.Load() || d.hostInboundEstablished15264.Load(),
		Generation:      d.hostInboundApplyGen.Load(),
		LastApplyFailed: d.hostInboundLastApplyFailed.Load(),
		GapFenceActive:  d.hostInboundGapFenceActive.Load(),
	}
	if at := d.hostInboundLastFailureUnixNano.Load(); at != 0 {
		st.LastFailureAt = time.Unix(0, at)
	}
	if since, detail := d.earlyInputBarrierHoldSnapshot(); !d.earlyInputHandoffDone.Load() && !since.IsZero() {
		st.BarrierRetained = true
		st.BarrierPendingDetail = detail
	}
	return st
}

// noteHostInboundApplyFailed records that an apply attempt failed. The retained
// generation is unchanged and may still be protecting, which is why this sets a
// STALENESS flag rather than clearing Established.
func (d *Daemon) noteHostInboundApplyFailed(now time.Time) {
	d.hostInboundLastApplyFailed.Store(true)
	d.hostInboundLastFailureUnixNano.Store(now.UnixNano())
}

// noteHostInboundApplySucceeded records a successful real install: the
// generation advances, the staleness flag and its timestamp clear, and any gap
// fence is no longer active because the real table now covers the desired set.
// #16823: it also re-arms the sticky established bit — belt-and-braces for
// any success path that did not pass an enforced Store(true) site.
func (d *Daemon) noteHostInboundApplySucceeded() {
	d.hostInboundApplyGen.Add(1)
	d.hostInboundLastApplyFailed.Store(false)
	d.hostInboundLastFailureUnixNano.Store(0)
	d.hostInboundGapFenceActive.Store(false)
	d.hostInboundEstablished15264.Store(true)
}
