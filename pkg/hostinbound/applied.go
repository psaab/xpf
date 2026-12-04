// Package hostinbound holds the presentation-free applied-state snapshot for
// the host-inbound nftables surface (`inet xpf_hostinbound`).
//
// It exists as a leaf package so pkg/daemon, pkg/api, pkg/grpcapi, and pkg/cli
// share ONE canonical Applied type and ONE ordered tri-state mapper
// (StateLabel) without duplicating snapshot structs or introducing circular
// dependencies (#7181, #17323).
package hostinbound

import "time"

// Canonical tri-state verdicts for the host-inbound nftables applied surface.
const (
	StateNotEstablished = "not-established"
	StateCurrent        = "current"
	StateStale          = "stale"
)

// Applied is the operator-facing APPLIED state of the host-inbound nftables
// surface (`inet xpf_hostinbound`), as opposed to the DESIRED posture rendered
// from config.
//
// WHY THIS IS NOT A BOOL. The underlying established latch is sticky-true: a
// failed render does NOT clear it, because the retained (atomic-untouched)
// generation may still be protecting. Only a successful teardown clears it.
// Pairing Established with LastApplyFailed separates:
//
//	not-established  — nothing has ever established host-inbound protection
//	current          — established and the most recent real render succeeded
//	stale            — established, but the latest render FAILED; the retained
//	                   generation covers only what it covered when it loaded
type Applied struct {
	// Known is true when a live daemon answered the query. A zero value
	// (IsKnown() == false) means no daemon answered and projections MUST
	// render nothing rather than claiming "not-established".
	Known bool

	// Established mirrors the sticky host-inbound established latch (#7181,
	// #16823): a real load or scoped fallback has established some
	// host-inbound protection at a generation. FALSE is the cold-boot /
	// torn-down case — nothing has ever protected, so a projection must NOT
	// report configured default-deny as being in force.
	Established bool

	// Generation counts SUCCESSFUL real installs. Zero means none has ever
	// completed, and it moves only on the success path.
	Generation uint64

	// LastApplyFailed is true when the most recent apply attempt failed.
	// Established && !LastApplyFailed is "current"; Established &&
	// LastApplyFailed is "stale".
	LastApplyFailed bool

	// LastFailureAt is when that failure happened; zero when the last attempt
	// succeeded.
	LastFailureAt time.Time

	// GapFenceActive reports that a fence table stands beside the real
	// host-inbound table (#5789 additive gap fence, #14356 pre-activation
	// fence, or #15221 retained gap table after delete failure).
	GapFenceActive bool

	// BarrierRetained reports that the #10751 early input barrier is still
	// standing because a pre-handoff hold is open (#16785).
	BarrierRetained bool

	// BarrierPendingDetail names the scopes holding the barrier (zone /
	// interface / family), empty when no hold is open.
	BarrierPendingDetail string
}

// IsKnown reports whether this snapshot carries a known daemon answer rather
// than the zero value returned when no daemon could be asked.
//
// Any populated state field implies a known snapshot even if a caller omitted
// Known: true in a struct literal; Known: true distinguishes a live cold-boot
// "not-established" snapshot from the zero value.
func (a Applied) IsKnown() bool {
	return a.Known || a.Established || a.Generation != 0 || a.LastApplyFailed ||
		!a.LastFailureAt.IsZero() || a.GapFenceActive || a.BarrierRetained ||
		a.BarrierPendingDetail != ""
}

// Current reports whether the applied surface is both established and not
// standing on a failed render. It is the single yes/no predicate — NOT
// Established, which is sticky.
func (a Applied) Current() bool {
	return a.Established && !a.LastApplyFailed
}

// StateLabel renders the ordered tri-state verdict.
//
// The arm ORDER is load-bearing. Established is STICKY-TRUE — a failed render
// does not clear it, because the retained generation may still be protecting —
// so testing it first and returning "current" would report a box whose latest
// render failed as healthy.
func (a Applied) StateLabel() string {
	switch {
	case !a.Established:
		return StateNotEstablished
	case a.LastApplyFailed:
		return StateStale
	default:
		return StateCurrent
	}
}

// LastFailureUnixSec returns LastFailureAt as Unix seconds, or 0 when zero.
func (a Applied) LastFailureUnixSec() int64 {
	if a.LastFailureAt.IsZero() {
		return 0
	}
	return a.LastFailureAt.Unix()
}
