package ra

import (
	"math"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// timeNowForRA is the clock for delegated-prefix expiry decay in buildRA;
// a var so tests can pin it, production is time.Now (#15057).
var timeNowForRA = time.Now

// monoNowForRA is an optional monotonic-clock override for tests that decouple
// wall-clock steps from monotonic elapsed time (#19523). Nil in production and
// ordinary tests, where monotonic time is read directly from timeNowForRA().
var monoNowForRA func() (int64, bool)

func currentRAMonoNanos(now time.Time) (int64, bool) {
	if monoNowForRA != nil {
		return monoNowForRA()
	}
	return config.MonotonicExpiryNanos(now)
}

// subMonoSaturating returns a - b as a time.Duration, saturating at
// math.MaxInt64 / math.MinInt64 instead of wrapping on signed int64 overflow
// (matching Go's runtime/time subMono semantics, #19523).
func subMonoSaturating(a, b int64) time.Duration {
	d := a - b
	if (a > b && d < 0) || (a < b && d > 0) {
		if a > b {
			return math.MaxInt64
		}
		return math.MinInt64
	}
	return time.Duration(d)
}

// prefixRemaining computes the remaining lifetime for a delegated prefix.
// When both the prefix expiry and now carry monotonic readings, decay runs on
// the monotonic clock so forward or backward wall-clock steps leave advertised
// RA lifetimes invariant (#19523). Falls back to wall-clock UnixNano when
// either side lacks a monotonic reading (legacy callers, wall-only test clocks);
// if only monotonic expiry was set with wallNano == 0 under a wall-only clock,
// fails closed (0) rather than synthesizing a 1970-01-01 wall deadline.
func prefixRemaining(monoNanos int64, monoSet bool, wallNano int64, now time.Time) time.Duration {
	if monoSet {
		if nowMono, ok := currentRAMonoNanos(now); ok {
			return subMonoSaturating(monoNanos, nowMono)
		}
		if wallNano == 0 {
			return 0
		}
	}
	return time.Unix(0, wallNano).Sub(now)
}

// resolvePrefixLifetimes computes the on-wire Valid and Preferred lifetimes
// (in seconds) for a PIO, returning include=false when a finite valid expiry
// has elapsed. Both valid and preferred expiries are evaluated independently so
// a prefix with infinite ValidLifetime (0xFFFFFFFF, RFC 8415 §21.22) and finite
// PreferredLifetime still decays its preferred lifetime monotonically to 0
// (#15057, #19523). Decayed lifetimes are also defense-in-depth capped to the
// granted finite lifetime when present so wall-only fallback can never inflate
// above the granted value (or promote 0xFFFFFFFE to infinite 0xFFFFFFFF).
func resolvePrefixLifetimes(pfx *config.RAPrefix) (validLife, prefLife int64, include bool) {
	hasValidExp := pfx.ValidExpiresAtMonoSet || pfx.ValidExpiresAt != 0
	hasPrefExp := pfx.PreferredExpiresAtMonoSet || pfx.PreferredExpiresAt != 0

	var now time.Time
	if hasValidExp || hasPrefExp {
		now = timeNowForRA()
	}

	if hasValidExp {
		validRem := prefixRemaining(pfx.ValidExpiresAtMono, pfx.ValidExpiresAtMonoSet, pfx.ValidExpiresAt, now)
		validRem = validRem / time.Second * time.Second
		if validRem <= 0 {
			return 0, 0, false
		}
		validLife = int64(validRem / time.Second)
		if pfx.ValidLifetime > 0 && int64(pfx.ValidLifetime) < math.MaxUint32 && validLife > int64(pfx.ValidLifetime) {
			validLife = int64(pfx.ValidLifetime)
		}
	} else {
		validLife = int64(pfx.ValidLifetime)
		if validLife <= 0 {
			validLife = defaultValidLifetime
		}
	}

	if hasPrefExp {
		prefRem := prefixRemaining(pfx.PreferredExpiresAtMono, pfx.PreferredExpiresAtMonoSet, pfx.PreferredExpiresAt, now)
		prefRem = prefRem / time.Second * time.Second
		if prefRem < 0 {
			prefRem = 0
		}
		prefLife = int64(prefRem / time.Second)
		if pfx.PreferredLifeSet && pfx.PreferredLife >= 0 && int64(pfx.PreferredLife) < math.MaxUint32 && prefLife > int64(pfx.PreferredLife) {
			prefLife = int64(pfx.PreferredLife)
		}
	} else {
		// #14606: an explicitly-set preferred lifetime (PreferredLifeSet)
		// is honored verbatim, including 0 = deprecated (RFC 8415 §21.22 /
		// RFC 4862 §5.5.4). Only an unset or negative preferred life falls
		// back to the 7-day default.
		prefLife = int64(pfx.PreferredLife)
		if prefLife < 0 || (prefLife == 0 && !pfx.PreferredLifeSet) {
			prefLife = defaultPreferredLifetime
		}
	}

	// #12193: saturate each PIO lifetime at its 32-bit wire maximum before
	// converting seconds to time.Duration, then enforce RFC 4861 §4.6.2
	// prefLife <= validLife on the final values.
	validLife = clampPIOSeconds12193(validLife)
	prefLife = clampPIOSeconds12193(prefLife)
	if prefLife > validLife {
		prefLife = validLife
	}
	return validLife, prefLife, true
}
