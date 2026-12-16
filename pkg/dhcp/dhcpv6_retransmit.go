package dhcp

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"sync/atomic"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/dhcpv6/nclient6"
)

const (
	// RFC 8415 §21.9: Elapsed Time is encoded in hundredths of a second
	// (centiseconds) as an unsigned 16-bit integer, saturating at 0xffff.
	v6ElapsedTimeUnit = 10 * time.Millisecond
	v6MaxElapsedUnits = 0xffff
	v6MaxElapsedTime  = v6MaxElapsedUnits * v6ElapsedTimeUnit // 655.35s

	// v6AdvertiseCollectionTime is the RFC 8415 §18.2.1 first-RT ADVERTISE
	// collection window (SOL_TIMEOUT = 1s, #10858).
	v6AdvertiseCollectionTime = time.Second

	// RFC 8415 §7.6 transmission and retransmission parameters.
	v6SolicitIRT     = v6AdvertiseCollectionTime // SOL_TIMEOUT
	v6SolicitMRT     = 3600 * time.Second        // SOL_MAX_RT
	v6RequestIRT     = time.Second               // REQ_TIMEOUT
	v6RequestMRT     = 30 * time.Second          // REQ_MAX_RT
	v6RequestMRC     = 10                        // REQ_MAX_RC
	v6RenewIRT       = 10 * time.Second          // REN_TIMEOUT
	v6RenewMRT       = 600 * time.Second         // REN_MAX_RT
	v6RebindIRT      = 10 * time.Second          // REB_TIMEOUT
	v6RebindMRT      = 600 * time.Second         // REB_MAX_RT
	v6InfoRequestIRT = time.Second               // INF_TIMEOUT
	v6InfoRequestMRT = 3600 * time.Second        // INF_MAX_RT

	// v6ClientStepTimeout exceeds any single RFC 8415 RT (including +10%
	// jitter on SOL_MAX_RT = 3960s) so nclient6's internal retry timer never
	// fires before our per-step context and resends a stale OptElapsedTime.
	v6ClientStepTimeout = 2 * time.Hour

	// v6SolicitExchangeTimeout and v6StatelessExchangeTimeout cap SOLICIT and
	// stateless Information-Request (neither has a finite RFC 8415 MRC/MRD).
	// Stateful RENEW/REBIND/REQUEST are bounded by T2, lease expiry, and
	// REQ_MAX_RC=10 respectively (#20383).
	v6SolicitExchangeTimeout   = 30 * time.Second
	v6StatelessExchangeTimeout = 30 * time.Second
)

// v6RetransmitPolicy parameterizes RFC 8415 §15 exponential backoff and timing
// for a single DHCPv6 client message exchange (#19383). Zero function fields
// default to time.Now, context.WithTimeout, and RFC 8415 §15 uniform jitter;
// tests inject deterministic clocks/timers without wall-clock sleeps.
type v6RetransmitPolicy struct {
	irt   time.Duration // initial retransmission time (IRT)
	mrt   time.Duration // maximum retransmission time (MRT); 0 = unbounded
	mrc   int           // maximum retransmission count (MRC); 0 = unbounded
	mrd   time.Duration // maximum retransmission duration (MRD); 0 = unbounded
	now   func() time.Time
	after func(time.Duration) <-chan time.Time
	// randUnit returns a value in [-1, 1] scaled by 0.1 to form RFC 8415 §15
	// RAND in [-0.1, +0.1] (or [0, +0.1] for the first SOLICIT RT per §18.2.1).
	randUnit func() float64
}

// v6SolicitRetransmitPolicy returns the RFC 8415 §18.2.1 SOLICIT policy.
func v6SolicitRetransmitPolicy() v6RetransmitPolicy {
	return v6RetransmitPolicy{
		irt: v6SolicitIRT,
		mrt: v6SolicitMRT,
	}
}

// v6RequestRetransmitPolicy returns the RFC 8415 §18.2.2 REQUEST policy.
func v6RequestRetransmitPolicy() v6RetransmitPolicy {
	return v6RetransmitPolicy{
		irt: v6RequestIRT,
		mrt: v6RequestMRT,
		mrc: v6RequestMRC,
	}
}

// v6RenewRetransmitPolicy returns the RFC 8415 §18.2.4 RENEW or §18.2.5 REBIND
// policy.
func v6RenewRetransmitPolicy(rebind bool) v6RetransmitPolicy {
	if rebind {
		return v6RetransmitPolicy{
			irt: v6RebindIRT,
			mrt: v6RebindMRT,
		}
	}
	return v6RetransmitPolicy{
		irt: v6RenewIRT,
		mrt: v6RenewMRT,
	}
}

// v6InfoRequestRetransmitPolicy returns the RFC 8415 §18.2.6
// INFORMATION-REQUEST policy.
func v6InfoRequestRetransmitPolicy() v6RetransmitPolicy {
	return v6RetransmitPolicy{
		irt: v6InfoRequestIRT,
		mrt: v6InfoRequestMRT,
	}
}

func (p v6RetransmitPolicy) currentTime() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

func (p v6RetransmitPolicy) jitterFactor(positiveOnly bool) float64 {
	var u float64
	if p.randUnit != nil {
		u = p.randUnit()
		if u < -1 {
			u = -1
		} else if u > 1 {
			u = 1
		}
	} else if positiveOnly {
		// Strictly > 0 in (0, 1] so the first SOLICIT RT > IRT (§18.2.1).
		u = 1.0 - rand.Float64()
	} else {
		u = rand.Float64()*2.0 - 1.0
	}
	if positiveOnly && u < 0 {
		u = -u
	}
	return 0.1 * u
}

func (p v6RetransmitPolicy) initialRT(solicitFirst bool) time.Duration {
	irt := p.irt
	if irt <= 0 {
		irt = time.Second
	}
	delta := time.Duration(p.jitterFactor(solicitFirst) * float64(irt))
	rt := irt + delta
	if solicitFirst && p.randUnit == nil && rt <= irt {
		rt = irt + time.Millisecond
	}
	if rt <= 0 {
		return irt
	}
	return rt
}

func (p v6RetransmitPolicy) nextRT(prev time.Duration) time.Duration {
	if prev <= 0 {
		return p.initialRT(false)
	}
	const maxSafePrev = time.Duration(math.MaxInt64 / 3)
	var rt time.Duration
	if prev > maxSafePrev {
		if p.mrt > 0 {
			rt = p.mrt + time.Duration(p.jitterFactor(false)*float64(p.mrt))
		} else {
			rt = maxSafePrev
		}
	} else {
		rt = 2*prev + time.Duration(p.jitterFactor(false)*float64(prev))
		if p.mrt > 0 && rt > p.mrt {
			rt = p.mrt + time.Duration(p.jitterFactor(false)*float64(p.mrt))
		}
	}
	if rt <= 0 {
		return 1
	}
	return rt
}

// v6ClampElapsedTime converts elapsed into the exact centisecond duration
// representable in an RFC 8415 §21.9 Elapsed Time option: negative values clamp
// to 0 and values >= 655.35s saturate at 0xffff (655350ms) so insomniacslk/dhcp's
// uint16 wire encoder cannot wrap back to 0 (#19383).
func v6ClampElapsedTime(elapsed time.Duration) time.Duration {
	if elapsed <= 0 {
		return 0
	}
	units := elapsed / v6ElapsedTimeUnit
	if units >= v6MaxElapsedUnits {
		return v6MaxElapsedTime
	}
	return units * v6ElapsedTimeUnit
}

// v6SetElapsedTime updates msg's OptionElapsedTime in place without altering
// msg.TransactionID or adding duplicate options.
func v6SetElapsedTime(msg *dhcpv6.Message, elapsed time.Duration) {
	msg.UpdateOption(dhcpv6.OptElapsedTime(v6ClampElapsedTime(elapsed)))
}

// v6RunStepWithTimeout executes one SendAndRead step bounded by both ctx and
// stepWait. When afterFn is nil (production), it uses context.WithTimeout; when
// afterFn is supplied by tests, it cancels a child context when afterFn fires.
// Parent ctx cancellation/deadline always takes precedence over step timeout.
func v6RunStepWithTimeout(
	ctx context.Context,
	stepWait time.Duration,
	afterFn func(time.Duration) <-chan time.Time,
	fn func(context.Context) (*dhcpv6.Message, error),
) (resp *dhcpv6.Message, timedOut bool, err error) {
	if afterFn == nil {
		stepCtx, cancel := context.WithTimeout(ctx, stepWait)
		defer cancel()
		resp, err = fn(stepCtx)
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, true, nil
		}
		return resp, false, err
	}

	stepCtx, cancel := context.WithCancel(ctx)
	timerCh := afterFn(stepWait)
	var stepExpired atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-timerCh:
			stepExpired.Store(true)
			cancel()
		case <-stepCtx.Done():
		}
	}()
	resp, err = fn(stepCtx)
	cancel()
	<-done
	if ctx.Err() != nil {
		return nil, false, ctx.Err()
	}
	if stepExpired.Load() && errors.Is(err, context.Canceled) {
		return nil, true, nil
	}
	return resp, false, err
}

// v6SendAndRead transmits msg on client using RFC 8415 §15 exponential backoff,
// keeping msg.TransactionID constant across every retransmission while updating
// OptElapsedTime (0 on the initial send, monotonic centiseconds saturated at
// 0xffff on retries, RFC 8415 §21.9) (#19383). Callers must construct client
// with nclient6.WithRetry(1) and nclient6.WithTimeout(v6ClientStepTimeout) so
// nclient6 does not retransmit stale OptElapsedTime bytes internally.
func v6SendAndRead(
	ctx context.Context,
	client *nclient6.Client,
	dest *net.UDPAddr,
	msg *dhcpv6.Message,
	match nclient6.Matcher,
	policy v6RetransmitPolicy,
) (*dhcpv6.Message, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	msg.Options.Del(dhcpv6.OptionElapsedTime)
	start := policy.currentTime()
	var rt time.Duration

	for attempt := 0; policy.mrc <= 0 || attempt < policy.mrc; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var elapsed time.Duration
		if attempt > 0 {
			elapsed = policy.currentTime().Sub(start)
			if policy.mrd > 0 && elapsed >= policy.mrd {
				return nil, nclient6.ErrNoResponse
			}
		}
		v6SetElapsedTime(msg, elapsed)

		if attempt == 0 {
			rt = policy.initialRT(false)
		} else {
			rt = policy.nextRT(rt)
		}
		stepWait := rt
		if policy.mrd > 0 {
			rem := policy.mrd - elapsed
			if rem <= 0 {
				return nil, nclient6.ErrNoResponse
			}
			if stepWait > rem {
				stepWait = rem
			}
		}

		resp, timedOut, err := v6RunStepWithTimeout(ctx, stepWait, policy.after, func(stepCtx context.Context) (*dhcpv6.Message, error) {
			return client.SendAndRead(stepCtx, dest, msg, match)
		})
		if err != nil {
			return nil, err
		}
		if !timedOut {
			return resp, nil
		}
	}
	return nil, nclient6.ErrNoResponse
}

// v6ExchangeContext returns the exchange-level context for a DHCPv6 wire
// exchange (#20383). Stateless Information-Request has no RFC 8415 MRC/MRD and
// keeps the 30s timeout; stateful RENEW, REBIND, REQUEST, and SOLICIT->REQUEST
// inherit exchangeCtx directly so RENEW runs to T2 with REN_MAX_RT=600s, REBIND
// runs to lease expiry with REB_MAX_RT=600s, and REQUEST can reach REQ_MAX_RC=10.
// The SOLICIT phase itself is bounded by v6SolicitExchangeTimeout inside
// v6Acquire so an unanswered initial acquisition still retries cleanly.
func v6ExchangeContext(exchangeCtx context.Context, _ dhcpExchangeMode, stateless bool) (context.Context, context.CancelFunc) {
	if stateless {
		return context.WithTimeout(exchangeCtx, v6StatelessExchangeTimeout)
	}
	return exchangeCtx, func() {}
}

// v6Acquire attempts rapid commit first and otherwise collects Advertises
// during the first RT for RFC 8415 Preference selection (#10858). Preference
// 255 or a valid rapid-commit Reply is accepted immediately. If no valid
// Advertise or rapid-commit Reply arrives within the first RT, v6Acquire
// retransmits the SAME SOLICIT (constant TransactionID, monotonically updated
// OptElapsedTime, RFC 8415 §15/§16.1/§18.2.1/§21.9) on the same socket and
// accepts the first valid Advertise or rapid-commit Reply immediately (#19383).
// Only the SOLICIT phase carries the 30s MRD so a subsequent REQUEST can reach
// REQ_MAX_RC=10 without a premature 30s cutoff (#20383).
func v6Acquire(ctx context.Context, client *nclient6.Client, modifiers []dhcpv6.Modifier) (*dhcpv6.Message, error) {
	solPolicy := v6SolicitRetransmitPolicy()
	solPolicy.mrd = v6SolicitExchangeTimeout
	return v6AcquireWithPolicy(ctx, client, modifiers, solPolicy, v6RequestRetransmitPolicy())
}

// v6AcquireWithPolicy runs v6Acquire with explicit SOLICIT and REQUEST
// retransmission policies so tests can exercise delayed responses, backoff,
// and Elapsed Time progression deterministically (#19383).
func v6AcquireWithPolicy(
	ctx context.Context,
	client *nclient6.Client,
	modifiers []dhcpv6.Modifier,
	solicitPolicy v6RetransmitPolicy,
	requestPolicy v6RetransmitPolicy,
) (*dhcpv6.Message, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	solicit, err := dhcpv6.NewSolicit(client.InterfaceAddr(), modifiers...)
	if err != nil {
		return nil, fmt.Errorf("build SOLICIT: %w", err)
	}
	dhcpv6.WithRapidCommit(solicit)
	solicit.Options.Del(dhcpv6.OptionElapsedTime)

	start := solicitPolicy.currentTime()
	var (
		rt         time.Duration
		advertises []*dhcpv6.Message
		best       *dhcpv6.Message
	)

	for attempt := 0; solicitPolicy.mrc <= 0 || attempt < solicitPolicy.mrc; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var elapsed time.Duration
		if attempt > 0 {
			elapsed = solicitPolicy.currentTime().Sub(start)
			if solicitPolicy.mrd > 0 && elapsed >= solicitPolicy.mrd {
				return nil, nclient6.ErrNoResponse
			}
		}
		v6SetElapsedTime(solicit, elapsed)

		if attempt == 0 {
			rt = solicitPolicy.initialRT(true)
		} else {
			rt = solicitPolicy.nextRT(rt)
		}
		stepWait := rt
		if solicitPolicy.mrd > 0 {
			rem := solicitPolicy.mrd - elapsed
			if rem <= 0 {
				return nil, nclient6.ErrNoResponse
			}
			if stepWait > rem {
				stepWait = rem
			}
		}

		collectFirstRT := attempt == 0
		matcher := func(resp *dhcpv6.Message) bool {
			if v6ReplyMatches(solicit, resp, nil) {
				return true
			}
			if !v6AdvertiseMatches(solicit, resp) {
				return false
			}
			advertises = append(advertises, resp)
			if !collectFirstRT {
				return true
			}
			return v6AdvertisePreference(resp) == 255
		}

		resp, timedOut, err := v6RunStepWithTimeout(ctx, stepWait, solicitPolicy.after, func(stepCtx context.Context) (*dhcpv6.Message, error) {
			return client.SendAndRead(stepCtx, nclient6.AllDHCPRelayAgentsAndServers, solicit, matcher)
		})
		if err != nil {
			return nil, err
		}
		if !timedOut {
			if resp != nil && resp.MessageType == dhcpv6.MessageTypeReply {
				return resp, nil
			}
			best = v6SelectAdvertise(advertises)
			if best == nil && resp != nil && resp.MessageType == dhcpv6.MessageTypeAdvertise {
				best = resp
			}
			break
		}
		if len(advertises) > 0 {
			best = v6SelectAdvertise(advertises)
			break
		}
	}

	if best == nil {
		return nil, nclient6.ErrNoResponse
	}
	request, err := dhcpv6.NewRequestFromAdvertise(best, modifiers...)
	if err != nil {
		return nil, fmt.Errorf("build REQUEST from selected ADVERTISE: %w", err)
	}
	return v6SendAndRead(ctx, client, nclient6.AllDHCPRelayAgentsAndServers, request,
		func(resp *dhcpv6.Message) bool {
			return v6ReplyMatches(request, resp, best.Options.ServerID())
		}, requestPolicy)
}

// earliestUnexpiredPDExpiry returns the shortest positive remaining duration
// until an unexpired delegated prefix expires at now, or (0, false) if none
// have a finite future expiry (#20383).
func earliestUnexpiredPDExpiry(pds []DelegatedPrefix, now time.Time) (time.Duration, bool) {
	var (
		earliest time.Duration
		found    bool
	)
	for _, dp := range pds {
		exp := dp.ExpiresAt()
		if exp.IsZero() {
			continue
		}
		rem := exp.Sub(now)
		if rem <= 0 {
			continue
		}
		if !found || rem < earliest {
			earliest = rem
			found = true
		}
	}
	return earliest, found
}

// v6RenewExchangeContext derives the wire-exchange context for a stateful
// DHCPv6 RENEW attempt (#20383). It bounds RENEW by the earliest of:
//   - leaseCtx (when plan.finiteExp),
//   - T2 remaining time (when plan.hasT2),
//   - earliest unexpired delegated PD's ExpiresAt() so a longer-lived IA_NA
//     does not starve shorter-lived IA_PD expiry pruning, and
//   - v6RenewMRT when !plan.hasT2 && !plan.finiteExp so infinite-lifetime
//     leases cannot hang RENEW indefinitely.
func v6RenewExchangeContext(leaseCtx context.Context, now time.Time, stateless bool, plan v6RenewalPlan, pds []DelegatedPrefix) (context.Context, context.CancelFunc) {
	if stateless {
		return leaseCtx, func() {}
	}
	var (
		budget    time.Duration
		hasBudget bool
	)
	if plan.hasT2 {
		budget = remainingTimerCapped(plan.t2At, now, plan.t2Cap)
		hasBudget = true
	} else if !plan.finiteExp {
		budget = v6RenewMRT
		hasBudget = true
	}
	if pdRem, ok := earliestUnexpiredPDExpiry(pds, now); ok && (!hasBudget || pdRem < budget) {
		budget = pdRem
		hasBudget = true
	}
	if !hasBudget {
		return leaseCtx, func() {}
	}
	return context.WithTimeout(leaseCtx, budget)
}

// v6RebindExchangeContext derives the wire-exchange context for a stateful
// DHCPv6 REBIND attempt (#20383). It bounds REBIND by the earliest of:
//   - leaseCtx (when plan.finiteExp),
//   - earliest unexpired delegated PD's ExpiresAt() so a longer-lived IA_NA
//     cannot starve shorter-lived IA_PD expiry pruning, and
//   - v6RebindMRT when !plan.finiteExp so the #19284 infinite-lease pacing
//     branch and RA/PD expiry wakes remain reachable.
func v6RebindExchangeContext(leaseCtx context.Context, now time.Time, stateless bool, plan v6RenewalPlan, pds []DelegatedPrefix) (context.Context, context.CancelFunc) {
	if stateless {
		return leaseCtx, func() {}
	}
	var (
		budget    time.Duration
		hasBudget bool
	)
	if !plan.finiteExp {
		budget = v6RebindMRT
		hasBudget = true
	}
	if pdRem, ok := earliestUnexpiredPDExpiry(pds, now); ok && (!hasBudget || pdRem < budget) {
		budget = pdRem
		hasBudget = true
	}
	if !hasBudget {
		return leaseCtx, func() {}
	}
	return context.WithTimeout(leaseCtx, budget)
}
