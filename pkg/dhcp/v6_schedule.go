package dhcp

import (
	"net/netip"
	"time"
)

// v6BindingStage tracks how far the DHCPv6 renewal cycle has progressed for
// one binding instance (identified by address/prefix + Obtained). When a
// RENEW or REBIND Reply renews one IA (e.g. IA_PD) while carrying forward or
// omitting another (e.g. IA_NA via carryForwardV6IANA, which preserves its
// old Obtained so its true valid expiry is never silently extended), advancing
// the unrenewed binding's stage prevents runV6RenewalCycle from spinning T1
// RENEW or T2 REBIND back-to-back while ensuring T2 REBIND still fires at the
// carried binding's genuine T2 deadline (#19284).
type v6BindingStage uint8

const (
	v6StageNone v6BindingStage = iota
	v6StageRenewTried
	v6StageRebindTried
)

type v6AttemptKey struct {
	prefix      netip.Prefix
	obtainedNs  int64
	hasObtained bool
	isPD        bool
}

func makeV6AttemptKey(prefix netip.Prefix, obtained time.Time, isPD bool) v6AttemptKey {
	if prefix.IsValid() {
		prefix = prefix.Masked()
	}
	if obtained.IsZero() {
		return v6AttemptKey{prefix: prefix, isPD: isPD}
	}
	return v6AttemptKey{
		prefix:      prefix,
		obtainedNs:  obtained.UnixNano(),
		hasObtained: true,
		isPD:        isPD,
	}
}

type v6RenewalTracker struct {
	stages map[v6AttemptKey]v6BindingStage
}

func (t *v6RenewalTracker) stage(key v6AttemptKey) v6BindingStage {
	if t == nil || t.stages == nil {
		return v6StageNone
	}
	return t.stages[key]
}

func (t *v6RenewalTracker) advance(key v6AttemptKey, stage v6BindingStage) {
	if t == nil || stage == v6StageNone {
		return
	}
	if t.stages == nil {
		t.stages = make(map[v6AttemptKey]v6BindingStage, 4)
	}
	if stage > t.stages[key] {
		t.stages[key] = stage
	}
}

func (t *v6RenewalTracker) clear(key v6AttemptKey) {
	if t == nil || t.stages == nil {
		return
	}
	delete(t.stages, key)
}

func (t *v6RenewalTracker) retain(lease *Lease, pds []DelegatedPrefix) {
	if t == nil || len(t.stages) == 0 {
		return
	}
	live := make(map[v6AttemptKey]struct{}, len(pds)+1)
	if lease != nil && (lease.Address.IsValid() || len(pds) == 0) {
		live[makeV6AttemptKey(lease.Address, lease.Obtained, false)] = struct{}{}
	}
	for _, dp := range pds {
		obt := dp.Obtained
		if obt.IsZero() && lease != nil {
			obt = lease.Obtained
		}
		live[makeV6AttemptKey(dp.Prefix, obt, true)] = struct{}{}
	}
	for k := range t.stages {
		if _, ok := live[k]; !ok {
			delete(t.stages, k)
		}
	}
}

type v6RenewalAction uint8

const (
	v6ActionRenew v6RenewalAction = iota
	v6ActionRebind
	v6ActionWaitExpiry
)

type v6PDTimer struct {
	key  v6AttemptKey
	t1At time.Time
	t2At time.Time
}

type v6RenewalPlan struct {
	ok        bool
	expired   bool
	finiteExp bool
	expiryAt  time.Time
	action    v6RenewalAction
	waitUntil time.Time
	waitCap   time.Duration
	t2At      time.Time
	t2Cap     time.Duration
	hasT2     bool
	hasNA     bool
	naKey     v6AttemptKey
	naT1At    time.Time
	naT2At    time.Time
	pdTimers  []v6PDTimer
}

// planV6RenewalCycle computes the next DHCPv6 renewal action and monotonic
// deadlines across every live binding (IA_NA and each IA_PD) anchored to each
// binding's own Obtained timestamp (#19284, RFC 8415 §18.2.4-5).
//
// Each binding's T1/T2/expiry are anchored via anchoredRenewalDeadlines so
// persisted time.Unix leases retain now's monotonic clock reading and backward
// clock jumps clamp elapsed age to zero. Bindings whose T1 (or T2) was already
// attempted without renewal (e.g. a carried-forward IA_NA after an IA_PD-only
// RENEW Reply) do not re-trigger T1 in a tight loop: they advance to their
// genuine T2 REBIND deadline (or wait for the next live binding's T1 or lease
// expiry, whichever comes first).
func planV6RenewalCycle(lease *Lease, pds []DelegatedPrefix, now time.Time, stateless bool, tracker *v6RenewalTracker) v6RenewalPlan {
	if lease == nil || lease.LeaseTime <= 0 {
		return v6RenewalPlan{}
	}
	baseT1, baseT2Rem, ok := renewalSchedule(lease.LeaseTime, nil, lease.RenewAt, lease.RebindAt)
	if !ok {
		return v6RenewalPlan{}
	}
	leaseT1At, leaseT2At, leaseExpAt := anchoredRenewalDeadlines(lease.Obtained, now, baseT1, baseT2Rem, lease.LeaseTime)

	plan := v6RenewalPlan{
		ok:        true,
		finiteExp: !stateless && lease.LeaseTime < infiniteLifetime,
		expiryAt:  leaseExpAt,
	}
	if plan.finiteExp && !now.Before(leaseExpAt) {
		plan.expired = true
		return plan
	}

	if stateless {
		plan.action = v6ActionRenew
		plan.waitUntil = leaseT1At
		plan.waitCap = baseT1
		plan.t2At = leaseT2At
		plan.t2Cap = baseT2Rem
		plan.hasT2 = true
		return plan
	}

	var (
		hasT1         bool
		earliestT1    time.Time
		earliestT1Cap time.Duration
		hasT2         bool
		earliestT2    time.Time
		earliestT2Cap time.Duration
		earliestT2Rem time.Duration
	)
	considerT1 := func(at time.Time, capDur time.Duration) {
		if !hasT1 || at.Before(earliestT1) {
			hasT1 = true
			earliestT1 = at
			earliestT1Cap = capDur
		}
	}
	considerT2 := func(at time.Time, capDur, remDur time.Duration) {
		if !hasT2 || at.Before(earliestT2) {
			hasT2 = true
			earliestT2 = at
			earliestT2Cap = capDur
			earliestT2Rem = remDur
		}
	}

	if lease.Address.IsValid() || len(pds) == 0 {
		naKey := makeV6AttemptKey(lease.Address, lease.Obtained, false)
		plan.hasNA = true
		plan.naKey = naKey
		plan.naT1At = leaseT1At
		plan.naT2At = leaseT2At
		stage := tracker.stage(naKey)
		if stage < v6StageRenewTried {
			considerT1(leaseT1At, baseT1)
		}
		if stage < v6StageRebindTried {
			considerT2(leaseT2At, baseT1+baseT2Rem, baseT2Rem)
		}
	}

	for _, dp := range pds {
		if dp.ValidLifetime <= 0 {
			continue
		}
		pdT1, pdT2Rem, pdOK := renewalSchedule(dp.ValidLifetime, nil, dp.RenewAt, dp.RebindAt)
		if !pdOK {
			continue
		}
		pdObtained := dp.Obtained
		if pdObtained.IsZero() {
			pdObtained = lease.Obtained
		}
		pdT1At, pdT2At, pdExpAt := anchoredRenewalDeadlines(pdObtained, now, pdT1, pdT2Rem, dp.ValidLifetime)
		pdFinite := dp.ValidLifetime < infiniteLifetime
		pdExpired := pdFinite && !now.Before(pdExpAt)
		pdKey := makeV6AttemptKey(dp.Prefix, pdObtained, true)
		plan.pdTimers = append(plan.pdTimers, v6PDTimer{
			key:  pdKey,
			t1At: pdT1At,
			t2At: pdT2At,
		})
		stage := tracker.stage(pdKey)
		if pdExpired {
			// Already-expired PD: drive an immediate RENEW to re-request via
			// #15069 without pulling T2 into the past for a live IA_NA
			// (#14998, #16553).
			if stage < v6StageRenewTried {
				considerT1(now, pdT1)
			}
			continue
		}
		if stage < v6StageRenewTried {
			considerT1(pdT1At, pdT1)
		}
		if stage < v6StageRebindTried {
			considerT2(pdT2At, pdT1+pdT2Rem, pdT2Rem)
		}
	}

	switch {
	case hasT2 && !now.Before(earliestT2):
		plan.action = v6ActionRebind
		plan.waitUntil = earliestT2
		plan.waitCap = earliestT2Cap
		plan.t2At = earliestT2
		plan.t2Cap = earliestT2Cap
		plan.hasT2 = true
	case hasT1 && (!hasT2 || earliestT1.Before(earliestT2)):
		plan.action = v6ActionRenew
		plan.waitUntil = earliestT1
		plan.waitCap = earliestT1Cap
		if hasT2 {
			plan.t2At = earliestT2
			plan.hasT2 = true
			span := earliestT2.Sub(earliestT1)
			if span < earliestT2Rem {
				span = earliestT2Rem
			}
			plan.t2Cap = span
		}
	case hasT2:
		plan.action = v6ActionRebind
		plan.waitUntil = earliestT2
		plan.waitCap = earliestT2Cap
		plan.t2At = earliestT2
		plan.t2Cap = earliestT2Cap
		plan.hasT2 = true
	case plan.finiteExp:
		plan.action = v6ActionWaitExpiry
	default:
		// Infinite-lifetime binding with all T1/T2 attempts exhausted and no
		// other live binding timers: pace future REBINDs by baseT1 instead of
		// spinning or parking forever (#19284).
		plan.action = v6ActionRebind
		plan.waitUntil = now.Add(baseT1)
		plan.waitCap = baseT1
		plan.t2At = plan.waitUntil
		plan.t2Cap = baseT1
		plan.hasT2 = true
	}
	return plan
}

// recordV6RenewalOutcome updates tracker after a successful RENEW or REBIND
// commits (nextLease, nextPDs). Renewed bindings clear their attempt stage;
// carried-forward or omitted bindings whose due instant was reached advance to
// v6StageRenewTried (after RENEW) or v6StageRebindTried (after REBIND) (#19284).
func recordV6RenewalOutcome(
	tracker *v6RenewalTracker,
	plan v6RenewalPlan,
	mode dhcpExchangeMode,
	prevLease *Lease,
	nextLease *Lease,
	renewedPDs []DelegatedPrefix,
	nextPDs []DelegatedPrefix,
	now time.Time,
) {
	if tracker == nil || nextLease == nil {
		return
	}
	stage := v6StageRenewTried
	if mode == exchangeRebind {
		stage = v6StageRebindTried
	}

	if plan.hasNA && nextLease.Address.IsValid() {
		nextNAKey := makeV6AttemptKey(nextLease.Address, nextLease.Obtained, false)
		dueAt := plan.naT1At
		if mode == exchangeRebind {
			dueAt = plan.naT2At
		}
		sameBinding := prevLease != nil &&
			nextLease.Address == prevLease.Address &&
			nextLease.Obtained.Equal(prevLease.Obtained)
		carried := nextLease.ianaCarriedForward || (sameBinding && !now.Before(dueAt))
		if carried && !now.Before(dueAt) {
			tracker.advance(nextNAKey, stage)
		} else if !carried {
			tracker.clear(plan.naKey)
			tracker.clear(nextNAKey)
		}
	}

	liveReply := make(map[netip.Prefix]struct{}, len(renewedPDs))
	for _, dp := range renewedPDs {
		if dp.Prefix.IsValid() {
			liveReply[dp.Prefix.Masked()] = struct{}{}
		}
	}
	prevPDByKey := make(map[v6AttemptKey]v6PDTimer, len(plan.pdTimers))
	for _, pt := range plan.pdTimers {
		prevPDByKey[pt.key] = pt
	}

	for _, dp := range nextPDs {
		if !dp.Prefix.IsValid() {
			continue
		}
		masked := dp.Prefix.Masked()
		obt := dp.Obtained
		if obt.IsZero() {
			obt = nextLease.Obtained
		}
		key := makeV6AttemptKey(masked, obt, true)
		pt, hadPrev := prevPDByKey[key]
		if !hadPrev {
			tracker.clear(key)
			continue
		}
		dueAt := pt.t1At
		if mode == exchangeRebind {
			dueAt = pt.t2At
		}
		// hadPrev already matched an unchanged (prefix, obtained) instance;
		// once dueAt has elapsed, the binding was not refreshed by the Reply.
		if !now.Before(dueAt) {
			tracker.advance(key, stage)
		} else if _, inReply := liveReply[masked]; inReply {
			tracker.clear(key)
		}
	}

	tracker.retain(nextLease, nextPDs)
}
