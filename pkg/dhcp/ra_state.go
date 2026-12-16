package dhcp

import (
	"context"
	"log/slog"
	"net/netip"
	"time"
)

const (
	raRefreshInterval = 30 * time.Second
	// maxRARoutesPerLease caps retained IPv6 RA Route Information routes
	// per interface lease (#19360). Updates and lifetime-0 withdrawals for
	// already-tracked routes still succeed when at the cap.
	maxRARoutesPerLease = 64
	// maxRARouteLifetime bounds RFC 4191 Route Information (and RA gateway)
	// lifetimes so a single 0xFFFFFFFF-second (136-year) stateless RA cannot
	// pin a route indefinitely (#19360).
	maxRARouteLifetime = 24 * time.Hour
)

type raRouteKey struct {
	destination netip.Prefix
	gateway     netip.Addr
}

func clampRARouteLifetime(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	if d > maxRARouteLifetime {
		return maxRARouteLifetime
	}
	return d
}

func boundedRAExpiry(observed, now time.Time, lifetime time.Duration) time.Time {
	clamped := clampRARouteLifetime(lifetime)
	exp := observedAt(observed, now).Add(clamped)
	maxExp := now.Add(maxRARouteLifetime)
	if exp.After(maxExp) {
		return maxExp
	}
	return exp
}

func raRoutePrefixAdmitted(dest netip.Prefix, trust bool) bool {
	if !dest.IsValid() || !dest.Addr().Is6() {
		return false
	}
	return EvaluateClasslessAdmitGate(ClasslessGateUnsafe, ClasslessAdmitFacts{
		Learned: dest,
	}, trust).Admit
}

// raObservedIndex tracks destination positions and separate live vs withdrawal
// budgets for observedRouteInformation slices (#19360).
type raObservedIndex struct {
	byDest   map[netip.Prefix]int
	live     int
	withdraw int
}

func newRAObservedIndex(routes []observedRouteInformation) *raObservedIndex {
	idx := &raObservedIndex{
		byDest: make(map[netip.Prefix]int, len(routes)),
	}
	for i, r := range routes {
		idx.byDest[r.destination] = i
		if r.lifetime > 0 {
			idx.live++
		} else {
			idx.withdraw++
		}
	}
	return idx
}

func (idx *raObservedIndex) upsert(dst *[]observedRouteInformation, route observedRouteInformation) bool {
	if pos, exists := idx.byDest[route.destination]; exists {
		wasLive := (*dst)[pos].lifetime > 0
		nowLive := route.lifetime > 0
		if wasLive != nowLive {
			if nowLive {
				if idx.live >= maxRARoutesPerRA {
					return false
				}
				idx.withdraw--
				idx.live++
			} else {
				if idx.withdraw >= maxRARoutesPerRA {
					return false
				}
				idx.live--
				idx.withdraw++
			}
		}
		(*dst)[pos] = route
		return true
	}
	if route.lifetime > 0 {
		if idx.live >= maxRARoutesPerRA {
			return false
		}
		idx.live++
	} else {
		if idx.withdraw >= maxRARoutesPerRA {
			return false
		}
		idx.withdraw++
	}
	if idx.byDest == nil {
		idx.byDest = make(map[netip.Prefix]int)
	}
	idx.byDest[route.destination] = len(*dst)
	*dst = append(*dst, route)
	return true
}

// mergeObservedRouteInformation merges next into dst in linear time while
// preserving first-seen order and enforcing separate maxRARoutesPerRA budgets
// for live (lifetime > 0) and withdrawal (lifetime == 0) RIOs (#19360).
// When index is non-nil it is updated in place so repeated RAs from one source
// avoid copying dst or rebuilding the index on every packet.
func mergeObservedRouteInformation(
	dst []observedRouteInformation,
	index *raObservedIndex,
	next []observedRouteInformation,
) ([]observedRouteInformation, int) {
	if len(next) == 0 {
		return dst, 0
	}
	if index == nil {
		capHint := min(len(dst)+len(next), 2*maxRARoutesPerRA)
		index = &raObservedIndex{byDest: make(map[netip.Prefix]int, capHint)}
		compacted := make([]observedRouteInformation, 0, capHint)
		for _, route := range dst {
			index.upsert(&compacted, route)
		}
		dst = compacted
	}
	dropped := 0
	for _, route := range next {
		if !index.upsert(&dst, route) {
			dropped++
		}
	}
	return dst, dropped
}

type raRouteTable struct {
	routes []LeaseRoute
	index  map[raRouteKey]int
	live   int
}

func newRARouteTable(capacity int) *raRouteTable {
	if capacity > maxRARoutesPerLease {
		capacity = maxRARoutesPerLease
	}
	return &raRouteTable{
		routes: make([]LeaseRoute, 0, capacity),
		index:  make(map[raRouteKey]int, capacity),
	}
}

func (t *raRouteTable) upsert(route LeaseRoute) bool {
	key := leaseRouteKey(route)
	if idx, ok := t.index[key]; ok {
		t.routes[idx] = route
		return true
	}
	if t.live >= maxRARoutesPerLease {
		return false
	}
	t.index[key] = len(t.routes)
	t.routes = append(t.routes, route)
	t.live++
	return true
}

func (t *raRouteTable) remove(key raRouteKey) {
	idx, ok := t.index[key]
	if !ok {
		return
	}
	t.routes[idx] = LeaseRoute{}
	delete(t.index, key)
	t.live--
}

func (t *raRouteTable) compact() []LeaseRoute {
	if t.live == 0 {
		return nil
	}
	if t.live == len(t.routes) {
		return t.routes
	}
	out := make([]LeaseRoute, 0, t.live)
	for _, r := range t.routes {
		if r.Destination.IsValid() {
			out = append(out, r)
		}
	}
	return out
}

func applyIPv6RouterAdvertisements(prior, next *Lease, routers []observedRouter, now time.Time) *Lease {
	if next == nil {
		return nil
	}
	if prior == nil && len(routers) == 0 && next.raGatewayExpiresAt.IsZero() && len(next.raRouteExpires) == 0 {
		return next
	}
	updated := *next
	updated.ClasslessRoutes = nil
	updated.raRouteExpires = nil

	initCap := len(next.ClasslessRoutes)
	if prior != nil && len(prior.ClasslessRoutes) > initCap {
		initCap = len(prior.ClasslessRoutes)
	}
	table := newRARouteTable(initCap)

	var held *Lease
	if prior != nil && prior.Family == AFInet6 {
		h := *prior
		h.ClasslessRoutes = append([]LeaseRoute(nil), prior.ClasslessRoutes...)
		h.raRouteExpires = cloneRARouteExpiries(prior.raRouteExpires)
		expireIPv6RouterState(&h, now)
		held = &h
		updated.leaseExpiryApplies = updated.leaseExpiryApplies || h.leaseExpiryApplies

		updated.Gateway = h.Gateway
		updated.raGatewayExpiresAt = h.raGatewayExpiresAt
		updated.raGatewayPreference = h.raGatewayPreference
		if next == prior {
			updated.raPersistedGatewayExp = prior.raPersistedGatewayExp
			updated.raPersistedRouteExp = cloneRARouteExpiries(prior.raPersistedRouteExp)
			updated.raPersistDirty = prior.raPersistDirty
		} else {
			updated.raPersistedGatewayExp = time.Time{}
			updated.raPersistedRouteExp = nil
			updated.raPersistDirty = false
		}
		for _, route := range h.ClasslessRoutes {
			if !table.upsert(route) {
				continue
			}
			key := leaseRouteKey(route)
			if expiry, ok := h.raRouteExpires[key]; ok {
				if updated.raRouteExpires == nil {
					updated.raRouteExpires = make(map[raRouteKey]time.Time, len(h.ClasslessRoutes))
				}
				updated.raRouteExpires[key] = expiry
			}
		}
	}

	// Skip re-scanning next.ClasslessRoutes when prior == next and held was
	// populated (the periodic 30s refresh path passes prior=lease, next=lease);
	// h already holds the expired-and-filtered copy of lease's routes (#19360).
	if next != prior || held == nil {
		nextDHCPExpiry := leaseDeadline(next)
		for _, route := range next.ClasslessRoutes {
			key := leaseRouteKey(route)
			expiry, hasExpiry := next.raRouteExpires[key]
			if hasExpiry && !expiry.IsZero() && raStateExpired(expiry, nextDHCPExpiry, now) {
				continue
			}
			if !table.upsert(route) {
				continue
			}
			if hasExpiry {
				if updated.raRouteExpires == nil {
					updated.raRouteExpires = make(map[raRouteKey]time.Time, len(next.ClasslessRoutes))
				}
				updated.raRouteExpires[key] = expiry
			} else {
				delete(updated.raRouteExpires, key)
			}
		}
	}

	if best := bestObservedRouter(routers); best >= 0 {
		router := routers[best]
		retainHeld := held != nil && held.Gateway.IsValid() &&
			router.addr != held.Gateway && router.pref <= held.raGatewayPreference &&
			!routerWithdrawn(routers, held.Gateway)
		if !retainHeld {
			updated.Gateway = router.addr
			updated.raGatewayExpiresAt = boundedRAExpiry(router.observed, now, router.lifetime)
			updated.raGatewayPreference = router.pref
		}
	} else if held != nil && routerWithdrawn(routers, held.Gateway) {
		updated.Gateway = netip.Addr{}
		updated.raGatewayExpiresAt = time.Time{}
		updated.raGatewayPreference = 0
	}

	// Resolve final last-wins RIO state per (destination, gateway), apply all
	// final withdrawals before live upserts so cap slots freed by withdrawals
	// anywhere in the window are immediately available to replacements (#19360).
	type resolvedRARoute struct {
		key   raRouteKey
		route observedRouteInformation
	}
	var (
		resolved    []resolvedRARoute
		resolvedIdx map[raRouteKey]int
	)
	for _, router := range routers {
		if !router.addr.Is6() || !router.addr.IsLinkLocalUnicast() {
			continue
		}
		gateway := router.addr.WithZone("")
		for _, route := range router.routes {
			if !route.destination.IsValid() || !route.destination.Addr().Is6() {
				continue
			}
			key := raRouteKey{destination: route.destination.Masked(), gateway: gateway}
			if pos, exists := resolvedIdx[key]; exists {
				resolved[pos].route = route
				continue
			}
			if resolvedIdx == nil {
				resolvedIdx = make(map[raRouteKey]int)
			}
			resolvedIdx[key] = len(resolved)
			resolved = append(resolved, resolvedRARoute{key: key, route: route})
		}
	}
	for _, item := range resolved {
		if item.route.lifetime <= 0 {
			table.remove(item.key)
			delete(updated.raRouteExpires, item.key)
		}
	}
	trust := TrustClasslessOverride()
	droppedCap := 0
	for _, item := range resolved {
		if item.route.lifetime <= 0 {
			continue
		}
		if !raRoutePrefixAdmitted(item.key.destination, trust) {
			continue
		}
		if !table.upsert(LeaseRoute{
			Destination: item.key.destination,
			Gateway:     item.key.gateway,
		}) {
			droppedCap++
			continue
		}
		if updated.raRouteExpires == nil {
			updated.raRouteExpires = make(map[raRouteKey]time.Time)
		}
		updated.raRouteExpires[item.key] = boundedRAExpiry(item.route.observed, now, item.route.lifetime)
	}
	if droppedCap > 0 {
		slog.Warn("DHCPv6: RA route-information cap reached; dropping excess routes",
			"interface", updated.Interface, "limit", maxRARoutesPerLease, "dropped", droppedCap)
	}

	updated.ClasslessRoutes = table.compact()
	expireIPv6RouterState(&updated, now)
	return &updated
}

func cloneRARouteExpiries(in map[raRouteKey]time.Time) map[raRouteKey]time.Time {
	if len(in) == 0 {
		return nil
	}
	out := make(map[raRouteKey]time.Time, len(in))
	for key, expiry := range in {
		out[key] = expiry
	}
	return out
}

func leaseRouteKey(route LeaseRoute) raRouteKey {
	return raRouteKey{destination: route.Destination, gateway: route.Gateway}
}

func bestObservedRouter(routers []observedRouter) int {
	best := -1
	for i, router := range routers {
		if !router.addr.Is6() || !router.addr.IsLinkLocalUnicast() || router.lifetime <= 0 {
			continue
		}
		if best < 0 || router.pref > routers[best].pref {
			best = i
		}
	}
	return best
}

func routerWithdrawn(routers []observedRouter, gateway netip.Addr) bool {
	if !gateway.IsValid() {
		return false
	}
	for _, router := range routers {
		if router.addr == gateway && router.lifetime <= 0 {
			return true
		}
	}
	return false
}

func observedAt(observed, fallback time.Time) time.Time {
	if observed.IsZero() {
		return fallback
	}
	return observed
}

func leaseDeadline(lease *Lease) time.Time {
	if lease == nil || !lease.leaseExpiryApplies || lease.LeaseTime <= 0 || lease.Obtained.IsZero() {
		return time.Time{}
	}
	return lease.Obtained.Add(lease.LeaseTime)
}

func raStateExpired(raExpiry, dhcpExpiry, now time.Time) bool {
	deadline := raExpiry
	if deadline.IsZero() || (!dhcpExpiry.IsZero() && dhcpExpiry.Before(deadline)) {
		deadline = dhcpExpiry
	}
	return !deadline.IsZero() && !now.Before(deadline)
}

func expireIPv6RouterState(lease *Lease, now time.Time) {
	if lease == nil || lease.Family != AFInet6 {
		return
	}
	dhcpExpiry := leaseDeadline(lease)
	if !lease.raGatewayExpiresAt.IsZero() && raStateExpired(lease.raGatewayExpiresAt, dhcpExpiry, now) {
		lease.Gateway = netip.Addr{}
		lease.raGatewayExpiresAt = time.Time{}
		lease.raGatewayPreference = 0
	}
	kept := lease.ClasslessRoutes[:0]
	for _, route := range lease.ClasslessRoutes {
		key := leaseRouteKey(route)
		expiry := lease.raRouteExpires[key]
		if !expiry.IsZero() && raStateExpired(expiry, dhcpExpiry, now) {
			delete(lease.raRouteExpires, key)
			continue
		}
		kept = append(kept, route)
	}
	clear(lease.ClasslessRoutes[len(kept):])
	if len(kept) == 0 {
		lease.ClasslessRoutes = nil
	} else {
		lease.ClasslessRoutes = kept
	}
}

// nextIPv6WakeDelay is the earliest of the RA refresh interval, RA
// expiries, and the earliest delegated-prefix expiry (#14598). The PD
// term makes the renewal-loop wait wake at the PD's own valid-lifetime
// deadline so it can be pruned (and RA recompiled) even when T1/the
// IA_NA lease deadline is far away.
func nextIPv6WakeDelay(lease *Lease, now time.Time, pds []DelegatedPrefix) time.Duration {
	delay := raRefreshInterval
	if lease != nil && lease.Family == AFInet6 {
		dhcpExpiry := leaseDeadline(lease)
		consider := func(expiry time.Time) {
			if expiry.IsZero() {
				return
			}
			if !dhcpExpiry.IsZero() && dhcpExpiry.Before(expiry) {
				expiry = dhcpExpiry
			}
			remaining := expiry.Sub(now)
			// #20145: wake raCollectWindow (2s) before RA expiry whenever
			// remaining > raCollectWindow so RS collection finishes before a
			// short-lifetime router (e.g. 30s) expires and never flaps.
			if remaining > raCollectWindow {
				remaining -= raCollectWindow
			}
			if remaining < delay {
				delay = remaining
			}
		}
		consider(lease.raGatewayExpiresAt)
		for _, expiry := range lease.raRouteExpires {
			consider(expiry)
		}
	}
	for _, dp := range pds {
		if exp := dp.ExpiresAt(); !exp.IsZero() {
			if remaining := exp.Sub(now); remaining < delay {
				delay = remaining
			}
		}
	}
	if delay < 0 {
		return 0
	}
	return delay
}

func (m *Manager) waitForIPv6TimerOrRA(
	ctx context.Context,
	timer <-chan time.Time,
	key clientKey,
	ifaceName string,
	lease *Lease,
) (*Lease, bool) {
	for {
		var outcome pdWaitOutcome
		lease, _, outcome = m.waitForIPv6TimerOrRAWithPD(ctx, timer, key, ifaceName, lease, nil)
		switch outcome {
		case waitOutcomePDExpired:
			// A retained deprecated PD expired and was pruned (recompile
			// armed); keep waiting on timer without abandoning the live lease.
			continue
		case waitOutcomeTimer:
			return lease, true
		default: // waitOutcomeDone
			return lease, false
		}
	}
}

type pdWaitOutcome int

const (
	waitOutcomeTimer pdWaitOutcome = iota
	waitOutcomeDone
	waitOutcomePDExpired
)

// waitForIPv6TimerOrRAWithPD is waitForIPv6TimerOrRA plus a wake at the
// earliest delegated-prefix expiry (#14598). On that wake it prunes the
// expired PDs from the stored set (scheduling a recompile), updates the
// caller's committed slice, and reports waitOutcomePDExpired so the
// caller can distinguish a PD prune from T1/T2 expiry or cancellation
// without tearing down a still-live IA_NA lease.
func (m *Manager) waitForIPv6TimerOrRAWithPD(
	ctx context.Context,
	timer <-chan time.Time,
	key clientKey,
	ifaceName string,
	lease *Lease,
	pds []DelegatedPrefix,
) (*Lease, []DelegatedPrefix, pdWaitOutcome) {
	for {
		if ctx.Err() != nil {
			return lease, pds, waitOutcomeDone
		}
		select {
		case <-timer:
			return lease, pds, waitOutcomeTimer
		case <-ctx.Done():
			return lease, pds, waitOutcomeDone
		case <-m.afterRA(nextIPv6WakeDelay(lease, dhcpTimeNow(), m.allExpiringPDsForWake(ifaceName, pds))):
			if kept, pruned := m.pruneDelegatedFor(ifaceName, pds, dhcpTimeNow()); pruned {
				return lease, kept, waitOutcomePDExpired
			} else {
				pds = kept
			}
			var refreshed bool
			lease, refreshed = m.refreshIPv6RouterState(ctx, key, ifaceName, lease)
			if !refreshed {
				return lease, pds, waitOutcomeDone
			}
		}
	}
}

func (m *Manager) refreshIPv6RouterState(ctx context.Context, key clientKey, ifaceName string, lease *Lease) (*Lease, bool) {
	if lease == nil {
		return nil, false
	}
	// #20145: observe Router Advertisements BEFORE expiring/committing prior
	// router state. A live short-lifetime router (e.g. 30s) then refreshes its
	// expiry continuously without an intermediate cleared-gateway commit or
	// recompile flap during the 2s RS collection window, while silence or
	// explicit RouterLifetime=0 still expires/withdraws via
	// applyIPv6RouterAdvertisements.
	routers := m.observedRouterAdvertisements(ctx, ifaceName)
	if ctx.Err() != nil {
		return lease, false
	}
	refreshed := applyIPv6RouterAdvertisements(lease, lease, routers, m.now())
	refreshed = m.commitRouterAdvertisementState(key, refreshed, lease)
	return refreshed, true
}
