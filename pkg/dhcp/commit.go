package dhcp

import (
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"
)

// This file holds the shared lease-commit path and the pure decision
// helpers behind it (#1777). Before #1777 the run loops committed a
// lease only on the initial-acquisition path; a successful T1 renew /
// T2 rebind dead-assigned the result and `continue`d into a fresh full
// DORA / Solicit, discarding the renewal. Both run loops now commit
// every successful exchange through commitLease and return to the T1
// wait; only failure at both T1 and T2 falls back to re-acquisition.
//
// Wire-behavior note (#2994): the T1/T2 attempts now run the
// RFC-correct renewal exchange, not a full re-acquisition. At T1 the v4
// client unicasts a RENEWING DHCPREQUEST to the granting server (ciaddr
// set to the held address, no DISCOVER) and the v6 client sends a RENEW
// echoing the held IA_NA/IA_PD with the granting server's DUID; at T2
// the v4 client broadcasts a REBINDING DHCPREQUEST and the v6 client
// multicasts a REBIND (no server DUID). Only lease expiry (both renew
// and rebind failed) falls back to a full DISCOVER/SOLICIT. The RFC 2131
// §4.4.5 / RFC 8415 §18.2.4-5 citations now describe both the
// TIMER-AND-FALLBACK structure (T1 → T2 → re-acquire) and the wire
// messages. A renew that nonetheless lands on a different server is
// handled by the address-move path below. This supersedes the pre-#2994
// force-DORA / Rapid-Solicit behavior (the old #1832 review note).
//
// The decision helpers live here as directly testable functions (see
// commit_test.go). The run-loop state machine itself — the
// acquire→renew→rebind→re-acquire transitions and lease preservation —
// is exercised through the doV4ExchangeForTest / doV6ExchangeForTest /
// afterForTest / waitLinkLocalForTest seams (#2994); the real run loops
// otherwise open AF_PACKET/UDP sockets via nclient4/nclient6 and clamp
// the T1 wait to 30s. The wire builders (buildV4RenewRequest,
// v4RenewDest, buildV6RenewMessage in renew.go) are pure and
// unit-tested directly — see renew_test.go.

// renewalSchedule computes the T1 wait and the additional T1→T2 wait
// for one renewal cycle, honoring server-supplied T1/T2 (#16553).
//
// The fallback base is the shortest valid lifetime among the lease
// (LeaseTime) and every held delegated prefix. With no server-supplied
// timers, the RFC default is T1 at 50% and T2 at 87.5% of that base; no
// fixed minimum is applied (#5795). The additional T1→T2 wait for that
// fallback is computed as base/8*3 (divide-before-multiply), avoiding the
// overflow in base*7/8 - base/2 for long leases, including the RFC
// infinite sentinel (#4526).
//
// Server timers are the earliest non-zero value across the lease's own
// RenewAt/RebindAt and every held prefix's RenewAt/RebindAt (RFC 8415
// §18.2.4: Renew/Rebind not later than the T1/T2 of ANY binding). Both
// tiers are clamped so 0 < T1 < T2 < shortest whenever the shortest
// lifetime is finite: a server T1/T2 at/after expiry or a T2 <= T1 must
// never schedule a renewal at/after the binding it renews, nor collapse
// the tiers. The infinite sentinel is exempt from the before-expiry
// clamp (no finite expiry exists), but T1 < T2 and T1 > 0 still hold.
//
// ok=false only when leaseTime <= 0 (unchanged #5795 fail-closed
// contract). A positive leaseTime with degenerate server T1/T2 still
// yields a usable pre-expiry schedule via the clamps.
func renewalSchedule(leaseTime time.Duration, pds []DelegatedPrefix, serverT1, serverT2 time.Duration) (t1, t2Remaining time.Duration, ok bool) {
	if leaseTime <= 0 {
		return 0, 0, false
	}
	shortest := leaseTime
	srvT1, srvT2 := serverT1, serverT2
	if srvT1 < 0 {
		srvT1 = 0
	}
	if srvT2 < 0 {
		srvT2 = 0
	}
	for _, dp := range pds {
		if dp.ValidLifetime > 0 && dp.ValidLifetime < shortest {
			shortest = dp.ValidLifetime
		}
		if dp.RenewAt > 0 && (srvT1 == 0 || dp.RenewAt < srvT1) {
			srvT1 = dp.RenewAt
		}
		if dp.RebindAt > 0 && (srvT2 == 0 || dp.RebindAt < srvT2) {
			srvT2 = dp.RebindAt
		}
	}
	t1Abs := shortest / 2
	if srvT1 > 0 {
		t1Abs = srvT1
	}
	t2Abs := shortest - shortest/8
	if srvT2 > 0 {
		t2Abs = srvT2
	}
	if shortest < infiniteLifetime {
		if t2Abs >= shortest {
			t2Abs = shortest - shortest/8
		}
		if t1Abs >= t2Abs {
			t1Abs = shortest / 2
			if t1Abs >= t2Abs {
				t1Abs = t2Abs / 2
			}
		}
		if t1Abs <= 0 {
			t1Abs = t2Abs / 2
		}
	} else {
		if t1Abs <= 0 {
			t1Abs = shortest / 2
		}
		if t2Abs <= t1Abs {
			t2Abs = t1Abs + shortest/8
		}
	}
	return t1Abs, t2Abs - t1Abs, true
}

// remainingTimer returns how long remains until deadline as observed at
// now, clamped at zero. A renewal wait interrupted by a delegated-prefix
// prune must resume with this remainder anchored to the lease's absolute
// T1/T2 instant, never restart the full tier wait (#14998 Path A).
func remainingTimer(deadline, now time.Time) time.Duration {
	if d := deadline.Sub(now); d > 0 {
		return d
	}
	return 0
}

// anchoredRenewalDeadlines computes the absolute T1, T2, and lease-expiry
// deadlines for a committed lease at observation time now (#19283).
//
// All three deadlines are derived by adding remaining durations to now rather
// than to obtained so that re-adopted leases (whose Obtained comes from
// time.Unix and carries no monotonic reading) still inherit now's monotonic
// clock and remain immune to mid-cycle NTP wall-clock steps. When obtained is
// zero or lies in the future (backward wall-clock step), elapsed age is
// clamped to zero so waits and expiry never grow past the lease's own
// T1/T2/LeaseTime durations.
func anchoredRenewalDeadlines(obtained, now time.Time, t1, t2Remaining, leaseTime time.Duration) (t1At, t2At, expiryAt time.Time) {
	var elapsed time.Duration
	if !obtained.IsZero() && now.After(obtained) {
		elapsed = now.Sub(obtained)
	}
	if elapsed >= leaseTime {
		// Already expired: return now (carrying its monotonic reading) so
		// !now.Before(expiryAt) and !now.Before(t2At) hold without risking
		// int64 duration underflow on extreme forward clock skew.
		return now, now, now
	}
	t1At = now.Add(t1 - elapsed)
	t2At = t1At.Add(t2Remaining)
	expiryAt = now.Add(leaseTime - elapsed)
	return t1At, t2At, expiryAt
}

// remainingTimerCapped returns how long remains until deadline as observed at
// now, clamped to [0, maxWait]. Clamping the upper bound protects renewal
// waits against a backward wall-clock jump between schedule anchor and wait
// (and keeps a T2 wait bounded by t2Remaining when T1 fires early) (#19283).
func remainingTimerCapped(deadline, now time.Time, maxWait time.Duration) time.Duration {
	d := remainingTimer(deadline, now)
	if maxWait > 0 && d > maxWait {
		return maxWait
	}
	return d
}

// reacquireBackstop paces DHCP re-acquisition after a server grants a
// lease with a non-positive lifetime (see renewalSchedule). Such a lease is
// unusable, so the run loop abandons the renewal cycle and re-acquires
// rather than scheduling a renewal past an already-lapsed lease. The wait
// keeps a misbehaving server that repeatedly grants a 0-second lease from
// turning re-acquisition into a tight DISCOVER/SOLICIT loop (#5795). It is
// a re-acquisition pace, not a renewal timer — it never governs a valid
// lease.
const reacquireBackstop = 10 * time.Second

// terminalRetryBackoff paces self-recovery after a terminal initial-
// acquisition exit that previously killed the client until an unrelated
// config apply (#15070): DHCPv6 exhausting its 30s link-local wait, and
// DHCPv4 exhausting retransmission-attempt. The run loops wait this long
// (ctx-bound, via the after seam) and re-enter INIT instead of returning,
// so a firewall that boots faster than its ONT/modem — or a WAN server
// that is briefly unreachable — recovers on its own. Like
// reacquireBackstop it is a pacing bound against a tight retry loop,
// not a renewal timer.
const terminalRetryBackoff = 30 * time.Second

// leaseContentChanged reports whether two leases differ in any field a
// downstream consumer reads or that controls the renewal binding (address,
// gateway, DNS, classless static routes, and server identity). Obtained and
// LeaseTime are excluded: they change on every successful renewal and feed
// only the run loop's own T1/T2 timers, never compiled state.
func leaseContentChanged(prev, next *Lease) bool {
	return prev.Address != next.Address ||
		prev.Gateway != next.Gateway ||
		!slices.Equal(prev.DNS, next.DNS) ||
		!slices.Equal(prev.DomainSearch, next.DomainSearch) ||
		!sameLeaseRoutes(prev.ClasslessRoutes, next.ClasslessRoutes) ||
		prev.serverID != next.serverID ||
		!sameDUID(prev.v6ServerDUID, next.v6ServerDUID)
}

func sameLeaseRoutes(a, b []LeaseRoute) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Destination != b[i].Destination || a[i].Gateway != b[i].Gateway {
			return false
		}
	}
	return true
}

// delegatedPrefixesChanged reports whether the delegated-prefix set
// differs in prefix value, lifetimes, or pin provenance (#12533: a
// pin added/removed without a prefix change must still propagate to
// the RA sender). Obtained is excluded (refreshed on every reply).
// Lifetimes are included so a server that decays remaining lifetimes
// still propagates them to the RA sender — for the common
// fixed-lifetime server they are stable across renewals and do not
// fire. The compare is order-sensitive: servers return IA_PD
// prefixes in stable order, and a spurious fire on reorder is harmless
// (Reconcile keys on config identity, never lease state).
func delegatedPrefixesChanged(prev, next []DelegatedPrefix) bool {
	if len(prev) != len(next) {
		return true
	}
	for i := range next {
		if prev[i].Prefix != next[i].Prefix ||
			prev[i].PreferredLifetime != next[i].PreferredLifetime ||
			prev[i].ValidLifetime != next[i].ValidLifetime ||
			prev[i].RenewAt != next[i].RenewAt ||
			prev[i].RebindAt != next[i].RebindAt ||
			prev[i].Pinned != next[i].Pinned {
			return true
		}
	}
	return false
}

// reconcileDelegatedPDs applies RFC 8415 per-prefix IA_PD withdrawal
// semantics (#4874 B). Given the currently-held prefixes (prior), the
// live prefixes in a reply (valid-lifetime > 0) and the explicitly
// withdrawn ones (valid-lifetime 0):
//
//   - no live AND no withdrawn → an absent/empty IA_PD is SILENCE, not a
//     withdrawal: retain prior unchanged (apply=false), the #1844
//     anti-outage rule (a server that omits the IA_PD on a renew must not
//     drop the delegation).
//   - otherwise → (prior \ withdrawn) ∪ live, apply=true. The reconcile is
//     per-prefix, never a blunt clear-all (Codex F5): a prefix the reply
//     neither renewed nor withdrew (co-held, merely omitted) is retained.
//     Live prefixes are authoritative — on a RENEW servers echo every held
//     PD, so live is normally the whole set and carries fresh lifetimes.
//
// apply reports whether the caller should write result to the stored PD
// set (and delete the map entry when result is empty). When apply is false
// the result equals prior and the stored set must be left untouched.
func reconcileDelegatedPDs(prior, live, withdrawn []DelegatedPrefix, now ...time.Time) (result []DelegatedPrefix, apply bool) {
	if len(live) == 0 && len(withdrawn) == 0 {
		return prior, false
	}
	withdrawnSet := make(map[netip.Prefix]struct{}, len(withdrawn))
	for _, w := range withdrawn {
		withdrawnSet[w.Prefix] = struct{}{}
	}
	liveSet := make(map[netip.Prefix]struct{}, len(live))
	for _, l := range live {
		liveSet[l.Prefix] = struct{}{}
	}
	at := time.Now()
	if len(now) > 0 {
		at = now[0]
	}
	// Retain co-held prefixes the reply neither withdrew nor renewed; a
	// renewed prefix is re-added below with the reply's fresh lifetimes.
	// A retained prefix whose own valid lifetime has elapsed is dropped
	// (#14598): retaining it would re-advertise a reclaimed prefix.
	for _, p := range prior {
		if _, w := withdrawnSet[p.Prefix]; w {
			continue
		}
		if _, l := liveSet[p.Prefix]; l {
			continue
		}
		if p.Expired(at) {
			continue
		}
		result = append(result, p)
	}
	result = append(result, live...)
	return result, true
}

// commitLease installs a freshly acquired or renewed lease as the
// active one for key. It is the single commit path shared by initial
// acquisition, T1 renew, and T2 rebind (#1777), so a renewal result
// gets exactly the same address-apply / store / notify treatment as a
// fresh DORA or Solicit result.
//
//   - If the server moved the address (renewed lease's address differs
//     from prev), the previous address is removed before the new one is
//     applied — re-acquisition-equivalent handling; applyAddress's
//     AddrReplace only installs the new address and would leave the old
//     one lingering on the interface.
//   - The lease record is stored for Leases() consumers. For DHCPv6, the
//     delegated-prefix set is updated only when applyPDs is true: prefixes
//     holds the already-reconciled set (see reconcileDelegatedPDs) and is
//     written verbatim, deleting the map entry when it is empty (an
//     explicit all-withdrawn reply, #4874 B). applyPDs is false for v4 and
//     for a v6 reply that carried no IA_PD information, which leaves the
//     previously delegated prefixes in place (the #1844 retain-on-silence
//     rule); v4 must never touch the iface-keyed PD map that a co-resident
//     v6 client owns.
//   - The debounced onAddressChange callback fires only when lease
//     content actually changed. A content-identical renewal is normally
//     silent (#1777); the optional unchanged-renewal hook fires only for
//     a caller that has explicitly requested a debt-triggered re-drive
//     (#11497), and runs outside m.mu. Reconcile still keys on config
//     identity (#1793), so this cannot restart clients in a loop.
//
// prev is the lease currently applied to the interface (nil on first
// acquisition); prevPDs the delegated prefixes currently stored (for the
// change-detection compare). prefixes is the already-reconciled PD set to
// store when applyPDs is true. On error (address apply failed) nothing is
// stored and the caller falls back to re-acquisition.
func (m *Manager) commitLease(key clientKey, lease, prev *Lease, prefixes, prevPDs []DelegatedPrefix, applyPDs bool) error {
	prevHasAddr := prev != nil && prev.Address.IsValid()
	addrChanged := prevHasAddr && prev.Address != lease.Address
	sameIPDiffPrefix := addrChanged && lease.Address.IsValid() && prev.Address.Addr() == lease.Address.Addr()
	// #19758: on Linux with the default promote_secondaries=0, adding a second
	// IPv4 address in the same subnet marks it IFA_F_SECONDARY; removing the
	// primary prev afterward cascades in the kernel and deletes the newly
	// installed address too. Route same-subnet IPv4 replacements through the
	// remove-then-apply path with restore/withdraw fallback, while preserving
	// zero-downtime staging for cross-subnet IPv4 and all distinct IPv6 IPs.
	sameSubnetV4 := addrChanged && lease.Address.IsValid() &&
		prev.Address.Addr().Is4() && lease.Address.Addr().Is4() &&
		prev.Address.Masked() == lease.Address.Masked()
	removeBeforeApply := sameIPDiffPrefix || sameSubnetV4

	// #19758: stage a distinct cross-subnet IPv4 or IPv6 replacement BEFORE
	// removing prev so a transient AddrReplace failure leaves the held kernel
	// address intact and consistent with m.leases. When the replacement must
	// delete prev first (same-IP prefix change or same-subnet IPv4), restore
	// prev (or withdraw and notify) on apply failure so manager state never
	// claims an address that was already deleted from the kernel. An
	// address-less successor (#14998) removes prev below and proceeds to store
	// the address-less lease.
	// Serialize kernel address mutations, pending cleanup cancellation/recording,
	// and m.leases publication against retryPendingAddrCleanups (#20689).
	// Lock order: m.addrOpMu -> m.mu; released before callbacks or persistence.
	m.addrOpMu.Lock()
	addrOpLocked := true
	unlockAddrOp := func() {
		if addrOpLocked {
			addrOpLocked = false
			m.addrOpMu.Unlock()
		}
	}
	defer unlockAddrOp()

	// Cancel any pending stale cleanup for this IP (regardless of prefix length)
	// BEFORE touching the kernel so an in-flight retry cannot remove a reissued
	// address (#20689).
	if lease.Address.IsValid() {
		m.cancelPendingAddrCleanup(key.iface, lease.Address)
	}

	if removeBeforeApply {
		outcome, err := m.removeAddress(key.iface, prev)
		if outcome == addrRemoveUncertain {
			if err == nil {
				err = fmt.Errorf("uncertain removal of previous address %s on %s", prev.Address, key.iface)
			}
			slog.Warn("DHCP: aborting replacement because required previous address deletion failed",
				"interface", key.iface, "prev", prev.Address, "new", lease.Address, "err", err)
			return err
		}
	}
	var pendingCleanupPrev *Lease
	if lease.Address.IsValid() {
		if err := m.applyAddress(key.iface, lease); err != nil {
			if removeBeforeApply {
				if restoreErr := m.applyAddress(key.iface, prev); restoreErr != nil {
					slog.Warn("DHCP: failed to restore previous address after failed replacement; withdrawing removed address",
						"interface", key.iface, "prev", prev.Address, "new", lease.Address,
						"apply_err", err, "restore_err", restoreErr)
					unlockAddrOp()
					m.withdrawRemovedPrevAddress(key, prev)
				}
			}
			return err
		}
		if addrChanged && !removeBeforeApply {
			if outcome, remErr := m.removeAddress(key.iface, prev); outcome == addrRemoveUncertain {
				slog.Warn("DHCP: post-install removal of previous address failed; retaining bounded cleanup debt",
					"interface", key.iface, "prev", prev.Address, "new", lease.Address, "err", remErr)
				pendingCleanupPrev = prev
			}
		}
	} else if addrChanged {
		if outcome, remErr := m.removeAddress(key.iface, prev); outcome == addrRemoveUncertain {
			slog.Warn("DHCP: removal of previous address failed; retaining bounded cleanup debt",
				"interface", key.iface, "prev", prev.Address, "err", remErr)
			pendingCleanupPrev = prev
		}
	}

	var depChanged bool
	m.mu.Lock()
	if m.resetFenced {
		m.mu.Unlock()
		return errDHCPResetFenced
	}
	m.leases[key] = lease
	if pendingCleanupPrev != nil {
		m.recordPendingAddrCleanupLocked(key, pendingCleanupPrev)
	}
	if applyPDs {
		oldPDs := m.delegatedPDs[key.iface]
		if len(oldPDs) == 0 && len(prevPDs) > 0 {
			oldPDs = prevPDs
		}
		if len(prefixes) > 0 {
			m.delegatedPDs[key.iface] = prefixes
		} else {
			// An explicit all-withdrawn reply: drop the delegation so
			// DelegatedPrefixesForRA() stops advertising it (#4874 B).
			delete(m.delegatedPDs, key.iface)
		}
		// #19266: retain any non-expired departed prefixes in the bounded
		// PreferredLifetime=0 deprecation set and un-deprecate any prefix
		// that returned to the live set.
		depChanged = m.reconcileDeprecatedPDsLocked(key.iface, oldPDs, prefixes, dhcpTimeNow())
	}
	m.mu.Unlock()
	unlockAddrOp()

	if !m.persistLease(key, lease) {
		m.mu.Lock()
		if m.leases[key] == lease {
			lease.raPersistDirty = true
		}
		m.mu.Unlock()
	}
	m.notifyLeaseStateChanged(prev, lease, applyPDs && (delegatedPrefixesChanged(prevPDs, prefixes) || depChanged), true)
	return nil
}

// currentLease returns the live *Lease stored under key, or nil (#19758).
func (m *Manager) currentLease(key clientKey) *Lease {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.leases[key]
}

// withdrawRemovedPrevAddress reconciles manager state, durable storage, and
// downstream consumers after prev.Address was deleted from the kernel and
// could not be restored following a failed same-IP prefix replacement (#19758).
func (m *Manager) withdrawRemovedPrevAddress(key clientKey, prev *Lease) {
	if prev == nil || !prev.Address.IsValid() {
		return
	}
	m.mu.Lock()
	if m.resetFenced {
		m.mu.Unlock()
		return
	}
	cur := m.leases[key]
	if cur == nil || cur.Address != prev.Address {
		m.mu.Unlock()
		return
	}
	var updated *Lease
	if key.family == AFInet6 && len(m.delegatedPDs[key.iface]) > 0 {
		cp := *cur
		cp.Address = netip.Prefix{}
		updated = &cp
		m.leases[key] = updated
	} else {
		delete(m.leases, key)
	}
	m.mu.Unlock()

	if updated != nil {
		if !m.persistLease(key, updated) {
			m.mu.Lock()
			if m.leases[key] == updated {
				updated.raPersistDirty = true
			}
			m.mu.Unlock()
		}
		m.notifyLeaseStateChanged(cur, updated, false, true)
	} else {
		m.deletePersistedLease(key)
		if cur.Gateway.IsValid() {
			m.fireGatewayChange()
		}
		m.scheduleRecompile()
	}
}

// raExpiryPersistNeeded reports whether an RA expiry changed enough relative
// to the last-persisted watermark to warrant rewriting the durable lease file
// (#19360). Identical whole-second timestamps never rewrite; newly added,
// cleared, or shortened expiries rewrite immediately; expiry extensions
// coalesce until the on-disk remaining lifetime is at most half of the new
// remaining lifetime.
func raExpiryPersistNeeded(diskExp, curExp, now time.Time) bool {
	if curExp.IsZero() != diskExp.IsZero() {
		return true
	}
	if curExp.IsZero() {
		return false
	}
	if curExp.Unix() == diskExp.Unix() {
		return false
	}
	if curExp.Unix() < diskExp.Unix() {
		return true
	}
	curRem := curExp.Sub(now)
	if curRem <= 0 {
		return false
	}
	return diskExp.Sub(now) <= curRem/2
}

// raPersistNeeded reports whether an RA-only state update must rewrite the
// durable lease file (#19360). Pending dirty writes and content changes always
// persist; unchanged periodic 30s refreshes skip disk writes unless an RA
// expiry shortened or crossed its half-life watermark.
func raPersistNeeded(prev, next *Lease, now time.Time) bool {
	if prev == nil || prev.raPersistDirty || next.raPersistDirty || leaseContentChanged(prev, next) {
		return true
	}
	if next.Family != AFInet6 {
		return false
	}
	if prev.raGatewayPreference != next.raGatewayPreference {
		return true
	}
	diskGWExp := prev.raGatewayExpiresAt
	diskRouteExp := prev.raRouteExpires
	if !prev.raPersistedGatewayExp.IsZero() || len(prev.raPersistedRouteExp) > 0 {
		diskGWExp = prev.raPersistedGatewayExp
		diskRouteExp = prev.raPersistedRouteExp
	}
	if raExpiryPersistNeeded(diskGWExp, next.raGatewayExpiresAt, now) {
		return true
	}
	for _, route := range next.ClasslessRoutes {
		key := leaseRouteKey(route)
		if raExpiryPersistNeeded(diskRouteExp[key], next.raRouteExpires[key], now) {
			return true
		}
	}
	return false
}

// commitRouterAdvertisementState stores a lease update whose only source is
// RA observation. Address application and PD reconciliation belong to DHCP
// exchanges, not the independent Router-Solicitation timer. Unchanged periodic
// RA refreshes skip durable disk writes and recompile notifications, and
// persisted-expiry watermarks advance only after persistLease confirms disk
// durability so transient write failures retry on the next tick (#19360).
func (m *Manager) commitRouterAdvertisementState(key clientKey, lease, prev *Lease) *Lease {
	if lease == nil {
		return nil
	}
	persist := raPersistNeeded(prev, lease, m.now())
	stored := *lease
	if prev != nil {
		if !prev.raPersistedGatewayExp.IsZero() || len(prev.raPersistedRouteExp) > 0 {
			stored.raPersistedGatewayExp = prev.raPersistedGatewayExp
			stored.raPersistedRouteExp = cloneRARouteExpiries(prev.raPersistedRouteExp)
		} else {
			stored.raPersistedGatewayExp = prev.raGatewayExpiresAt
			stored.raPersistedRouteExp = cloneRARouteExpiries(prev.raRouteExpires)
		}
		stored.raPersistDirty = persist || prev.raPersistDirty
	} else {
		stored.raPersistDirty = persist
	}
	m.mu.Lock()
	if m.resetFenced {
		m.mu.Unlock()
		return lease
	}
	m.leases[key] = &stored
	m.mu.Unlock()

	result := &stored
	if persist && m.persistLease(key, &stored) {
		confirmed := stored
		confirmed.raPersistedGatewayExp = confirmed.raGatewayExpiresAt
		confirmed.raPersistedRouteExp = cloneRARouteExpiries(confirmed.raRouteExpires)
		confirmed.raPersistDirty = false
		m.mu.Lock()
		if !m.resetFenced && m.leases[key] == &stored {
			m.leases[key] = &confirmed
			result = &confirmed
		}
		m.mu.Unlock()
	}
	m.notifyLeaseStateChanged(prev, result, false, false)
	return result
}

func (m *Manager) notifyLeaseStateChanged(prev, lease *Lease, pdChanged, retryUnchangedLease bool) {
	// Gateway-only changes are relevant to interface-typed ip-monitoring
	// next-hops; address/DNS-only changes do not fire this hook.
	if prev == nil || prev.Gateway != lease.Gateway {
		m.fireGatewayChange()
	}
	if prev == nil || leaseContentChanged(prev, lease) || pdChanged {
		m.scheduleRecompile()
		return
	}
	if !retryUnchangedLease {
		return
	}
	// #11497: a content-identical T1/T2 renewal is normally silent (#1777),
	// but a scoped caller may request one callback while convergence debt is
	// outstanding. That lets a renewal re-drive the failed address apply
	// without making healthy renewals trigger a full recompile.
	m.mu.Lock()
	onUnchangedLease := m.onUnchangedLease
	m.mu.Unlock()
	if onUnchangedLease != nil {
		onUnchangedLease()
	}
}
