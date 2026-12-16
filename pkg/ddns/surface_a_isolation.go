package ddns

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// surface_a_isolation.go: per-scope sub-deadlines, zero-I/O-aware work budget
// counting, checkip observe backoff, and decorrelated error backoff for
// SurfaceAManager (#19517). Kept separate from surface_a.go to keep the core
// state machine cohesive and below modularity growth thresholds.

// defaultSurfaceAScopeTimeout caps a single scope's reconcile work (observe +
// publish/withdraw) so a hung multi-request HTTP provider (Cloudflare/Route53)
// or deep RFC 2136 SOA walk cannot consume the shared pass deadline and starve
// later-sorted healthy scopes (#19517). Aligned at 2 * defaultSurfaceACheckIPObserveTimeout
// so the checkip observe cap is reachable inside Reconcile.
const defaultSurfaceAScopeTimeout = 16 * time.Second

// defaultSurfaceAScopeMinTimeout is the per-scope minimum sub-deadline floor
// inside a bounded pass (#19517). When a deployment configures many scopes
// (e.g. 20–120), naive rem/N division would give earlier scopes sub-second
// deadlines that can fail healthy TLS/API handshakes; clamping the fair share
// up to this floor (still clamped to remaining pass time) protects healthy
// scopes while remaining well under the 60s pass deadline.
const defaultSurfaceAScopeMinTimeout = 2 * time.Second

// defaultSurfaceACheckIPObserveTimeout caps a single external checkip probe
// inside a scope (#19517). Strictly below the daemon's surfaceACheckIPTimeout
// (10s) so a hung checkip endpoint trips the engine's own observe sub-deadline
// (and arms observe backoff) while leaving half the scope budget for publish
// when healthy.
const defaultSurfaceACheckIPObserveTimeout = 8 * time.Second

// errSurfaceAPassExpired is returned before write-ahead / wire I/O when the
// pass or scope context is already done (#19517), so untouched scopes never
// write bogus PublishPending=true rows or falsely arm error backoff.
var errSurfaceAPassExpired = errors.New("ddns surface-a: pass context expired before wire operation")

// errSurfaceAPassCanceled is returned when parent shutdown cancelled an
// in-flight wire operation (#19517): crash-safe pending ownership is preserved
// because the request reached the wire, while shutdown does not arm error
// backoff or record a spurious provider failure.
var errSurfaceAPassCanceled = errors.New("ddns surface-a: pass cancelled by parent shutdown")

// setScopeMinTimeoutForTest overrides the per-scope minimum sub-deadline
// floor for fast in-package hermetic tests that run Reconcile under sub-second
// pass deadlines (#19517). Production callers leave the default (2s). Pass a
// positive duration for a custom floor, or <= 0 to restore the production
// default.
func (m *SurfaceAManager) setScopeMinTimeoutForTest(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.scopeMinTimeout = d
}

// effectiveScopeMinTimeout returns the active per-scope minimum sub-deadline
// floor, defaulting to defaultSurfaceAScopeMinTimeout when unset. Caller holds
// m.mu.
func (m *SurfaceAManager) effectiveScopeMinTimeout() time.Duration {
	if m.scopeMinTimeout > 0 {
		return m.scopeMinTimeout
	}
	return defaultSurfaceAScopeMinTimeout
}

// currentTime returns the current engine clock instant, falling back to
// time.Now defensively when m.now is nil.
func (m *SurfaceAManager) currentTime() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

// surfaceAScopeBudget computes the bounded sub-deadline for one scope inside a
// Surface A reconcile pass (#19517). Returns (0, false) if ctx is already
// cancelled or expired. When ctx carries a deadline, remaining pass time is
// divided fairly across remainingWork scopes, floored at floor (clamped to
// remaining time) so large scope counts never sub-second-starve healthy
// scopes, and capped at cap. Uses time.Until (wall/monotonic clock) because
// context deadlines always track the system clock rather than an injected test
// clock.
func surfaceAScopeBudget(ctx context.Context, remainingWork int, floor, cap time.Duration) (time.Duration, bool) {
	if ctx.Err() != nil {
		return 0, false
	}
	budget := cap
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 0 {
			return 0, false
		}
		if remainingWork > 1 {
			share := rem / time.Duration(remainingWork)
			if floor > 0 && share < floor {
				share = floor
			}
			if share > rem {
				share = rem
			}
			if share <= 0 {
				share = time.Nanosecond
			}
			if share < budget {
				budget = share
			}
		} else if rem < budget {
			budget = rem
		}
	}
	return budget, true
}

// surfaceAPass2Reserve computes how much of a bounded pass deadline to hold
// back for Pass 2 withdrawals when both Pass 1 and Pass 2 have pending wire
// work (#19763). Proportional to pass2Work/(pass1Work+pass2Work), floored at
// min(minBudget, rem/4) so at least one withdrawal makes progress and capped
// at rem/2 so Pass 1 always keeps at least half the pass when pass1Work > 0.
func surfaceAPass2Reserve(rem time.Duration, pass1Work, pass2Work int, minBudget time.Duration) time.Duration {
	if rem <= 0 || pass2Work <= 0 || pass1Work <= 0 {
		return 0
	}
	reserve := rem * time.Duration(pass2Work) / time.Duration(pass1Work+pass2Work)
	floor := minBudget
	if floor <= 0 || floor > rem/4 {
		floor = rem / 4
	}
	if reserve < floor {
		reserve = floor
	}
	if maxReserve := rem / 2; reserve > maxReserve {
		reserve = maxReserve
	}
	return reserve
}

// surfaceAScopeKeyCompare compares two Surface A scope keys in the exact
// canonical (Interface, Unit, Family, PolicyID, FQDN) order produced by
// daemon_ddns_surface_a.go (#19763).
func surfaceAScopeKeyCompare(a, b ScopeKey) int {
	if a.Interface != b.Interface {
		return strings.Compare(a.Interface, b.Interface)
	}
	if a.Unit != b.Unit {
		if a.Unit < b.Unit {
			return -1
		}
		return 1
	}
	if a.Family != b.Family {
		if a.Family < b.Family {
			return -1
		}
		return 1
	}
	if a.PolicyID != b.PolicyID {
		return strings.Compare(a.PolicyID, b.PolicyID)
	}
	if a.FQDN != b.FQDN {
		return strings.Compare(a.FQDN, b.FQDN)
	}
	if a.RoutingInstance != b.RoutingInstance {
		return strings.Compare(a.RoutingInstance, b.RoutingInstance)
	}
	if a.RGOwner != b.RGOwner {
		if a.RGOwner < b.RGOwner {
			return -1
		}
		return 1
	}
	return 0
}

// surfaceAPass1StartIndex finds the starting slice index for Pass 1 from the
// persisted continuation cursor (#19763). Exact match wins; if the cursor's
// scope was removed, advances to the first greater ScopeKey under the daemon's
// canonical (Interface, Unit, Family, PolicyID, FQDN) sort order, wrapping to 0
// when past the end.
func surfaceAPass1StartIndex(scopes []SurfaceAScope, cursor ScopeKey, hasCursor bool) int {
	if !hasCursor || len(scopes) == 0 {
		return 0
	}
	firstGreater := -1
	for i, sc := range scopes {
		k := sc.effectiveKey()
		cmp := surfaceAScopeKeyCompare(k, cursor)
		if cmp == 0 {
			return i
		}
		if firstGreater < 0 && cmp > 0 {
			firstGreater = i
		}
	}
	if firstGreater >= 0 {
		return firstGreater
	}
	return 0
}

// surfaceAPass2StartIndex finds the starting slice index for Pass 2 withdrawals
// from the persisted continuation cursor (#19763).
func surfaceAPass2StartIndex(owned []ownedRecord, cursor string) int {
	if cursor == "" || len(owned) == 0 {
		return 0
	}
	for i, r := range owned {
		if ownedRecordKey(r.scopeOf(), r.Identity, r.Address) >= cursor {
			return i
		}
	}
	return 0
}

// surfaceACheckIPObserveContext derives a bounded observe sub-context for an
// external checkip probe inside a scope (#19517). It reserves at least half of
// the scope's remaining budget for publish and caps the probe strictly below
// the daemon's 10s checkip timeout so a hung checkip trips this sub-deadline
// cleanly and arms observe backoff.
func surfaceACheckIPObserveContext(scopeCtx context.Context) (context.Context, context.CancelFunc) {
	budget := defaultSurfaceACheckIPObserveTimeout
	if dl, ok := scopeCtx.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 0 {
			return context.WithTimeout(scopeCtx, time.Nanosecond)
		}
		half := rem / 2
		if half <= 0 {
			half = rem
		}
		if half < budget {
			budget = half
		}
	}
	return context.WithTimeout(scopeCtx, budget)
}

// backoffWithJitter adds deterministic per-scope decorrelation jitter to a
// Surface A backoff step (#19517) so scopes that fail in the same pass do not
// wake up in lock-step. Adds up to +25% when room remains below maxBackoff, or
// subtracts up to -25% once at maxBackoff, keeping every delay inside
// [0.75*min(backoff,maxBackoff), maxBackoff].
func backoffWithJitter(scopeID string, backoff, maxBackoff time.Duration) time.Duration {
	if maxBackoff <= 0 {
		maxBackoff = defaultErrorBackoffMax
	}
	if backoff > maxBackoff {
		backoff = maxBackoff
	}
	jitterSpan := backoff / 4
	if jitterSpan <= 0 {
		return backoff
	}
	h := fnv.New64a()
	_, _ = fmt.Fprintf(h, "%s|%d", scopeID, backoff)
	jitter := time.Duration(h.Sum64() % uint64(jitterSpan))
	if backoff+jitter <= maxBackoff {
		return backoff + jitter
	}
	return maxBackoff - jitter
}

// checkIPScopeBackedOffLocked reports whether a checkip scope is already inside
// an active observe-timeout or publish backoff window (#19517) and therefore
// will skip external observe+publish with zero I/O this pass. Local interface
// and DHCP scopes always return false so #4423 M03 address-loss withdraws run
// promptly during publish backoff. Caller holds m.mu.
func (m *SurfaceAManager) checkIPScopeBackedOffLocked(sc SurfaceAScope, rt *surfaceAState, now time.Time) (bool, string, time.Time) {
	if sc.Source != AddressSourceCheckIP || rt == nil {
		return false, "", time.Time{}
	}
	if !rt.observeNextEligible.IsZero() && now.Before(rt.observeNextEligible) {
		return true, "observe", rt.observeNextEligible
	}
	if !rt.nextEligible.IsZero() && now.Before(rt.nextEligible) && !rt.backoffFromWithdraw {
		return true, "publish", rt.nextEligible
	}
	return false, "", time.Time{}
}

// isUnwithdrawableOrphanLocked reports whether an owned gone-from-config record
// is a #3735 un-withdrawable orphan (provider absent from catalog or endpoint
// fingerprint changed) that Pass 2 will alarm without issuing any wire I/O.
// Pure local check with no backend construction. Caller holds m.mu.
func (m *SurfaceAManager) isUnwithdrawableOrphanLocked(owned ownedRecord, catalog map[string]*config.DDNSProvider) bool {
	if m.backend != nil {
		return false
	}
	if m.newBackend == nil {
		return true
	}
	prov := catalog[owned.scopeOf().PolicyID]
	if prov == nil {
		return true
	}
	if owned.BackendFingerprint != "" {
		if cur := backendFingerprint(prov); cur != "" && cur != owned.BackendFingerprint {
			return true
		}
	}
	return false
}

// isSettledLocalScopeLocked reports whether a local (interface/DHCP) scope is
// already settled in durable ownership and runtime state with no pending crash
// recovery, no forced refresh, no active retry backoff, and no endpoint
// change — meaning it is expected to take the zero-wire-I/O unchanged skip in
// Pass 1 (#20387). Local scopes still execute their local observation so
// address changes and #4423 M03 address-loss withdrawals remain prompt, but
// excluding them from the Pass 1 wire-work denominator prevents 30+ settled
// local scopes from dividing a 60s pass down to a 2s floor (1s checkip observe)
// and falsely arming observe backoff on healthy checkip endpoints. Caller holds
// m.mu.
func (m *SurfaceAManager) isSettledLocalScopeLocked(sc SurfaceAScope, now time.Time) bool {
	if sc.Source == AddressSourceCheckIP || m.state == nil {
		return false
	}
	sid := sc.scopeID()
	if _, forced := m.forceRefreshPending[sid]; forced {
		return false
	}
	rt := m.runtime[sid]
	if rt == nil || rt.lastPublished.IsZero() || !rt.nextEligible.IsZero() {
		return false
	}
	forced := sc.ForcedRefresh
	if forced <= 0 {
		forced = defaultForcedRefresh
	}
	if now.Sub(rt.lastPublished) >= forced {
		return false
	}
	ownedRec, owned := m.state.get(sc.effectiveKey(), surfaceAIdentity, "")
	if !owned || ownedRec.PublishPending {
		return false
	}
	if m.backend == nil && needsRepublish(ownedRec, true, ownedRec.BackendFingerprint, backendFingerprint(sc.Provider)) {
		return false
	}
	return true
}

// countPass1WorkLocked counts admitted Pass 1 scopes that are expected to
// perform wire I/O, excluding backed-off checkip scopes (#19517) and already-
// settled local interface/DHCP scopes (#20387). Caller holds m.mu.
func (m *SurfaceAManager) countPass1WorkLocked(scopes []SurfaceAScope, admit func(ScopeKey) bool, now time.Time) int {
	n := 0
	for _, sc := range scopes {
		if !admit(sc.Key) {
			continue
		}
		if backedOff, _, _ := m.checkIPScopeBackedOffLocked(sc, m.runtime[sc.scopeID()], now); backedOff {
			continue
		}
		if m.isSettledLocalScopeLocked(sc, now) {
			continue
		}
		n++
	}
	return n
}

// countPass2WorkLocked counts gone-from-config owned records that are eligible
// to issue wire withdrawal I/O in Pass 2, excluding locally-handled zero-I/O
// records: still-configured scopes, gated-out scopes, adopt-in-place migrations,
// terminal withdrawUnsupported records, scopes inside withdraw backoff, and
// #3735 un-withdrawable orphans (#19517). Caller holds m.mu.
func (m *SurfaceAManager) countPass2WorkLocked(
	ownedRecords []ownedRecord,
	desired map[string]SurfaceAScope,
	admit func(ScopeKey) bool,
	catalog map[string]*config.DDNSProvider,
	liveByPolicy map[string]struct{},
	liveByFP map[string]struct{},
	now time.Time,
) int {
	var adoption *surfaceAAdoptionIndex
	if liveByPolicy != nil || liveByFP != nil {
		adoption = &surfaceAAdoptionIndex{
			byFP:     liveByFP,
			byPolicy: make(map[string]surfaceAPolicyLiveFPs, len(liveByPolicy)),
		}
		for k := range liveByPolicy {
			adoption.byPolicy[k] = surfaceAPolicyLiveFPs{hasUnknown: true}
		}
	}
	return m.countPass2WorkWithAdoptionLocked(ownedRecords, desired, admit, catalog, adoption, now)
}

func (m *SurfaceAManager) countPass2WorkWithAdoptionLocked(
	ownedRecords []ownedRecord,
	desired map[string]SurfaceAScope,
	admit func(ScopeKey) bool,
	catalog map[string]*config.DDNSProvider,
	adoption *surfaceAAdoptionIndex,
	now time.Time,
) int {
	n := 0
	for _, owned := range ownedRecords {
		if m.isPass2WorkCandidateLocked(owned, desired, admit, catalog, adoption, now) {
			n++
		}
	}
	return n
}

func (m *SurfaceAManager) countPass2WorkFromMapLocked(
	records map[string]ownedRecord,
	desired map[string]SurfaceAScope,
	admit func(ScopeKey) bool,
	catalog map[string]*config.DDNSProvider,
	adoption *surfaceAAdoptionIndex,
	now time.Time,
) int {
	n := 0
	for _, owned := range records {
		if m.isPass2WorkCandidateLocked(owned, desired, admit, catalog, adoption, now) {
			n++
		}
	}
	return n
}

func (m *SurfaceAManager) isPass2WorkCandidateLocked(
	owned ownedRecord,
	desired map[string]SurfaceAScope,
	admit func(ScopeKey) bool,
	catalog map[string]*config.DDNSProvider,
	adoption *surfaceAAdoptionIndex,
	now time.Time,
) bool {
	osc := owned.scopeOf()
	sid := osc.scopePrefix()
	if _, stillConfigured := desired[sid]; stillConfigured {
		return false
	}
	if !admit(osc) {
		return false
	}
	if adoption != nil && adoption.canAdopt(owned) {
		return false
	}
	if rt := m.runtime[sid]; rt != nil {
		if rt.withdrawUnsupported {
			return false
		}
		if !rt.nextEligible.IsZero() && now.Before(rt.nextEligible) && rt.backoffFromWithdraw {
			return false
		}
	}
	if m.isUnwithdrawableOrphanLocked(owned, catalog) {
		return false
	}
	return true
}

// recordScopeError records a failure on a scope and advances its flat error
// backoff (inadyn idea #8): nextEligible = now + jittered(backoff), doubling
// from surfaceABaseBackoff up to the cap. Surfaced via lastErr for
// observability.
//
// Shared by the publish AND both withdraw paths (#2813): a scope is only ever a
// publish OR a withdraw candidate at one time, so one per-scope backoff slot is
// correct. fqdn is for the log line; maxBackoff is the per-binding cap (0 ⇒ the
// package default, which is what the gone-from-config withdraw uses since its
// binding — and its configured cap — is gone). fromWithdraw tags which wire op
// armed the backoff (#4423 M03) so the window gates only that op and does not
// delay the OTHER op when the observed intent flips.
func (m *SurfaceAManager) recordScopeError(rt *surfaceAState, fqdn string, maxBackoff time.Duration, err error, now time.Time, fromWithdraw bool) {
	m.recordScopeErrorForScope(rt, fqdn, fqdn, maxBackoff, err, now, fromWithdraw)
}

// recordScopeErrorForScope records a failure on a scope and advances its
// decorrelated error backoff (#19517): nextEligible = now + jittered(backoff),
// doubling from surfaceABaseBackoff up to maxBackoff with deterministic
// per-scope jitter so failing scopes do not wake up in lock-step.
func (m *SurfaceAManager) recordScopeErrorForScope(rt *surfaceAState, scopeID, fqdn string, maxBackoff time.Duration, err error, now time.Time, fromWithdraw bool) {
	if maxBackoff <= 0 {
		maxBackoff = defaultErrorBackoffMax
	}
	if rt.backoff <= 0 {
		rt.backoff = surfaceABaseBackoff
	} else {
		rt.backoff *= 2
	}
	if rt.backoff > maxBackoff {
		rt.backoff = maxBackoff
	}
	delay := backoffWithJitter(scopeID, rt.backoff, maxBackoff)
	rt.nextEligible = now.Add(delay)
	rt.backoffFromWithdraw = fromWithdraw
	// #16440: LastError and this journald line are PermView surfaces —
	// never carry an update-server credential into either.
	scrubbed := scrubLastErrorText(err.Error())
	rt.lastErr = scrubbed
	rt.lastErrAt = now
	rt.noBackend = false
	slog.Warn("ddns surface-a: scope DNS update failed; backing off",
		"fqdn", fqdn, "backoff", delay, "err", scrubbed)
}

// surfaceAPersistentObserveFailureThreshold is the number of consecutive failed
// address observations (ok=false) after which a scope transitions from its
// prior state (published/pending) to SurfaceAStateError on the operator status
// surface (#19389). A single transient miss (1–2 passes, e.g. a DHCP restart
// flush window or brief netlink/network hiccup) stays non-alarming so healthy
// scopes do not flap; persistent observation failures (e.g. broken checkip-url,
// wrong-family/empty checkip body, unreachable endpoint) surface loudly while
// keeping durable ownership (never withdrawing on observation failure).
const surfaceAPersistentObserveFailureThreshold = 3

// observeFailureEscalates reports whether persistent ok=false observations for
// (source, hasOwned) should escalate to SurfaceAStateError + ObserveFailing
// (#19389). External checkip scopes ALWAYS escalate (a broken checkip-url or
// wrong-family/empty response stalls bring-up and renumbering alike), and any
// previously-owned scope ALWAYS escalates (stale DNS RR while tracking is
// stalled). An unowned local dhcp/interface scope waiting on initial lease
// acquisition or link bring-up records diagnostic LastError + ObserveFail but
// stays pending instead of alarming as error.
func observeFailureEscalates(source AddressSource, hasOwned bool) bool {
	return source == AddressSourceCheckIP || hasOwned
}

// clearRuntimeObserveState clears a scope's observation-failure and
// observe-backoff state while leaving publish/withdraw state intact (#19389).
func clearRuntimeObserveState(rt *surfaceAState) {
	if rt == nil {
		return
	}
	rt.observeFailures = 0
	rt.observeFailing = false
	rt.observeErr = ""
	rt.observeErrAt = time.Time{}
	rt.observeNextEligible = time.Time{}
	rt.observeBackoff = 0
}

// ClearStandbyObserveFailures clears per-scope observation-failure and
// observe-backoff state when this node is demoted to full HA standby (not
// MASTER for any RG) (#19389). Durable ownership and publish/withdraw history
// are preserved; clearing observation errors prevents a demoted primary that
// failed over away from a WAN outage from staying stuck at SurfaceAStateError /
// ObserveFailing > 0 while the healthy peer owns updates.
func (m *SurfaceAManager) ClearStandbyObserveFailures() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, rt := range m.runtime {
		clearRuntimeObserveState(rt)
	}
}

// recordObserveFailureLocked records a failed/empty address observation
// (ok=false) on a scope (#19389). Always increments m.observeFail and the
// per-scope consecutive failure streak and records the scrubbed reason and
// timestamp. When observeFailureEscalates(sc.Source, hasOwned) holds and the
// streak reaches surfaceAPersistentObserveFailureThreshold, it marks the scope
// observeFailing (driving SurfaceAStateError + Stats().ObserveFailing) and
// emits a single slog.Warn (differentiating owned vs unowned scopes) so
// repeated passes do not spam the journal and recovery automatically re-arms
// the warning. Caller holds m.mu.
func (m *SurfaceAManager) recordObserveFailureLocked(rt *surfaceAState, sc SurfaceAScope, obs AddressObservation, obsTimedOut bool, now time.Time) {
	m.observeFail++
	rt.observeFailures++
	rt.observeErrAt = now
	reason := strings.TrimSpace(obs.Err)
	if reason == "" {
		switch {
		case sc.Source == AddressSourceCheckIP && obsTimedOut:
			reason = "checkip address observation timed out"
		case sc.Source == AddressSourceCheckIP:
			reason = "checkip address observation failed: no usable address returned"
		default:
			reason = "address observation failed: no usable address observed"
		}
	}
	rt.observeErr = scrubLastErrorText(reason)
	_, hasOwned := m.state.get(sc.effectiveKey(), surfaceAIdentity, "")
	if !observeFailureEscalates(sc.Source, hasOwned) {
		return
	}
	if rt.observeFailures >= surfaceAPersistentObserveFailureThreshold {
		wasFailing := rt.observeFailing
		rt.observeFailing = true
		if !wasFailing {
			msg := "ddns surface-a: persistent address observation failure; address tracking stalled (keeping existing record)"
			if !hasOwned {
				msg = "ddns surface-a: persistent address observation failure; no record published yet"
			}
			slog.Warn(msg,
				"fqdn", sc.FQDN, "source", sc.Source, "consecutive_failures", rt.observeFailures, "err", rt.observeErr)
		}
	}
}

// clearObserveFailureLocked clears a scope's observation-failure and
// observe-backoff state once an observation succeeds (ok=true), logging
// recovery if the scope had escalated to observeFailing (#19389). Unconditional
// across sources so switching a scope away from checkip leaves no residual
// observe backoff behind. Caller holds m.mu.
func (m *SurfaceAManager) clearObserveFailureLocked(rt *surfaceAState, sc SurfaceAScope) {
	if rt.observeFailing {
		slog.Info("ddns surface-a: address observation recovered",
			"fqdn", sc.FQDN, "source", sc.Source, "prior_failures", rt.observeFailures)
	}
	clearRuntimeObserveState(rt)
}

// recordObserveTimeout arms per-scope observe backoff when a checkip endpoint
// hangs past its observe sub-deadline (#19517). Unlike recordScopeErrorForScope
// it does not touch publish/withdraw backoff or withdraw ownership: checkip
// timeouts remain observation failures tracked by recordObserveFailureLocked
// (#19389), while backing off avoids re-burning the hung endpoint every pass.
func (m *SurfaceAManager) recordObserveTimeout(rt *surfaceAState, scopeID, fqdn string, maxBackoff time.Duration, now time.Time) {
	if maxBackoff <= 0 {
		maxBackoff = defaultErrorBackoffMax
	}
	if rt.observeBackoff <= 0 {
		rt.observeBackoff = surfaceABaseBackoff
	} else {
		rt.observeBackoff *= 2
	}
	if rt.observeBackoff > maxBackoff {
		rt.observeBackoff = maxBackoff
	}
	delay := backoffWithJitter(scopeID+"|observe", rt.observeBackoff, maxBackoff)
	rt.observeNextEligible = now.Add(delay)
	slog.Warn("ddns surface-a: checkip observation timed out; backing off probe",
		"fqdn", fqdn, "backoff", delay)
}

// withdrawScopeLocked drives ONE withdraw of an owned record through `backend`
// under the SAME per-scope backoff machinery the publish path uses (#2813). The
// caller MUST have already passed the backoff-window / terminal checks (so this
// is invoked only when the scope is eligible to attempt the wire delete) and
// holds m.mu. Outcomes:
//
//   - success: withdrawOwnedLocked already dropped the durable ownership AND the
//     runtime entry, so the scope's error/backoff state is implicitly cleared;
//     return nil.
//   - errGenericDeleteUnsupported: the backend can NEVER withdraw (no portable
//     delete verb, #2772/#2811). Mark the scope terminal (a single warn, no
//     exponential-backoff churn) and SWALLOW the error so the reconcile pass does
//     not warn every sweep; ownership is kept (the RR stays operator-visible).
//   - any other (transient) failure: arm the shared exponential backoff and
//     RETURN the error so the pass reports it ONCE per eligible attempt — the
//     backoff window then skips the next sweeps, collapsing the per-sweep spam.
func (m *SurfaceAManager) withdrawScopeLocked(parentCtx, scopeCtx context.Context, owned ownedRecord, backend DNSUpdater, rt *surfaceAState, scopeID, fqdn string, maxBackoff time.Duration, siblingIdx *surfaceASiblingIndex) error {
	err := m.withdrawOwnedLockedCtx(parentCtx, scopeCtx, owned, backend, siblingIdx)
	if err == nil {
		return nil
	}
	if errors.Is(err, errSurfaceAPassExpired) || errors.Is(err, errSurfaceAPassCanceled) {
		return nil
	}
	now := m.currentTime()
	if errors.Is(err, errGenericDeleteUnsupported) {
		m.markWithdrawUnsupported(rt, fqdn, now)
		return nil
	}
	m.recordScopeErrorForScope(rt, scopeID, fqdn, maxBackoff, err, now, true)
	return err
}

// markWithdrawUnsupported flags a scope whose backend has no withdraw verb so
// the withdraw is attempted at most once (#2813). It is idempotent — the single
// warn fires only on the first transition — and records the reason for the
// status surface. The scope KEEPS ownership; the abandoned RR stays
// operator-visible. The flag is cleared by a successful publish (the full rt
// reset) or a restart (the runtime cache is rebuilt from the durable store).
func (m *SurfaceAManager) markWithdrawUnsupported(rt *surfaceAState, fqdn string, now time.Time) {
	rt.lastErr = errGenericDeleteUnsupported.Error()
	rt.lastErrAt = now
	if rt.withdrawUnsupported {
		return
	}
	rt.withdrawUnsupported = true
	slog.Warn("ddns surface-a: backend has no withdraw verb; abandoning withdraw retries (record kept, operator-visible)",
		"fqdn", fqdn)
}
