package routing

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strconv"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	maxEphemeralRepairBackoff   = 30 * time.Second
	maxEphemeralRepairsPerSweep = 256
)

// EphemeralRepairDebt describes one destination key whose kernel FIB state has
// diverged from desired RIB state after a failed FIB operation and is retained
// for mandatory reconciliation.
type EphemeralRepairDebt struct {
	Table       string
	TableID     int
	Prefix      netip.Prefix
	Priority    int
	PendingOp   EphemeralOpKind
	Source      string
	Attempts    int
	LastError   string
	NextRetryAt time.Time
}

type ephRepairEntry struct {
	originSource string
	attempts     int
	lastErr      string
	nextRetryAt  time.Time
}

type ephResidualKey struct {
	tableID  int
	prefix   netip.Prefix
	priority int
}

// PendingRepairs returns a deterministic sorted snapshot of all keys and
// startup residuals currently carrying unreconciled FIB repair debt.
func (r *EphemeralRIB) PendingRepairs() []EphemeralRepairDebt {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.dirty) == 0 && len(r.residualDirty) == 0 && len(r.residualSweepDirty) == 0 {
		return nil
	}
	keys := make([]ephRouteKey, 0, len(r.dirty))
	for k := range r.dirty {
		keys = append(keys, k)
	}
	sortRouteKeys(keys)

	out := make([]EphemeralRepairDebt, 0, len(keys)+len(r.residualDirty)+len(r.residualSweepDirty))
	for _, k := range keys {
		entry := r.dirty[k]
		desired := r.desiredBestLocked(k)
		prog, hasProg := r.programmed[k]
		table := ""
		source := entry.originSource
		pendingOp := EphemeralOpWithdraw
		priority := 0
		if desired != nil {
			pendingOp = EphemeralOpInstall
			table = desired.Table
			source = desired.Source
			priority = EphemeralRoutePriority(desired.Preference, desired.Metric)
		} else if hasProg {
			table = prog.Table
			if prog.Source != "" {
				source = prog.Source
			}
			priority = EphemeralRoutePriority(prog.Preference, prog.Metric)
		}
		out = append(out, EphemeralRepairDebt{
			Table:       table,
			TableID:     k.tableID,
			Prefix:      k.prefix,
			Priority:    priority,
			PendingOp:   pendingOp,
			Source:      source,
			Attempts:    entry.attempts,
			LastError:   entry.lastErr,
			NextRetryAt: entry.nextRetryAt,
		})
	}

	if len(r.residualDirty) > 0 {
		rkeys := make([]ephResidualKey, 0, len(r.residualDirty))
		for rk := range r.residualDirty {
			rkeys = append(rkeys, rk)
		}
		sortResidualKeys(rkeys)
		for _, rk := range rkeys {
			entry := r.residualDirty[rk]
			out = append(out, EphemeralRepairDebt{
				Table:       residualTableName(rk.tableID),
				TableID:     rk.tableID,
				Prefix:      rk.prefix,
				Priority:    rk.priority,
				PendingOp:   EphemeralOpWithdraw,
				Source:      entry.originSource,
				Attempts:    entry.attempts,
				LastError:   entry.lastErr,
				NextRetryAt: entry.nextRetryAt,
			})
		}
	}
	if len(r.residualSweepDirty) > 0 {
		fams := make([]int, 0, len(r.residualSweepDirty))
		for fam := range r.residualSweepDirty {
			fams = append(fams, fam)
		}
		sort.Ints(fams)
		for _, fam := range fams {
			entry := r.residualSweepDirty[fam]
			pfx := netip.MustParsePrefix("0.0.0.0/0")
			if fam == netlink.FAMILY_V6 {
				pfx = netip.MustParsePrefix("::/0")
			}
			out = append(out, EphemeralRepairDebt{
				Table:       "all",
				Prefix:      pfx,
				PendingOp:   EphemeralOpWithdraw,
				Source:      entry.originSource,
				Attempts:    entry.attempts,
				LastError:   entry.lastErr,
				NextRetryAt: entry.nextRetryAt,
			})
		}
	}
	return out
}

func (r *EphemeralRIB) repairBackoff(attempts int) time.Duration {
	base := r.sweepInterval
	if base <= 0 {
		base = defaultEphemeralSweepInterval
	}
	maxBackoff := maxEphemeralRepairBackoff
	if base > maxBackoff {
		maxBackoff = base
	}
	if attempts <= 1 {
		return base
	}
	shift := attempts - 1
	if shift > 10 {
		shift = 10
	}
	d := base << shift
	if d <= 0 || d > maxBackoff {
		return maxBackoff
	}
	return d
}

func (r *EphemeralRIB) desiredBestLocked(k ephRouteKey) *EphemeralRouteCandidate {
	cands := r.byKey[k]
	if len(cands) == 0 {
		return nil
	}
	var best *EphemeralRouteCandidate
	for _, c := range cands {
		if best == nil || candidateBeats(c, best) {
			best = c
		}
	}
	return best
}

func computeKeyDelta(prog EphemeralRouteCandidate, hasProg bool, desired *EphemeralRouteCandidate) []EphemeralFIBOp {
	if desired == nil {
		if !hasProg {
			return nil
		}
		w := cloneCandidate(prog)
		w.Active = false
		return []EphemeralFIBOp{{
			Kind:    EphemeralOpWithdraw,
			Table:   w.Table,
			TableID: w.TableID,
			Route:   w,
		}}
	}
	bestCopy := cloneCandidate(*desired)
	bestCopy.Active = true
	if hasProg && candidatesFIBEqual(prog, bestCopy) {
		return nil
	}
	var ops []EphemeralFIBOp
	if hasProg && EphemeralRoutePriority(prog.Preference, prog.Metric) != EphemeralRoutePriority(bestCopy.Preference, bestCopy.Metric) {
		oldCopy := cloneCandidate(prog)
		oldCopy.Active = false
		ops = append(ops, EphemeralFIBOp{
			Kind:    EphemeralOpWithdraw,
			Table:   oldCopy.Table,
			TableID: oldCopy.TableID,
			Route:   oldCopy,
		})
	}
	ops = append(ops, EphemeralFIBOp{
		Kind:    EphemeralOpInstall,
		Table:   bestCopy.Table,
		TableID: bestCopy.TableID,
		Route:   bestCopy,
	})
	return ops
}

// syncKeyActiveLocked reconciles r.winners[k] and candidate Active flags with
// what is actually confirmed installed in r.programmed[k].
func (r *EphemeralRIB) syncKeyActiveLocked(k ephRouteKey) {
	cands := r.byKey[k]
	for _, c := range cands {
		c.Active = false
	}
	prog, hasProg := r.programmed[k]
	if !hasProg {
		delete(r.winners, k)
		return
	}
	if cand := cands[prog.Source]; cand != nil && candidatesFIBEqual(*cand, prog) {
		cand.Active = true
		w := cloneCandidate(*cand)
		w.Active = true
		r.winners[k] = w
		return
	}
	delete(r.winners, k)
}

func (r *EphemeralRIB) collectTxKeysLocked(touched []ephRouteKey, source string, includeSourceDirty bool) []ephRouteKey {
	seen := make(map[ephRouteKey]struct{}, len(touched)+len(r.dirty))
	for _, k := range touched {
		seen[k] = struct{}{}
	}
	if includeSourceDirty {
		for k, entry := range r.dirty {
			if entry.originSource == source {
				seen[k] = struct{}{}
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]ephRouteKey, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sortRouteKeys(out)
	return out
}

// resolveDirtyOwnerLocked derives repair-debt ownership from the restored
// desired winner or programmed route rather than blindly attributing a failed
// multi-source mutation to an unrelated caller.
func (r *EphemeralRIB) resolveDirtyOwnerLocked(k ephRouteKey, fallback string) string {
	if desired := r.desiredBestLocked(k); desired != nil && desired.Source != "" {
		return desired.Source
	}
	if prog, hasProg := r.programmed[k]; hasProg && prog.Source != "" {
		return prog.Source
	}
	return fallback
}

func (r *EphemeralRIB) recordDirtyLocked(k ephRouteKey, originSource string, now time.Time, err error) {
	entry := r.dirty[k]
	if entry == nil {
		entry = &ephRepairEntry{originSource: originSource}
		r.dirty[k] = entry
	} else if originSource != "" {
		// Never clobber a still-registered owner's repair debt with an
		// unrelated caller; update ownership only when the prior owner is
		// empty or no longer registered.
		if entry.originSource == "" || r.sources[entry.originSource] == nil {
			entry.originSource = originSource
		}
	}
	entry.attempts++
	if err != nil {
		entry.lastErr = err.Error()
	}
	entry.nextRetryAt = now.Add(r.repairBackoff(entry.attempts))
}

func (r *EphemeralRIB) applyOpUpdateProgrammed(applier EphemeralFIBApplier, op EphemeralFIBOp) error {
	if applier != nil {
		if err := applier.ApplyEphemeralRoute(op); err != nil {
			return fmt.Errorf("%w: %w", ErrEphemeralFIBApply, err)
		}
	}
	k := ephRouteKey{tableID: op.TableID, prefix: op.Route.Prefix}
	r.mu.Lock()
	if op.Kind == EphemeralOpInstall {
		r.programmed[k] = cloneCandidate(op.Route)
	} else {
		delete(r.programmed, k)
	}
	r.mu.Unlock()
	return nil
}

// executeTransaction applies planned FIB deltas for a transactional RIB
// mutation (RegisterSource, UnregisterSource, UpsertRoutes, SyncRoutes,
// DeleteRoute). Caller MUST hold r.applyMu and MUST NOT hold r.mu, and MUST
// invoke onChange with the returned ops AFTER releasing r.applyMu.
//
// Operations execute sequentially and stop on the first applier error. On
// failure, desired RIB maps are restored from rollback and every diverged key
// is compensated back toward the restored desired state by diffing r.programmed
// against the restored RIB. Returned ops reflect the exact net kernel state
// transition (empty when compensation fully restored pre-transaction kernel
// state, non-empty whenever kernel state changed relative to entry).
func (r *EphemeralRIB) executeTransaction(
	source string,
	touched []ephRouteKey,
	includeSourceDirty bool,
	rollback *ribStateSnapshot,
	now time.Time,
) ([]EphemeralFIBOp, error) {
	type preProgState struct {
		cand EphemeralRouteCandidate
		ok   bool
	}

	r.mu.Lock()
	allKeys := r.collectTxKeysLocked(touched, source, includeSourceDirty)
	applier := r.applier
	preProg := make(map[ephRouteKey]preProgState, len(allKeys))
	var planned []EphemeralFIBOp
	for _, k := range allKeys {
		prog, hasProg := r.programmed[k]
		if hasProg {
			preProg[k] = preProgState{cand: cloneCandidate(prog), ok: true}
		}
		planned = append(planned, computeKeyDelta(prog, hasProg, r.desiredBestLocked(k))...)
	}
	r.mu.Unlock()

	var executed []EphemeralFIBOp
	var applyErr error
	for _, op := range planned {
		if err := r.applyOpUpdateProgrammed(applier, op); err != nil {
			applyErr = err
			break
		}
		executed = append(executed, op)
	}

	if applyErr == nil {
		r.mu.Lock()
		for _, k := range allKeys {
			r.syncKeyActiveLocked(k)
			prog, hasProg := r.programmed[k]
			if len(computeKeyDelta(prog, hasProg, r.desiredBestLocked(k))) > 0 {
				owner := r.resolveDirtyOwnerLocked(k, source)
				r.recordDirtyLocked(k, owner, now, nil)
				r.ensureReaperLocked()
			} else {
				delete(r.dirty, k)
			}
		}
		r.mu.Unlock()
		return executed, nil
	}

	// Failure path: restore desired RIB maps and compensate any acknowledged
	// FIB operations back to the restored desired state.
	r.mu.Lock()
	if rollback != nil {
		r.restoreLocked(*rollback)
	}
	type keyComp struct {
		key ephRouteKey
		ops []EphemeralFIBOp
	}
	var comps []keyComp
	for _, k := range allKeys {
		prog, hasProg := r.programmed[k]
		if ops := computeKeyDelta(prog, hasProg, r.desiredBestLocked(k)); len(ops) > 0 {
			comps = append(comps, keyComp{key: k, ops: ops})
		}
	}
	r.mu.Unlock()

	compErrByKey := make(map[ephRouteKey]error)
	var compErrs error
	for _, kc := range comps {
		for _, op := range kc.ops {
			if err := r.applyOpUpdateProgrammed(applier, op); err != nil {
				compErrByKey[kc.key] = err
				compErrs = errors.Join(compErrs, err)
				break
			}
		}
	}

	r.mu.Lock()
	leftDirty := false
	var netOps []EphemeralFIBOp
	for _, k := range allKeys {
		r.syncKeyActiveLocked(k)
		prog, hasProg := r.programmed[k]
		if len(computeKeyDelta(prog, hasProg, r.desiredBestLocked(k))) > 0 {
			errForKey := compErrByKey[k]
			if errForKey == nil {
				errForKey = applyErr
			}
			owner := r.resolveDirtyOwnerLocked(k, source)
			r.recordDirtyLocked(k, owner, now, errForKey)
			leftDirty = true
		} else {
			delete(r.dirty, k)
		}
		// Compute exact net kernel transition from preProg[k] to current
		// r.programmed[k] so onChange never misses a partial withdrawal or
		// emits a cancelled install+withdraw pair.
		pre := preProg[k]
		var postPtr *EphemeralRouteCandidate
		if hasProg {
			cp := cloneCandidate(prog)
			postPtr = &cp
		}
		netOps = append(netOps, computeKeyDelta(pre.cand, pre.ok, postPtr)...)
	}
	if leftDirty {
		r.ensureReaperLocked()
	}
	r.mu.Unlock()

	if compErrs != nil {
		return netOps, errors.Join(applyErr, compErrs)
	}
	return netOps, applyErr
}

// reconcileExpiryAndDirty executes FIB reconciliation for newly expired keys
// plus a bounded slice of due r.dirty and r.residualDirty entries whose backoff
// deadline has elapsed at now. Caller MUST hold r.applyMu and MUST NOT hold
// r.mu; caller invokes the returned onChange callback AFTER releasing applyMu.
func (r *EphemeralRIB) reconcileExpiryAndDirty(
	now time.Time,
	expiredNames []string,
	expiredKeyOrigin map[ephRouteKey]string,
) (func(string, []EphemeralFIBOp), string, []EphemeralFIBOp) {
	type keyWork struct {
		key          ephRouteKey
		originSource string
		ops          []EphemeralFIBOp
	}

	r.mu.Lock()
	if r.closed || r.shuttingDown {
		r.mu.Unlock()
		return nil, "", nil
	}
	verifyKernel := r.kernelVerifyPending
	if verifyKernel {
		r.kernelVerifyPending = false
	}
	r.mu.Unlock()

	if verifyKernel {
		r.invalidateMissingKernelRoutesForKeys(nil)
	}

	r.mu.Lock()
	if r.closed || r.shuttingDown {
		r.mu.Unlock()
		return nil, "", nil
	}
	keyOrigins := make(map[ephRouteKey]string, len(expiredKeyOrigin)+maxEphemeralRepairsPerSweep)
	for k, src := range expiredKeyOrigin {
		keyOrigins[k] = src
	}

	// Select at most maxEphemeralRepairsPerSweep due dirty keys ordered by
	// earliest nextRetryAt so large failure bursts cannot starve applyMu or
	// indefinitely delay older dirty keys.
	type dueDirty struct {
		key         ephRouteKey
		origin      string
		nextRetryAt time.Time
	}
	var due []dueDirty
	for k, entry := range r.dirty {
		if _, already := keyOrigins[k]; already {
			continue
		}
		if entry.nextRetryAt.IsZero() || !now.Before(entry.nextRetryAt) {
			due = append(due, dueDirty{key: k, origin: entry.originSource, nextRetryAt: entry.nextRetryAt})
		}
	}
	sort.Slice(due, func(i, j int) bool {
		if !due[i].nextRetryAt.Equal(due[j].nextRetryAt) {
			return due[i].nextRetryAt.Before(due[j].nextRetryAt)
		}
		if due[i].key.tableID != due[j].key.tableID {
			return due[i].key.tableID < due[j].key.tableID
		}
		return due[i].key.prefix.String() < due[j].key.prefix.String()
	})
	dirtyBudget := maxEphemeralRepairsPerSweep
	if len(due) > dirtyBudget {
		due = due[:dirtyBudget]
	}
	for _, d := range due {
		keyOrigins[d.key] = d.origin
	}
	dirtyBudget -= len(due)

	type dueResidual struct {
		key         ephResidualKey
		nextRetryAt time.Time
	}
	var dueRes []dueResidual
	if dirtyBudget > 0 && len(r.residualDirty) > 0 {
		for rk, entry := range r.residualDirty {
			if entry.nextRetryAt.IsZero() || !now.Before(entry.nextRetryAt) {
				dueRes = append(dueRes, dueResidual{key: rk, nextRetryAt: entry.nextRetryAt})
			}
		}
		sort.Slice(dueRes, func(i, j int) bool {
			if !dueRes[i].nextRetryAt.Equal(dueRes[j].nextRetryAt) {
				return dueRes[i].nextRetryAt.Before(dueRes[j].nextRetryAt)
			}
			return residualKeyLess(dueRes[i].key, dueRes[j].key)
		})
		if len(dueRes) > dirtyBudget {
			dueRes = dueRes[:dirtyBudget]
		}
	}

	var dueSweepFamilies []int
	if len(r.residualSweepDirty) > 0 {
		for fam, entry := range r.residualSweepDirty {
			if entry.nextRetryAt.IsZero() || !now.Before(entry.nextRetryAt) {
				dueSweepFamilies = append(dueSweepFamilies, fam)
			}
		}
		sort.Ints(dueSweepFamilies)
	}

	if len(keyOrigins) == 0 && len(dueRes) == 0 && len(dueSweepFamilies) == 0 {
		r.mu.Unlock()
		return nil, "", nil
	}

	keys := make([]ephRouteKey, 0, len(keyOrigins))
	for k := range keyOrigins {
		keys = append(keys, k)
	}
	sortRouteKeys(keys)

	work := make([]keyWork, 0, len(keys))
	for _, k := range keys {
		prog, hasProg := r.programmed[k]
		desired := r.desiredBestLocked(k)
		origin := keyOrigins[k]
		if desired != nil {
			origin = desired.Source
		}
		ops := computeKeyDelta(prog, hasProg, desired)
		work = append(work, keyWork{key: k, originSource: origin, ops: ops})
	}
	applier := r.applier
	onChange := r.onChange
	r.mu.Unlock()

	var succeededOps []EphemeralFIBOp
	for _, kw := range work {
		r.mu.Lock()
		stopping := r.closed || r.shuttingDown
		r.mu.Unlock()
		if stopping {
			return nil, "", nil
		}

		var keyErr error
		for _, op := range kw.ops {
			if err := r.applyOpUpdateProgrammed(applier, op); err != nil {
				keyErr = err
				slog.Warn("ephemeral RIB reconciliation op failed; retaining repair debt for retry (#19595)",
					"op", op.Kind, "table_id", op.TableID, "prefix", op.Route.Prefix.String(),
					"source", kw.originSource, "err", err)
				break
			}
			succeededOps = append(succeededOps, op)
		}

		r.mu.Lock()
		r.syncKeyActiveLocked(kw.key)
		prog, hasProg := r.programmed[kw.key]
		if len(computeKeyDelta(prog, hasProg, r.desiredBestLocked(kw.key))) > 0 {
			owner := r.resolveDirtyOwnerLocked(kw.key, kw.originSource)
			r.recordDirtyLocked(kw.key, owner, now, keyErr)
			r.ensureReaperLocked()
		} else {
			delete(r.dirty, kw.key)
		}
		r.mu.Unlock()
	}

	if residualApplier, ok := applier.(ephemeralResidualApplier); ok && len(dueRes) > 0 {
		for _, dr := range dueRes {
			r.mu.Lock()
			stopping := r.closed || r.shuttingDown
			k := ephRouteKey{tableID: dr.key.tableID, prefix: dr.key.prefix}
			prog, owned := r.programmed[k]
			adopted := owned && EphemeralRoutePriority(prog.Preference, prog.Metric) == dr.key.priority
			if adopted {
				delete(r.residualDirty, dr.key)
			}
			r.mu.Unlock()
			if stopping {
				return nil, "", nil
			}
			if adopted {
				continue
			}

			rt := ephemeralResidualRoute{tableID: dr.key.tableID, prefix: dr.key.prefix, priority: dr.key.priority}
			if err := residualApplier.deleteResidualEphemeralRoute(rt); err != nil {
				slog.Warn("ephemeral RIB startup residual withdrawal retry failed; retaining debt (#19596)",
					"table_id", rt.tableID, "prefix", rt.prefix.String(), "priority", rt.priority, "err", err)
				r.mu.Lock()
				r.recordResidualDirtyLocked(dr.key, now, err)
				r.ensureReaperLocked()
				r.mu.Unlock()
				continue
			}
			r.mu.Lock()
			delete(r.residualDirty, dr.key)
			r.mu.Unlock()
			succeededOps = append(succeededOps, residualWithdrawOp(rt))
		}
	}

	if residualApplier, ok := applier.(ephemeralResidualApplier); ok && len(dueSweepFamilies) > 0 {
		for _, fam := range dueSweepFamilies {
			r.mu.Lock()
			stopping := r.closed || r.shuttingDown
			r.mu.Unlock()
			if stopping {
				return nil, "", nil
			}
			routes, err := residualApplier.listResidualEphemeralRoutesByFamily(fam)
			if err != nil {
				slog.Warn("ephemeral RIB startup residual family dump retry failed; retaining debt (#20276)",
					"family", familyName(fam), "err", err)
				r.mu.Lock()
				r.recordResidualSweepDirtyLocked(fam, now, err)
				r.ensureReaperLocked()
				r.mu.Unlock()
				continue
			}
			for _, rt := range routes {
				r.mu.Lock()
				stopping := r.closed || r.shuttingDown
				k := ephRouteKey{tableID: rt.tableID, prefix: rt.prefix}
				prog, alreadyOwned := r.programmed[k]
				ownedMatch := alreadyOwned && EphemeralRoutePriority(prog.Preference, prog.Metric) == rt.priority
				r.mu.Unlock()
				if stopping {
					return nil, "", nil
				}
				if ownedMatch {
					continue
				}
				rk := ephResidualKey{tableID: rt.tableID, prefix: rt.prefix, priority: rt.priority}
				if err := residualApplier.deleteResidualEphemeralRoute(rt); err != nil {
					slog.Warn("ephemeral RIB discovered residual withdrawal failed; retaining debt (#20276)",
						"table_id", rt.tableID, "prefix", rt.prefix.String(), "priority", rt.priority, "err", err)
					r.mu.Lock()
					r.recordResidualDirtyLocked(rk, now, err)
					r.ensureReaperLocked()
					r.mu.Unlock()
					continue
				}
				r.mu.Lock()
				delete(r.residualDirty, rk)
				r.mu.Unlock()
				succeededOps = append(succeededOps, residualWithdrawOp(rt))
			}
			r.mu.Lock()
			if !r.closed && !r.shuttingDown {
				delete(r.residualSweepDirty, fam)
			}
			r.mu.Unlock()
		}
	}

	r.mu.Lock()
	stopping := r.closed || r.shuttingDown
	r.mu.Unlock()
	if stopping || onChange == nil || len(succeededOps) == 0 {
		return nil, "", nil
	}
	changeSource := "reconcile"
	if len(expiredNames) == 1 {
		changeSource = expiredNames[0]
	} else if len(expiredNames) > 1 {
		changeSource = "expire"
	}
	return onChange, changeSource, succeededOps
}

type ephemeralResidualRoute struct {
	tableID  int
	prefix   netip.Prefix
	priority int
}

type ephemeralResidualApplier interface {
	listResidualEphemeralRoutes() ([]ephemeralResidualRoute, error)
	listResidualEphemeralRoutesByFamily(family int) ([]ephemeralResidualRoute, error)
	deleteResidualEphemeralRoute(rt ephemeralResidualRoute) error
}

func residualKeyLess(a, b ephResidualKey) bool {
	if a.tableID != b.tableID {
		return a.tableID < b.tableID
	}
	if a.prefix != b.prefix {
		return a.prefix.String() < b.prefix.String()
	}
	return a.priority < b.priority
}

func sortResidualKeys(keys []ephResidualKey) {
	sort.Slice(keys, func(i, j int) bool { return residualKeyLess(keys[i], keys[j]) })
}

func sortResidualRoutes(routes []ephemeralResidualRoute) {
	sort.Slice(routes, func(i, j int) bool {
		return residualKeyLess(
			ephResidualKey{tableID: routes[i].tableID, prefix: routes[i].prefix, priority: routes[i].priority},
			ephResidualKey{tableID: routes[j].tableID, prefix: routes[j].prefix, priority: routes[j].priority},
		)
	})
}

func residualTableName(tableID int) string {
	if tableID == unix.RT_TABLE_MAIN {
		return "main"
	}
	return strconv.Itoa(tableID)
}

func residualWithdrawOp(rt ephemeralResidualRoute) EphemeralFIBOp {
	pref, metric := DefaultEphemeralPreference, uint32(0)
	if p, ok := EphemeralPreferenceFromPriority(rt.priority); ok {
		pref = p
		metric = uint32(rt.priority % 1000)
	}
	tableName := residualTableName(rt.tableID)
	return EphemeralFIBOp{
		Kind:    EphemeralOpWithdraw,
		Table:   tableName,
		TableID: rt.tableID,
		Route: EphemeralRouteCandidate{
			Source:     "startup-residual",
			Table:      tableName,
			TableID:    rt.tableID,
			Prefix:     rt.prefix,
			Preference: pref,
			Metric:     metric,
		},
	}
}

func (r *EphemeralRIB) recordResidualDirtyLocked(rk ephResidualKey, now time.Time, err error) {
	entry := r.residualDirty[rk]
	if entry == nil {
		entry = &ephRepairEntry{originSource: "startup-residual"}
		r.residualDirty[rk] = entry
	}
	entry.attempts++
	if err != nil {
		entry.lastErr = err.Error()
	}
	entry.nextRetryAt = now.Add(r.repairBackoff(entry.attempts))
}

func (r *EphemeralRIB) recordResidualSweepDirtyLocked(family int, now time.Time, err error) {
	entry := r.residualSweepDirty[family]
	if entry == nil {
		entry = &ephRepairEntry{originSource: "startup-residual-sweep"}
		r.residualSweepDirty[family] = entry
	}
	entry.attempts++
	if err != nil {
		entry.lastErr = err.Error()
	}
	entry.nextRetryAt = now.Add(r.repairBackoff(entry.attempts))
}

func residualRoutePrefix(r netlink.Route, family int) (netip.Prefix, bool) {
	if r.Dst != nil {
		return ipNetToPrefixForFamily(r.Dst, family)
	}
	switch family {
	case netlink.FAMILY_V4:
		return netip.MustParsePrefix("0.0.0.0/0"), true
	case netlink.FAMILY_V6:
		return netip.MustParsePrefix("::/0"), true
	default:
		return netip.Prefix{}, false
	}
}

func (a *netlinkEphemeralApplier) listResidualEphemeralRoutesByFamily(family int) ([]ephemeralResidualRoute, error) {
	if a == nil || a.handle == nil {
		return nil, fmt.Errorf("%w: netlink handle unavailable", ErrEphemeralFIBApply)
	}
	filter := &netlink.Route{
		Table:    unix.RT_TABLE_UNSPEC,
		Protocol: netlink.RouteProtocol(RTProtoEphemeral),
	}
	const filterMask = netlink.RT_FILTER_TABLE | netlink.RT_FILTER_PROTOCOL

	routes, err := a.handle.RouteListFiltered(family, filter, filterMask)
	if err != nil {
		return nil, fmt.Errorf("list residual ephemeral routes (%s): %w", familyName(family), err)
	}
	var out []ephemeralResidualRoute
	for _, rt := range routes {
		// Defense in depth: only ever consider owned protocol-0x59 routes
		// in non-reserved routing tables.
		if int(rt.Protocol) != RTProtoEphemeral || isReservedEphemeralTableID(rt.Table) {
			continue
		}
		pfx, ok := residualRoutePrefix(rt, family)
		if !ok {
			continue
		}
		out = append(out, ephemeralResidualRoute{
			tableID:  rt.Table,
			prefix:   pfx,
			priority: rt.Priority,
		})
	}
	sortResidualRoutes(out)
	return out, nil
}

func (a *netlinkEphemeralApplier) listResidualEphemeralRoutes() ([]ephemeralResidualRoute, error) {
	if a == nil || a.handle == nil {
		return nil, fmt.Errorf("%w: netlink handle unavailable", ErrEphemeralFIBApply)
	}
	var out []ephemeralResidualRoute
	var errs error
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		routes, err := a.listResidualEphemeralRoutesByFamily(family)
		if err != nil {
			errs = errors.Join(errs, err)
			continue
		}
		out = append(out, routes...)
	}
	sortResidualRoutes(out)
	return out, errs
}

func (a *netlinkEphemeralApplier) deleteResidualEphemeralRoute(rt ephemeralResidualRoute) error {
	if a == nil || a.handle == nil {
		return fmt.Errorf("%w: netlink handle unavailable", ErrEphemeralFIBApply)
	}
	nlRoute := &netlink.Route{
		Dst:      prefixToIPNet(rt.prefix),
		Table:    rt.tableID,
		Protocol: netlink.RouteProtocol(RTProtoEphemeral),
		Priority: rt.priority,
	}
	if err := a.handle.RouteDel(nlRoute); err != nil && !errors.Is(err, unix.ESRCH) && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("withdraw residual ephemeral route %s (table %d, priority %d): %w", rt.prefix, rt.tableID, rt.priority, err)
	}
	return nil
}

// ReconcileResidualRoutes sweeps any orphaned kernel routes stamped with
// RTProtoEphemeral (0x59) left over from a prior daemon lifetime (crash or
// failed shutdown cleanup) that are not tracked in r.programmed (#19596).
// Foreign protocols and reserved kernel tables are never touched. Any
// transiently failed deletion is retained with its exact (table, prefix,
// priority) in r.residualDirty so the background reaper and CloseWithError
// continue retrying withdrawal until Linux converges.
func (r *EphemeralRIB) ReconcileResidualRoutes() (int, error) {
	if r == nil {
		return 0, nil
	}
	var (
		notifyFn     func(string, []EphemeralFIBOp)
		withdrawnOps []EphemeralFIBOp
	)
	defer func() {
		if notifyFn != nil && len(withdrawnOps) > 0 {
			notifyFn("startup-reconcile", withdrawnOps)
		}
	}()

	r.applyMu.Lock()
	defer r.applyMu.Unlock()

	r.mu.Lock()
	if r.closed || r.shuttingDown {
		r.mu.Unlock()
		return 0, ErrEphemeralClosed
	}
	applier := r.applier
	notifyFn = r.onChange
	now := r.nowFn()
	r.mu.Unlock()

	residualApplier, ok := applier.(ephemeralResidualApplier)
	if !ok {
		return 0, nil
	}

	var removed int
	var errs error
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		residuals, listErr := residualApplier.listResidualEphemeralRoutesByFamily(family)
		if listErr != nil {
			errs = errors.Join(errs, listErr)
			r.mu.Lock()
			r.recordResidualSweepDirtyLocked(family, now, listErr)
			r.ensureReaperLocked()
			r.mu.Unlock()
			continue
		}
		r.mu.Lock()
		delete(r.residualSweepDirty, family)
		r.mu.Unlock()

		for _, rt := range residuals {
			k := ephRouteKey{tableID: rt.tableID, prefix: rt.prefix}
			r.mu.Lock()
			prog, alreadyOwned := r.programmed[k]
			if alreadyOwned && EphemeralRoutePriority(prog.Preference, prog.Metric) == rt.priority {
				r.mu.Unlock()
				continue
			}
			r.mu.Unlock()

			rk := ephResidualKey{tableID: rt.tableID, prefix: rt.prefix, priority: rt.priority}
			if err := residualApplier.deleteResidualEphemeralRoute(rt); err != nil {
				errs = errors.Join(errs, err)
				r.mu.Lock()
				r.recordResidualDirtyLocked(rk, now, err)
				r.ensureReaperLocked()
				r.mu.Unlock()
				continue
			}
			r.mu.Lock()
			delete(r.residualDirty, rk)
			r.mu.Unlock()
			removed++
			withdrawnOps = append(withdrawnOps, residualWithdrawOp(rt))
		}
	}

	return removed, errs
}

// InvalidateKernelRoute removes a confirmed kernel route from r.programmed when
// Linux withdraws it out of band (for example on link deletion/recreation),
// immediately flipping Active to false and queuing repair debt for the reaper
// if a desired winner still exists (#20055).
//
// Serialized under r.applyMu so r.programmed mutations cannot race in-flight
// transactions. When the applier supports kernel readback, the route's absence
// in Linux is verified before invalidating so a delayed self-emitted
// RTM_DELROUTE (e.g. from delete+readd or IPv6 RouteReplace) cannot drop a
// live programmed entry.
func (r *EphemeralRIB) InvalidateKernelRoute(tableID int, prefix netip.Prefix, priority int) bool {
	if r == nil || !prefix.IsValid() || prefix.Addr().Is4In6() {
		return false
	}
	k := ephRouteKey{tableID: tableID, prefix: prefix.Masked()}

	r.applyMu.Lock()
	defer r.applyMu.Unlock()

	r.mu.Lock()
	if r.closed || r.shuttingDown {
		r.mu.Unlock()
		return false
	}
	prog, hasProg := r.programmed[k]
	if !hasProg {
		r.mu.Unlock()
		return false
	}
	progPrio := EphemeralRoutePriority(prog.Preference, prog.Metric)
	if priority > 0 && progPrio != priority {
		r.mu.Unlock()
		return false
	}
	applier := r.applier
	r.mu.Unlock()

	if residualApplier, ok := applier.(ephemeralResidualApplier); ok {
		fam := netlink.FAMILY_V4
		if k.prefix.Addr().Is6() {
			fam = netlink.FAMILY_V6
		}
		if routes, err := residualApplier.listResidualEphemeralRoutesByFamily(fam); err == nil {
			for _, rt := range routes {
				if rt.tableID == k.tableID && rt.prefix == k.prefix && rt.priority == progPrio {
					return false
				}
			}
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.shuttingDown {
		return false
	}
	prog, hasProg = r.programmed[k]
	if !hasProg {
		return false
	}
	if priority > 0 && EphemeralRoutePriority(prog.Preference, prog.Metric) != priority {
		return false
	}
	delete(r.programmed, k)
	r.syncKeyActiveLocked(k)
	if desired := r.desiredBestLocked(k); desired != nil {
		entry := r.dirty[k]
		if entry == nil {
			entry = &ephRepairEntry{originSource: desired.Source}
			r.dirty[k] = entry
		}
		entry.lastErr = "kernel ephemeral route removed out of band"
		entry.nextRetryAt = r.nowFn()
		r.ensureReaperLocked()
	}
	return true
}

// HandleKernelRouteDelete processes a kernel RTM_DELROUTE event for an owned
// RTProtoEphemeral route and invalidates matching r.programmed state (#20055).
func (r *EphemeralRIB) HandleKernelRouteDelete(rt netlink.Route) bool {
	if r == nil || int(rt.Protocol) != RTProtoEphemeral {
		return false
	}
	family := rt.Family
	if family == 0 && rt.Dst != nil {
		if rt.Dst.IP.To4() != nil {
			family = netlink.FAMILY_V4
		} else {
			family = netlink.FAMILY_V6
		}
	}
	pfx, ok := residualRoutePrefix(rt, family)
	if !ok {
		return false
	}
	return r.InvalidateKernelRoute(rt.Table, pfx, rt.Priority)
}

// RequestKernelVerify schedules a kernel readback verification of r.programmed
// on the next reaper sweep (used after route-listener gaps or overflows, #20055).
func (r *EphemeralRIB) RequestKernelVerify() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.shuttingDown {
		return
	}
	r.kernelVerifyPending = true
	r.ensureReaperLocked()
}

// invalidateMissingKernelRoutesForKeys reads back RTProtoEphemeral kernel
// routes for the families touched by keys (or all programmed keys when keys is
// nil) and invalidates any r.programmed entry absent from Linux (#20055).
// Caller MUST hold r.applyMu and MUST NOT hold r.mu.
func (r *EphemeralRIB) invalidateMissingKernelRoutesForKeys(keys []ephRouteKey) []ephRouteKey {
	r.mu.Lock()
	if r.closed || r.shuttingDown {
		r.mu.Unlock()
		return nil
	}
	applier := r.applier
	var checkKeys []ephRouteKey
	needV4, needV6 := false, false
	if len(keys) == 0 {
		for k := range r.programmed {
			checkKeys = append(checkKeys, k)
			if k.prefix.Addr().Is6() {
				needV6 = true
			} else {
				needV4 = true
			}
		}
	} else {
		seen := make(map[ephRouteKey]struct{}, len(keys))
		for _, k := range keys {
			if _, dup := seen[k]; dup {
				continue
			}
			if _, hasProg := r.programmed[k]; hasProg {
				seen[k] = struct{}{}
				checkKeys = append(checkKeys, k)
				if k.prefix.Addr().Is6() {
					needV6 = true
				} else {
					needV4 = true
				}
			}
		}
	}
	r.mu.Unlock()

	if len(checkKeys) == 0 {
		return nil
	}
	residualApplier, ok := applier.(ephemeralResidualApplier)
	if !ok {
		return nil
	}

	present := make(map[ephResidualKey]bool)
	checkedFamily := map[int]bool{}
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		if (family == netlink.FAMILY_V4 && !needV4) || (family == netlink.FAMILY_V6 && !needV6) {
			continue
		}
		routes, err := residualApplier.listResidualEphemeralRoutesByFamily(family)
		if err != nil {
			continue
		}
		checkedFamily[family] = true
		for _, rt := range routes {
			present[ephResidualKey{tableID: rt.tableID, prefix: rt.prefix, priority: rt.priority}] = true
		}
	}
	if len(checkedFamily) == 0 {
		return nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.shuttingDown {
		return nil
	}
	now := r.nowFn()
	var missing []ephRouteKey
	for _, k := range checkKeys {
		fam := netlink.FAMILY_V4
		if k.prefix.Addr().Is6() {
			fam = netlink.FAMILY_V6
		}
		if !checkedFamily[fam] {
			continue
		}
		prog, hasProg := r.programmed[k]
		if !hasProg {
			continue
		}
		rk := ephResidualKey{
			tableID:  k.tableID,
			prefix:   k.prefix,
			priority: EphemeralRoutePriority(prog.Preference, prog.Metric),
		}
		if present[rk] {
			continue
		}
		delete(r.programmed, k)
		r.syncKeyActiveLocked(k)
		if desired := r.desiredBestLocked(k); desired != nil {
			entry := r.dirty[k]
			if entry == nil {
				entry = &ephRepairEntry{originSource: desired.Source}
				r.dirty[k] = entry
			}
			entry.lastErr = "kernel ephemeral route missing on readback"
			entry.nextRetryAt = now
			r.ensureReaperLocked()
		}
		missing = append(missing, k)
	}
	sortRouteKeys(missing)
	return missing
}

// reconcileSourceMissingProgrammed verifies source's currently programmed
// routes against Linux on lease renewal and attempts best-effort reinstallation
// for any missing or dirty keys owned by source (#20055). Failures leave Active
// false and retain reaper repair debt without failing the lease renewal.
// Caller MUST hold r.applyMu and MUST NOT hold r.mu.
func (r *EphemeralRIB) reconcileSourceMissingProgrammed(source string, now time.Time) []EphemeralFIBOp {
	r.mu.Lock()
	if r.closed || r.shuttingDown {
		r.mu.Unlock()
		return nil
	}
	s := r.sources[source]
	if s == nil || len(s.routes) == 0 {
		r.mu.Unlock()
		return nil
	}
	sourceKeys := make([]ephRouteKey, 0, len(s.routes))
	for k := range s.routes {
		sourceKeys = append(sourceKeys, k)
	}
	applier := r.applier
	r.mu.Unlock()

	r.invalidateMissingKernelRoutesForKeys(sourceKeys)

	r.mu.Lock()
	if r.closed || r.shuttingDown {
		r.mu.Unlock()
		return nil
	}
	type repairItem struct {
		key ephRouteKey
		ops []EphemeralFIBOp
	}
	sortRouteKeys(sourceKeys)
	var items []repairItem
	for _, k := range sourceKeys {
		desired := r.desiredBestLocked(k)
		if desired == nil || desired.Source != source {
			continue
		}
		prog, hasProg := r.programmed[k]
		ops := computeKeyDelta(prog, hasProg, desired)
		if len(ops) > 0 {
			items = append(items, repairItem{key: k, ops: ops})
		}
	}
	r.mu.Unlock()

	if len(items) == 0 {
		return nil
	}
	var succeeded []EphemeralFIBOp
	for _, item := range items {
		var keyErr error
		for _, op := range item.ops {
			if err := r.applyOpUpdateProgrammed(applier, op); err != nil {
				keyErr = err
				break
			}
			succeeded = append(succeeded, op)
		}
		r.mu.Lock()
		r.syncKeyActiveLocked(item.key)
		prog, hasProg := r.programmed[item.key]
		if len(computeKeyDelta(prog, hasProg, r.desiredBestLocked(item.key))) > 0 {
			r.recordDirtyLocked(item.key, source, now, keyErr)
			r.ensureReaperLocked()
		} else {
			delete(r.dirty, item.key)
		}
		r.mu.Unlock()
	}
	return succeeded
}
