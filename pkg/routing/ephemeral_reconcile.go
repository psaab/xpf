package routing

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const maxEphemeralRepairBackoff = 30 * time.Second

// EphemeralRepairDebt describes one destination key whose kernel FIB state has
// diverged from desired RIB state after a failed FIB operation and is retained
// for mandatory reconciliation.
type EphemeralRepairDebt struct {
	Table       string
	TableID     int
	Prefix      netip.Prefix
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

// PendingRepairs returns a deterministic sorted snapshot of all keys currently
// carrying unreconciled FIB repair debt.
func (r *EphemeralRIB) PendingRepairs() []EphemeralRepairDebt {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.dirty) == 0 {
		return nil
	}
	keys := make([]ephRouteKey, 0, len(r.dirty))
	for k := range r.dirty {
		keys = append(keys, k)
	}
	sortRouteKeys(keys)

	out := make([]EphemeralRepairDebt, 0, len(keys))
	for _, k := range keys {
		entry := r.dirty[k]
		desired := r.desiredBestLocked(k)
		prog, hasProg := r.programmed[k]
		table := ""
		source := entry.originSource
		pendingOp := EphemeralOpWithdraw
		if desired != nil {
			pendingOp = EphemeralOpInstall
			table = desired.Table
			source = desired.Source
		} else if hasProg {
			table = prog.Table
			if prog.Source != "" {
				source = prog.Source
			}
		}
		out = append(out, EphemeralRepairDebt{
			Table:       table,
			TableID:     k.tableID,
			Prefix:      k.prefix,
			PendingOp:   pendingOp,
			Source:      source,
			Attempts:    entry.attempts,
			LastError:   entry.lastErr,
			NextRetryAt: entry.nextRetryAt,
		})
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

func (r *EphemeralRIB) collectTxKeysLocked(touched []ephRouteKey, source string) []ephRouteKey {
	seen := make(map[ephRouteKey]struct{}, len(touched)+len(r.dirty))
	for _, k := range touched {
		seen[k] = struct{}{}
	}
	for k, entry := range r.dirty {
		if entry.originSource == source {
			seen[k] = struct{}{}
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

func (r *EphemeralRIB) recordDirtyLocked(k ephRouteKey, originSource string, now time.Time, err error) {
	entry := r.dirty[k]
	if entry == nil {
		entry = &ephRepairEntry{originSource: originSource}
		r.dirty[k] = entry
	} else if originSource != "" {
		entry.originSource = originSource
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
// DeleteRoute). Caller MUST hold r.applyMu and MUST NOT hold r.mu.
//
// Operations execute sequentially and stop on the first applier error. On
// failure, desired RIB maps are restored from rollback and every diverged key
// is compensated back toward the restored desired state by diffing r.programmed
// against the restored RIB. Any key whose compensation fails is retained in
// r.dirty for mandatory reconciliation on subsequent mutations and sweeps.
func (r *EphemeralRIB) executeTransaction(
	source string,
	touched []ephRouteKey,
	rollback *ribStateSnapshot,
	now time.Time,
) ([]EphemeralFIBOp, error) {
	r.mu.Lock()
	allKeys := r.collectTxKeysLocked(touched, source)
	applier := r.applier
	onChange := r.onChange
	var planned []EphemeralFIBOp
	for _, k := range allKeys {
		prog, hasProg := r.programmed[k]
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
			delete(r.dirty, k)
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
	for _, k := range allKeys {
		r.syncKeyActiveLocked(k)
		prog, hasProg := r.programmed[k]
		if len(computeKeyDelta(prog, hasProg, r.desiredBestLocked(k))) > 0 {
			errForKey := compErrByKey[k]
			if errForKey == nil {
				errForKey = applyErr
			}
			r.recordDirtyLocked(k, source, now, errForKey)
			leftDirty = true
		} else {
			delete(r.dirty, k)
		}
	}
	if leftDirty {
		r.ensureReaperLocked()
	}
	r.mu.Unlock()

	// If compensation could not undo every acknowledged kernel mutation, notify
	// onChange with the ops that took effect so downstream FIB snapshots do not
	// remain stale while repair debt is pending.
	if leftDirty && onChange != nil && len(executed) > 0 {
		onChange(source, executed)
	}
	if compErrs != nil {
		return nil, errors.Join(applyErr, compErrs)
	}
	return nil, applyErr
}

// reconcileExpiryAndDirty executes FIB reconciliation for newly expired keys
// plus any keys in r.dirty whose bounded backoff deadline has elapsed at now.
// Caller MUST hold r.applyMu and MUST NOT hold r.mu.
//
// Unlike transactional mutations, expired sources remain removed from r.sources
// even if a kernel withdrawal or fallback install fails transiently: the
// diverged key is retained in r.programmed + r.dirty and retried with bounded
// exponential backoff on subsequent sweeps (and withdrawn on Close). Active
// route state and onChange notifications reflect only confirmed FIB operations.
func (r *EphemeralRIB) reconcileExpiryAndDirty(
	now time.Time,
	expiredNames []string,
	expiredKeyOrigin map[ephRouteKey]string,
) {
	type keyWork struct {
		key          ephRouteKey
		originSource string
		ops          []EphemeralFIBOp
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	keyOrigins := make(map[ephRouteKey]string, len(expiredKeyOrigin)+len(r.dirty))
	for k, src := range expiredKeyOrigin {
		keyOrigins[k] = src
	}
	for k, entry := range r.dirty {
		if _, already := keyOrigins[k]; already {
			continue
		}
		if entry.nextRetryAt.IsZero() || !now.Before(entry.nextRetryAt) {
			keyOrigins[k] = entry.originSource
		}
	}
	if len(keyOrigins) == 0 {
		r.mu.Unlock()
		return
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
			r.recordDirtyLocked(kw.key, kw.originSource, now, keyErr)
			r.ensureReaperLocked()
		} else {
			delete(r.dirty, kw.key)
		}
		r.mu.Unlock()
	}

	if onChange != nil && len(succeededOps) > 0 {
		changeSource := "reconcile"
		if len(expiredNames) == 1 {
			changeSource = expiredNames[0]
		} else if len(expiredNames) > 1 {
			changeSource = "expire"
		}
		onChange(changeSource, succeededOps)
	}
}

type ephemeralResidualRoute struct {
	tableID  int
	prefix   netip.Prefix
	priority int
}

type ephemeralResidualApplier interface {
	listResidualEphemeralRoutes() ([]ephemeralResidualRoute, error)
	deleteResidualEphemeralRoute(rt ephemeralResidualRoute) error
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

func (a *netlinkEphemeralApplier) listResidualEphemeralRoutes() ([]ephemeralResidualRoute, error) {
	if a == nil || a.handle == nil {
		return nil, fmt.Errorf("%w: netlink handle unavailable", ErrEphemeralFIBApply)
	}
	filter := &netlink.Route{
		Table:    unix.RT_TABLE_UNSPEC,
		Protocol: netlink.RouteProtocol(RTProtoEphemeral),
	}
	const filterMask = netlink.RT_FILTER_TABLE | netlink.RT_FILTER_PROTOCOL

	var out []ephemeralResidualRoute
	var errs error
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		routes, err := a.handle.RouteListFiltered(family, filter, filterMask)
		if err != nil {
			errs = errors.Join(errs, fmt.Errorf("list residual ephemeral routes (%s): %w", familyName(family), err))
			continue
		}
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
	}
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
// transiently failed deletion is seeded into r.programmed + r.dirty so the
// background reaper continues retrying withdrawal until Linux converges.
func (r *EphemeralRIB) ReconcileResidualRoutes() (int, error) {
	if r == nil {
		return 0, nil
	}
	r.applyMu.Lock()
	defer r.applyMu.Unlock()

	r.mu.Lock()
	if r.closed || r.shuttingDown {
		r.mu.Unlock()
		return 0, ErrEphemeralClosed
	}
	applier := r.applier
	onChange := r.onChange
	now := r.nowFn()
	r.mu.Unlock()

	residualApplier, ok := applier.(ephemeralResidualApplier)
	if !ok {
		return 0, nil
	}

	residuals, listErr := residualApplier.listResidualEphemeralRoutes()
	var removed int
	var errs error
	if listErr != nil {
		errs = errors.Join(errs, listErr)
	}
	var withdrawnOps []EphemeralFIBOp

	for _, rt := range residuals {
		k := ephRouteKey{tableID: rt.tableID, prefix: rt.prefix}
		r.mu.Lock()
		prog, alreadyOwned := r.programmed[k]
		if alreadyOwned && EphemeralRoutePriority(prog.Preference, prog.Metric) == rt.priority {
			r.mu.Unlock()
			continue
		}
		r.mu.Unlock()

		pref, metric := DefaultEphemeralPreference, uint32(0)
		if p, ok := EphemeralPreferenceFromPriority(rt.priority); ok {
			pref = p
			metric = uint32(rt.priority % 1000)
		}
		tableName := strconv.Itoa(rt.tableID)
		if rt.tableID == unix.RT_TABLE_MAIN {
			tableName = "main"
		}
		cand := EphemeralRouteCandidate{
			Source:     "startup-residual",
			Table:      tableName,
			TableID:    rt.tableID,
			Prefix:     rt.prefix,
			Preference: pref,
			Metric:     metric,
		}

		if err := residualApplier.deleteResidualEphemeralRoute(rt); err != nil {
			errs = errors.Join(errs, err)
			r.mu.Lock()
			if _, exists := r.programmed[k]; !exists {
				r.programmed[k] = cand
			}
			r.recordDirtyLocked(k, "startup-residual", now, err)
			r.ensureReaperLocked()
			r.mu.Unlock()
			continue
		}
		removed++
		withdrawnOps = append(withdrawnOps, EphemeralFIBOp{
			Kind:    EphemeralOpWithdraw,
			Table:   tableName,
			TableID: rt.tableID,
			Route:   cand,
		})
	}

	if onChange != nil && len(withdrawnOps) > 0 {
		onChange("startup-reconcile", withdrawnOps)
	}
	return removed, errs
}
