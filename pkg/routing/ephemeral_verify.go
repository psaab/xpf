package routing

import (
	"net/netip"
	"time"

	"github.com/vishvananda/netlink"
)

type ephVerifyEntry struct {
	gen         uint64
	attempts    int
	lastErr     string
	nextRetryAt time.Time
}

func ephKeyFamily(k ephRouteKey) int {
	if k.prefix.Addr().Is6() {
		return netlink.FAMILY_V6
	}
	return netlink.FAMILY_V4
}

// InvalidateKernelRoute queues a matching programmed route for coalesced
// per-family kernel readback verification instead of performing a synchronous
// full-family netlink dump per event (#20055, #20796). When the applier does
// not support kernel readback, the programmed entry is invalidated immediately.
func (r *EphemeralRIB) InvalidateKernelRoute(tableID int, prefix netip.Prefix, priority int) bool {
	if r == nil || !prefix.IsValid() || prefix.Addr().Is4In6() {
		return false
	}
	k := ephRouteKey{tableID: tableID, prefix: prefix.Masked()}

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
	_, supportsReadback := r.applier.(ephemeralResidualApplier)
	if !supportsReadback {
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
		r.mu.Unlock()
		return true
	}

	r.kernelVerifyGen++
	gen := r.kernelVerifyGen
	if r.kernelVerifyKeys == nil {
		r.kernelVerifyKeys = make(map[ephRouteKey]*ephVerifyEntry)
	}
	r.kernelVerifyKeys[k] = &ephVerifyEntry{
		gen: gen,
	}
	r.ensureReaperLocked()
	kickCh := r.verifyKick
	r.mu.Unlock()

	if kickCh != nil {
		select {
		case kickCh <- struct{}{}:
		default:
		}
	}
	return true
}

// HandleKernelRouteDelete processes a kernel RTM_DELROUTE event for an owned
// RTProtoEphemeral route by queuing the matching programmed key for coalesced
// per-family verification (#20055, #20796).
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
// for both IPv4 and IPv6 on the next reaper sweep (used after route-listener
// gaps or overflows, #20055, #20769).
func (r *EphemeralRIB) RequestKernelVerify() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.shuttingDown {
		return
	}
	r.kernelVerifyGen++
	gen := r.kernelVerifyGen
	if r.kernelVerifyFull == nil {
		r.kernelVerifyFull = make(map[int]*ephVerifyEntry, 2)
	}
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		r.kernelVerifyFull[fam] = &ephVerifyEntry{
			gen: gen,
		}
	}
	r.ensureReaperLocked()
}

// runPendingKernelVerification executes due full-family and coalesced per-key
// kernel readback verification in at most one netlink dump per touched family
// (#20769, #20796). A failed family dump never infers absence and retains
// bounded-backoff retry debt without disturbing the other family or losing
// concurrent verification requests. Caller MUST hold r.applyMu and MUST NOT
// hold r.mu.
func (r *EphemeralRIB) runPendingKernelVerification(now time.Time) {
	r.mu.Lock()
	if r.closed || r.shuttingDown {
		r.mu.Unlock()
		return
	}
	if len(r.kernelVerifyFull) == 0 && len(r.kernelVerifyKeys) == 0 {
		r.mu.Unlock()
		return
	}
	applier := r.applier

	dueFull := make(map[int]uint64, 2)
	for fam, entry := range r.kernelVerifyFull {
		if entry != nil && (entry.nextRetryAt.IsZero() || !now.Before(entry.nextRetryAt)) {
			dueFull[fam] = entry.gen
		}
	}
	dueKeys := make(map[ephRouteKey]uint64, len(r.kernelVerifyKeys))
	for k, entry := range r.kernelVerifyKeys {
		if entry == nil {
			continue
		}
		fam := ephKeyFamily(k)
		if _, full := dueFull[fam]; full || entry.nextRetryAt.IsZero() || !now.Before(entry.nextRetryAt) {
			dueKeys[k] = entry.gen
		}
	}
	if len(dueFull) == 0 && len(dueKeys) == 0 {
		r.mu.Unlock()
		return
	}

	needFam := map[int]bool{}
	var checkKeys []ephRouteKey
	seen := make(map[ephRouteKey]struct{})
	for fam := range dueFull {
		for k := range r.programmed {
			if ephKeyFamily(k) == fam {
				seen[k] = struct{}{}
				checkKeys = append(checkKeys, k)
				needFam[fam] = true
			}
		}
	}
	for k := range dueKeys {
		if _, dup := seen[k]; dup {
			continue
		}
		if _, hasProg := r.programmed[k]; hasProg {
			seen[k] = struct{}{}
			checkKeys = append(checkKeys, k)
			needFam[ephKeyFamily(k)] = true
		}
	}
	r.mu.Unlock()

	residualApplier, supportsReadback := applier.(ephemeralResidualApplier)
	if !supportsReadback {
		r.mu.Lock()
		for fam, gen := range dueFull {
			if cur := r.kernelVerifyFull[fam]; cur != nil && cur.gen <= gen {
				delete(r.kernelVerifyFull, fam)
			}
		}
		for k, gen := range dueKeys {
			if cur := r.kernelVerifyKeys[k]; cur != nil && cur.gen <= gen {
				delete(r.kernelVerifyKeys, k)
			}
		}
		r.mu.Unlock()
		return
	}

	present := make(map[ephResidualKey]bool)
	checkedFamily := map[int]bool{}
	failedFamily := map[int]error{}
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		if !needFam[family] {
			checkedFamily[family] = true // zero programmed routes in this family
			continue
		}
		routes, err := residualApplier.listResidualEphemeralRoutesByFamily(family)
		if err != nil {
			failedFamily[family] = err
			continue
		}
		checkedFamily[family] = true
		for _, rt := range routes {
			present[ephResidualKey{tableID: rt.tableID, prefix: rt.prefix, priority: rt.priority}] = true
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.shuttingDown {
		return
	}

	// Process verified families: invalidate missing routes and clear completed debt.
	for _, k := range checkKeys {
		fam := ephKeyFamily(k)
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
	}

	for fam, gen := range dueFull {
		cur := r.kernelVerifyFull[fam]
		if cur == nil {
			continue
		}
		if err, failed := failedFamily[fam]; failed {
			// Retain failed-family debt with bounded backoff without overwriting
			// a concurrent fresher request (#20769).
			if cur.gen <= gen {
				cur.attempts++
				cur.lastErr = err.Error()
				cur.nextRetryAt = now.Add(r.repairBackoff(cur.attempts))
				r.ensureReaperLocked()
			}
			continue
		}
		if cur.gen <= gen {
			delete(r.kernelVerifyFull, fam)
		}
	}
	for k, gen := range dueKeys {
		cur := r.kernelVerifyKeys[k]
		if cur == nil {
			continue
		}
		fam := ephKeyFamily(k)
		if err, failed := failedFamily[fam]; failed {
			if cur.gen <= gen {
				cur.attempts++
				cur.lastErr = err.Error()
				cur.nextRetryAt = now.Add(r.repairBackoff(cur.attempts))
				r.ensureReaperLocked()
			}
			continue
		}
		if cur.gen <= gen {
			delete(r.kernelVerifyKeys, k)
		}
	}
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
		fam := ephKeyFamily(k)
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
