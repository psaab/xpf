package routing

import (
	"context"
	"log/slog"
	"reflect"
	"sort"
	"time"
)

func (e *EVPNLocalMACExporter) selectRevalidationBatch(vni uint32, sortedOmitted [][6]byte) ([][6]byte, [6]byte) {
	batchSize := e.revalidateBatch
	if batchSize <= 0 {
		batchSize = evpnTruncatedRevalidateBatch
	}
	e.mu.Lock()
	cursor := e.revalidateCursor[vni]
	e.mu.Unlock()

	start := 0
	for start < len(sortedOmitted) && compareMAC19809(sortedOmitted[start], cursor) <= 0 {
		start++
	}
	if start >= len(sortedOmitted) {
		start = 0
	}
	end := start + batchSize
	var nextCursor [6]byte
	if end >= len(sortedOmitted) {
		end = len(sortedOmitted)
		nextCursor = [6]byte{}
	} else {
		nextCursor = sortedOmitted[end-1]
	}
	return sortedOmitted[start:end], nextCursor
}

func (e *EVPNLocalMACExporter) setRevalidateCursor(vni uint32, cursor [6]byte) {
	e.mu.Lock()
	if e.revalidateCursor == nil {
		e.revalidateCursor = make(map[uint32][6]byte)
	}
	e.revalidateCursor[vni] = cursor
	e.mu.Unlock()
}

func (e *EVPNLocalMACExporter) clearRevalidateCursor(vni uint32) {
	e.mu.Lock()
	delete(e.revalidateCursor, vni)
	e.mu.Unlock()
}

func compareMAC19809(a, b [6]byte) int {
	for i := 0; i < 6; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

func sortMACSlice19809(list [][6]byte) {
	sort.Slice(list, func(i, j int) bool {
		return compareMAC19809(list[i], list[j]) < 0
	})
}

func (e *EVPNLocalMACExporter) logTruncationRateLimited(bd string, vni uint32, count int) {
	now := time.Now()
	e.mu.Lock()
	last := e.lastTruncLog[vni]
	shouldLog := last.IsZero() || now.Sub(last) >= evpnTruncWarnMinInterval
	if shouldLog {
		e.lastTruncLog[vni] = now
	}
	e.mu.Unlock()
	if shouldLog {
		slog.Warn("evpn local mac export truncated at cap; suppressing stale-MAC sweep for domain",
			"bridge_domain", bd, "vni", vni, "exported", count, "cap", EVPNMaxLocalExportMACs)
	}
}

func (e *EVPNLocalMACExporter) logMissingTargetRateLimited(bd string, vni uint32) {
	now := time.Now()
	e.mu.Lock()
	if e.lastMissingTargetLog == nil {
		e.lastMissingTargetLog = make(map[uint32]time.Time)
	}
	last := e.lastMissingTargetLog[vni]
	shouldLog := last.IsZero() || now.Sub(last) >= evpnTruncWarnMinInterval
	if shouldLog {
		e.lastMissingTargetLog[vni] = now
	}
	e.mu.Unlock()
	if shouldLog {
		slog.Warn("evpn local mac export has no resolved kernel bridge/vxlan twin; skipping local Type-2 export",
			"bridge_domain", bd, "vni", vni)
	}
}

func (e *EVPNLocalMACExporter) markStartupOrphanSwept(vni uint32) {
	e.mu.Lock()
	if e.startupOrphanSwept == nil {
		e.startupOrphanSwept = make(map[uint32]bool)
	}
	e.startupOrphanSwept[vni] = true
	e.mu.Unlock()
}

// sweepStandbyOrphansOnce inspects existing kernel twins for inactive EVPN
// domains once after process startup so exporter-shaped static local FDB rows
// left behind on dedicated twin ports by a crashed predecessor are withdrawn
// even when this node returns in HA standby (#20421). Foreign static rows on
// fallback ports are never touched, and missing twins are never created.
func (e *EVPNLocalMACExporter) sweepStandbyOrphansOnce(
	ctx context.Context,
	inactiveDomains []EVPNLocalExportDomain,
) error {
	if len(inactiveDomains) == 0 {
		return nil
	}
	e.mu.Lock()
	var unswept []EVPNLocalExportDomain
	for _, d := range inactiveDomains {
		if d.VNI > 0 && !e.startupOrphanSwept[d.VNI] {
			unswept = append(unswept, d)
		}
	}
	e.mu.Unlock()
	if len(unswept) == 0 {
		return nil
	}

	var (
		targets map[uint32]EVPNLocalFDBTarget
		err     error
	)
	if resolver, ok := e.backend.(evpnExistingTargetResolver); ok {
		targets, err = resolver.ResolveExistingTargets(ctx, unswept)
	} else {
		targets, err = e.backend.ResolveTargets(ctx, unswept)
	}
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	dedicatedTargets := make(map[int]EVPNLocalFDBTarget)
	var dedicatedVNIs []uint32
	for _, d := range unswept {
		t, ok := targets[d.VNI]
		if !ok || !t.DedicatedPort || t.LocalIfindex <= 0 {
			// No dedicated twin port to sweep; mark complete without touching
			// fallback bridge ports or creating new twins on standby.
			e.markStartupOrphanSwept(d.VNI)
			continue
		}
		dedicatedTargets[t.LocalIfindex] = t
		dedicatedVNIs = append(dedicatedVNIs, d.VNI)
	}
	if len(dedicatedVNIs) == 0 {
		return nil
	}

	fdbRows, err := e.backend.ListBridgeFDB(ctx)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	orphansByVNI := make(map[uint32]map[[6]byte]int, len(dedicatedVNIs))
	for _, row := range fdbRows {
		t, ok := dedicatedTargets[row.LinkIndex]
		if !ok || row.Vlan != 0 {
			continue
		}
		if !IsExportedLocalFDBEntry(row.Flags, row.State, len(row.MAC)) {
			continue
		}
		if orphansByVNI[t.VNI] == nil {
			orphansByVNI[t.VNI] = make(map[[6]byte]int)
		}
		orphansByVNI[t.VNI][row.MAC] = 0
	}

	var firstErr error
	for _, vni := range dedicatedVNIs {
		t := targets[vni]
		vniFailed := false
		for _, mac := range sortedMACKeys19809(orphansByVNI[vni]) {
			if err := e.backend.WithdrawLocalMAC(ctx, t, mac); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				vniFailed = true
			}
		}
		if !vniFailed {
			e.markStartupOrphanSwept(vni)
		}
	}
	return firstErr
}

// retireInactiveEntries withdraws exported MACs for any VNI no longer active
// OR any individual MAC whose redundancy group became standby, retaining any
// MAC whose WithdrawLocalMAC fails so subsequent passes retry cleanly (#19809).
func (e *EVPNLocalMACExporter) retireInactiveEntries(
	ctx context.Context,
	activeByVNI map[uint32]EVPNLocalExportDomain,
) error {
	e.mu.Lock()
	snapshot := cloneExportedMap19809(e.exported)
	e.mu.Unlock()

	type withdrawOp struct {
		vni    uint32
		target EVPNLocalFDBTarget
		mac    [6]byte
		rg     int
	}
	var ops []withdrawOp
	for vni, rec := range snapshot {
		if rec == nil || len(rec.macs) == 0 {
			continue
		}
		_, vniActive := activeByVNI[vni]
		for _, mac := range sortedMACKeys19809(rec.macs) {
			rg := rec.macs[mac]
			macActive := vniActive && ((rg > 0 && e.isRGActive(rg)) || (rg <= 0 && e.isRGActive(0)))
			if !macActive {
				ops = append(ops, withdrawOp{vni: vni, target: rec.target, mac: mac, rg: rg})
			}
		}
	}
	if len(ops) == 0 {
		return nil
	}

	var firstErr error
	var succeeded []withdrawOp
	for _, op := range ops {
		if err := e.backend.WithdrawLocalMAC(ctx, op.target, op.mac); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		succeeded = append(succeeded, op)
	}

	e.mu.Lock()
	for _, op := range succeeded {
		if rec := e.exported[op.vni]; rec != nil {
			delete(rec.macs, op.mac)
			if len(rec.macs) == 0 && len(rec.observed) == 0 {
				delete(e.exported, op.vni)
			}
		}
	}
	for vni, rec := range e.exported {
		if _, vniActive := activeByVNI[vni]; !vniActive && rec != nil {
			rec.observed = nil
			if len(rec.macs) == 0 {
				delete(e.exported, vni)
			}
		}
	}
	surviving := cloneExportedRecords19809(e.exported, e.pendingRetire)
	e.mu.Unlock()
	e.notifyExportedChanged(surviving)
	return firstErr
}

// retryPendingRetirements retries outstanding old-target withdrawals left over
// from target migrations (#19879). Vanished old ports complete idempotently via
// WithdrawLocalMAC's ENOENT/ENODEV handling.
func (e *EVPNLocalMACExporter) retryPendingRetirements(ctx context.Context) error {
	e.mu.Lock()
	if len(e.pendingRetire) == 0 {
		e.mu.Unlock()
		return nil
	}
	snapshot := make(map[pendingRetireKey19809]EVPNLocalFDBTarget, len(e.pendingRetire))
	keys := make([]pendingRetireKey19809, 0, len(e.pendingRetire))
	for k, t := range e.pendingRetire {
		snapshot[k] = t
		keys = append(keys, k)
	}
	e.mu.Unlock()

	sortPendingRetireKeys19809(keys)
	var firstErr error
	var succeeded []pendingRetireKey19809
	for _, k := range keys {
		if err := e.backend.WithdrawLocalMAC(ctx, snapshot[k], k.mac); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		succeeded = append(succeeded, k)
	}
	if len(succeeded) > 0 {
		e.mu.Lock()
		for _, k := range succeeded {
			delete(e.pendingRetire, k)
		}
		e.mu.Unlock()
	}
	return firstErr
}

func sortPendingRetireKeys19809(keys []pendingRetireKey19809) {
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].vni != keys[j].vni {
			return keys[i].vni < keys[j].vni
		}
		if keys[i].localIfindex != keys[j].localIfindex {
			return keys[i].localIfindex < keys[j].localIfindex
		}
		for b := 0; b < 6; b++ {
			if keys[i].mac[b] != keys[j].mac[b] {
				return keys[i].mac[b] < keys[j].mac[b]
			}
		}
		return false
	})
}

// retireAll withdraws every tracked exported local MAC and any pending
// old-target retirements, retaining failed entries so the next pass retries
// cleanly (#19809, #19879).
func (e *EVPNLocalMACExporter) retireAll(ctx context.Context) error {
	pendingErr := e.retryPendingRetirements(ctx)

	e.mu.Lock()
	if len(e.exported) == 0 {
		notified := cloneExportedRecords19809(nil, e.pendingRetire)
		e.mu.Unlock()
		e.notifyExportedChanged(notified)
		return pendingErr
	}
	snapshot := cloneExportedMap19809(e.exported)
	e.mu.Unlock()

	firstErr := pendingErr
	surviving := make(map[uint32]*exportedVNIRecord19809)
	vnis := make([]uint32, 0, len(snapshot))
	for vni := range snapshot {
		vnis = append(vnis, vni)
	}
	sort.Slice(vnis, func(i, j int) bool { return vnis[i] < vnis[j] })
	for _, vni := range vnis {
		rec := snapshot[vni]
		if rec == nil {
			continue
		}
		failed := make(map[[6]byte]int)
		for _, mac := range sortedMACKeys19809(rec.macs) {
			if err := e.backend.WithdrawLocalMAC(ctx, rec.target, mac); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				failed[mac] = rec.macs[mac]
			}
		}
		if len(failed) > 0 {
			surviving[vni] = &exportedVNIRecord19809{
				target: rec.target,
				macs:   failed,
			}
		}
	}

	e.mu.Lock()
	e.exported = surviving
	notified := cloneExportedRecords19809(surviving, e.pendingRetire)
	e.mu.Unlock()
	e.notifyExportedChanged(notified)
	return firstErr
}

func (e *EVPNLocalMACExporter) commitExportedAndNotify(
	next map[uint32]*exportedVNIRecord19809,
	addedPending map[pendingRetireKey19809]EVPNLocalFDBTarget,
	cancelledPending []pendingRetireKey19809,
) {
	e.mu.Lock()
	e.exported = next
	for _, k := range cancelledPending {
		delete(e.pendingRetire, k)
	}
	if len(addedPending) > 0 {
		if e.pendingRetire == nil {
			e.pendingRetire = make(map[pendingRetireKey19809]EVPNLocalFDBTarget, len(addedPending))
		}
		for k, t := range addedPending {
			e.pendingRetire[k] = t
		}
	}
	snapshot := cloneExportedRecords19809(next, e.pendingRetire)
	e.mu.Unlock()
	e.notifyExportedChanged(snapshot)
}

func (e *EVPNLocalMACExporter) notifyExportedChanged(byVNI map[uint32]map[string]bool) {
	e.mu.Lock()
	changed := !reflect.DeepEqual(e.lastNotified, byVNI)
	if changed {
		e.lastNotified = byVNI
	}
	cb := e.onExportedChange
	e.mu.Unlock()
	if changed && cb != nil {
		cb(byVNI)
	}
}

func cloneExportedMap19809(in map[uint32]*exportedVNIRecord19809) map[uint32]*exportedVNIRecord19809 {
	out := make(map[uint32]*exportedVNIRecord19809, len(in))
	for vni, rec := range in {
		if rec == nil {
			continue
		}
		cp := make(map[[6]byte]int, len(rec.macs))
		for mac, rg := range rec.macs {
			cp[mac] = rg
		}
		var obs map[[6]byte]bool
		if len(rec.observed) > 0 {
			obs = make(map[[6]byte]bool, len(rec.observed))
			for mac := range rec.observed {
				obs[mac] = true
			}
		}
		out[vni] = &exportedVNIRecord19809{target: rec.target, macs: cp, observed: obs}
	}
	return out
}

func clonePendingRetire19809(in map[pendingRetireKey19809]EVPNLocalFDBTarget) map[pendingRetireKey19809]EVPNLocalFDBTarget {
	if len(in) == 0 {
		return nil
	}
	out := make(map[pendingRetireKey19809]EVPNLocalFDBTarget, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneExportedRecords19809(
	recs map[uint32]*exportedVNIRecord19809,
	pending map[pendingRetireKey19809]EVPNLocalFDBTarget,
) map[uint32]map[string]bool {
	if len(recs) == 0 && len(pending) == 0 {
		return nil
	}
	out := make(map[uint32]map[string]bool, len(recs))
	for vni, rec := range recs {
		if rec == nil || (len(rec.macs) == 0 && len(rec.observed) == 0) {
			continue
		}
		m := make(map[string]bool, len(rec.macs)+len(rec.observed))
		for mac := range rec.macs {
			m[formatMAC19809(mac)] = true
		}
		for mac := range rec.observed {
			m[formatMAC19809(mac)] = true
		}
		out[vni] = m
	}
	// Keep still-pending old-port withdrawals loop-suppressed until WithdrawLocalMAC succeeds (#19879).
	for k := range pending {
		if k.vni == 0 {
			continue
		}
		if out[k.vni] == nil {
			out[k.vni] = make(map[string]bool)
		}
		out[k.vni][formatMAC19809(k.mac)] = true
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func buildPreArmExportedSet19809(
	prev map[uint32]*exportedVNIRecord19809,
	prevPending map[pendingRetireKey19809]EVPNLocalFDBTarget,
	want map[uint32]map[[6]byte]int,
) map[uint32]map[string]bool {
	out := cloneExportedRecords19809(prev, prevPending)
	if out == nil && len(want) > 0 {
		out = make(map[uint32]map[string]bool, len(want))
	}
	for vni, macs := range want {
		if len(macs) == 0 {
			continue
		}
		if out[vni] == nil {
			out[vni] = make(map[string]bool, len(macs))
		}
		for mac := range macs {
			out[vni][formatMAC19809(mac)] = true
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
