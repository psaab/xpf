package userspace

import (
	"errors"
	"time"
)

const pbaSyncExportPageLimit = 2048
const pbaSyncImportBatchSize = 2048
const natLogInterimPageLimit = 2048
const natLogInterimMaxPages = 4096

const (
	pbaWireStateActive   uint8 = 1
	pbaWireStateHoldDown uint8 = 2
)

// PBAExportSyncLeases exports active and hold-down PBA block leases from the
// userspace dataplane using paged control RPCs so high-scale CGNAT pools never
// exceed MaxControlResponseBytes (#19581).
func (m *Manager) PBAExportSyncLeases() ([]PBABlockSyncWire, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil {
		return nil, errors.New("userspace dataplane helper not running")
	}
	var all []PBABlockSyncWire
	var cursor uint32
	for page := 0; page < 1024; page++ {
		resp, err := m.requestDetailedLocked(ControlRequest{
			Type:           "pba_sync_export",
			SuppressStatus: true,
			PBASyncCursor:  cursor,
			PBASyncLimit:   pbaSyncExportPageLimit,
		})
		if err != nil {
			return nil, err
		}
		if cursor > 0 && len(resp.PBASyncLeases) == 0 {
			return nil, errors.New("pba sync export snapshot expired mid-paging")
		}
		all = append(all, resp.PBASyncLeases...)
		if !resp.PBASyncMore {
			return all, nil
		}
		if resp.PBASyncNextCursor <= cursor {
			return nil, errors.New("pba sync export cursor did not advance")
		}
		cursor = resp.PBASyncNextCursor
	}
	return nil, errors.New("pba sync export exceeded maximum page count")
}

// PBAImportSyncLeases installs HA-replicated PBA block leases on the standby
// userspace dataplane and caches the latest full set for automatic helper
// crash/restart replay (#19581). Passing an empty slice flushes stale imported
// leases on the standby when the primary frees its last active block.
func (m *Manager) PBAImportSyncLeases(records []PBABlockSyncWire) (uint64, error) {
	return m.PBAImportSyncLeasesAt(records, time.Time{})
}

// PBAImportSyncLeasesAt installs HA-replicated PBA block leases stamped with
// their monotonic receipt time `receivedAt` (defaulting to now when zero).
// The raw snapshot and `receivedAt` are cached together, and relative durations
// are aged once by `now - receivedAt` before the first helper import as well as
// on any subsequent replay so queue residence never inflates hold-down or
// active-block deadlines and replay never double-subtracts (#19875).
func (m *Manager) PBAImportSyncLeasesAt(records []PBABlockSyncWire, receivedAt time.Time) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowTime()
	if receivedAt.IsZero() {
		receivedAt = now
	}
	if len(records) > 0 {
		cached := make([]PBABlockSyncWire, len(records))
		copy(cached, records)
		m.lastPBASyncLeases = cached
	} else {
		m.lastPBASyncLeases = nil
	}
	m.lastPBASyncAt = receivedAt
	m.pbaSyncHasSnapshot = true
	if m.proc == nil {
		m.pbaSyncPending = true
		return 0, errors.New("userspace dataplane helper not running")
	}
	// #19744/#19745: on a freshly restarted helper whose config snapshot has
	// not yet been published (publishedSnapshot == 0 while lastSnapshot != nil),
	// defer live import until apply_snapshot creates the PBA pools; otherwise
	// the helper would silently drop records for pools not yet installed and
	// clear pbaSyncPending prematurely.
	if m.lastSnapshot != nil && m.publishedSnapshot == 0 {
		m.pbaSyncPending = true
		return 0, nil
	}
	toSend := ageCachedPBALeases(m.lastPBASyncLeases, now.Sub(receivedAt))
	imported, err := m.sendPBASyncImportLocked(toSend)
	if err != nil {
		m.pbaSyncPending = true
		return imported, err
	}
	m.pbaSyncPending = false
	return imported, nil
}

func (m *Manager) sendPBASyncImportLocked(records []PBABlockSyncWire) (uint64, error) {
	if len(records) == 0 {
		resp, err := m.requestDetailedLocked(ControlRequest{
			Type:                 "pba_sync_import",
			SuppressStatus:       true,
			PBASyncSnapshotBegin: true,
			PBASyncSnapshotEnd:   true,
		})
		if err != nil {
			return 0, err
		}
		return resp.PBASyncImported, nil
	}
	var total uint64
	for start := 0; start < len(records); start += pbaSyncImportBatchSize {
		end := start + pbaSyncImportBatchSize
		if end > len(records) {
			end = len(records)
		}
		resp, err := m.requestDetailedLocked(ControlRequest{
			Type:                 "pba_sync_import",
			SuppressStatus:       true,
			PBASyncImport:        records[start:end],
			PBASyncSnapshotBegin: start == 0,
			PBASyncSnapshotEnd:   end == len(records),
		})
		if err != nil {
			return total, err
		}
		total += resp.PBASyncImported
	}
	return total, nil
}

// ageCachedPBALeases adjusts cached relative PBA durations by elapsed time
// since receipt without mutating the cached slice, omitting hold-down leases
// whose quarantine deadline has already passed (#19746).
func ageCachedPBALeases(records []PBABlockSyncWire, elapsed time.Duration) []PBABlockSyncWire {
	if len(records) == 0 {
		return nil
	}
	var elapsedNS uint64
	if elapsed > 0 {
		elapsedNS = uint64(elapsed.Nanoseconds())
	}
	aged := make([]PBABlockSyncWire, 0, len(records))
	for _, rec := range records {
		switch rec.State {
		case pbaWireStateHoldDown:
			if rec.RemainingHoldDownNS <= elapsedNS {
				continue
			}
			rec.RemainingHoldDownNS -= elapsedNS
		case pbaWireStateActive:
			if rec.RemainingActiveNS > 0 {
				if rec.RemainingActiveNS <= elapsedNS {
					rec.RemainingActiveNS = 0
				} else {
					rec.RemainingActiveNS -= elapsedNS
				}
			}
		}
		aged = append(aged, rec)
	}
	if len(aged) == 0 {
		return nil
	}
	return aged
}

// replayCachedPBALeasesLocked replays the cached authoritative HA PBA lease
// snapshot (including an authoritative empty flush, #19745) after a transient
// RPC failure or helper respawn once the config snapshot has been published
// (#19581). Relative durations are aged by elapsed residence time (#19746).
func (m *Manager) replayCachedPBALeasesLocked() {
	if m.proc == nil {
		return
	}
	if !m.pbaSyncHasSnapshot {
		m.pbaSyncPending = false
		return
	}
	var elapsed time.Duration
	if !m.lastPBASyncAt.IsZero() {
		elapsed = m.nowTime().Sub(m.lastPBASyncAt)
	}
	records := ageCachedPBALeases(m.lastPBASyncLeases, elapsed)
	if _, err := m.sendPBASyncImportLocked(records); err != nil {
		m.pbaSyncPending = true
		return
	}
	m.pbaSyncPending = false
}

// DrainNATLogs drains buffered RFC 8158 CGNAT attribution events from
// userspace-dp's non-blocking sharded event ring (#19581).
func (m *Manager) DrainNATLogs(max uint32) ([]NATLogEventWire, uint64, uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil {
		return nil, 0, 0, errors.New("userspace dataplane helper not running")
	}
	resp, err := m.requestDetailedLocked(ControlRequest{
		Type:           "nat_log_drain",
		SuppressStatus: true,
		NATLogDrainMax: max,
	})
	if err != nil {
		return nil, 0, 0, err
	}
	return resp.NATLogEvents, resp.NATLogEmitted, resp.NATLogDropped, nil
}

// EmitNATLogInterimPaged streams active `block-active` attribution records
// directly from all active PBA blocks in bounded pages so high-scale CGNAT
// populations never exceed MaxControlResponseBytes (#19581, #19749).
// The callback is invoked per page outside m.mu so exporter I/O never stalls
// concurrent dataplane control RPCs.
func (m *Manager) EmitNATLogInterimPaged(onPage func([]NATLogEventWire) error) (uint64, uint64, error) {
	m.natLogInterimMu.Lock()
	defer m.natLogInterimMu.Unlock()

	var cursor uint32
	var emitted, dropped uint64
	var startProcGen uint64
	for page := 0; page < natLogInterimMaxPages; page++ {
		m.mu.Lock()
		if m.proc == nil {
			m.mu.Unlock()
			return emitted, dropped, errors.New("userspace dataplane helper not running")
		}
		if page == 0 {
			startProcGen = m.procGen
		} else if m.procGen != startProcGen {
			m.mu.Unlock()
			return emitted, dropped, errors.New("userspace dataplane helper restarted mid-paging")
		}
		resp, err := m.requestDetailedLocked(ControlRequest{
			Type:                "nat_log_interim",
			SuppressStatus:      true,
			NATLogInterimCursor: cursor,
			NATLogInterimLimit:  natLogInterimPageLimit,
		})
		m.mu.Unlock()
		if err != nil {
			return emitted, dropped, err
		}
		emitted = resp.NATLogEmitted
		dropped = resp.NATLogDropped
		if cursor > 0 && len(resp.NATLogEvents) == 0 {
			return emitted, dropped, errors.New("nat log interim snapshot expired mid-paging")
		}
		if len(resp.NATLogEvents) > 0 && onPage != nil {
			if err := onPage(resp.NATLogEvents); err != nil {
				return emitted, dropped, err
			}
		}
		if !resp.NATLogInterimMore {
			return emitted, dropped, nil
		}
		if resp.NATLogInterimNextCursor <= cursor {
			return emitted, dropped, errors.New("nat log interim cursor did not advance")
		}
		cursor = resp.NATLogInterimNextCursor
	}
	return emitted, dropped, errors.New("nat log interim exceeded maximum page count")
}

// EmitNATLogInterim collects all active `block-active` attribution records
// across bounded control-socket pages (#19581, #19749).
func (m *Manager) EmitNATLogInterim() ([]NATLogEventWire, uint64, uint64, error) {
	var all []NATLogEventWire
	emitted, dropped, err := m.EmitNATLogInterimPaged(func(page []NATLogEventWire) error {
		all = append(all, page...)
		return nil
	})
	if err != nil {
		return nil, emitted, dropped, err
	}
	return all, emitted, dropped, nil
}

// EmitNATTestLog triggers a synthetic CGNAT attribution test event for
// `request security nat test-logging` (#19581).
func (m *Manager) EmitNATTestLog() ([]NATLogEventWire, uint64, uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil {
		return nil, 0, 0, errors.New("userspace dataplane helper not running")
	}
	resp, err := m.requestDetailedLocked(ControlRequest{
		Type:           "nat_log_test",
		SuppressStatus: true,
	})
	if err != nil {
		return nil, 0, 0, err
	}
	return resp.NATLogEvents, resp.NATLogEmitted, resp.NATLogDropped, nil
}

// AuditNATConsistency runs a two-pass live NAT consistency audit across all
// userspace-dp pool allocators for `show security nat consistency` (#19581).
func (m *Manager) AuditNATConsistency() (*NATConsistencyReportWire, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil {
		return nil, errors.New("userspace dataplane helper not running")
	}
	resp, err := m.requestDetailedLocked(ControlRequest{
		Type:           "nat_consistency_audit",
		SuppressStatus: true,
	})
	if err != nil {
		return nil, err
	}
	return resp.NATConsistency, nil
}
