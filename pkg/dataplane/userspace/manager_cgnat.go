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
// exceed MaxControlResponseBytes (#19581). Each page acquires m.mu only to
// snapshot and revalidate procGen/config generation, releasing m.mu across the
// control-socket round trip so HA activation, status polls, and config commits
// are not blocked behind full-table paging (#20161).
func (m *Manager) PBAExportSyncLeases() ([]PBABlockSyncWire, error) {
	m.pbaSyncMu.Lock()
	defer m.pbaSyncMu.Unlock()

	var (
		all            []PBABlockSyncWire
		cursor         uint32
		startProcGen   uint64
		startConfigGen uint64
		controlSocket  string
	)
	for page := 0; page < 1024; page++ {
		m.mu.Lock()
		if m.proc == nil {
			m.mu.Unlock()
			return nil, errors.New("userspace dataplane helper not running")
		}
		if page == 0 {
			startProcGen = m.procGen
			startConfigGen = m.generation
			controlSocket = m.cfg.ControlSocket
		} else if m.procGen != startProcGen || m.generation != startConfigGen || m.cfg.ControlSocket != controlSocket {
			m.mu.Unlock()
			return nil, errors.New("pba sync export helper/config generation changed mid-paging")
		}
		m.mu.Unlock()

		resp, err := m.requestDetailedAtSocket(ControlRequest{
			Type:           "pba_sync_export",
			SuppressStatus: true,
			PBASyncCursor:  cursor,
			PBASyncLimit:   pbaSyncExportPageLimit,
		}, controlSocket)
		if err != nil {
			return nil, err
		}

		m.mu.Lock()
		valid := m.proc != nil && m.procGen == startProcGen && m.generation == startConfigGen && m.cfg.ControlSocket == controlSocket
		m.mu.Unlock()
		if !valid {
			return nil, errors.New("pba sync export helper/config generation changed mid-paging")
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
// Batched RPCs run off m.mu under pbaSyncMu with per-batch generation
// revalidation so standby imports do not stall HA activation or status (#20161).
func (m *Manager) PBAImportSyncLeasesAt(records []PBABlockSyncWire, receivedAt time.Time) (uint64, error) {
	m.pbaSyncMu.Lock()
	defer m.pbaSyncMu.Unlock()

	m.mu.Lock()
	if m.hasActiveRGMasterLocked() {
		m.clearStandbyPBASyncCacheLocked()
		m.mu.Unlock()
		return 0, nil
	}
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
	m.pbaSyncSeq++
	startSeq := m.pbaSyncSeq
	if m.proc == nil {
		m.pbaSyncPending = true
		m.mu.Unlock()
		return 0, errors.New("userspace dataplane helper not running")
	}
	// #19744/#19745: on a freshly restarted helper whose config snapshot has
	// not yet been published (publishedSnapshot == 0 while lastSnapshot != nil),
	// defer live import until apply_snapshot creates the PBA pools; otherwise
	// the helper would silently drop records for pools not yet installed and
	// clear pbaSyncPending prematurely.
	if m.lastSnapshot != nil && m.publishedSnapshot == 0 {
		m.pbaSyncPending = true
		m.mu.Unlock()
		return 0, nil
	}
	toSend := ageCachedPBALeases(m.lastPBASyncLeases, now.Sub(receivedAt))
	startProcGen := m.procGen
	startConfigGen := m.generation
	controlSocket := m.cfg.ControlSocket
	m.pbaSyncPending = false
	m.pbaReplay.inFlightCount++
	m.pbaSyncImportInFlight = true
	m.mu.Unlock()

	imported, err := m.sendPBASyncImportOffLock(toSend, startProcGen, startConfigGen, startSeq, controlSocket)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pbaReplay.inFlightCount > 0 {
		m.pbaReplay.inFlightCount--
	}
	m.pbaSyncImportInFlight = m.pbaReplay.inFlightCount > 0
	if m.hasActiveRGMasterLocked() {
		m.clearStandbyPBASyncCacheLocked()
		return 0, nil
	}
	if err != nil {
		if m.pbaSyncSeq == startSeq && m.pbaSyncHasSnapshot {
			m.pbaSyncPending = true
		}
		return imported, err
	}
	if m.proc == nil || m.procGen != startProcGen || m.generation != startConfigGen || m.pbaSyncSeq != startSeq || m.cfg.ControlSocket != controlSocket {
		if m.pbaSyncSeq == startSeq && m.pbaSyncHasSnapshot {
			m.pbaSyncPending = true
		}
		return imported, errors.New("pba sync import helper/config generation changed mid-batch")
	}
	m.pbaSyncPending = false
	return imported, nil
}

func (m *Manager) sendPBASyncImportOffLock(
	records []PBABlockSyncWire,
	startProcGen, startConfigGen, startSeq uint64,
	controlSocket string,
) (uint64, error) {
	if len(records) == 0 {
		resp, err := m.requestDetailedAtSocket(ControlRequest{
			Type:                 "pba_sync_import",
			SuppressStatus:       true,
			PBASyncSnapshotBegin: true,
			PBASyncSnapshotEnd:   true,
		}, controlSocket)
		if err != nil {
			return 0, err
		}
		return resp.PBASyncImported, nil
	}
	var total uint64
	for start := 0; start < len(records); start += pbaSyncImportBatchSize {
		if start > 0 {
			m.mu.Lock()
			valid := m.proc != nil && !m.hasActiveRGMasterLocked() &&
				m.procGen == startProcGen && m.generation == startConfigGen &&
				m.pbaSyncSeq == startSeq && m.cfg.ControlSocket == controlSocket
			m.mu.Unlock()
			if !valid {
				return total, errors.New("pba sync import helper/config generation changed mid-batch")
			}
		}
		end := start + pbaSyncImportBatchSize
		if end > len(records) {
			end = len(records)
		}
		resp, err := m.requestDetailedAtSocket(ControlRequest{
			Type:                 "pba_sync_import",
			SuppressStatus:       true,
			PBASyncImport:        records[start:end],
			PBASyncSnapshotBegin: start == 0,
			PBASyncSnapshotEnd:   end == len(records),
		}, controlSocket)
		if err != nil {
			return total, err
		}
		total += resp.PBASyncImported
	}
	return total, nil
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

// hasActiveRGMasterLocked reports whether this node is currently forwarding-
// active (master) for data-plane forwarding (#20178). In split-RG clusters
// where RG 0 (RE/control) is active on this node while data RGs (RG > 0) are
// standby, standby PBA sync MUST stay active so failover stays hitless: when
// data RGs exist (either in config or m.haGroups), gate strictly on
// hasActiveDataRGLocked(); fall back to RG 0 only when no data RGs exist.
// Caller holds m.mu.
func (m *Manager) hasActiveRGMasterLocked() bool {
	hasDataRG := m.configHasDataRGLocked()
	if !hasDataRG {
		for _, g := range m.haGroups {
			if g.RGID > 0 {
				hasDataRG = true
				break
			}
		}
	}
	if hasDataRG {
		return m.hasActiveDataRGLocked()
	}
	for _, g := range m.haGroups {
		if g.Active {
			return true
		}
	}
	return false
}

// clearStandbyPBASyncCacheLocked discards any standby-era cached PBA block
// leases so a helper crash/restart after RG promotion never replays stale
// subscriber ownership into a fresh empty allocator grid (#20178).
// Caller holds m.mu.
func (m *Manager) clearStandbyPBASyncCacheLocked() {
	if !m.pbaSyncHasSnapshot && !m.pbaSyncPending && len(m.lastPBASyncLeases) == 0 {
		return
	}
	m.lastPBASyncLeases = nil
	m.lastPBASyncAt = time.Time{}
	m.pbaSyncHasSnapshot = false
	m.pbaSyncPending = false
	m.pbaSyncSeq++
}

// armPBASyncReplayOnBringUpLocked arms post-snapshot PBA replay on helper
// bring-up only while this node is still standby (not active master of any RG).
// If the node has already promoted, stale standby leases are discarded (#20178).
// Caller holds m.mu.
func (m *Manager) armPBASyncReplayOnBringUpLocked() {
	if !m.pbaSyncHasSnapshot {
		return
	}
	if m.hasActiveRGMasterLocked() {
		m.clearStandbyPBASyncCacheLocked()
		return
	}
	m.pbaSyncPending = true
}

type pbaReplayPlan struct {
	records        []PBABlockSyncWire
	startProcGen   uint64
	startConfigGen uint64
	startSeq       uint64
	controlSocket  string
}

type pbaReplayRuntimeState struct {
	inFlightCount  int
	deferToTickEnd bool
	pendingPlan    *pbaReplayPlan
}

// reservePBASyncReplayLocked snapshots and reserves one standby PBA replay
// batch under m.mu without releasing m.mu (#20609). Caller holds m.mu.
func (m *Manager) reservePBASyncReplayLocked() (*pbaReplayPlan, bool) {
	if m.proc == nil {
		return nil, false
	}
	if m.hasActiveRGMasterLocked() {
		m.clearStandbyPBASyncCacheLocked()
		return nil, false
	}
	if m.pbaSyncImportInFlight || m.pbaReplay.inFlightCount > 0 {
		return nil, false
	}
	if !m.pbaSyncHasSnapshot {
		m.pbaSyncPending = false
		return nil, false
	}
	if m.lastSnapshot != nil && m.publishedSnapshot == 0 {
		return nil, false
	}
	var elapsed time.Duration
	if !m.lastPBASyncAt.IsZero() {
		elapsed = m.nowTime().Sub(m.lastPBASyncAt)
	}
	m.pbaSyncSeq++
	plan := &pbaReplayPlan{
		records:        ageCachedPBALeases(m.lastPBASyncLeases, elapsed),
		startProcGen:   m.procGen,
		startConfigGen: m.generation,
		startSeq:       m.pbaSyncSeq,
		controlSocket:  m.cfg.ControlSocket,
	}
	m.pbaSyncPending = false
	m.pbaReplay.inFlightCount++
	m.pbaSyncImportInFlight = true
	return plan, true
}

// finishPBASyncReplayLocked releases the in-flight reservation unconditionally
// (even when pbaSyncSeq advanced mid-replay) and updates retry debt (#20609).
// Caller holds m.mu.
func (m *Manager) finishPBASyncReplayLocked(plan *pbaReplayPlan, err error) {
	if m.pbaReplay.inFlightCount > 0 {
		m.pbaReplay.inFlightCount--
	}
	m.pbaSyncImportInFlight = m.pbaReplay.inFlightCount > 0
	if m.hasActiveRGMasterLocked() {
		m.clearStandbyPBASyncCacheLocked()
		return
	}
	if err != nil || m.proc == nil || m.procGen != plan.startProcGen || m.generation != plan.startConfigGen || m.pbaSyncSeq != plan.startSeq || m.cfg.ControlSocket != plan.controlSocket {
		if m.pbaSyncSeq == plan.startSeq && m.pbaSyncHasSnapshot {
			m.pbaSyncPending = true
		}
		return
	}
	m.pbaSyncPending = false
}

// executePBASyncReplayOffLock runs a reserved standby PBA replay completely off
// m.mu under pbaSyncMu (called by statusLoop after releasing m.mu at tick end)
// so syncSnapshotLocked and statusLoop never drop m.mu mid-tick (#20609).
func (m *Manager) executePBASyncReplayOffLock(plan *pbaReplayPlan) {
	if plan == nil {
		return
	}
	m.pbaSyncMu.Lock()
	m.mu.Lock()
	stillValid := m.proc != nil && !m.hasActiveRGMasterLocked() &&
		m.procGen == plan.startProcGen && m.generation == plan.startConfigGen &&
		m.pbaSyncSeq == plan.startSeq && m.cfg.ControlSocket == plan.controlSocket
	m.mu.Unlock()

	var err error
	if stillValid {
		_, err = m.sendPBASyncImportOffLock(plan.records, plan.startProcGen, plan.startConfigGen, plan.startSeq, plan.controlSocket)
	} else {
		err = errors.New("pba sync replay helper/config generation changed before send")
	}
	m.pbaSyncMu.Unlock()

	m.mu.Lock()
	m.finishPBASyncReplayLocked(plan, err)
	m.mu.Unlock()
}

// replayCachedPBALeasesLocked replays the cached authoritative HA PBA lease
// snapshot (including an authoritative empty flush, #19745) after a transient
// RPC failure or helper respawn once the config snapshot has been published
// (#19581). Relative durations are aged by elapsed residence time (#19746).
//
// #20609: when invoked from statusLoop (m.pbaReplay.deferToTickEnd == true),
// reserves the replay plan without ever dropping m.mu so statusLoop and
// syncSnapshotLocked retain unbroken stale-status/procGen/link-cycle fences,
// and statusLoop executes the paged RPCs off m.mu right after unlocking.
// Direct callers outside statusLoop execute the same off-lock paged exchange
// under pbaSyncMu (canonical order pbaSyncMu -> m.mu) with unconditional
// in-flight refcount release.
// Caller holds m.mu on entry and on return.
func (m *Manager) replayCachedPBALeasesLocked() {
	plan, ok := m.reservePBASyncReplayLocked()
	if !ok {
		return
	}
	if m.pbaReplay.deferToTickEnd {
		m.pbaReplay.pendingPlan = plan
		return
	}
	m.mu.Unlock()

	m.pbaSyncMu.Lock()
	m.mu.Lock()
	stillValid := m.proc != nil && !m.hasActiveRGMasterLocked() &&
		m.procGen == plan.startProcGen && m.generation == plan.startConfigGen &&
		m.pbaSyncSeq == plan.startSeq && m.cfg.ControlSocket == plan.controlSocket
	m.mu.Unlock()

	var err error
	if stillValid {
		if len(plan.records) == 0 {
			_, err = m.requestDetailedAtSocket(ControlRequest{
				Type:                 "pba_sync_import",
				SuppressStatus:       true,
				PBASyncSnapshotBegin: true,
				PBASyncSnapshotEnd:   true,
			}, plan.controlSocket)
		} else {
			for start := 0; start < len(plan.records); start += pbaSyncImportBatchSize {
				if start > 0 {
					m.mu.Lock()
					pageValid := m.proc != nil && !m.hasActiveRGMasterLocked() &&
						m.procGen == plan.startProcGen && m.generation == plan.startConfigGen &&
						m.pbaSyncSeq == plan.startSeq && m.cfg.ControlSocket == plan.controlSocket
					m.mu.Unlock()
					if !pageValid {
						err = errors.New("pba sync replay helper/config generation changed mid-batch")
						break
					}
				}
				end := start + pbaSyncImportBatchSize
				if end > len(plan.records) {
					end = len(plan.records)
				}
				_, err = m.requestDetailedAtSocket(ControlRequest{
					Type:                 "pba_sync_import",
					SuppressStatus:       true,
					PBASyncImport:        plan.records[start:end],
					PBASyncSnapshotBegin: start == 0,
					PBASyncSnapshotEnd:   end == len(plan.records),
				}, plan.controlSocket)
				if err != nil {
					break
				}
			}
		}
	} else {
		err = errors.New("pba sync replay helper/config generation changed before send")
	}
	m.pbaSyncMu.Unlock()

	m.mu.Lock()
	m.finishPBASyncReplayLocked(plan, err)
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
