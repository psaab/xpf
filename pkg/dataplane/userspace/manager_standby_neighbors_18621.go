package userspace

import (
	"log/slog"
	"sort"
	"strings"
	"time"
)

const (
	// standbyNeighborsRefreshInterval bounds steady-state dedup so unchanged
	// 30s periodic reconciles still refresh the helper's 90s PEER_SYNCED TTL.
	standbyNeighborsRefreshInterval = 25 * time.Second

	// standbyNeighborsMaxAge matches Rust's PEER_SYNCED_NEIGHBOR_MAX_AGE_NS
	// (90s). Cached entries older than this are evicted instead of replayed on
	// apply_snapshot / helper restart.
	standbyNeighborsMaxAge = 90 * time.Second

	// maxStandbyNeighborCachedRGs bounds per-RG cache growth.
	maxStandbyNeighborCachedRGs = 256
)

type standbyNeighborRGCache struct {
	neighbors  []NeighborSnapshot
	receivedAt time.Time
	sent       bool
	sentGen    uint64
	sentAt     time.Time
	// #20857: helper-side expiry deadline corresponding to the last send
	// (receivedAt + 90s for replay, sentAt + 90s for fresh peer sync).
	// Prevents an aged replay from suppressing a genuinely new identical peer
	// snapshot that arrives within standbyNeighborsRefreshInterval.
	sentExpiry time.Time
}

// remainingStandbyNeighborTTLMS returns the remaining validity in whole
// milliseconds for an entry observed at receivedAt, truncated downward so
// elapsed + remaining never exceeds standbyNeighborsMaxAge (90s) (#20857).
// Returns 0 when already expired (or < 1ms remaining).
func remainingStandbyNeighborTTLMS(now, receivedAt time.Time) uint64 {
	if receivedAt.IsZero() {
		return 0
	}
	elapsed := now.Sub(receivedAt)
	if elapsed >= standbyNeighborsMaxAge {
		return 0
	}
	remaining := standbyNeighborsMaxAge - elapsed
	if remaining > standbyNeighborsMaxAge {
		remaining = standbyNeighborsMaxAge
	}
	return uint64(remaining / time.Millisecond)
}

func (m *Manager) standbyNow() time.Time {
	if m != nil && m.standbyNeighborsNow != nil {
		return m.standbyNeighborsNow()
	}
	return time.Now()
}

// partitionStandbyNeighborsByRGLocked groups normalized neighbor snapshots by
// their owning standby RG ID so partial refreshes only supersede the RGs
// present in the incoming update while preserving omitted still-fresh RGs for
// helper restart replay (#20761). Caller holds m.mu.
func (m *Manager) partitionStandbyNeighborsByRGLocked(
	normRGs []int,
	normNeighbors []NeighborSnapshot,
) map[int][]NeighborSnapshot {
	out := make(map[int][]NeighborSnapshot, len(normRGs))
	for _, rg := range normRGs {
		out[rg] = nil
	}
	if len(normNeighbors) == 0 || len(normRGs) == 0 {
		return out
	}
	if len(normRGs) == 1 {
		out[normRGs[0]] = append([]NeighborSnapshot(nil), normNeighbors...)
		return out
	}
	var ifindexToRG map[int]int
	if m.lastSnapshot != nil && len(m.lastSnapshot.Interfaces) > 0 {
		ifindexToRG = make(map[int]int, len(m.lastSnapshot.Interfaces))
		for _, ifc := range m.lastSnapshot.Interfaces {
			if ifc.Ifindex > 0 && ifc.RedundancyGroup > 0 {
				ifindexToRG[ifc.Ifindex] = ifc.RedundancyGroup
			}
		}
	}
	for _, n := range normNeighbors {
		if rg, ok := ifindexToRG[n.Ifindex]; ok {
			if _, present := out[rg]; present {
				out[rg] = append(out[rg], n)
				continue
			}
		}
		// Unmapped ifindex (e.g. unit fixture without lastSnapshot): attach to
		// the lowest named RG in this update so replay still carries it.
		out[normRGs[0]] = append(out[normRGs[0]], n)
	}
	return out
}

// rebuildFlatStandbyNeighborsLocked refreshes the legacy flat slice views and
// standbyNeighborsValid from the per-RG cache after pruning expired RGs.
// Caller holds m.mu.
func (m *Manager) rebuildFlatStandbyNeighborsLocked(now time.Time) {
	if len(m.standbyNeighborsByRG) == 0 {
		m.standbyNeighborRGIDs = nil
		m.standbyNeighbors = nil
		m.standbyNeighborsValid = false
		m.standbyNeighborsReceivedAt = time.Time{}
		return
	}
	var rgs []int
	var neighbors []NeighborSnapshot
	var newest time.Time
	for rg, entry := range m.standbyNeighborsByRG {
		if remainingStandbyNeighborTTLMS(now, entry.receivedAt) == 0 {
			delete(m.standbyNeighborsByRG, rg)
			continue
		}
		rgs = append(rgs, rg)
		neighbors = append(neighbors, entry.neighbors...)
		if entry.receivedAt.After(newest) {
			newest = entry.receivedAt
		}
	}
	if len(rgs) == 0 {
		m.standbyNeighborRGIDs = nil
		m.standbyNeighbors = nil
		m.standbyNeighborsValid = false
		m.standbyNeighborsReceivedAt = time.Time{}
		return
	}
	sort.Ints(rgs)
	m.standbyNeighborRGIDs = rgs
	m.standbyNeighbors = normalizeStandbyNeighbors(neighbors)
	m.standbyNeighborsValid = true
	m.standbyNeighborsReceivedAt = newest
}

// SyncStandbyNeighbors pushes the latest peer-synced RETH neighbor hints for
// standby redundancy groups to the userspace helper (#18621, #20761).
//
// Each named RG's complete entry set and observation time are cached per RG on
// Manager so a partial refresh omitting another RG preserves that omitted RG
// for helper-restart replay until its own 90s TTL expires or an explicit clear
// supersedes it.
func (m *Manager) SyncStandbyNeighbors(rgIDs []int, neighbors []NeighborSnapshot) error {
	if m == nil {
		return nil
	}
	normRGs := normalizeStandbyNeighborRGIDs(rgIDs)
	normNeighbors := normalizeStandbyNeighbors(neighbors)

	m.mu.Lock()
	byRG := m.partitionStandbyNeighborsByRGLocked(normRGs, normNeighbors)
	m.mu.Unlock()
	return m.SyncStandbyNeighborsByRG(byRG)
}

// SyncStandbyNeighborsByRG pushes explicit per-RG standby neighbor sets,
// updating only the named RGs in Manager's per-RG replay cache (#20761).
func (m *Manager) SyncStandbyNeighborsByRG(byRG map[int][]NeighborSnapshot) error {
	if m == nil {
		return nil
	}
	normRGs := make([]int, 0, len(byRG))
	cleanByRG := make(map[int][]NeighborSnapshot, len(byRG))
	var combined []NeighborSnapshot
	for rg, list := range byRG {
		if rg <= 0 {
			continue
		}
		norm := normalizeStandbyNeighbors(list)
		normRGs = append(normRGs, rg)
		cleanByRG[rg] = norm
		combined = append(combined, norm...)
	}
	sort.Ints(normRGs)
	normNeighbors := normalizeStandbyNeighbors(combined)

	m.mu.Lock()
	now := m.standbyNow()
	if m.standbyNeighborsByRG == nil {
		m.standbyNeighborsByRG = make(map[int]standbyNeighborRGCache, len(normRGs))
	}
	// Evict any already-expired RGs before evaluating dedup / bounds.
	for rg, entry := range m.standbyNeighborsByRG {
		if remainingStandbyNeighborTTLMS(now, entry.receivedAt) == 0 {
			delete(m.standbyNeighborsByRG, rg)
		}
	}

	allUnchangedAndFresh := len(normRGs) > 0
	for _, rg := range normRGs {
		prev, exists := m.standbyNeighborsByRG[rg]
		sameContent := exists && standbyNeighborsEqual(prev.neighbors, cleanByRG[rg])
		helperStillFresh := !prev.sentExpiry.IsZero() &&
			prev.sentExpiry.Sub(now) > standbyNeighborsMaxAge-standbyNeighborsRefreshInterval
		if !sameContent ||
			!prev.sent ||
			prev.sentGen != m.procGen ||
			prev.sentAt.IsZero() ||
			now.Sub(prev.sentAt) >= standbyNeighborsRefreshInterval ||
			!helperStillFresh {
			allUnchangedAndFresh = false
		}
		if !exists && len(m.standbyNeighborsByRG) >= maxStandbyNeighborCachedRGs {
			continue
		}
		next := standbyNeighborRGCache{
			neighbors:  cleanByRG[rg],
			receivedAt: now,
		}
		if sameContent {
			next.sent = prev.sent
			next.sentGen = prev.sentGen
			next.sentAt = prev.sentAt
			next.sentExpiry = prev.sentExpiry
		}
		m.standbyNeighborsByRG[rg] = next
	}
	m.rebuildFlatStandbyNeighborsLocked(now)

	if allUnchangedAndFresh {
		m.mu.Unlock()
		return nil
	}
	m.standbyNeighborsSent = false
	m.standbyNeighborsCacheSeq++

	hook := m.controlRequestHook
	hasProc := m.proc != nil && m.proc.Process != nil
	if (hook == nil && !hasProc) ||
		(m.standbyNeighborsUnsupported && m.standbyNeighborsUnsupportedGen == m.procGen) {
		m.mu.Unlock()
		return nil
	}

	procGen := m.procGen
	cacheSeq := m.standbyNeighborsCacheSeq
	controlSocket := m.cfg.ControlSocket
	req := ControlRequest{
		Type:                 "sync_standby_neighbors",
		SuppressStatus:       true,
		StandbyNeighbors:     append([]NeighborSnapshot(nil), normNeighbors...),
		StandbyNeighborRGIDs: append([]int(nil), normRGs...),
	}
	m.mu.Unlock()

	err := m.sendStandbyNeighborsOffLock(req, controlSocket, hook)

	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		if strings.Contains(err.Error(), unknownVerbPrefix) {
			if m.procGen == procGen {
				m.standbyNeighborsUnsupported = true
				m.standbyNeighborsUnsupportedGen = procGen
				slog.Debug("userspace: helper predates sync_standby_neighbors; suppressing for current helper generation",
					"proc_gen", procGen)
			}
			return nil
		}
		return err
	}
	if m.procGen == procGen && m.standbyNeighborsValid && m.standbyNeighborsCacheSeq == cacheSeq {
		sentAt := m.standbyNow()
		for _, rg := range normRGs {
			if entry, ok := m.standbyNeighborsByRG[rg]; ok {
				entry.sent = true
				entry.sentGen = procGen
				entry.sentAt = sentAt
				entry.sentExpiry = sentAt.Add(standbyNeighborsMaxAge)
				m.standbyNeighborsByRG[rg] = entry
			}
		}
		m.standbyNeighborsSent = true
		m.standbyNeighborsSentGen = procGen
		m.standbyNeighborsSentAt = sentAt
	}
	return nil
}

// ClearStandbyNeighbors drops cached peer standby neighbor state so a
// subsequent helper apply_snapshot or restart cannot resurrect stale MACs
// after peer disconnect or capability downgrade (#18621).
func (m *Manager) ClearStandbyNeighbors() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.clearStandbyNeighborsCacheLocked()
	m.mu.Unlock()
}

// replayStandbyNeighborsLocked replays all still-fresh cached per-RG peer
// standby neighbor sets after an apply_snapshot / HA-state publish so a
// freshly started or restarted helper regains standby neighbor warmth
// immediately (#18621, #20761). Each RG expires independently at
// standbyNeighborsMaxAge (90s). Caller must hold m.mu.
func (m *Manager) replayStandbyNeighborsLocked() {
	if !m.standbyNeighborsValid || !m.clusterHA {
		return
	}
	now := m.standbyNow()
	var rgTTLMS []uint64
	if len(m.standbyNeighborsByRG) > 0 {
		m.rebuildFlatStandbyNeighborsLocked(now)
		if !m.standbyNeighborsValid {
			return
		}
		rgTTLMS = make([]uint64, len(m.standbyNeighborRGIDs))
		for i, rg := range m.standbyNeighborRGIDs {
			rgTTLMS[i] = remainingStandbyNeighborTTLMS(now, m.standbyNeighborsByRG[rg].receivedAt)
		}
	} else {
		ttlMS := remainingStandbyNeighborTTLMS(now, m.standbyNeighborsReceivedAt)
		if ttlMS == 0 {
			m.clearStandbyNeighborsCacheLocked()
			return
		}
		rgTTLMS = make([]uint64, len(m.standbyNeighborRGIDs))
		for i := range rgTTLMS {
			rgTTLMS[i] = ttlMS
		}
	}
	if m.controlRequestHook == nil && (m.proc == nil || m.proc.Process == nil) {
		return
	}
	if m.standbyNeighborsUnsupported && m.standbyNeighborsUnsupportedGen == m.procGen {
		return
	}
	m.standbyNeighborsSent = false
	req := ControlRequest{
		Type:                   "sync_standby_neighbors",
		SuppressStatus:         true,
		StandbyNeighbors:       append([]NeighborSnapshot(nil), m.standbyNeighbors...),
		StandbyNeighborRGIDs:   append([]int(nil), m.standbyNeighborRGIDs...),
		StandbyNeighborRGTTLMS: rgTTLMS,
	}
	if err := m.sendStandbyNeighborsOffLock(req, m.cfg.ControlSocket, m.controlRequestHook); err != nil {
		if strings.Contains(err.Error(), unknownVerbPrefix) {
			m.standbyNeighborsUnsupported = true
			m.standbyNeighborsUnsupportedGen = m.procGen
			slog.Debug("userspace: helper predates sync_standby_neighbors; suppressing for current helper generation",
				"proc_gen", m.procGen)
			return
		}
		slog.Debug("userspace: standby neighbor replay after apply_snapshot failed", "err", err)
		return
	}
	sentAt := m.standbyNow()
	for rg, entry := range m.standbyNeighborsByRG {
		entry.sent = true
		entry.sentGen = m.procGen
		entry.sentAt = sentAt
		// #20857: preserve the original deadline on replay so a genuinely new
		// identical peer snapshot arriving soon after is NOT deduplicated.
		entry.sentExpiry = entry.receivedAt.Add(standbyNeighborsMaxAge)
		m.standbyNeighborsByRG[rg] = entry
	}
	m.standbyNeighborsSent = true
	m.standbyNeighborsSentGen = m.procGen
	m.standbyNeighborsSentAt = sentAt
}

// clearStandbyNeighborsCacheLocked drops cached peer standby neighbor state
// when the node disconnects from its peer or transitions out of cluster HA
// mode. Caller must hold m.mu.
func (m *Manager) clearStandbyNeighborsCacheLocked() {
	m.standbyNeighbors = nil
	m.standbyNeighborRGIDs = nil
	m.standbyNeighborsByRG = nil
	m.standbyNeighborsValid = false
	m.standbyNeighborsReceivedAt = time.Time{}
	m.standbyNeighborsSent = false
	m.standbyNeighborsSentGen = 0
	m.standbyNeighborsSentAt = time.Time{}
	m.standbyNeighborsCacheSeq++
}

func (m *Manager) sendStandbyNeighborsOffLock(
	req ControlRequest,
	controlSocket string,
	hook func(ControlRequest, *ProcessStatus) error,
) error {
	if hook != nil {
		return hook(req, nil)
	}
	_, err := m.requestDetailedAtSocket(req, controlSocket)
	return err
}

func normalizeStandbyNeighborRGIDs(rgIDs []int) []int {
	if len(rgIDs) == 0 {
		return nil
	}
	out := make([]int, 0, len(rgIDs))
	for _, rg := range rgIDs {
		if rg > 0 {
			out = append(out, rg)
		}
	}
	if len(out) == 0 {
		return nil
	}
	sort.Ints(out)
	dedup := out[:1]
	for _, rg := range out[1:] {
		if rg != dedup[len(dedup)-1] {
			dedup = append(dedup, rg)
		}
	}
	return dedup
}

func normalizeStandbyNeighbors(neighbors []NeighborSnapshot) []NeighborSnapshot {
	if len(neighbors) == 0 {
		return nil
	}
	out := make([]NeighborSnapshot, len(neighbors))
	copy(out, neighbors)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Ifindex != out[j].Ifindex {
			return out[i].Ifindex < out[j].Ifindex
		}
		if out[i].IP != out[j].IP {
			return out[i].IP < out[j].IP
		}
		if out[i].MAC != out[j].MAC {
			return out[i].MAC < out[j].MAC
		}
		if out[i].Family != out[j].Family {
			return out[i].Family < out[j].Family
		}
		return out[i].Interface < out[j].Interface
	})
	return out
}

func standbyRGIDsEqual(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func standbyNeighborsEqual(a, b []NeighborSnapshot) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
