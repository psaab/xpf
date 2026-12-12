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
)

func (m *Manager) standbyNow() time.Time {
	if m != nil && m.standbyNeighborsNow != nil {
		return m.standbyNeighborsNow()
	}
	return time.Now()
}

// SyncStandbyNeighbors pushes the latest peer-synced RETH neighbor hints for
// standby redundancy groups to the userspace helper (#18621).
//
// The normalized set is cached on Manager with its receipt timestamp so it is
// replayed automatically after a helper apply_snapshot or restart while fresh
// (< standbyNeighborsMaxAge). Identical sets for the current helper generation
// are deduplicated only within standbyNeighborsRefreshInterval (25s) so 30s
// periodic reconciles continue refreshing Rust's 90s PEER_SYNCED TTL.
// Control-socket IPC runs off m.mu so a slow helper never stalls Compile or HA
// state transitions. If the running helper predates #18621 and returns
// "unknown request type", the unsupported state is latched for the current
// helper procGen and nil is returned so rolling upgrades degrade cleanly.
func (m *Manager) SyncStandbyNeighbors(rgIDs []int, neighbors []NeighborSnapshot) error {
	if m == nil {
		return nil
	}
	normRGs := normalizeStandbyNeighborRGIDs(rgIDs)
	normNeighbors := normalizeStandbyNeighbors(neighbors)

	m.mu.Lock()
	now := m.standbyNow()
	unchanged := m.standbyNeighborsValid &&
		standbyRGIDsEqual(m.standbyNeighborRGIDs, normRGs) &&
		standbyNeighborsEqual(m.standbyNeighbors, normNeighbors)

	m.standbyNeighborRGIDs = normRGs
	m.standbyNeighbors = normNeighbors
	m.standbyNeighborsValid = true
	m.standbyNeighborsReceivedAt = now

	if unchanged &&
		m.standbyNeighborsSent &&
		m.standbyNeighborsSentGen == m.procGen &&
		!m.standbyNeighborsSentAt.IsZero() &&
		now.Sub(m.standbyNeighborsSentAt) < standbyNeighborsRefreshInterval {
		m.mu.Unlock()
		return nil
	}
	if !unchanged {
		m.standbyNeighborsSent = false
		m.standbyNeighborsCacheSeq++
	}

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
		StandbyNeighbors:     append([]NeighborSnapshot(nil), m.standbyNeighbors...),
		StandbyNeighborRGIDs: append([]int(nil), m.standbyNeighborRGIDs...),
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
		m.standbyNeighborsSent = true
		m.standbyNeighborsSentGen = procGen
		m.standbyNeighborsSentAt = m.standbyNow()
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

// replayStandbyNeighborsLocked replays the cached peer standby neighbor set
// after an apply_snapshot / HA-state publish so a freshly started or
// restarted helper regains standby neighbor warmth immediately (#18621).
// Stale cached entries (>= standbyNeighborsMaxAge) are evicted and never
// replayed. Best-effort: failures are logged at Debug and never fail snapshot
// apply. Caller must hold m.mu (same lock order as syncHAStateLocked ->
// controlReqMu; SyncStandbyNeighbors never holds m.mu across controlReqMu).
func (m *Manager) replayStandbyNeighborsLocked() {
	if !m.standbyNeighborsValid || !m.clusterHA {
		return
	}
	now := m.standbyNow()
	if m.standbyNeighborsReceivedAt.IsZero() || now.Sub(m.standbyNeighborsReceivedAt) >= standbyNeighborsMaxAge {
		m.clearStandbyNeighborsCacheLocked()
		return
	}
	if m.controlRequestHook == nil && (m.proc == nil || m.proc.Process == nil) {
		return
	}
	if m.standbyNeighborsUnsupported && m.standbyNeighborsUnsupportedGen == m.procGen {
		return
	}
	m.standbyNeighborsSent = false
	req := ControlRequest{
		Type:                 "sync_standby_neighbors",
		SuppressStatus:       true,
		StandbyNeighbors:     append([]NeighborSnapshot(nil), m.standbyNeighbors...),
		StandbyNeighborRGIDs: append([]int(nil), m.standbyNeighborRGIDs...),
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
	m.standbyNeighborsSent = true
	m.standbyNeighborsSentGen = m.procGen
	m.standbyNeighborsSentAt = m.standbyNow()
}

// clearStandbyNeighborsCacheLocked drops cached peer standby neighbor state
// when the node disconnects from its peer or transitions out of cluster HA
// mode. Caller must hold m.mu.
func (m *Manager) clearStandbyNeighborsCacheLocked() {
	m.standbyNeighbors = nil
	m.standbyNeighborRGIDs = nil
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
