package userspace

import (
	"log/slog"
	"sort"
	"strings"
)

// SyncStandbyNeighbors pushes the latest peer-synced RETH neighbor hints for
// standby redundancy groups to the userspace helper (#18621).
//
// The normalized set is cached on Manager so it is replayed automatically
// after a helper apply_snapshot or restart. Identical sets for the current
// helper generation are deduplicated to avoid redundant control-socket traffic.
// If the running helper predates #18621 and returns "unknown request type",
// the unsupported state is latched for the current helper procGen and nil is
// returned so rolling upgrades degrade cleanly without log or socket churn.
func (m *Manager) SyncStandbyNeighbors(rgIDs []int, neighbors []NeighborSnapshot) error {
	if m == nil {
		return nil
	}
	normRGs := normalizeStandbyNeighborRGIDs(rgIDs)
	normNeighbors := normalizeStandbyNeighbors(neighbors)

	m.mu.Lock()
	defer m.mu.Unlock()

	unchanged := m.standbyNeighborsValid &&
		standbyRGIDsEqual(m.standbyNeighborRGIDs, normRGs) &&
		standbyNeighborsEqual(m.standbyNeighbors, normNeighbors)

	m.standbyNeighborRGIDs = normRGs
	m.standbyNeighbors = normNeighbors
	m.standbyNeighborsValid = true

	if unchanged && m.standbyNeighborsSent && m.standbyNeighborsSentGen == m.procGen {
		return nil
	}
	m.standbyNeighborsSent = false
	return m.pushStandbyNeighborsLocked()
}

// replayStandbyNeighborsLocked replays the cached peer standby neighbor set
// after an apply_snapshot / HA-state publish so a freshly started or
// restarted helper regains standby neighbor warmth immediately (#18621).
// Best-effort: failures are logged at Debug and never fail snapshot apply.
// Caller must hold m.mu.
func (m *Manager) replayStandbyNeighborsLocked() {
	if !m.standbyNeighborsValid || !m.clusterHA {
		return
	}
	m.standbyNeighborsSent = false
	if err := m.pushStandbyNeighborsLocked(); err != nil {
		slog.Debug("userspace: standby neighbor replay after apply_snapshot failed", "err", err)
	}
}

// clearStandbyNeighborsCacheLocked drops cached peer standby neighbor state
// when the node transitions out of cluster HA mode. Caller must hold m.mu.
func (m *Manager) clearStandbyNeighborsCacheLocked() {
	m.standbyNeighbors = nil
	m.standbyNeighborRGIDs = nil
	m.standbyNeighborsValid = false
	m.standbyNeighborsSent = false
	m.standbyNeighborsSentGen = 0
}

func (m *Manager) pushStandbyNeighborsLocked() error {
	if !m.standbyNeighborsValid {
		return nil
	}
	if m.controlRequestHook == nil && (m.proc == nil || m.proc.Process == nil) {
		return nil
	}
	if m.standbyNeighborsUnsupported && m.standbyNeighborsUnsupportedGen == m.procGen {
		return nil
	}
	req := ControlRequest{
		Type:                 "sync_standby_neighbors",
		SuppressStatus:       true,
		StandbyNeighbors:     append([]NeighborSnapshot(nil), m.standbyNeighbors...),
		StandbyNeighborRGIDs: append([]int(nil), m.standbyNeighborRGIDs...),
	}
	if err := m.requestLocked(req, nil); err != nil {
		if strings.Contains(err.Error(), unknownVerbPrefix) {
			m.standbyNeighborsUnsupported = true
			m.standbyNeighborsUnsupportedGen = m.procGen
			slog.Debug("userspace: helper predates sync_standby_neighbors; suppressing for current helper generation",
				"proc_gen", m.procGen)
			return nil
		}
		return err
	}
	m.standbyNeighborsSent = true
	m.standbyNeighborsSentGen = m.procGen
	return nil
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
