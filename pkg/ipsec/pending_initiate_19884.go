package ipsec

import "sort"

// pendingInitiateChildNames returns the sorted list of eager child SA names
// whose initiation previously failed and must be retried on the next proven
// apply (#19884).
func (m *Manager) pendingInitiateChildNames() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seedFromStateLocked()
	if len(m.pendingInitiateChildren) == 0 {
		return nil
	}
	return sortedConnNames(m.pendingInitiateChildren)
}

// clearPendingInitiateChildren drops all persisted child initiation retry debt
// (used when all managed connections are cleared, #19884).
func (m *Manager) clearPendingInitiateChildren() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.pendingInitiateChildren) == 0 {
		return
	}
	m.pendingInitiateChildren = nil
	m.persistStateLocked()
}

// settlePendingInitiateChildren updates persisted per-child eager initiation
// retry debt after a re-initiation pass (#19884):
//   - succeeded children are cleared;
//   - when pruneUnlisted is true (full proven load), any child no longer in
//     eligible (removed, unrenderable, switched to non-eager, or transitioned
//     to passive HA mode) is cleared;
//   - failed children are recorded and persisted independently of teardown debt.
func (m *Manager) settlePendingInitiateChildren(succeeded, failed []string, eligible map[string]bool, pruneUnlisted bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(succeeded) == 0 && len(failed) == 0 && (!pruneUnlisted || len(m.pendingInitiateChildren) == 0) {
		return
	}
	changed := false
	for _, child := range succeeded {
		if m.pendingInitiateChildren[child] {
			delete(m.pendingInitiateChildren, child)
			changed = true
		}
	}
	if pruneUnlisted {
		for child := range m.pendingInitiateChildren {
			if !eligible[child] {
				delete(m.pendingInitiateChildren, child)
				changed = true
			}
		}
	}
	for _, child := range failed {
		if child == "" {
			continue
		}
		if pruneUnlisted && !eligible[child] {
			continue
		}
		if m.pendingInitiateChildren == nil {
			m.pendingInitiateChildren = make(map[string]bool, len(failed))
		}
		if !m.pendingInitiateChildren[child] {
			m.pendingInitiateChildren[child] = true
			changed = true
		}
	}
	if len(m.pendingInitiateChildren) == 0 {
		m.pendingInitiateChildren = nil
	}
	if changed {
		m.persistStateLocked()
	}
}

type reinitiateResult19884 struct {
	succeeded     []string
	failed        []string
	eligible      map[string]bool
	deferredTasks []failoverInitTask
	err           error
}

func sortedUniqueNames19884(names []string) []string {
	if len(names) <= 1 {
		return names
	}
	sort.Strings(names)
	out := names[:0]
	for _, n := range names {
		if len(out) == 0 || out[len(out)-1] != n {
			out = append(out, n)
		}
	}
	return out
}
