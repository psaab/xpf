package forwarding

import "fmt"

// stagedMemberIDs holds a transactional member-ID allocation table during
// compilation (#20660). A failed ApplyConfig discards the staged state without
// consuming any IDs; on commit, departed IDs are quarantined in retiredMemberIDs
// until a subsequent acknowledged dataplane generation proves the helper no
// longer holds counters keyed by those IDs.
type stagedMemberIDs struct {
	active     map[string]uint16
	inUseIDs   map[uint16]struct{}
	blockedIDs map[uint16]struct{} // active in previous gen or unacked-retired
	nextID     uint16
}

func (m *Manager) newStagedMemberIDsLocked() *stagedMemberIDs {
	s := &stagedMemberIDs{
		active:     make(map[string]uint16, len(m.memberIDs)+4),
		inUseIDs:   make(map[uint16]struct{}, len(m.memberIDs)+4),
		blockedIDs: make(map[uint16]struct{}, len(m.memberIDs)+len(m.retiredMemberIDs)),
		nextID:     m.nextMemberID,
	}
	if s.nextID < MemberBaseID || s.nextID > MemberMaxID {
		s.nextID = MemberBaseID
	}
	// Preserve existing active IDs across compilation and block them from being
	// reallocated to a different tuple in the same generation.
	for _, id := range m.memberIDs {
		s.blockedIDs[id] = struct{}{}
	}
	// Keep retired IDs quarantined until their retirement generation has been
	// acknowledged on the dataplane (so Rust drops their counter entries first).
	for id, retiredAt := range m.retiredMemberIDs {
		if retiredAt > m.ackedProgramGen {
			s.blockedIDs[id] = struct{}{}
		}
	}
	return s
}

func memberIDKey(group string, ms MemberSpec) string {
	return fmt.Sprintf("%s/%s/%s/%s", group, ms.Name, ms.NextHop.String(), ms.Interface)
}

func (s *stagedMemberIDs) alloc(prev map[string]uint16, group string, ms MemberSpec) (uint16, error) {
	key := memberIDKey(group, ms)
	if id, ok := s.active[key]; ok {
		return id, nil
	}
	if id, ok := prev[key]; ok {
		s.active[key] = id
		s.inUseIDs[id] = struct{}{}
		return id, nil
	}
	const span = int(MemberMaxID-MemberBaseID) + 1
	cand := s.nextID
	if cand < MemberBaseID || cand > MemberMaxID {
		cand = MemberBaseID
	}
	for i := 0; i < span; i++ {
		if _, used := s.inUseIDs[cand]; !used {
			if _, blocked := s.blockedIDs[cand]; !blocked {
				s.active[key] = cand
				s.inUseIDs[cand] = struct{}{}
				if cand == MemberMaxID {
					s.nextID = MemberBaseID
				} else {
					s.nextID = cand + 1
				}
				return cand, nil
			}
		}
		if cand == MemberMaxID {
			cand = MemberBaseID
		} else {
			cand++
		}
	}
	return 0, fmt.Errorf("forwarding member ID space exhausted (max %d)", MemberMaxID)
}

func (m *Manager) commitStagedMemberIDsLocked(s *stagedMemberIDs, gen uint64) {
	if m.retiredMemberIDs == nil {
		m.retiredMemberIDs = make(map[uint16]uint64)
	}
	// Prune retired IDs already cleared by an acknowledged generation.
	for id, retiredAt := range m.retiredMemberIDs {
		if retiredAt <= m.ackedProgramGen {
			delete(m.retiredMemberIDs, id)
		}
	}
	// Quarantine any previously active ID absent from the new generation.
	for _, id := range m.memberIDs {
		if _, stillActive := s.inUseIDs[id]; !stillActive {
			m.retiredMemberIDs[id] = gen
		}
	}
	m.memberIDs = s.active
	m.nextMemberID = s.nextID
	m.programGen = gen
	if m.onProgramChanged == nil {
		// Pure-Go manager with no external dataplane callback: this generation
		// is immediately active, so IDs retired in this generation become
		// reclaimable on the next generation (always leaving at least one
		// absent generation before reuse).
		m.ackedProgramGen = gen
	}
}

// ProgramGeneration returns the latest committed ApplyConfig generation (#20660).
func (m *Manager) ProgramGeneration() uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.programGen
}

// AcknowledgeProgramGeneration records that the dataplane has installed
// program generation gen, allowing member IDs retired at or before gen to be
// reclaimed by subsequent ApplyConfig calls (#20660).
func (m *Manager) AcknowledgeProgramGeneration(gen uint64) {
	m.mu.Lock()
	if gen > m.ackedProgramGen {
		m.ackedProgramGen = gen
		for id, retiredAt := range m.retiredMemberIDs {
			if retiredAt <= m.ackedProgramGen {
				delete(m.retiredMemberIDs, id)
			}
		}
	}
	m.mu.Unlock()
}

// SetLinkHealthBatch updates link health for every interface in updates under
// a single lock, recompiles once if any interface's observed health changed,
// and pushes at most one updated program (#20775).
func (m *Manager) SetLinkHealthBatch(updates map[string]bool) {
	if len(updates) == 0 {
		return
	}
	m.mu.Lock()
	changed := false
	for iface, up := range updates {
		if cur, ok := m.linkHealth[iface]; ok && cur == up {
			continue
		}
		m.linkHealth[iface] = up
		changed = true
	}
	if !changed {
		m.mu.Unlock()
		return
	}
	prog, _, err := m.compileWithConfigLocked(m.cfg, m.tableIDs, m.eligBits, nil)
	shouldPush := false
	if err == nil {
		m.program.Store(prog)
		shouldPush = m.onProgramChanged != nil
	}
	m.mu.Unlock()
	if shouldPush {
		m.pushLatestProgramSerialized()
	}
}
