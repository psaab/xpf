package vrrp

import (
	"fmt"
	"sort"
	"strings"
)

// RuntimeStatusSnapshot captures both running instance states and unbuilt
// desired failure reasons under one m.mu.RLock acquisition so REST, gRPC, and
// CLI surfaces distinguish configured-but-unbuilt groups from INIT (#19656).
func (m *Manager) RuntimeStatusSnapshot() (running map[string]VRRPEvent, unbuilt map[string]string) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	running = make(map[string]VRRPEvent, len(m.instances))
	for _, vi := range m.instances {
		_, effective, trackDown := vi.prioritySnapshot()
		txTotal, _, _, txErr := vi.advertTXSnapshot()
		ev := VRRPEvent{
			Interface:         vi.cfg.Interface,
			Family:            vi.cfg.Family,
			GroupID:           vi.cfg.GroupID,
			State:             vi.getState(),
			VIPs:              vi.vipsSnapshot(),
			EffectivePriority: effective,
			TrackDown:         trackDown,
			VIPDiverged:       vi.isVIPDiverged(),
			VIPUpdateFailures: vi.vipUpdateFailures.Load(),
			AdvertTXFailures:  txTotal,
			LastAdvertTXError: txErr,
		}
		running[StateKey(ev.Interface, ev.GroupID, ev.Family)] = ev
	}
	unbuilt = make(map[string]string, len(m.unbuiltDesired))
	for key, reason := range m.unbuiltDesired {
		unbuilt[StateKey(key.iface, key.groupID, key.family)] = reason
	}
	return running, unbuilt
}

// formatStatusHeaderLocked writes the VRRP service summary line, distinguishing
// zero desired instances from desired instances that failed to build (#19656).
// Caller MUST hold m.mu.RLock.
func (m *Manager) formatStatusHeaderLocked(sb *strings.Builder) {
	if len(m.unbuiltDesired) == 0 {
		sb.WriteString(fmt.Sprintf("VRRP: %d instance(s) running\n\n", len(m.instances)))
		return
	}
	desired := len(m.instances)
	for key := range m.unbuiltDesired {
		if _, ok := m.instances[key]; !ok {
			desired++
		}
	}
	sb.WriteString(fmt.Sprintf("VRRP: %d desired, %d running, %d failed\n\n",
		desired, len(m.instances), len(m.unbuiltDesired)))
}

// appendAdvertTXStatus appends per-instance advert TX failure counts and the
// active error string to Status() output when failures have occurred (#20341).
func appendAdvertTXStatus(sb *strings.Builder, vi *vrrpInstance) {
	txTotal, _, _, txErr := vi.advertTXSnapshot()
	if txTotal == 0 {
		return
	}
	if txErr != "" {
		sb.WriteString(fmt.Sprintf("    Advert TX errors: %d (last: %s)\n", txTotal, txErr))
		return
	}
	sb.WriteString(fmt.Sprintf("    Advert TX errors: %d\n", txTotal))
}

// appendUnbuiltStatusLocked appends deterministic failure lines for every
// desired key recorded in m.unbuiltDesired (#19656). Caller MUST hold m.mu.RLock.
func (m *Manager) appendUnbuiltStatusLocked(sb *strings.Builder) {
	if len(m.unbuiltDesired) == 0 {
		return
	}
	keys := make([]instanceKey, 0, len(m.unbuiltDesired))
	for k := range m.unbuiltDesired {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].iface != keys[j].iface {
			return keys[i].iface < keys[j].iface
		}
		if keys[i].groupID != keys[j].groupID {
			return keys[i].groupID < keys[j].groupID
		}
		return keys[i].family < keys[j].family
	})
	for _, key := range keys {
		sk := StateKey(key.iface, key.groupID, key.family)
		reason := m.unbuiltDesired[key]
		if _, running := m.instances[key]; running {
			sb.WriteString(fmt.Sprintf("  %s: build/update failed (%s)\n", sk, reason))
		} else {
			sb.WriteString(fmt.Sprintf("  %s: state=UNBUILT, error=%s\n", sk, reason))
		}
	}
}
