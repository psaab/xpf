package userspace

import (
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
)

// #19810: Incremental dynamic AF_MPLS LFIB sync, helper-restart replay, and
// snapshot merge with deterministic static-over-dynamic precedence.

func isDynamicMPLSSource19810(source string) bool {
	switch strings.ToLower(strings.TrimSpace(source)) {
	case "kernel", "kernel-static", "ldp", "bgp", "sr-mpls", "isis", "ospf", "zebra", "dynamic":
		return true
	default:
		return false
	}
}

func convertRoutingMPLSRoutes19810(routes []routing.MPLSLabelRoute) []MplsLabelRouteSnapshot {
	if len(routes) == 0 {
		return nil
	}
	out := make([]MplsLabelRouteSnapshot, 0, len(routes))
	for _, r := range routes {
		if r.InLabel < config.MinMPLSLocalLabel || r.InLabel > config.MaxMPLSLabel {
			continue
		}
		src := r.Source
		if !isDynamicMPLSSource19810(src) {
			src = "kernel"
		}
		var pathOut [][]uint32
		if len(r.PathOutLabels) > 0 {
			pathOut = make([][]uint32, len(r.PathOutLabels))
			for i, p := range r.PathOutLabels {
				if len(p) > 0 {
					pathOut[i] = append([]uint32(nil), p...)
				} else {
					pathOut[i] = []uint32{}
				}
			}
		}
		out = append(out, MplsLabelRouteSnapshot{
			InLabel:          r.InLabel,
			Action:           r.Action,
			OutLabels:        append([]uint32(nil), r.OutLabels...),
			PathOutLabels:    pathOut,
			NextHops:         append([]string(nil), r.NextHops...),
			NextHopWeights:   append([]uint16(nil), r.NextHopWeights...),
			EgressInterfaces: append([]string(nil), r.EgressInterfaces...),
			Payload:          r.Payload,
			Table:            r.Table,
			TableID:          r.TableID,
			TTLMode:          r.TTLMode,
			Source:           src,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].InLabel < out[j].InLabel
	})
	return out
}

// SyncMPLSRoutes caches and pushes live dynamic kernel AF_MPLS label routes
// to userspace-dp via `sync_mpls_routes` without requiring a full config commit (#19810).
// Caching under m.mu ensures helper restarts and snapshot rebuilds replay dynamic routes.
func (m *Manager) SyncMPLSRoutes(routes []routing.MPLSLabelRoute) error {
	wire := convertRoutingMPLSRoutes19810(routes)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastMPLSDynamicRoutes = wire
	m.mplsDynamicSynced = true
	m.mplsSyncPending = true
	if m.proc == nil {
		return ErrUserspaceHelperNotRunning
	}
	_, err := m.requestDetailedLocked(ControlRequest{
		Type:           "sync_mpls_routes",
		MPLSRoutes:     wire,
		SuppressStatus: true,
	})
	if err != nil {
		return err
	}
	m.mplsSyncPending = false
	return nil
}

// replayCachedMPLSLocked replays cached dynamic kernel AF_MPLS routes onto a
// newly started or restarted helper process. Caller holds m.mu.
func (m *Manager) replayCachedMPLSLocked() {
	if !m.mplsSyncPending || m.proc == nil {
		return
	}
	_, err := m.requestDetailedLocked(ControlRequest{
		Type:           "sync_mpls_routes",
		MPLSRoutes:     m.lastMPLSDynamicRoutes,
		SuppressStatus: true,
	})
	if err != nil {
		m.mplsSyncPending = true
		return
	}
	m.mplsSyncPending = false
}

// mergeCachedMPLSIntoSnapshotLocked overlays cached dynamic kernel MPLS routes
// into snap.MPLS while preserving deterministic static-over-dynamic precedence:
// configured static MPLS routes always win over dynamic routes on identical InLabel,
// and an authoritative empty live sync (`mplsDynamicSynced == true`, empty slice)
// strips stale dynamic routes without mutating any aliased `m.lastSnapshot.MPLS` (#19810).
// Caller holds m.mu.
func (m *Manager) mergeCachedMPLSIntoSnapshotLocked(snap *ConfigSnapshot) {
	if snap == nil || snap.MPLS == nil || !m.mplsDynamicSynced {
		return
	}
	staticByIn := make(map[uint32]MplsLabelRouteSnapshot, len(snap.MPLS.LabelRoutes))
	for _, r := range snap.MPLS.LabelRoutes {
		if !isDynamicMPLSSource19810(r.Source) {
			staticByIn[r.InLabel] = r
		}
	}
	merged := make(map[uint32]MplsLabelRouteSnapshot, len(staticByIn)+len(m.lastMPLSDynamicRoutes))
	for _, dyn := range m.lastMPLSDynamicRoutes {
		if dyn.InLabel < config.MinMPLSLocalLabel || dyn.InLabel > config.MaxMPLSLabel {
			continue
		}
		if _, hasStatic := staticByIn[dyn.InLabel]; hasStatic {
			continue
		}
		merged[dyn.InLabel] = dyn
	}
	for label, st := range staticByIn {
		merged[label] = st
	}
	out := make([]MplsLabelRouteSnapshot, 0, len(merged))
	for _, r := range merged {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].InLabel < out[j].InLabel
	})
	// Deep-copy *snap.MPLS so callers sharing m.lastSnapshot.MPLS are never mutated in place.
	cp := *snap.MPLS
	cp.LabelRoutes = out
	snap.MPLS = &cp
}

// SyncMPLSRoutes forwards through LegacyDataPlaneAdapter (#19810).
func (a *LegacyDataPlaneAdapter) SyncMPLSRoutes(routes []routing.MPLSLabelRoute) error {
	m, err := a.managerOrErr()
	if err != nil {
		return err
	}
	return m.SyncMPLSRoutes(routes)
}
