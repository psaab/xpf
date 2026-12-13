package userspace

import (
	"errors"
	"log/slog"

	"github.com/psaab/xpf/pkg/lb"
)

// LBSyncRequest is the wire payload for the `sync_lb` control-socket verb (#19580).
type LBSyncRequest struct {
	VIPs      []LBVIPWire `json:"vips"`
	TableSize int         `json:"table_size,omitempty"`
}

// LBVIPWire mirrors `LbVipWire` in userspace-dp/src/protocol/lb.rs.
type LBVIPWire struct {
	Name            string          `json:"name"`
	Address         string          `json:"address"`
	Protocol        string          `json:"protocol"`
	Port            uint16          `json:"port"`
	Mode            string          `json:"mode"`
	EncapSource     string          `json:"encap_source,omitempty"`
	SNATSource      string          `json:"snat_source,omitempty"`
	RedundancyGroup int32           `json:"redundancy_group,omitempty"`
	Backends        []LBBackendWire `json:"backends"`
}

// LBBackendWire mirrors `LbBackendWire` in userspace-dp/src/protocol/lb.rs.
type LBBackendWire struct {
	Address       string `json:"address"`
	Weight        uint16 `json:"weight"`
	TargetPort    uint16 `json:"target_port,omitempty"`
	MAC           string `json:"mac,omitempty"`
	EgressIfIndex int32  `json:"egress_ifindex,omitempty"`
}

// LBStatsWire mirrors `LbStatsWire` in userspace-dp/src/protocol/lb.rs.
type LBStatsWire struct {
	VIPs               []LBVIPStatWire `json:"vips,omitempty"`
	DNATSessionsActive uint64          `json:"dnat_sessions_active"`
}

type LBVIPStatWire struct {
	Name     string              `json:"name"`
	Address  string              `json:"address"`
	Protocol string              `json:"protocol"`
	Port     uint16              `json:"port"`
	Mode     string              `json:"mode"`
	Backends []LBBackendStatWire `json:"backends,omitempty"`
}

type LBBackendStatWire struct {
	Address     string `json:"address"`
	Weight      uint16 `json:"weight"`
	TargetPort  uint16 `json:"target_port,omitempty"`
	Packets     uint64 `json:"packets"`
	Bytes       uint64 `json:"bytes"`
	Connections uint64 `json:"connections"`
}

func lbProgramToWire(p lb.Program) *LBSyncRequest {
	req := &LBSyncRequest{
		VIPs: make([]LBVIPWire, 0, len(p.VIPs)),
	}
	for _, v := range p.VIPs {
		bes := make([]LBBackendWire, 0, len(v.Backends))
		for _, b := range v.Backends {
			bes = append(bes, LBBackendWire{
				Address:       b.Address,
				Weight:        b.Weight,
				TargetPort:    b.TargetPort,
				MAC:           b.MAC,
				EgressIfIndex: b.EgressIfIndex,
			})
		}
		req.VIPs = append(req.VIPs, LBVIPWire{
			Name:            v.Name,
			Address:         v.Address,
			Protocol:        v.Protocol,
			Port:            v.Port,
			Mode:            v.Mode,
			EncapSource:     v.EncapSource,
			SNATSource:      v.SNATSource,
			RedundancyGroup: v.RedundancyGroup,
			Backends:        bes,
		})
	}
	return req
}

func lbStatsFromWire(w *LBStatsWire) *lb.DataplaneStats {
	if w == nil {
		return &lb.DataplaneStats{}
	}
	out := &lb.DataplaneStats{
		DNATSessionsActive: w.DNATSessionsActive,
		VIPs:               make([]lb.DataplaneVIPStat, 0, len(w.VIPs)),
	}
	for _, v := range w.VIPs {
		bes := make([]lb.DataplaneBackendStat, 0, len(v.Backends))
		for _, b := range v.Backends {
			bes = append(bes, lb.DataplaneBackendStat{
				Address:     b.Address,
				Weight:      b.Weight,
				TargetPort:  b.TargetPort,
				Packets:     b.Packets,
				Bytes:       b.Bytes,
				Connections: b.Connections,
			})
		}
		out.VIPs = append(out.VIPs, lb.DataplaneVIPStat{
			Name:     v.Name,
			Address:  v.Address,
			Protocol: v.Protocol,
			Port:     v.Port,
			Mode:     v.Mode,
			Backends: bes,
		})
	}
	return out
}

// SyncLB pushes the compiled Maglev L4 load-balancer program to userspace-dp
// over the control socket without triggering a full snapshot rebuild.
// Always caches the latest program so helper startup and crash-recovery
// respawns replay it cleanly (#19580).
func (m *Manager) SyncLB(program lb.Program) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	wire := lbProgramToWire(program)
	m.lastLBSync = wire
	m.lbSyncPending = true
	if m.proc == nil {
		return nil // helper not started yet; replayed in ensureProcessLocked once ready
	}
	_, err := m.requestDetailedLocked(ControlRequest{
		Type:           "sync_lb",
		SuppressStatus: true,
		LBSync:         wire,
	})
	if err == nil {
		m.lbSyncPending = false
	}
	return err
}

// replayCachedLBLocked replays any cached Maglev LB program onto a freshly
// started or respawned userspace-dp helper (caller holds m.mu).
func (m *Manager) replayCachedLBLocked() {
	if m.proc == nil || m.lastLBSync == nil {
		return
	}
	if _, err := m.requestDetailedLocked(ControlRequest{
		Type:           "sync_lb",
		SuppressStatus: true,
		LBSync:         m.lastLBSync,
	}); err != nil {
		m.lbSyncPending = true
		slog.Warn("userspace: failed to replay cached LB program to helper", "err", err)
		return
	}
	m.lbSyncPending = false
}

// LBStats queries live per-VIP/per-backend counters from userspace-dp.
func (m *Manager) LBStats() (*lb.DataplaneStats, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil {
		return nil, errors.New("userspace dataplane helper not running")
	}
	resp, err := m.requestDetailedLocked(ControlRequest{
		Type:           "lb_stats",
		SuppressStatus: true,
	})
	if err != nil {
		return nil, err
	}
	return lbStatsFromWire(resp.LBStats), nil
}

// SyncLB forwards through the legacy dataplane adapter.
func (a *LegacyDataPlaneAdapter) SyncLB(program lb.Program) error {
	m, err := a.managerOrErr()
	if err != nil {
		return nil
	}
	return m.SyncLB(program)
}

// LBStats forwards through the legacy dataplane adapter.
func (a *LegacyDataPlaneAdapter) LBStats() (*lb.DataplaneStats, error) {
	m, err := a.managerOrErr()
	if err != nil {
		return nil, err
	}
	return m.LBStats()
}
