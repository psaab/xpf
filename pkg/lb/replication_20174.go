package lb

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"
)

const agentSyncWireVersion uint8 = 1

// ReplicatedBackendSpec is one health-agent backend override carried in an HA
// peer replication snapshot (#20174).
type ReplicatedBackendSpec struct {
	Address    string `json:"address"`
	Weight     uint16 `json:"weight"`
	TargetPort uint16 `json:"target_port,omitempty"`
	MAC        string `json:"mac,omitempty"`
}

// ReplicatedAgentEntry captures one live health agent's identity, remaining
// lease duration, and per-VIP backend overlays for HA peer replication (#20174).
type ReplicatedAgentEntry struct {
	Name        string                             `json:"name"`
	TTLSeconds  int                                `json:"ttl_seconds"`
	RemainingMS int64                              `json:"remaining_ms"`
	Backends    map[string][]ReplicatedBackendSpec `json:"backends,omitempty"`
}

// AgentSyncSnapshot is a full-set snapshot of locally-managed live health
// agents replicated to the HA peer over the authenticated cluster sync channel
// so RG failover preserves drained/removed backends until their original lease
// deadline without resurrecting static seeds (#20174).
type AgentSyncSnapshot struct {
	Version uint8                  `json:"version"`
	Seq     uint64                 `json:"seq"`
	Agents  []ReplicatedAgentEntry `json:"agents,omitempty"`
}

// SetOnAgentStateChange installs a callback invoked outside m.mu whenever
// locally-owned health-agent registrations, backend overlays, or expirations
// change (#20174).
func (m *Manager) SetOnAgentStateChange(fn func(AgentSyncSnapshot)) {
	m.mu.Lock()
	m.onAgentChange = fn
	m.mu.Unlock()
}

// SetOnAgentStateNotify installs a lightweight notification-only callback
// invoked outside m.mu whenever locally-owned health-agent state changes,
// avoiding eager full-snapshot sorting and backend copying on every renewal
// when the consumer exports latest state asynchronously on a worker (#20777).
func (m *Manager) SetOnAgentStateNotify(fn func()) {
	m.mu.Lock()
	m.onAgentNotify = fn
	m.mu.Unlock()
}

// LocalAgentExportCount returns the cumulative number of full local agent
// snapshots exported by this manager (#20777).
func (m *Manager) LocalAgentExportCount() uint64 {
	return m.agentExportCount.Load()
}

// ExportLocalAgentState returns a deterministic full-set snapshot of all live
// locally-owned health agents with their exact remaining lease durations
// relative to the local clock (#20174).
func (m *Manager) ExportLocalAgentState() AgentSyncSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.exportLocalAgentStateLocked(false)
}

func (m *Manager) exportLocalAgentStateLocked(bumpSeq bool) AgentSyncSnapshot {
	m.agentExportCount.Add(1)
	if bumpSeq {
		m.agentSyncSeq++
	}
	now := m.now()
	snap := AgentSyncSnapshot{
		Version: agentSyncWireVersion,
		Seq:     m.agentSyncSeq,
	}
	names := make([]string, 0, len(m.agents))
	for name, a := range m.agents {
		if a == nil || a.replicated {
			continue
		}
		if !a.deadline.IsZero() && !a.deadline.After(now) {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) == 0 {
		return snap
	}
	snap.Agents = make([]ReplicatedAgentEntry, 0, len(names))
	for _, name := range names {
		a := m.agents[name]
		ttlSec := int(a.ttl / time.Second)
		if ttlSec <= 0 {
			ttlSec = DefaultAgentTTLSeconds
		}
		var remMS int64
		if !a.deadline.IsZero() {
			rem := a.deadline.Sub(now)
			if rem <= 0 {
				continue
			}
			remMS = rem.Milliseconds()
			if remMS <= 0 {
				remMS = 1
			}
		} else {
			remMS = int64(ttlSec) * 1000
		}
		entry := ReplicatedAgentEntry{
			Name:        name,
			TTLSeconds:  ttlSec,
			RemainingMS: remMS,
		}
		if len(a.backends) > 0 {
			entry.Backends = make(map[string][]ReplicatedBackendSpec, len(a.backends))
			for vipName, bes := range a.backends {
				cp := make([]ReplicatedBackendSpec, len(bes))
				for i, b := range bes {
					cp[i] = ReplicatedBackendSpec{
						Address:    b.Address,
						Weight:     b.Weight,
						TargetPort: b.TargetPort,
						MAC:        b.MAC,
					}
				}
				entry.Backends[vipName] = cp
			}
		}
		snap.Agents = append(snap.Agents, entry)
	}
	return snap
}

func (m *Manager) notifyAgentChange() {
	m.mu.Lock()
	snapCB := m.onAgentChange
	notifyCB := m.onAgentNotify
	if snapCB == nil && notifyCB == nil {
		m.mu.Unlock()
		return
	}
	m.agentSyncSeq++
	var snap AgentSyncSnapshot
	if snapCB != nil {
		snap = m.exportLocalAgentStateLocked(false)
	}
	m.mu.Unlock()
	if snapCB != nil {
		snapCB(snap)
	}
	if notifyCB != nil {
		notifyCB()
	}
}

type validatedReplicatedAgent struct {
	name      string
	ttl       time.Duration
	remaining time.Duration
	backends  map[string][]agentBackendSpec
}

// ValidatePeerAgentState performs stateless validation of an incoming HA peer
// health-agent snapshot without acquiring any locks or touching dataplane IPC,
// so SessionSync.receiveLoop can reject malformed payloads before refreshing
// peer liveness (#20174).
func ValidatePeerAgentState(snap AgentSyncSnapshot) error {
	_, err := parsePeerAgentState(snap)
	return err
}

func parsePeerAgentState(snap AgentSyncSnapshot) ([]validatedReplicatedAgent, error) {
	if snap.Version != agentSyncWireVersion {
		return nil, fmt.Errorf("unsupported LB agent sync version %d", snap.Version)
	}
	if len(snap.Agents) > MaxAgents {
		return nil, fmt.Errorf("too many replicated LB agents (%d > max %d)", len(snap.Agents), MaxAgents)
	}
	parsed := make([]validatedReplicatedAgent, 0, len(snap.Agents))
	seenAgents := make(map[string]struct{}, len(snap.Agents))
	for _, ae := range snap.Agents {
		if err := ValidateAgentName(ae.Name); err != nil {
			return nil, fmt.Errorf("replicated agent %q: %w", ae.Name, err)
		}
		if _, dup := seenAgents[ae.Name]; dup {
			return nil, fmt.Errorf("duplicate replicated agent %q", ae.Name)
		}
		seenAgents[ae.Name] = struct{}{}
		if ae.TTLSeconds <= 0 || ae.TTLSeconds > MaxAgentTTLSeconds {
			return nil, fmt.Errorf("replicated agent %q has invalid ttl_seconds %d", ae.Name, ae.TTLSeconds)
		}
		if ae.RemainingMS <= 0 {
			continue
		}
		ttl := time.Duration(ae.TTLSeconds) * time.Second
		maxRemMS := int64(ae.TTLSeconds) * 1000
		remMS := ae.RemainingMS
		if remMS > maxRemMS {
			remMS = maxRemMS
		}
		rem := time.Duration(remMS) * time.Millisecond
		backends := make(map[string][]agentBackendSpec, len(ae.Backends))
		for vipName, bes := range ae.Backends {
			if len(bes) > MaxBackendsPerVIP {
				return nil, fmt.Errorf("replicated agent %q vip %q exceeds max backends (%d > %d)",
					ae.Name, vipName, len(bes), MaxBackendsPerVIP)
			}
			specs := make([]agentBackendSpec, 0, len(bes))
			for _, b := range bes {
				addr, err := netip.ParseAddr(strings.TrimSpace(b.Address))
				if err != nil || addr.Zone() != "" {
					return nil, fmt.Errorf("replicated agent %q vip %q backend %q invalid IP", ae.Name, vipName, b.Address)
				}
				mac := strings.TrimSpace(b.MAC)
				if mac != "" {
					hw, err := net.ParseMAC(mac)
					if err != nil || len(hw) != 6 {
						return nil, fmt.Errorf("replicated agent %q vip %q backend %q invalid MAC %q", ae.Name, vipName, b.Address, b.MAC)
					}
					mac = hw.String()
				}
				specs = append(specs, agentBackendSpec{
					Address:    addr.Unmap().String(),
					Weight:     b.Weight,
					TargetPort: b.TargetPort,
					MAC:        mac,
				})
			}
			if len(specs) > 0 {
				backends[vipName] = specs
			}
		}
		parsed = append(parsed, validatedReplicatedAgent{
			name:      ae.Name,
			ttl:       ttl,
			remaining: rem,
			backends:  backends,
		})
	}
	return parsed, nil
}

// ImportPeerAgentState applies a full-set health-agent snapshot replicated from
// the HA peer (#20174).
func (m *Manager) ImportPeerAgentState(snap AgentSyncSnapshot) error {
	return m.ImportPeerAgentStateAt(snap, time.Time{})
}

// ImportPeerAgentStateAt applies a full-set health-agent snapshot replicated
// from the HA peer, deducting any elapsed queue delay since receivedAt so
// async worker handoff never extends a peer lease deadline. Overlays for VIPs
// not yet installed by async config-sync are retained on the replicated agent
// until SetConfig commits them or the lease expires (#20174).
func (m *Manager) ImportPeerAgentStateAt(snap AgentSyncSnapshot, receivedAt time.Time) error {
	parsed, err := parsePeerAgentState(snap)
	if err != nil {
		return err
	}

	m.mu.Lock()
	now := m.now()
	var queueElapsed time.Duration
	if !receivedAt.IsZero() && now.After(receivedAt) {
		queueElapsed = now.Sub(receivedAt)
	}
	// Remove all previously replicated peer agents (preserving live local ones).
	for name, a := range m.agents {
		if a == nil || a.replicated {
			delete(m.agents, name)
		}
	}
	for _, va := range parsed {
		rem := va.remaining - queueElapsed
		if rem <= 0 {
			continue
		}
		if cur, exists := m.agents[va.name]; exists && cur != nil && !cur.replicated {
			if cur.deadline.IsZero() || cur.deadline.After(now) {
				// Live locally-registered agent keeps local authority.
				continue
			}
		}
		if len(m.agents) >= MaxAgents {
			break
		}
		// Retain overlays for VIPs not yet in m.cfg.VIPs so overlays arriving
		// ahead of async configApplyLoop activate immediately once SetConfig
		// installs the VIP; filter IP family mismatches for VIPs already known.
		filtered := make(map[string][]agentBackendSpec, len(va.backends))
		for vipName, bes := range va.backends {
			if m.cfg != nil && m.cfg.VIPs != nil {
				if vip, ok := m.cfg.VIPs[vipName]; ok && vip != nil {
					if vipAddr, err := netip.ParseAddr(strings.TrimSpace(vip.Address)); err == nil {
						vipIs4 := vipAddr.Unmap().Is4()
						var kept []agentBackendSpec
						for _, b := range bes {
							if ba, err := netip.ParseAddr(b.Address); err == nil && ba.Unmap().Is4() == vipIs4 {
								kept = append(kept, b)
							}
						}
						if len(kept) > 0 {
							filtered[vipName] = kept
						}
						continue
					}
				}
			}
			filtered[vipName] = bes
		}
		m.agents[va.name] = &agentEntry{
			ttl:        va.ttl,
			deadline:   now.Add(rem),
			backends:   filtered,
			replicated: true,
		}
	}
	m.mu.Unlock()

	return m.syncProgram(false)
}
