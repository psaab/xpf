package lb

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
)

// ProgramBuildCount returns the cumulative number of effective LB program
// snapshots built by this manager (#20772).
func (m *Manager) ProgramBuildCount() uint64 {
	return m.programBuildCount.Load()
}

// ConfiguredVIPs returns a deterministic, tuple-deduplicated list of committed
// VIP definitions without cloning active health-agent backend slices, resolving
// interface indexes, or building an effective LB program (#20772).
func (m *Manager) ConfiguredVIPs() []ProgramVIP {
	m.mu.Lock()
	cfg := m.cfg
	if cfg == nil || len(cfg.VIPs) == 0 {
		m.mu.Unlock()
		return nil
	}
	vipNames := make([]string, 0, len(cfg.VIPs))
	for name := range cfg.VIPs {
		vipNames = append(vipNames, name)
	}
	sort.Strings(vipNames)

	type vipTupleKey struct {
		addr  string
		proto string
		port  uint16
	}
	seenTuples := make(map[vipTupleKey]struct{}, len(vipNames))
	out := make([]ProgramVIP, 0, len(vipNames))
	for _, name := range vipNames {
		vip := cfg.VIPs[name]
		if vip == nil || vip.Address == "" || vip.Protocol == "" || vip.Port < 1 || vip.Port > 65535 {
			continue
		}
		canonAddr := strings.TrimSpace(vip.Address)
		if parsed, err := netip.ParseAddr(canonAddr); err == nil {
			canonAddr = parsed.Unmap().String()
		}
		canonProto := strings.ToLower(strings.TrimSpace(vip.Protocol))
		tk := vipTupleKey{addr: canonAddr, proto: canonProto, port: uint16(vip.Port)}
		if _, dup := seenTuples[tk]; dup {
			continue
		}
		seenTuples[tk] = struct{}{}
		out = append(out, ProgramVIP{
			Name:            vip.Name,
			Address:         canonAddr,
			Protocol:        canonProto,
			Port:            uint16(vip.Port),
			Mode:            vip.Mode,
			EncapSource:     vip.EncapSource,
			SNATSource:      vip.SNATSource,
			RedundancyGroup: int32(vip.RedundancyGroup),
		})
	}
	m.mu.Unlock()
	return out
}

func agentBackendSpecsEqual(a, b []agentBackendSpec) bool {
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

func (m *Manager) validateAgentBackendsLocked(vipName string, backends []BackendInput) ([]agentBackendSpec, error) {
	if len(backends) > MaxBackendsPerVIP {
		return nil, fmt.Errorf("%w (%d > max %d)", ErrTooManyBackends, len(backends), MaxBackendsPerVIP)
	}
	if m.cfg == nil || m.cfg.VIPs == nil {
		return nil, &VIPNotFoundError{VIP: vipName}
	}
	vip, ok := m.cfg.VIPs[vipName]
	if !ok {
		return nil, &VIPNotFoundError{VIP: vipName}
	}
	vipAddr, err := netip.ParseAddr(vip.Address)
	if err != nil {
		return nil, fmt.Errorf("invalid VIP %q address %q: %w", vipName, vip.Address, err)
	}
	vipAddr = vipAddr.Unmap()

	entries := make([]agentBackendSpec, 0, len(backends))
	for _, b := range backends {
		addr, err := netip.ParseAddr(strings.TrimSpace(b.Address))
		if err != nil {
			return nil, fmt.Errorf("backend %q is not a valid IP address", b.Address)
		}
		if addr.Zone() != "" {
			return nil, fmt.Errorf("backend %q must not carry a zone", b.Address)
		}
		addr = addr.Unmap()
		if addr.Is4() != vipAddr.Is4() {
			return nil, fmt.Errorf("backend %q (%s) does not match vip %q (%s)",
				b.Address, familyName(addr), vipName, familyName(vipAddr))
		}
		mac := strings.TrimSpace(b.MAC)
		if mac != "" {
			hw, err := net.ParseMAC(mac)
			if err != nil || len(hw) != 6 {
				return nil, fmt.Errorf("backend %q has invalid MAC %q", b.Address, b.MAC)
			}
			mac = hw.String()
		}
		weight := b.Weight
		if b.Drain {
			weight = 0
		}
		entries = append(entries, agentBackendSpec{
			Address:    addr.String(),
			Weight:     weight,
			TargetPort: b.TargetPort,
			MAC:        mac,
		})
	}
	return entries, nil
}

// SyncBackendsBatch declaratively updates one agent's backend lists across
// multiple VIPs under a single lock acquisition and performs at most ONE
// effective LB program build/dataplane push and ONE HA change notification for
// the entire batch (#20772). An empty/nil slice withdraws this agent's backends
// for that VIP. Per-VIP validation errors (such as ErrTooManyBackends) are
// returned in perVIPErrs without mutating that VIP's previous overlay or
// blocking valid sibling VIP updates.
func (m *Manager) SyncBackendsBatch(agentName string, updates map[string][]BackendInput) (map[string]error, error) {
	if err := ValidateAgentName(agentName); err != nil {
		return nil, err
	}
	if len(updates) == 0 {
		return nil, nil
	}

	vipNames := make([]string, 0, len(updates))
	for vipName := range updates {
		vipNames = append(vipNames, vipName)
	}
	sort.Strings(vipNames)

	m.mu.Lock()
	now := m.now()
	a := m.agents[agentName]
	if a == nil {
		m.mu.Unlock()
		return nil, &AgentNotFoundError{Agent: agentName}
	}
	if !a.deadline.IsZero() && now.After(a.deadline) {
		delete(m.agents, agentName)
		m.syncPending = true
		m.mu.Unlock()
		_ = m.syncProgram(false)
		return nil, &AgentNotFoundError{Agent: agentName}
	}

	var perVIPErrs map[string]error
	mutated := false
	anyValid := false
	for _, vipName := range vipNames {
		entries, err := m.validateAgentBackendsLocked(vipName, updates[vipName])
		if err != nil {
			if perVIPErrs == nil {
				perVIPErrs = make(map[string]error)
			}
			perVIPErrs[vipName] = err
			continue
		}
		anyValid = true
		prev, existed := a.backends[vipName]
		if len(entries) == 0 {
			if existed {
				delete(a.backends, vipName)
				mutated = true
			}
		} else if !existed || !agentBackendSpecsEqual(prev, entries) {
			a.backends[vipName] = entries
			mutated = true
		}
	}

	if anyValid {
		if a.ttl > 0 {
			a.deadline = now.Add(a.ttl)
		}
		a.replicated = false
	}
	if mutated {
		m.syncPending = true
	}
	needSync := mutated || m.syncPending || (anyValid && m.lastDigest == "")
	m.mu.Unlock()

	var syncErr error
	if needSync {
		syncErr = m.syncProgram(false)
	}
	if anyValid {
		m.notifyAgentChange()
	}
	return perVIPErrs, syncErr
}
