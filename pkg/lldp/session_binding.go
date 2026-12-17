package lldp

// SessionBinding records one active session's resolved kernel interface name,
// bound numeric ifindex (#19958), and bound Ethernet source MAC (#20828).
type SessionBinding struct {
	KernelName string
	IfIndex    int
	MAC        string
}

// SessionBindings returns a snapshot of active sessions' kernel names,
// bound numeric ifindices (#19958), and bound port source MACs (#20828).
func (m *Manager) SessionBindings() []SessionBinding {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.sessions) == 0 {
		return nil
	}
	out := make([]SessionBinding, 0, len(m.sessions))
	for _, s := range m.sessions {
		if s == nil {
			continue
		}
		name := s.kernelName
		idx := s.boundIfIndex
		mac := s.boundMAC
		if s.iface != nil {
			if name == "" {
				name = s.iface.Name
			}
			if idx == 0 {
				idx = s.iface.Index
			}
			if mac == "" && len(s.iface.HardwareAddr) > 0 {
				mac = s.iface.HardwareAddr.String()
			}
		}
		out = append(out, SessionBinding{KernelName: name, IfIndex: idx, MAC: mac})
	}
	return out
}

// HasReplacedSessionInterface reports whether any active LLDP session's kernel
// interface name now resolves to a confirmed different positive kernel ifindex
// (#19958) or confirmed different non-empty hardware MAC address (#20828) than
// the one its session was created with. Transient lookup errors, non-positive
// indices, or empty MACs are treated as inconclusive and do not trigger churn.
func (m *Manager) HasReplacedSessionInterface() bool {
	for _, b := range m.SessionBindings() {
		if b.KernelName == "" || b.IfIndex <= 0 {
			continue
		}
		cur, err := interfaceByNameFn(b.KernelName)
		if err != nil || cur == nil || cur.Index <= 0 {
			continue
		}
		if cur.Index != b.IfIndex {
			return true
		}
		if curMAC := cur.HardwareAddr.String(); curMAC != "" && b.MAC != "" && curMAC != b.MAC {
			return true
		}
	}
	return false
}
