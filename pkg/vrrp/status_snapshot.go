package vrrp

// InstanceStatesByKey returns one atomic snapshot of all running instances
// indexed by StateKey(iface, groupID, family) so REST, gRPC, and CLI status
// surfaces read state, effective priority, and track-down posture from the
// same lock acquisition (#19655).
func (m *Manager) InstanceStatesByKey() map[string]VRRPEvent {
	events := m.InstanceStates()
	byKey := make(map[string]VRRPEvent, len(events))
	for _, ev := range events {
		byKey[StateKey(ev.Interface, ev.GroupID, ev.Family)] = ev
	}
	return byKey
}
