package userspace

import "errors"

// HelperGeneration returns the active helper process generation (`m.procGen`)
// while a helper process is running, or 0 when no helper is alive (#19737).
func (m *Manager) HelperGeneration() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil {
		return 0
	}
	return m.procGen
}

// SetOnHelperGenerationChanged registers a callback invoked asynchronously when
// the helper process generation starts (gen > 0) or departs (gen == 0) (#19737).
func (m *Manager) SetOnHelperGenerationChanged(fn func(uint64)) {
	m.mu.Lock()
	m.onHelperGenChange = fn
	m.mu.Unlock()
}

func (m *Manager) notifyHelperGenChangedLocked(gen uint64) {
	if fn := m.onHelperGenChange; fn != nil {
		go fn(gen)
	}
}

// PCPPin atomically pins or renews an RFC 6887 PCP mapping in the userspace
// dataplane NAT pool allocator (#19582).
func (m *Manager) PCPPin(req PCPPinControlRequest) (*PCPPinControlResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil {
		return nil, errors.New("userspace dataplane helper not running")
	}
	resp, err := m.requestDetailedLocked(ControlRequest{
		Type:           "pcp_pin",
		SuppressStatus: true,
		PCPPin:         &req,
	})
	if err != nil {
		return nil, err
	}
	if resp.PCPPinResult == nil {
		return &PCPPinControlResponse{Status: "no_resources"}, nil
	}
	return resp.PCPPinResult, nil
}

// PCPUnpin releases a PCP-pinned mapping in the userspace dataplane (#19582).
func (m *Manager) PCPUnpin(req PCPUnpinControlRequest) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil {
		return false, errors.New("userspace dataplane helper not running")
	}
	resp, err := m.requestDetailedLocked(ControlRequest{
		Type:           "pcp_unpin",
		SuppressStatus: true,
		PCPUnpin:       &req,
	})
	if err != nil {
		return false, err
	}
	return resp.PCPUnpinned, nil
}

// PCPExportSyncLeases exports active dataplane PCP-pinned leases for HA sync.
func (m *Manager) PCPExportSyncLeases() ([]PCPSyncWire, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil {
		return nil, errors.New("userspace dataplane helper not running")
	}
	resp, err := m.requestDetailedLocked(ControlRequest{
		Type:           "pcp_sync_export",
		SuppressStatus: true,
	})
	if err != nil {
		return nil, err
	}
	return resp.PCPSyncLeases, nil
}

// PCPImportSyncLeases imports HA-replicated PCP-pinned leases on the standby dataplane.
func (m *Manager) PCPImportSyncLeases(records []PCPSyncWire) (uint64, error) {
	if len(records) == 0 {
		return 0, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil {
		return 0, errors.New("userspace dataplane helper not running")
	}
	resp, err := m.requestDetailedLocked(ControlRequest{
		Type:           "pcp_sync_import",
		SuppressStatus: true,
		PCPSyncImport:  records,
	})
	if err != nil {
		return 0, err
	}
	return resp.PCPSyncImported, nil
}
