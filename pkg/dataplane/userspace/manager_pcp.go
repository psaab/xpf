package userspace

import "errors"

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
