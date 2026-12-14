package userspace

// #19809: Go wire DTO and control-socket RPC for exporting locally learned
// AF_XDP bridge FDB MACs (`export_local_fdb`) for EVPN Type-2 origination.
// Mirrors `EvpnLocalMacExportStatus` in `userspace-dp/src/protocol/vxlan.rs`.

// EvpnLocalMacExportStatus is one locally learned dynamic AF_XDP bridge MAC
// returned by `export_local_fdb` on an EVPN-enabled bridge domain.
type EvpnLocalMacExportStatus struct {
	BridgeDomain    string `json:"bridge_domain"`
	VNI             uint32 `json:"vni"`
	MAC             string `json:"mac"`
	Interface       string `json:"interface,omitempty"`
	Ifindex         int32  `json:"ifindex,omitempty"`
	VlanID          uint16 `json:"vlan_id,omitempty"`
	RedundancyGroup int32  `json:"redundancy_group,omitempty"`
	AgeSeconds      uint64 `json:"age_seconds"`
}

// ExportLocalBridgeMACs queries a bounded snapshot of locally learned (dynamic,
// non-remote-VTEP, non-static, non-BVI) AF_XDP bridge MACs on EVPN-enabled
// bridge domains from userspace-dp (#19809).
func (m *Manager) ExportLocalBridgeMACs(bdFilter string, limit uint32) ([]EvpnLocalMacExportStatus, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil {
		return nil, false, ErrUserspaceHelperNotRunning
	}
	req := ControlRequest{
		Type:              "export_local_fdb",
		EvpnLocalFDBLimit: limit,
		SuppressStatus:    true,
	}
	if bdFilter != "" {
		req.BridgeDomain = &bdFilter
	}
	resp, err := m.requestDetailedLocked(req)
	if err != nil {
		return nil, false, err
	}
	return resp.EvpnLocalMACs, resp.EvpnLocalMACsTruncated, nil
}

// ExportLocalBridgeMACs forwards through LegacyDataPlaneAdapter (#19809).
func (a *LegacyDataPlaneAdapter) ExportLocalBridgeMACs(bdFilter string, limit uint32) ([]EvpnLocalMacExportStatus, bool, error) {
	m, err := a.managerOrErr()
	if err != nil {
		return nil, false, err
	}
	return m.ExportLocalBridgeMACs(bdFilter, limit)
}
