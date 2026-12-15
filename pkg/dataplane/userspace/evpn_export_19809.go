package userspace

import (
	"net"
	"strings"
)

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

// RevalidateLocalBridgeMACs checks which candidate MACs remain live, non-aged,
// dynamically learned local-port entries in bdFilter by reading the untruncated
// bridge_mac_table view from userspace-dp (#19881).
func (m *Manager) RevalidateLocalBridgeMACs(
	bdFilter string,
	agingSeconds uint64,
	candidates [][6]byte,
) (map[[6]byte]bool, error) {
	if len(candidates) == 0 {
		return nil, nil
	}
	entries, err := m.ReadBridgeMACTable(bdFilter)
	if err != nil {
		return nil, err
	}
	want := make(map[[6]byte]struct{}, len(candidates))
	for _, c := range candidates {
		want[c] = struct{}{}
	}
	live := make(map[[6]byte]bool)
	for _, row := range entries {
		if bdFilter != "" && row.BridgeDomain != "" && row.BridgeDomain != bdFilter {
			continue
		}
		if row.IsStatic || row.RemoteVtep != "" || row.VNI != 0 || row.Ifindex <= 0 {
			continue
		}
		if agingSeconds > 0 && row.AgeSeconds >= agingSeconds {
			continue
		}
		hw, perr := net.ParseMAC(strings.TrimSpace(row.MAC))
		if perr != nil || len(hw) != 6 {
			continue
		}
		var mac [6]byte
		copy(mac[:], hw)
		if _, ok := want[mac]; ok {
			live[mac] = true
		}
	}
	return live, nil
}

// ExportLocalBridgeMACs forwards through LegacyDataPlaneAdapter (#19809).
func (a *LegacyDataPlaneAdapter) ExportLocalBridgeMACs(bdFilter string, limit uint32) ([]EvpnLocalMacExportStatus, bool, error) {
	m, err := a.managerOrErr()
	if err != nil {
		return nil, false, err
	}
	return m.ExportLocalBridgeMACs(bdFilter, limit)
}

// RevalidateLocalBridgeMACs forwards through LegacyDataPlaneAdapter (#19881).
func (a *LegacyDataPlaneAdapter) RevalidateLocalBridgeMACs(
	bdFilter string,
	agingSeconds uint64,
	candidates [][6]byte,
) (map[[6]byte]bool, error) {
	m, err := a.managerOrErr()
	if err != nil {
		return nil, err
	}
	return m.RevalidateLocalBridgeMACs(bdFilter, agingSeconds, candidates)
}
