package userspace

import (
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

// PktIOSyncRequest is the wire payload for the `sync_pktio` control-socket verb (#19808).
type PktIOSyncRequest struct {
	Ports             []PktIOPortWire `json:"ports"`
	Bonds             []PktIOBondWire `json:"bonds"`
	GSOEnabled        bool            `json:"gso_enabled"`
	TunnelGROEnabled  bool            `json:"tunnel_gro_enabled"`
	TunnelGROMaxFlows uint32          `json:"tunnel_gro_max_flows"`
}

// PktIOPortWire describes one non-AF_XDP packet I/O port managed by userspace-dp.
type PktIOPortWire struct {
	Name       string `json:"name"`
	Driver     string `json:"driver"`
	PortID     uint16 `json:"port_id"`
	Ifindex    int32  `json:"ifindex"`
	SocketPath string `json:"socket_path,omitempty"`
	VnetHdr    bool   `json:"vnet_hdr"`
	GSOEnabled bool   `json:"gso_enabled"`
	MTU        uint32 `json:"mtu"`
}

// PktIOBondWire describes one LAG/bond group in PktIoRuntime.
// ActiveMembers == nil leaves all members active; non-nil empty slice marks all down.
type PktIOBondWire struct {
	BondIfID      uint16    `json:"bond_if_id"`
	Name          string    `json:"name"`
	Members       []uint16  `json:"members"`
	ActiveMembers *[]uint16 `json:"active_members,omitempty"`
}

// PktIOInjectL2Request carries a verbatim Ethernet L2 frame for `pktio_inject_l2`
// (e.g. control-plane frames originated from a mirrored pkg/lcp TAP device).
type PktIOInjectL2Request struct {
	PortID   uint16 `json:"port_id"`
	FrameHex string `json:"frame_hex"`
}

// PktIOPortStatusWire reports live per-port packet I/O statistics from userspace-dp.
type PktIOPortStatusWire struct {
	Name      string `json:"name"`
	Driver    string `json:"driver"`
	PortID    uint16 `json:"port_id"`
	LinkUp    bool   `json:"link_up"`
	RxPackets uint64 `json:"rx_packets"`
	RxBytes   uint64 `json:"rx_bytes"`
	TxPackets uint64 `json:"tx_packets"`
	TxBytes   uint64 `json:"tx_bytes"`
	TxDrops   uint64 `json:"tx_drops"`
}

// PktIOStatusWire is returned by `pktio_status` and `sync_pktio` control-socket verbs.
type PktIOStatusWire struct {
	CompiledDrivers     []string              `json:"compiled_drivers,omitempty"`
	ActivePorts         []PktIOPortStatusWire `json:"active_ports,omitempty"`
	Bonds               []PktIOBondWire       `json:"bonds,omitempty"`
	GSOEnabled          bool                  `json:"gso_enabled"`
	GSOPacketsIn        uint64                `json:"gso_packets_in"`
	GSOSegmentsOut      uint64                `json:"gso_segments_out"`
	GSOErrors           uint64                `json:"gso_errors"`
	TunnelGROEnabled    bool                  `json:"tunnel_gro_enabled"`
	TunnelGROPacketsIn  uint64                `json:"tunnel_gro_packets_in"`
	TunnelGROPacketsOut uint64                `json:"tunnel_gro_packets_out"`
	TunnelGROCoalesced  uint64                `json:"tunnel_gro_coalesced"`
	TunnelGROFlushes    uint64                `json:"tunnel_gro_flushes"`
}

// SyncPktIO pushes the desired pluggable PktIo ports, bond groups, GSO, and
// Tunnel GRO configuration to userspace-dp via `sync_pktio`. Caches the latest
// request so helper startup/respawn and status-loop retries replay it cleanly.
func (m *Manager) SyncPktIO(req PktIOSyncRequest) (*PktIOStatusWire, error) {
	if m == nil {
		return nil, errors.New("nil userspace manager")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	copied := clonePktIOSyncRequest(req)
	m.lastPktIOSync = &copied
	m.pktioSyncPending = true
	if m.proc == nil {
		return nil, nil
	}
	resp, err := m.requestDetailedLocked(ControlRequest{
		Type:           "sync_pktio",
		SuppressStatus: true,
		PktIOSync:      &copied,
	})
	if err != nil {
		return nil, err
	}
	m.pktioSyncPending = false
	return resp.PktIOStatus, nil
}

// PktIOStatus queries live pluggable PktIo runtime status and GSO/Tunnel-GRO
// statistics from userspace-dp via `pktio_status`.
func (m *Manager) PktIOStatus() (*PktIOStatusWire, error) {
	if m == nil {
		return nil, errors.New("nil userspace manager")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil {
		return nil, errors.New("userspace dataplane helper not running")
	}
	resp, err := m.requestDetailedLocked(ControlRequest{
		Type:           "pktio_status",
		SuppressStatus: true,
	})
	if err != nil {
		return nil, err
	}
	return resp.PktIOStatus, nil
}

// allocateCNIPortIDLocked finds an unused ephemeral CNI port ID in [0x8000, 0xffff].
func (m *Manager) allocateCNIPortIDLocked() (uint16, error) {
	inUse := make(map[uint16]bool, len(m.cniPortIDs))
	for _, id := range m.cniPortIDs {
		inUse[id] = true
	}
	for range 0x7fff {
		m.nextCNIPortID++
		if m.nextCNIPortID == 0 || m.nextCNIPortID > 0x7fff {
			m.nextCNIPortID = 1
		}
		cand := 0x8000 | (m.nextCNIPortID & 0x7fff)
		if !inUse[cand] {
			return cand, nil
		}
	}
	return 0, errors.New("userspace: ephemeral CNI port_id space exhausted")
}

// AttachCNIPort registers an ephemeral CNI pod interface (veth -> af_packet or
// memif -> memif) into the userspace dataplane's PktIo runtime and syncs it.
// Rolls back cached CNI port state if the live helper rejects `sync_pktio`.
func (m *Manager) AttachCNIPort(hostIf, mode, memifSock string) error {
	if m == nil {
		return nil
	}
	driver := "af_packet"
	if strings.EqualFold(strings.TrimSpace(mode), "memif") {
		driver = "memif"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cniPorts == nil {
		m.cniPorts = make(map[string]PktIOPortWire)
	}
	if m.cniPortIDs == nil {
		m.cniPortIDs = make(map[string]uint16)
	}

	prevPort, hadPort := m.cniPorts[hostIf]
	prevID, hadID := m.cniPortIDs[hostIf]
	var prevSync *PktIOSyncRequest
	if m.lastPktIOSync != nil {
		cp := clonePktIOSyncRequest(*m.lastPktIOSync)
		prevSync = &cp
	}

	portID := prevID
	if !hadID {
		var err error
		portID, err = m.allocateCNIPortIDLocked()
		if err != nil {
			return err
		}
		m.cniPortIDs[hostIf] = portID
	}
	m.cniPorts[hostIf] = PktIOPortWire{
		Name:       hostIf,
		Driver:     driver,
		PortID:     portID,
		SocketPath: memifSock,
		VnetHdr:    driver == "af_packet",
		GSOEnabled: true,
		MTU:        1500,
	}
	req := m.buildCNIPktIOSyncLocked()
	m.lastPktIOSync = &req
	m.pktioSyncPending = true
	if m.proc == nil {
		return nil
	}
	if _, err := m.requestDetailedLocked(ControlRequest{
		Type:           "sync_pktio",
		SuppressStatus: true,
		PktIOSync:      &req,
	}); err != nil {
		// Roll back local cache on helper rejection so local & helper views never diverge.
		if hadPort {
			m.cniPorts[hostIf] = prevPort
		} else {
			delete(m.cniPorts, hostIf)
		}
		if hadID {
			m.cniPortIDs[hostIf] = prevID
		} else {
			delete(m.cniPortIDs, hostIf)
		}
		m.lastPktIOSync = prevSync
		m.pktioSyncPending = prevSync != nil
		return err
	}
	m.pktioSyncPending = false
	return nil
}

// DetachCNIPort removes an ephemeral CNI pod interface from the userspace
// dataplane's PktIo runtime and syncs the updated port list. Rolls back cached
// state if the live helper rejects `sync_pktio`.
func (m *Manager) DetachCNIPort(hostIf string) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	prevPort, existed := m.cniPorts[hostIf]
	if !existed {
		return nil
	}
	prevID := m.cniPortIDs[hostIf]
	var prevSync *PktIOSyncRequest
	if m.lastPktIOSync != nil {
		cp := clonePktIOSyncRequest(*m.lastPktIOSync)
		prevSync = &cp
	}

	delete(m.cniPorts, hostIf)
	delete(m.cniPortIDs, hostIf)
	req := m.buildCNIPktIOSyncLocked()
	m.lastPktIOSync = &req
	m.pktioSyncPending = true
	if m.proc == nil {
		return nil
	}
	if _, err := m.requestDetailedLocked(ControlRequest{
		Type:           "sync_pktio",
		SuppressStatus: true,
		PktIOSync:      &req,
	}); err != nil {
		m.cniPorts[hostIf] = prevPort
		m.cniPortIDs[hostIf] = prevID
		m.lastPktIOSync = prevSync
		m.pktioSyncPending = true
		return err
	}
	m.pktioSyncPending = false
	return nil
}

// InjectLCPRawFrame forwards a verbatim TAP-originated control-plane Ethernet
// frame from pkg/lcp into userspace-dp via `pktio_inject_l2` (#19808).
func (m *Manager) InjectLCPRawFrame(portID uint16, frame []byte) error {
	if m == nil {
		return nil
	}
	if len(frame) < 14 {
		return fmt.Errorf("lcp raw frame on port %d shorter than 14-byte Ethernet header (%d bytes)", portID, len(frame))
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil {
		return errors.New("userspace dataplane helper not running")
	}
	_, err := m.requestDetailedLocked(ControlRequest{
		Type:           "pktio_inject_l2",
		SuppressStatus: true,
		PktIOInjectL2: &PktIOInjectL2Request{
			PortID:   portID,
			FrameHex: hex.EncodeToString(frame),
		},
	})
	if err != nil {
		return fmt.Errorf("lcp raw frame inject on port %d: %w", portID, err)
	}
	return nil
}

func (m *Manager) buildCNIPktIOSyncLocked() PktIOSyncRequest {
	var base PktIOSyncRequest
	if m.lastPktIOSync != nil {
		base = clonePktIOSyncRequest(*m.lastPktIOSync)
	}
	// Preserve any non-CNI ports while replacing CNI ports cleanly.
	var nonCNI []PktIOPortWire
	for _, p := range base.Ports {
		if p.PortID < 0x8000 {
			nonCNI = append(nonCNI, p)
		}
	}
	names := make([]string, 0, len(m.cniPorts))
	for name := range m.cniPorts {
		names = append(names, name)
	}
	sort.Strings(names)
	ports := make([]PktIOPortWire, 0, len(nonCNI)+len(names))
	ports = append(ports, nonCNI...)
	for _, name := range names {
		ports = append(ports, m.cniPorts[name])
	}
	base.Ports = ports
	return base
}

func clonePktIOSyncRequest(in PktIOSyncRequest) PktIOSyncRequest {
	out := in
	if len(in.Ports) > 0 {
		out.Ports = append([]PktIOPortWire(nil), in.Ports...)
	}
	if len(in.Bonds) > 0 {
		out.Bonds = make([]PktIOBondWire, len(in.Bonds))
		for i, b := range in.Bonds {
			var activeCopy *[]uint16
			if b.ActiveMembers != nil {
				s := append([]uint16(nil), (*b.ActiveMembers)...)
				activeCopy = &s
			}
			out.Bonds[i] = PktIOBondWire{
				BondIfID:      b.BondIfID,
				Name:          b.Name,
				Members:       append([]uint16(nil), b.Members...),
				ActiveMembers: activeCopy,
			}
		}
	}
	return out
}

// NewPktIOControlSocketManagerForTest builds a minimal Manager bound to a fake
// helper Unix control socket for cross-package integration tests (#19808).
func NewPktIOControlSocketManagerForTest(sockPath string) *Manager {
	return &Manager{
		cfg:  config.UserspaceConfig{ControlSocket: sockPath},
		proc: &exec.Cmd{},
	}
}

func (m *Manager) replayCachedPktIOLocked() {
	if m.proc == nil || m.lastPktIOSync == nil {
		return
	}
	if _, err := m.requestDetailedLocked(ControlRequest{
		Type:           "sync_pktio",
		SuppressStatus: true,
		PktIOSync:      m.lastPktIOSync,
	}); err != nil {
		m.pktioSyncPending = true
		slog.Warn("userspace: failed to replay cached pktio config to helper", "err", err)
		return
	}
	m.pktioSyncPending = false
}
