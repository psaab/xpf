package userspace

import (
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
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

// PktIOBondSubifWire describes one VLAN subinterface (`aeX.<vid>`) attached
// to a PktIoRuntime LAG/bond group (#20932).
type PktIOBondSubifWire struct {
	SubIfID uint16 `json:"sub_if_id"`
	VlanID  uint16 `json:"vlan_id"`
}

// PktIOBondWire describes one LAG/bond group in PktIoRuntime.
// ActiveMembers == nil leaves all members active; non-nil empty slice marks all down.
type PktIOBondWire struct {
	BondIfID           uint16               `json:"bond_if_id"`
	Name               string               `json:"name"`
	Members            []uint16             `json:"members"`
	ActiveMembers      *[]uint16            `json:"active_members,omitempty"`
	Subinterfaces      []PktIOBondSubifWire `json:"subinterfaces,omitempty"`
	MAC                string               `json:"mac,omitempty"`
	MemberMACs         []string             `json:"member_macs,omitempty"`
	MemberNames        []string             `json:"member_names,omitempty"`
	LACPMode           string               `json:"lacp_mode,omitempty"`
	LACPRate           string               `json:"lacp_rate,omitempty"`
	LACPSystemPriority uint16               `json:"lacp_system_priority,omitempty"`
	MinLinks           uint16               `json:"min_links,omitempty"`
}

// PktIOLACPMemberStatusWire reports live IEEE 802.1AX LACP state for one member port.
type PktIOLACPMemberStatusWire struct {
	Name                  string `json:"name"`
	PortID                uint16 `json:"port_id"`
	LinkUp                bool   `json:"link_up"`
	State                 string `json:"state"`
	Detail                string `json:"detail,omitempty"`
	RxState               string `json:"rx_state"`
	Selected              string `json:"selected"`
	HeldBack              bool   `json:"held_back"`
	ActorFlags            string `json:"actor_flags"`
	ActorKey              uint16 `json:"actor_key"`
	ActorPort             uint16 `json:"actor_port"`
	ActorPortPriority     uint16 `json:"actor_port_priority"`
	HasPartner            bool   `json:"has_partner"`
	PartnerSystemPriority uint16 `json:"partner_system_priority"`
	PartnerSystem         string `json:"partner_system,omitempty"`
	PartnerKey            uint16 `json:"partner_key"`
	PartnerPort           uint16 `json:"partner_port"`
	PartnerPortPriority   uint16 `json:"partner_port_priority"`
	PartnerFlags          string `json:"partner_flags,omitempty"`
	RxPDUs                uint64 `json:"rx_pdus"`
	TxPDUs                uint64 `json:"tx_pdus"`
	RxBad                 uint64 `json:"rx_bad"`
	RxLoop                uint64 `json:"rx_loop"`
	RxMarker              uint64 `json:"rx_marker"`
	Expiries              uint64 `json:"expiries"`
}

// PktIOLACPBondStatusWire reports live IEEE 802.1AX LACP state for one bundle.
type PktIOLACPBondStatusWire struct {
	BondIfID       uint16                      `json:"bond_if_id"`
	Name           string                      `json:"name"`
	Mode           string                      `json:"mode"`
	Rate           string                      `json:"rate"`
	SystemPriority uint16                      `json:"system_priority"`
	SystemMAC      string                      `json:"system_mac"`
	Key            uint16                      `json:"key"`
	MinLinks       uint16                      `json:"min_links"`
	BelowMinLinks  bool                        `json:"below_min_links"`
	State          string                      `json:"state"`
	RxDropped      uint64                      `json:"rx_dropped"`
	Members        []PktIOLACPMemberStatusWire `json:"members,omitempty"`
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
	CompiledDrivers     []string                  `json:"compiled_drivers,omitempty"`
	ActivePorts         []PktIOPortStatusWire     `json:"active_ports,omitempty"`
	Bonds               []PktIOBondWire           `json:"bonds,omitempty"`
	LACPBonds           []PktIOLACPBondStatusWire `json:"lacp_bonds,omitempty"`
	LACPRxBlockedDrops  uint64                    `json:"lacp_rx_blocked_drops"`
	LACPTxBlockedDrops  uint64                    `json:"lacp_tx_blocked_drops"`
	GSOEnabled          bool                      `json:"gso_enabled"`
	GSOPacketsIn        uint64                    `json:"gso_packets_in"`
	GSOSegmentsOut      uint64                    `json:"gso_segments_out"`
	GSOErrors           uint64                    `json:"gso_errors"`
	TunnelGROEnabled    bool                      `json:"tunnel_gro_enabled"`
	TunnelGROPacketsIn  uint64                    `json:"tunnel_gro_packets_in"`
	TunnelGROPacketsOut uint64                    `json:"tunnel_gro_packets_out"`
	TunnelGROCoalesced  uint64                    `json:"tunnel_gro_coalesced"`
	TunnelGROFlushes    uint64                    `json:"tunnel_gro_flushes"`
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

// SyncPktIOBonds reconciles the desired LAG/bond groups in userspace-dp via
// `sync_pktio` while preserving any already-configured CNI PktIo ports and GSO
// settings (#20932). Fast no-op when both current and desired bond lists are empty.
func (m *Manager) SyncPktIOBonds(bonds []PktIOBondWire) (*PktIOStatusWire, error) {
	if m == nil {
		return nil, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	hadBonds := m.lastPktIOSync != nil && len(m.lastPktIOSync.Bonds) > 0
	if len(bonds) == 0 && !hadBonds {
		return nil, nil
	}
	var req PktIOSyncRequest
	if m.lastPktIOSync != nil {
		req = clonePktIOSyncRequest(*m.lastPktIOSync)
	}
	req.Bonds = clonePktIOSyncRequest(PktIOSyncRequest{Bonds: bonds}).Bonds
	m.lastPktIOSync = &req
	m.pktioSyncPending = true
	if m.proc == nil {
		return nil, nil
	}
	resp, err := m.requestDetailedLocked(ControlRequest{
		Type:           "sync_pktio",
		SuppressStatus: true,
		PktIOSync:      &req,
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

// AttachCNIPort registers an ephemeral CNI pod interface (veth -> af_packet)
// into the userspace dataplane's PktIo runtime and syncs it. Rejects unwired
// memif mode (#20037). Prunes vanished pre-existing CNI ports if they caused a
// helper sync failure so one vanished veth never blocks attaching new pods
// (#20041). Rolls back only the newly added port if the helper still rejects.
func (m *Manager) AttachCNIPort(hostIf, mode, memifSock string) error {
	if m == nil {
		return nil
	}
	if strings.EqualFold(strings.TrimSpace(mode), "memif") {
		return errors.New("userspace: memif CNI mode is not supported (external SOCK_SEQPACKET handshake and pod netdev plumbing not implemented, #20037)")
	}
	driver := "af_packet"
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cniPorts == nil {
		m.cniPorts = make(map[string]PktIOPortWire)
	}
	if m.cniPortIDs == nil {
		m.cniPortIDs = make(map[string]uint16)
	}

	// #20041: proactively drop any previously-cached AF_PACKET CNI ports whose
	// host veth has vanished when a link probe is installed.
	if m.cniLinkExists != nil {
		m.pruneMissingCNIPortsLocked(hostIf)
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
		// #20041: if a stale pre-existing CNI port vanished from the host and
		// poisoned the batch, prune vanished ports (excluding hostIf) and retry
		// once before failing/rolling back hostIf.
		if pruned := m.pruneMissingCNIPortsLocked(hostIf); pruned > 0 {
			req = m.buildCNIPktIOSyncLocked()
			m.lastPktIOSync = &req
			if _, retryErr := m.requestDetailedLocked(ControlRequest{
				Type:           "sync_pktio",
				SuppressStatus: true,
				PktIOSync:      &req,
			}); retryErr == nil {
				m.pktioSyncPending = false
				return nil
			} else {
				err = retryErr
			}
		}
		// Roll back local cache for hostIf on helper rejection so local &
		// helper views never diverge. Rebuild m.lastPktIOSync from the current
		// (pruned) m.cniPorts rather than restoring pre-prune prevSync so
		// already-pruned vanished veths cannot re-poison future syncs (#20041).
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
		if prevSync != nil {
			rebuilt := m.buildCNIPktIOSyncLocked()
			m.lastPktIOSync = &rebuilt
			m.pktioSyncPending = true
		} else {
			m.lastPktIOSync = nil
			m.pktioSyncPending = false
		}
		return err
	}
	m.pktioSyncPending = false
	return nil
}

// DetachCNIPort removes an ephemeral CNI pod interface from the userspace
// dataplane's PktIo runtime and syncs the updated port list.
//
// #20041: NEVER resurrects the detached port back into m.cniPorts on sync
// failure — otherwise two vanished veths after a helper respawn mutually keep
// each other alive forever and permanently wedge all pod attach/detach.
func (m *Manager) DetachCNIPort(hostIf string) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, existed := m.cniPorts[hostIf]; !existed {
		return nil
	}

	delete(m.cniPorts, hostIf)
	delete(m.cniPortIDs, hostIf)
	if m.cniLinkExists != nil {
		m.pruneMissingCNIPortsLocked("")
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
		// #20041: prune any other vanished CNI ports and retry once while
		// keeping hostIf permanently removed from desired state.
		if pruned := m.pruneMissingCNIPortsLocked(""); pruned > 0 {
			req = m.buildCNIPktIOSyncLocked()
			m.lastPktIOSync = &req
			if _, retryErr := m.requestDetailedLocked(ControlRequest{
				Type:           "sync_pktio",
				SuppressStatus: true,
				PktIOSync:      &req,
			}); retryErr == nil {
				m.pktioSyncPending = false
				return nil
			} else {
				err = retryErr
			}
		}
		m.pktioSyncPending = true
		return err
	}
	m.pktioSyncPending = false
	return nil
}

// pruneMissingCNIPortsLocked drops cached AF_PACKET CNI ports whose host netdev
// no longer exists (skipping skipHostIf if non-empty). Returns the number of
// pruned entries (#20041).
func (m *Manager) pruneMissingCNIPortsLocked(skipHostIf string) int {
	existsFn := m.cniLinkExists
	if existsFn == nil {
		existsFn = func(ifname string) bool {
			_, err := os.Stat("/sys/class/net/" + ifname)
			return err == nil
		}
	}
	pruned := 0
	for name, port := range m.cniPorts {
		if name == skipHostIf || port.Driver != "af_packet" {
			continue
		}
		if !existsFn(name) {
			delete(m.cniPorts, name)
			delete(m.cniPortIDs, name)
			pruned++
		}
	}
	if pruned > 0 {
		slog.Info("userspace: pruned vanished CNI pktio ports (#20041)", "pruned", pruned)
	}
	return pruned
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
			var subifsCopy []PktIOBondSubifWire
			if len(b.Subinterfaces) > 0 {
				subifsCopy = append([]PktIOBondSubifWire(nil), b.Subinterfaces...)
			}
			out.Bonds[i] = PktIOBondWire{
				BondIfID:           b.BondIfID,
				Name:               b.Name,
				Members:            append([]uint16(nil), b.Members...),
				ActiveMembers:      activeCopy,
				Subinterfaces:      subifsCopy,
				MAC:                b.MAC,
				MemberMACs:         append([]string(nil), b.MemberMACs...),
				MemberNames:        append([]string(nil), b.MemberNames...),
				LACPMode:           b.LACPMode,
				LACPRate:           b.LACPRate,
				LACPSystemPriority: b.LACPSystemPriority,
				MinLinks:           b.MinLinks,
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
	if m.cniLinkExists != nil && len(m.cniPorts) > 0 {
		if m.pruneMissingCNIPortsLocked("") > 0 {
			req := m.buildCNIPktIOSyncLocked()
			m.lastPktIOSync = &req
		}
	}
	if _, err := m.requestDetailedLocked(ControlRequest{
		Type:           "sync_pktio",
		SuppressStatus: true,
		PktIOSync:      m.lastPktIOSync,
	}); err != nil {
		// #20041: if cached CNI ports refer to vanished veths after a helper
		// respawn, prune vanished ports and retry once so replay converges.
		if len(m.cniPorts) > 0 && m.pruneMissingCNIPortsLocked("") > 0 {
			req := m.buildCNIPktIOSyncLocked()
			m.lastPktIOSync = &req
			if _, retryErr := m.requestDetailedLocked(ControlRequest{
				Type:           "sync_pktio",
				SuppressStatus: true,
				PktIOSync:      m.lastPktIOSync,
			}); retryErr == nil {
				m.pktioSyncPending = false
				return
			} else {
				err = retryErr
			}
		}
		m.pktioSyncPending = true
		slog.Warn("userspace: failed to replay cached pktio config to helper", "err", err)
		return
	}
	m.pktioSyncPending = false
}
