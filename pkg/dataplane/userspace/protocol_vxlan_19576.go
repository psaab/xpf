package userspace

import (
	"fmt"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/psaab/xpf/pkg/termsafe"
)

// #19576: Go wire DTOs, control-socket RPCs, snapshot lowering, and Junos-style
// formatters for RFC 7348 VXLAN overlay encap/decap and BGP EVPN FDB.
// Mirrors `userspace-dp/src/protocol/vxlan.rs`.

type BridgeVXLANSnapshot struct {
	VNI                     uint32                  `json:"vni,omitempty"`
	LocalVtep               string                  `json:"local_vtep,omitempty"`
	DstPort                 uint16                  `json:"dst_port,omitempty"`
	UnderlayRoutingInstance string                  `json:"underlay_routing_instance,omitempty"`
	UnderlayRoutingDomain   uint32                  `json:"underlay_routing_domain,omitempty"`
	UnderlayRG              int                     `json:"underlay_rg,omitempty"`
	IngressNodeReplication  bool                    `json:"ingress_node_replication,omitempty"`
	EVPNEnabled             bool                    `json:"evpn_enabled,omitempty"`
	StaticRemoteVteps       []string                `json:"static_remote_vteps,omitempty"`
	EVPNRemoteVteps         []string                `json:"evpn_remote_vteps,omitempty"`
	EVPNRemoteMACs          []EvpnRemoteMacSnapshot `json:"evpn_remote_macs,omitempty"`
}

type EvpnRemoteMacSnapshot struct {
	MAC        string `json:"mac"`
	RemoteVtep string `json:"remote_vtep"`
	VNI        uint32 `json:"vni,omitempty"`
}

type EvpnDomainSyncSnapshot struct {
	BridgeDomain string                  `json:"bridge_domain"`
	VNI          uint32                  `json:"vni,omitempty"`
	RemoteVteps  []string                `json:"remote_vteps,omitempty"`
	RemoteMACs   []EvpnRemoteMacSnapshot `json:"remote_macs,omitempty"`
}

type VxlanStatsStatus struct {
	EncapPackets         uint64 `json:"encap_packets"`
	EncapBytes           uint64 `json:"encap_bytes"`
	DecapPackets         uint64 `json:"decap_packets"`
	DecapBytes           uint64 `json:"decap_bytes"`
	HeadEndReplications  uint64 `json:"head_end_replications"`
	SplitHorizonDropped  uint64 `json:"split_horizon_dropped"`
	InvalidHeaderDropped uint64 `json:"invalid_header_dropped"`
	UnknownVNIDropped    uint64 `json:"unknown_vni_dropped"`
	UnderlayMissDropped  uint64 `json:"underlay_miss_dropped"`
	HAInactiveDropped    uint64 `json:"ha_inactive_dropped"`
	PMTUExceeded         uint64 `json:"pmtu_exceeded"`
	PMTUICMPSent         uint64 `json:"pmtu_icmp_sent"`
	FrameTooLargeDropped uint64 `json:"frame_too_large_dropped"`
	ActiveVteps          uint64 `json:"active_vteps"`
	EVPNRemoteMACs       uint64 `json:"evpn_remote_macs"`
}

type VxlanVtepStatus struct {
	BridgeDomain            string `json:"bridge_domain"`
	VNI                     uint32 `json:"vni"`
	LocalVtep               string `json:"local_vtep"`
	RemoteVtep              string `json:"remote_vtep"`
	DstPort                 uint16 `json:"dst_port"`
	Source                  string `json:"source"`
	UnderlayRoutingInstance string `json:"underlay_routing_instance,omitempty"`
	MACCount                uint64 `json:"mac_count"`
}

type EvpnDatabaseEntryStatus struct {
	BridgeDomain string `json:"bridge_domain"`
	VNI          uint32 `json:"vni"`
	MAC          string `json:"mac"`
	RemoteVtep   string `json:"remote_vtep"`
	Origin       string `json:"origin"`
	AgeSeconds   uint64 `json:"age_seconds"`
}

func buildBridgeVXLANSnapshot19576(
	cfg *config.Config,
	bd *config.BridgeDomainConfig,
	ifaceByName map[string]InterfaceSnapshot,
) *BridgeVXLANSnapshot {
	if bd == nil || bd.VXLAN == nil || bd.VXLAN.VNI == 0 {
		return nil
	}
	vx := bd.VXLAN
	localAddr, ok := config.ResolveBridgeVXLANLocalIP(cfg, vx)
	localStr := vx.SourceAddress
	if ok && localAddr.IsValid() {
		localStr = localAddr.String()
	}
	var underlayDomain uint32
	if vx.UnderlayRoutingInstance != "" {
		underlayDomain = routingInstanceDomain(vx.UnderlayRoutingInstance)
	}
	underlayRG := 0
	if vx.SourceInterface != "" {
		if row, exists := ifaceByName[vx.SourceInterface]; exists && row.RedundancyGroup > 0 {
			underlayRG = row.RedundancyGroup
		} else if base, unitNum, err := config.SplitVXLANInterfaceUnitRef(vx.SourceInterface); err == nil {
			canon := fmt.Sprintf("%s.%d", base, unitNum)
			if row, exists := ifaceByName[canon]; exists && row.RedundancyGroup > 0 {
				underlayRG = row.RedundancyGroup
			}
		}
	}
	return &BridgeVXLANSnapshot{
		VNI:                     vx.VNI,
		LocalVtep:               localStr,
		DstPort:                 uint16(vx.EffectiveDstPort()),
		UnderlayRoutingInstance: vx.UnderlayRoutingInstance,
		UnderlayRoutingDomain:   underlayDomain,
		UnderlayRG:              underlayRG,
		IngressNodeReplication:  vx.IngressNodeReplication,
		EVPNEnabled:             config.BridgeDomainEVPNEnabled(cfg, bd),
		StaticRemoteVteps:       append([]string(nil), vx.StaticRemoteVTEPs...),
	}
}

// ReadVxlanVteps queries live VXLAN tunnel endpoints from userspace-dp (#19576).
func (m *Manager) ReadVxlanVteps() ([]VxlanVtepStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil {
		return nil, ErrUserspaceHelperNotRunning
	}
	resp, err := m.requestDetailedLocked(ControlRequest{
		Type:           "vxlan_vteps",
		SuppressStatus: true,
	})
	if err != nil {
		return nil, err
	}
	return resp.VxlanVteps, nil
}

// ReadEvpnDatabase queries live EVPN MAC/VTEP entries from userspace-dp (#19576).
func (m *Manager) ReadEvpnDatabase(bdFilter string) ([]EvpnDatabaseEntryStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil {
		return nil, ErrUserspaceHelperNotRunning
	}
	req := ControlRequest{
		Type:           "evpn_database",
		SuppressStatus: true,
	}
	if bdFilter != "" {
		req.BridgeDomain = &bdFilter
	}
	resp, err := m.requestDetailedLocked(req)
	if err != nil {
		return nil, err
	}
	return resp.EvpnEntries, nil
}

// SyncEVPNFDB caches and pushes live dynamic EVPN Type-2/Type-3 state to userspace-dp (#19576).
// Caching under m.mu ensures helper restarts and snapshot rebuilds never lose EVPN FDB state.
func (m *Manager) SyncEVPNFDB(domains []routing.EVPNDomainState) error {
	wire := make([]EvpnDomainSyncSnapshot, 0, len(domains))
	for _, d := range domains {
		macs := make([]EvpnRemoteMacSnapshot, 0, len(d.RemoteMACs))
		for _, rm := range d.RemoteMACs {
			macs = append(macs, EvpnRemoteMacSnapshot{
				MAC:        rm.MAC,
				RemoteVtep: rm.RemoteVTEP,
				VNI:        rm.VNI,
			})
		}
		wire = append(wire, EvpnDomainSyncSnapshot{
			BridgeDomain: d.BridgeDomain,
			VNI:          d.VNI,
			RemoteVteps:  append([]string(nil), d.LearnedRemoteVTEPs...),
			RemoteMACs:   macs,
		})
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastEvpnDomains = wire
	m.evpnSyncPending = true
	if m.proc == nil {
		return ErrUserspaceHelperNotRunning
	}
	// #20165: on a freshly restarted helper whose snapshot has not yet
	// installed bridge domains, defer live EVPN replay until apply_snapshot
	// finishes so sync_evpn_fdb does not silently skip unknown domains and
	// clear evpnSyncPending.
	if m.lastSnapshot != nil && m.publishedSnapshot == 0 {
		return nil
	}
	_, err := m.requestDetailedLocked(ControlRequest{
		Type:           "sync_evpn_fdb",
		EvpnDomains:    wire,
		SuppressStatus: true,
	})
	if err != nil {
		return err
	}
	m.evpnSyncPending = false
	return nil
}

// replayCachedEVPNLocked replays the last EVPN FDB state onto a newly started or
// restarted helper process. Caller holds m.mu.
func (m *Manager) replayCachedEVPNLocked() {
	if !m.evpnSyncPending || m.proc == nil {
		return
	}
	if m.lastSnapshot != nil && m.publishedSnapshot == 0 {
		return
	}
	_, err := m.requestDetailedLocked(ControlRequest{
		Type:           "sync_evpn_fdb",
		EvpnDomains:    m.lastEvpnDomains,
		SuppressStatus: true,
	})
	if err != nil {
		m.evpnSyncPending = true
		return
	}
	m.evpnSyncPending = false
}

// mergeCachedEVPNIntoSnapshotLocked merges cached dynamic EVPN VTEPs and Type-2 MACs
// into BridgeDomainSnapshot.VXLAN so freshly published snapshots start populated (#19576).
// Caller holds m.mu.
func (m *Manager) mergeCachedEVPNIntoSnapshotLocked(snap *ConfigSnapshot) {
	if snap == nil || len(m.lastEvpnDomains) == 0 || len(snap.BridgeDomains) == 0 {
		return
	}
	byBD := make(map[string]EvpnDomainSyncSnapshot, len(m.lastEvpnDomains))
	for _, d := range m.lastEvpnDomains {
		byBD[d.BridgeDomain] = d
	}
	bds := append([]BridgeDomainSnapshot(nil), snap.BridgeDomains...)
	mutated := false
	for i := range bds {
		vx := bds[i].VXLAN
		if vx == nil || !vx.EVPNEnabled {
			continue
		}
		cached, ok := byBD[bds[i].Name]
		// Bind cached EVPN rows to both bridge-domain name and VNI (#19662) so a
		// same-name VNI change never stamps old-overlay peers onto the new VNI.
		if !ok || cached.VNI != vx.VNI {
			continue
		}
		vxCopy := *vx
		vxCopy.EVPNRemoteVteps = append([]string(nil), cached.RemoteVteps...)
		macs := make([]EvpnRemoteMacSnapshot, 0, len(cached.RemoteMACs))
		for _, rm := range cached.RemoteMACs {
			if rm.VNI != 0 && rm.VNI != vx.VNI {
				continue
			}
			macs = append(macs, rm)
		}
		vxCopy.EVPNRemoteMACs = macs
		bds[i].VXLAN = &vxCopy
		mutated = true
	}
	if mutated {
		snap.BridgeDomains = bds
	}
}

// ReadVxlanVteps forwards through LegacyDataPlaneAdapter.
func (a *LegacyDataPlaneAdapter) ReadVxlanVteps() ([]VxlanVtepStatus, error) {
	m, err := a.managerOrErr()
	if err != nil {
		return nil, err
	}
	return m.ReadVxlanVteps()
}

// ReadEvpnDatabase forwards through LegacyDataPlaneAdapter.
func (a *LegacyDataPlaneAdapter) ReadEvpnDatabase(bdFilter string) ([]EvpnDatabaseEntryStatus, error) {
	m, err := a.managerOrErr()
	if err != nil {
		return nil, err
	}
	return m.ReadEvpnDatabase(bdFilter)
}

// SyncEVPNFDB forwards through LegacyDataPlaneAdapter.
func (a *LegacyDataPlaneAdapter) SyncEVPNFDB(domains []routing.EVPNDomainState) error {
	m, err := a.managerOrErr()
	if err != nil {
		return err
	}
	return m.SyncEVPNFDB(domains)
}

// BuildConfigFallbackVxlanVteps constructs read-only VXLAN VTEP rows from active config
// when the userspace helper is not running (#19576).
func BuildConfigFallbackVxlanVteps(cfg *config.Config) []VxlanVtepStatus {
	if cfg == nil || len(cfg.BridgeDomains) == 0 {
		return nil
	}
	var out []VxlanVtepStatus
	for _, bd := range cfg.BridgeDomains {
		if bd == nil || bd.Name == "" || bd.VXLAN == nil || bd.VXLAN.VNI == 0 {
			continue
		}
		vx := bd.VXLAN
		localStr := vx.SourceAddress
		if addr, ok := config.ResolveBridgeVXLANLocalIP(cfg, vx); ok && addr.IsValid() {
			localStr = addr.String()
		}
		if len(vx.StaticRemoteVTEPs) == 0 {
			src := "local"
			if config.BridgeDomainEVPNEnabled(cfg, bd) {
				src = "evpn-idle"
			}
			out = append(out, VxlanVtepStatus{
				BridgeDomain:            bd.Name,
				VNI:                     vx.VNI,
				LocalVtep:               localStr,
				DstPort:                 uint16(vx.EffectiveDstPort()),
				Source:                  src,
				UnderlayRoutingInstance: vx.UnderlayRoutingInstance,
			})
			continue
		}
		remotes := append([]string(nil), vx.StaticRemoteVTEPs...)
		sort.Strings(remotes)
		for _, r := range remotes {
			out = append(out, VxlanVtepStatus{
				BridgeDomain:            bd.Name,
				VNI:                     vx.VNI,
				LocalVtep:               localStr,
				RemoteVtep:              r,
				DstPort:                 uint16(vx.EffectiveDstPort()),
				Source:                  "static",
				UnderlayRoutingInstance: vx.UnderlayRoutingInstance,
			})
		}
	}
	return out
}

// FormatVxlanVteps renders `show ethernet-switching vxlan-tunnel-end-point` in Junos style.
// Every rendered string is sanitized with `termsafe.SanitizeForDisplay` (#19576).
func FormatVxlanVteps(vteps []VxlanVtepStatus, stats *VxlanStatsStatus) string {
	var b strings.Builder
	b.WriteString("VXLAN tunnel endpoints:\n")
	if len(vteps) == 0 {
		b.WriteString("  (no VXLAN tunnel endpoints configured)\n")
	} else {
		fmt.Fprintf(&b, "%-18s %-10s %-18s %-18s %-6s %-12s %-14s %s\n",
			"Bridge Domain", "VNI", "Local VTEP", "Remote VTEP", "Port", "Source", "Underlay RI", "MACs")
		for _, v := range vteps {
			remote := "-"
			if v.RemoteVtep != "" {
				remote = termsafe.SanitizeForDisplay(v.RemoteVtep)
			}
			ri := "default"
			if v.UnderlayRoutingInstance != "" {
				ri = termsafe.SanitizeForDisplay(v.UnderlayRoutingInstance)
			}
			fmt.Fprintf(&b, "%-18s %-10d %-18s %-18s %-6d %-12s %-14s %d\n",
				termsafe.SanitizeForDisplay(v.BridgeDomain),
				v.VNI,
				termsafe.SanitizeForDisplay(v.LocalVtep),
				remote,
				v.DstPort,
				termsafe.SanitizeForDisplay(v.Source),
				ri,
				v.MACCount)
		}
		fmt.Fprintf(&b, "\nTotal VXLAN VTEP entries: %d\n", len(vteps))
	}
	if stats != nil {
		b.WriteString("\nUserspace VXLAN forwarding statistics:\n")
		fmt.Fprintf(&b, "  Encap: %d packets (%d bytes), Decap: %d packets (%d bytes), Head-end replications: %d\n",
			stats.EncapPackets, stats.EncapBytes, stats.DecapPackets, stats.DecapBytes, stats.HeadEndReplications)
		fmt.Fprintf(&b, "  PMTU: exceeded=%d, icmp-sent=%d\n",
			stats.PMTUExceeded, stats.PMTUICMPSent)
		fmt.Fprintf(&b, "  Drops: split-horizon=%d, invalid-header=%d, unknown-vni=%d, underlay-miss=%d, ha-inactive=%d, frame-too-large=%d\n",
			stats.SplitHorizonDropped, stats.InvalidHeaderDropped, stats.UnknownVNIDropped,
			stats.UnderlayMissDropped, stats.HAInactiveDropped, stats.FrameTooLargeDropped)
	}
	return b.String()
}

// FormatEvpnDatabase renders `show evpn database [bridge-domain <name>]` in Junos style.
// Every rendered string is sanitized with `termsafe.SanitizeForDisplay` (#19576).
func FormatEvpnDatabase(entries []EvpnDatabaseEntryStatus, bdFilter string) string {
	var b strings.Builder
	b.WriteString("EVPN database:\n")
	if bdFilter != "" {
		fmt.Fprintf(&b, "Bridge domain filter: %s\n", termsafe.SanitizeForDisplay(bdFilter))
	}
	if len(entries) == 0 {
		b.WriteString("  (no EVPN remote MAC entries)\n")
		return b.String()
	}
	fmt.Fprintf(&b, "%-20s %-10s %-19s %-18s %-12s %s\n",
		"Bridge Domain", "VNI", "MAC Address", "Remote VTEP", "Origin", "Age(s)")
	for _, e := range entries {
		fmt.Fprintf(&b, "%-20s %-10d %-19s %-18s %-12s %d\n",
			termsafe.SanitizeForDisplay(e.BridgeDomain),
			e.VNI,
			termsafe.SanitizeForDisplay(e.MAC),
			termsafe.SanitizeForDisplay(e.RemoteVtep),
			termsafe.SanitizeForDisplay(e.Origin),
			e.AgeSeconds)
	}
	fmt.Fprintf(&b, "\nTotal EVPN database entries: %d\n", len(entries))
	return b.String()
}
