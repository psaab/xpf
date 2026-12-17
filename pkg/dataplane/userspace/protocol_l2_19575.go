package userspace

import "errors"

// #19575: Go wire DTOs for native userspace L2 switching, bridge domains,
// stateless L2 ACLs, and userspace IRB/BVI. Mirrors `userspace-dp/src/protocol/l2.rs`.

type BridgeDomainSnapshot struct {
	Name             string                    `json:"name"`
	VlanIDs          []int                     `json:"vlan_ids,omitempty"`
	RoutingInterface string                    `json:"routing_interface,omitempty"`
	IRBIfindex       int                       `json:"irb_ifindex,omitempty"`
	BviMAC           string                    `json:"bvi_mac,omitempty"`
	MacTableSize     uint32                    `json:"mac_table_size,omitempty"`
	MacAgingSeconds  uint32                    `json:"mac_aging_seconds,omitempty"`
	FilterInput      string                    `json:"filter_input,omitempty"`
	FilterOutput     string                    `json:"filter_output,omitempty"`
	Members          []BridgeMemberSnapshot    `json:"members,omitempty"`
	StaticMACs       []BridgeStaticMacSnapshot `json:"static_macs,omitempty"`
	VXLAN            *BridgeVXLANSnapshot      `json:"vxlan,omitempty"`
	VRRPGroups       []BridgeVrrpGroupSnapshot `json:"vrrp_groups,omitempty"`
}

// BridgeVrrpGroupSnapshot describes one VRRP virtual router attached to a
// bridge domain's IRB/BVI gateway (#20934).
type BridgeVrrpGroupSnapshot struct {
	VRID       uint8    `json:"vrid"`
	IsIPv6     bool     `json:"is_ipv6,omitempty"`
	Active     bool     `json:"active"`
	AcceptData bool     `json:"accept_data"`
	VirtualMAC string   `json:"virtual_mac,omitempty"`
	VIPs       []string `json:"vips,omitempty"`
}

type BridgeMemberSnapshot struct {
	Name              string `json:"name"`
	LinuxName         string `json:"linux_name,omitempty"`
	ParentLinuxName   string `json:"parent_linux_name,omitempty"`
	Ifindex           int    `json:"ifindex,omitempty"`
	BindIfindex       int    `json:"bind_ifindex,omitempty"`
	VlanID            int    `json:"vlan_id,omitempty"`
	NativeVlanID      int    `json:"native_vlan_id,omitempty"`
	MTU               int    `json:"mtu,omitempty"`
	RedundancyGroup   int    `json:"redundancy_group,omitempty"`
	SplitHorizonGroup uint16 `json:"split_horizon_group,omitempty"`
	VlanRewriteAction string `json:"vlan_rewrite_action,omitempty"`
	VlanRewriteVID    int    `json:"vlan_rewrite_vid,omitempty"`
	FilterInput       string `json:"filter_input,omitempty"`
	FilterOutput      string `json:"filter_output,omitempty"`
	LinkUp            *bool  `json:"link_up,omitempty"`
}

type BridgeStaticMacSnapshot struct {
	MAC       string `json:"mac"`
	Interface string `json:"interface"`
	VlanID    int    `json:"vlan_id,omitempty"`
}

type L2FilterSnapshot struct {
	Name  string                 `json:"name"`
	Terms []L2FilterTermSnapshot `json:"terms,omitempty"`
}

type L2FilterTermSnapshot struct {
	Name         string   `json:"name"`
	SourceMACs   []string `json:"source_macs,omitempty"`
	DestMACs     []string `json:"dest_macs,omitempty"`
	EtherTypes   []string `json:"ether_types,omitempty"`
	VlanIDs      []int    `json:"vlan_ids,omitempty"`
	InnerVlanIDs []int    `json:"inner_vlan_ids,omitempty"`
	VlanPCPs     []int    `json:"vlan_pcps,omitempty"`
	Action       string   `json:"action,omitempty"`
	Count        string   `json:"count,omitempty"`
	PolicerName  string   `json:"policer_name,omitempty"`
	NextTerm     bool     `json:"next_term,omitempty"`
}

type L2StatsStatus struct {
	KnownUnicast        uint64 `json:"known_unicast"`
	Flooded             uint64 `json:"flooded"`
	FloodCopies         uint64 `json:"flood_copies"`
	FloodCapped         uint64 `json:"flood_capped"`
	HairpinDropped      uint64 `json:"hairpin_dropped"`
	SplitHorizonDropped uint64 `json:"split_horizon_dropped"`
	NoMembersDropped    uint64 `json:"no_members_dropped"`
	Learned             uint64 `json:"learned"`
	Moved               uint64 `json:"moved"`
	Aged                uint64 `json:"aged"`
	LearnFull           uint64 `json:"learn_full"`
	ACLDropped          uint64 `json:"acl_dropped"`
	ACLPolicedDropped   uint64 `json:"acl_policed_dropped"`
	HAInactiveDropped   uint64 `json:"ha_inactive_dropped"`
	VlanRewriteErrors   uint64 `json:"vlan_rewrite_errors"`
	MTUDropped          uint64 `json:"mtu_dropped"`
	BviPunt             uint64 `json:"bvi_punt"`
	BviInject           uint64 `json:"bvi_inject"`
	BviArpReplied       uint64 `json:"bvi_arp_replied"`
	MACEntries          uint64 `json:"mac_entries"`
	BridgeDomainCount   uint64 `json:"bridge_domain_count"`
}

type L2MacEntryStatus struct {
	BridgeDomain string `json:"bridge_domain"`
	MAC          string `json:"mac"`
	Interface    string `json:"interface"`
	Ifindex      int    `json:"ifindex"`
	VlanID       uint16 `json:"vlan_id"`
	IsStatic     bool   `json:"is_static"`
	AgeSeconds   uint64 `json:"age_seconds"`
	RemoteVtep   string `json:"remote_vtep,omitempty"`
	VNI          uint32 `json:"vni,omitempty"`
}

type L2BridgeDomainStatus struct {
	Name             string   `json:"name"`
	VlanIDs          []uint16 `json:"vlan_ids"`
	RoutingInterface string   `json:"routing_interface"`
	IRBIfindex       int      `json:"irb_ifindex"`
	BviMAC           string   `json:"bvi_mac"`
	MACCount         uint64   `json:"mac_count"`
	MacTableSize     uint64   `json:"mac_table_size"`
	MacAgingSeconds  uint64   `json:"mac_aging_seconds"`
	Members          []string `json:"members"`
	FilterInput      string   `json:"filter_input,omitempty"`
	FilterOutput     string   `json:"filter_output,omitempty"`
	VNI              uint32   `json:"vni,omitempty"`
	LocalVtep        string   `json:"local_vtep,omitempty"`
	RemoteVteps      []string `json:"remote_vteps,omitempty"`
	EVPNEnabled      bool     `json:"evpn_enabled,omitempty"`
}

// ErrUserspaceHelperNotRunning is returned when a bridge IPC call is attempted
// while the userspace dataplane helper process is not running (#19575).
var ErrUserspaceHelperNotRunning = errors.New("userspace dataplane helper not running")

// ReadBridgeMACTable reads the live userspace L2 MAC table (optionally filtered to one BD).
func (m *Manager) ReadBridgeMACTable(bdFilter string) ([]L2MacEntryStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil {
		return nil, ErrUserspaceHelperNotRunning
	}
	req := ControlRequest{
		Type:           "bridge_mac_table",
		SuppressStatus: true,
	}
	if bdFilter != "" {
		req.BridgeDomain = &bdFilter
	}
	resp, err := m.requestDetailedLocked(req)
	if err != nil {
		return nil, err
	}
	return resp.BridgeMACs, nil
}

// ClearBridgeMACTable clears dynamic learned MAC entries (all or one named bridge domain).
func (m *Manager) ClearBridgeMACTable(bdFilter string) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil {
		return 0, ErrUserspaceHelperNotRunning
	}
	req := ControlRequest{
		Type:           "clear_bridge_mac_table",
		SuppressStatus: true,
	}
	if bdFilter != "" {
		req.BridgeDomain = &bdFilter
	}
	resp, err := m.requestDetailedLocked(req)
	if err != nil {
		return 0, err
	}
	return resp.ClearedBridgeMACs, nil
}

// ReadBridgeDomains reads live operational bridge-domain summaries from userspace-dp.
func (m *Manager) ReadBridgeDomains(bdFilter string) ([]L2BridgeDomainStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil {
		return nil, ErrUserspaceHelperNotRunning
	}
	req := ControlRequest{
		Type:           "bridge_domains",
		SuppressStatus: true,
	}
	if bdFilter != "" {
		req.BridgeDomain = &bdFilter
	}
	resp, err := m.requestDetailedLocked(req)
	if err != nil {
		return nil, err
	}
	return resp.BridgeDomains, nil
}

// ReadBridgeMACTable forwards through LegacyDataPlaneAdapter.
func (a *LegacyDataPlaneAdapter) ReadBridgeMACTable(bdFilter string) ([]L2MacEntryStatus, error) {
	m, err := a.managerOrErr()
	if err != nil {
		return nil, err
	}
	return m.ReadBridgeMACTable(bdFilter)
}

// ClearBridgeMACTable forwards through LegacyDataPlaneAdapter.
func (a *LegacyDataPlaneAdapter) ClearBridgeMACTable(bdFilter string) (uint64, error) {
	m, err := a.managerOrErr()
	if err != nil {
		return 0, err
	}
	return m.ClearBridgeMACTable(bdFilter)
}

// ReadBridgeDomains forwards through LegacyDataPlaneAdapter.
func (a *LegacyDataPlaneAdapter) ReadBridgeDomains(bdFilter string) ([]L2BridgeDomainStatus, error) {
	m, err := a.managerOrErr()
	if err != nil {
		return nil, err
	}
	return m.ReadBridgeDomains(bdFilter)
}
