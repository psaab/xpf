package config

// #19576: Junos-style VXLAN overlay and BGP EVPN control-plane config types.
// All fields on existing parent structs carry `json:",omitempty"` so golden_4406
// and non-VXLAN configs remain byte-identical.

// BridgeVXLANConfig defines VXLAN overlay encapsulation/decapsulation settings
// attached to a bridge domain (`bridge-domains <bd> vxlan { ... }`).
type BridgeVXLANConfig struct {
	VNI                     uint32   `json:"vni,omitempty"`
	IngressNodeReplication  bool     `json:"ingress_node_replication,omitempty"`
	StaticRemoteVTEPs       []string `json:"static_remote_vteps,omitempty"`
	SourceInterface         string   `json:"source_interface,omitempty"`
	SourceAddress           string   `json:"source_address,omitempty"`
	UnderlayRoutingInstance string   `json:"underlay_routing_instance,omitempty"`
	DstPort                 int      `json:"dst_port,omitempty"` // 0 -> default 4789
	EVPN                    bool     `json:"evpn,omitempty"`
	dstPortExplicit         bool
	vniExplicit             bool
	invalidVXLANOptions     []string
}

// EffectiveDstPort returns the configured VXLAN UDP destination port, or 4789 by default.
func (v *BridgeVXLANConfig) EffectiveDstPort() int {
	if v == nil || v.DstPort <= 0 {
		return 4789
	}
	return v.DstPort
}

// EVPNConfig defines `protocols evpn { ... }` control-plane configuration (#19576).
type EVPNConfig struct {
	Encapsulation      string   `json:"encapsulation,omitempty"`
	ExtendedVNIList    []uint32 `json:"extended_vni_list,omitempty"`
	ExtendedVNIAll     bool     `json:"extended_vni_all,omitempty"`
	DefaultGateway     string   `json:"default_gateway,omitempty"`
	MulticastMode      string   `json:"multicast_mode,omitempty"`
	invalidEVPNOptions []string
	extendedVNISet     map[uint32]struct{}
	extendedVNISetLen  int
}
