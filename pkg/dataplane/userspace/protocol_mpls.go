package userspace

// MplsLabelRouteSnapshot mirrors Rust `protocol::mpls::MplsLabelRouteSnapshot`.
type MplsLabelRouteSnapshot struct {
	InLabel          uint32     `json:"in_label"`
	Action           string     `json:"action"`
	OutLabels        []uint32   `json:"out_labels,omitempty"`
	PathOutLabels    [][]uint32 `json:"path_out_labels,omitempty"`
	NextHops         []string   `json:"next_hops,omitempty"`
	NextHopWeights   []uint16   `json:"next_hop_weights,omitempty"`
	EgressInterfaces []string   `json:"egress_interfaces,omitempty"`
	Payload          string     `json:"payload,omitempty"`
	Table            string     `json:"table,omitempty"`
	TableID          uint32     `json:"table_id,omitempty"`
	TTLMode          string     `json:"ttl_mode,omitempty"`
	ExpOverride      *uint8     `json:"exp_override,omitempty"`
	Source           string     `json:"source,omitempty"`
}

// MplsImpositionRouteSnapshot mirrors Rust `protocol::mpls::MplsImpositionRouteSnapshot`.
type MplsImpositionRouteSnapshot struct {
	Table           string   `json:"table,omitempty"`
	TableID         uint32   `json:"table_id,omitempty"`
	Destination     string   `json:"destination,omitempty"`
	NextHop         string   `json:"next_hop,omitempty"`
	EgressInterface string   `json:"egress_interface,omitempty"`
	OutLabels       []uint32 `json:"out_labels,omitempty"`
	TTLMode         string   `json:"ttl_mode,omitempty"`
	ExpOverride     *uint8   `json:"exp_override,omitempty"`
}

// MplsConfigSnapshot mirrors Rust `protocol::mpls::MplsConfigSnapshot`.
type MplsConfigSnapshot struct {
	EnabledInterfaces []string                      `json:"enabled_interfaces,omitempty"`
	LabelRoutes       []MplsLabelRouteSnapshot      `json:"label_routes,omitempty"`
	ImpositionRoutes  []MplsImpositionRouteSnapshot `json:"imposition_routes,omitempty"`
}

// MplsLabelCounterStatus mirrors Rust `protocol::mpls::MplsLabelCounterStatus`.
type MplsLabelCounterStatus struct {
	InLabel   uint32   `json:"in_label"`
	Action    string   `json:"action"`
	OutLabels []uint32 `json:"out_labels,omitempty"`
	NextHops  []string `json:"next_hops,omitempty"`
	Payload   string   `json:"payload,omitempty"`
	Table     string   `json:"table,omitempty"`
	TableID   uint32   `json:"table_id,omitempty"`
	TTLMode   string   `json:"ttl_mode,omitempty"`
	Source    string   `json:"source,omitempty"`
	Packets   uint64   `json:"packets"`
	Bytes     uint64   `json:"bytes"`
}

// MplsStatusSnapshot mirrors Rust `protocol::mpls::MplsStatusSnapshot`.
type MplsStatusSnapshot struct {
	Enabled                bool                     `json:"enabled"`
	Interfaces             []string                 `json:"interfaces,omitempty"`
	Labels                 []MplsLabelCounterStatus `json:"labels,omitempty"`
	SwitchedPackets        uint64                   `json:"switched_packets"`
	SwitchedBytes          uint64                   `json:"switched_bytes"`
	ImposedPackets         uint64                   `json:"imposed_packets"`
	ImposedBytes           uint64                   `json:"imposed_bytes"`
	DisposedV4Packets      uint64                   `json:"disposed_v4_packets"`
	DisposedV6Packets      uint64                   `json:"disposed_v6_packets"`
	DisposedBytes          uint64                   `json:"disposed_bytes"`
	TTLExpiredDrops        uint64                   `json:"ttl_expired_drops"`
	UnknownLabelDrops      uint64                   `json:"unknown_label_drops"`
	MalformedDrops         uint64                   `json:"malformed_drops"`
	StackDepthDrops        uint64                   `json:"stack_depth_drops"`
	ReservedLabelDrops     uint64                   `json:"reserved_label_drops"`
	DisabledIfaceDrops     uint64                   `json:"disabled_iface_drops"`
	MTUExceededDrops       uint64                   `json:"mtu_exceeded_drops"`
	UnresolvedNexthopDrops uint64                   `json:"unresolved_nexthop_drops"`
	MulticastDrops         uint64                   `json:"multicast_drops"`
	HAStandbyDrops         uint64                   `json:"ha_standby_drops"`
}
