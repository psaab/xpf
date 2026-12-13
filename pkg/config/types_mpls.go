package config

// MPLSConfig holds compiled MPLS label-switching configuration from
// `protocols mpls`, top-level `mpls`, and `interfaces <if> unit <u> family mpls`.
type MPLSConfig struct {
	// Interfaces are logical interface names accepting MPLS unicast (0x8847)
	// on ingress (e.g. "ge-0/0/0.0"). Deduplicated and sorted.
	Interfaces []string `json:"interfaces,omitempty"`
	// LSPs are static/configured label-switched paths (`protocols mpls label-switched-path`).
	LSPs []*MPLSLSPConfig `json:"lsps,omitempty"`
	// LabelRoutes are static LFIB entries (`mpls label-route <in-label> ...`).
	LabelRoutes []*MPLSLabelRoute `json:"label_routes,omitempty"`
}

// MPLSLSPConfig defines one `protocols mpls label-switched-path <name>` entry.
type MPLSLSPConfig struct {
	Name      string   `json:"name"`
	To        string   `json:"to,omitempty"`
	NextHop   string   `json:"next_hop,omitempty"`
	Interface string   `json:"interface,omitempty"`
	OutLabels []uint32 `json:"out_labels,omitempty"`
	TTLMode   string   `json:"ttl_mode,omitempty"`
}

// MPLSLabelRoute defines one LFIB label switching entry (swap, PHP, pop, or VRF pop).
type MPLSLabelRoute struct {
	InLabel          uint32   `json:"in_label"`
	Action           string   `json:"action"` // "swap", "php", "pop", "vrf-pop"
	OutLabels        []uint32 `json:"out_labels,omitempty"`
	NextHops         []string `json:"next_hops,omitempty"`
	Weights          []uint16 `json:"weights,omitempty"`
	EgressInterfaces []string `json:"egress_interfaces,omitempty"`
	Payload          string   `json:"payload,omitempty"` // "ipv4", "ipv6", "any"
	Table            string   `json:"table,omitempty"`   // target VRF / table name
	TTLMode          string   `json:"ttl_mode,omitempty"`
	ExpOverride      *uint8   `json:"exp_override,omitempty"`
	Source           string   `json:"source,omitempty"`
}
