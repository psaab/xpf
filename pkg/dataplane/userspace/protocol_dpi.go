package userspace

import "github.com/psaab/xpf/pkg/config"

// DpiProtocolBindingSnapshot binds one built-in L7 DPI protocol key (e.g. "tls")
// to its Go-assigned stable app_id, canonical name, and category (#19583).
// Mirrors userspace-dp/src/protocol/dpi.rs::DpiProtocolBindingSnapshot.
type DpiProtocolBindingSnapshot struct {
	Protocol string               `json:"protocol"`
	AppID    config.AssignedAppID `json:"app_id"`
	Name     string               `json:"name"`
	Category string               `json:"category"`
}

// DpiCustomSignatureSnapshot carries one operator-defined custom L7 signature
// overlay from `services application-identification application <name>` (#19583).
// Mirrors userspace-dp/src/protocol/dpi.rs::DpiCustomSignatureSnapshot.
type DpiCustomSignatureSnapshot struct {
	AppID            config.AssignedAppID `json:"app_id"`
	Name             string               `json:"name"`
	Category         string               `json:"category,omitempty"`
	BaseProtocol     string               `json:"base_protocol,omitempty"`
	IPProto          uint8                `json:"ip_proto,omitempty"`
	DstPortLow       uint16               `json:"dst_port_low,omitempty"`
	DstPortHigh      uint16               `json:"dst_port_high,omitempty"`
	Hostnames        []string             `json:"hostnames,omitempty"`
	SNIPatterns      []string             `json:"sni_patterns,omitempty"`
	PayloadPrefixHex string               `json:"payload_prefix_hex,omitempty"`
}

// DpiConfigSnapshot carries L7 DPI runtime configuration inside ConfigSnapshot (#19583).
// Mirrors userspace-dp/src/protocol/dpi.rs::DpiConfigSnapshot.
type DpiConfigSnapshot struct {
	Enabled          bool                         `json:"enabled"`
	MaxPackets       uint8                        `json:"max_packets,omitempty"`
	MaxBytes         uint32                       `json:"max_bytes,omitempty"`
	PendingAction    string                       `json:"pending_action,omitempty"`
	BuiltinBindings  []DpiProtocolBindingSnapshot `json:"builtin_bindings,omitempty"`
	CustomSignatures []DpiCustomSignatureSnapshot `json:"custom_signatures,omitempty"`
}

// DpiStatusSnapshot carries aggregated per-worker L7 DPI telemetry reported in
// ProcessStatus (#19583). Mirrors userspace-dp/src/protocol/dpi.rs::DpiStatusSnapshot.
type DpiStatusSnapshot struct {
	Enabled                 bool              `json:"enabled"`
	Backend                 string            `json:"backend,omitempty"`
	PacketsInspected        uint64            `json:"packets_inspected,omitempty"`
	BytesInspected          uint64            `json:"bytes_inspected,omitempty"`
	FlowsClassified         uint64            `json:"flows_classified,omitempty"`
	FlowsUnknownFinal       uint64            `json:"flows_unknown_final,omitempty"`
	FlowsBudgetExhausted    uint64            `json:"flows_budget_exhausted,omitempty"`
	FlowsBypassedFinalized  uint64            `json:"flows_bypassed_finalized,omitempty"`
	FlowsSeededFromHASync   uint64            `json:"flows_seeded_from_ha_sync,omitempty"`
	LateBindingPermits      uint64            `json:"late_binding_permits,omitempty"`
	LateBindingDenies       uint64            `json:"late_binding_denies,omitempty"`
	LateBindingRejects      uint64            `json:"late_binding_rejects,omitempty"`
	LateBindingCoSOverrides uint64            `json:"late_binding_cos_overrides,omitempty"`
	LateBindingPBROverrides uint64            `json:"late_binding_pbr_overrides,omitempty"`
	CustomSignatureHits     uint64            `json:"custom_signature_hits,omitempty"`
	TableCapacitySkips      uint64            `json:"table_capacity_skips,omitempty"`
	ProtocolFlows           map[string]uint64 `json:"protocol_flows,omitempty"`
}
