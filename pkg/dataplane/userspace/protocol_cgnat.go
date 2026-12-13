package userspace

// PBABlockSyncWire carries one HA-replicated dynamic Port Block Allocation
// (RFC 6888) block lease between userspace-dp and the HA sync plane (#19581).
type PBABlockSyncWire struct {
	PoolName            string `json:"pool_name"`
	SubscriberIP        string `json:"subscriber_ip"`
	RoutingScope        uint32 `json:"routing_scope"`
	ExternalIP          string `json:"external_ip"`
	PortLow             uint16 `json:"port_low"`
	PortHigh            uint16 `json:"port_high"`
	Generation          uint64 `json:"generation"`
	RemainingActiveNS   uint64 `json:"remaining_active_ns"`
	RemainingHoldDownNS uint64 `json:"remaining_hold_down_ns"`
	// State: 1 = active block owned by subscriber, 2 = hold-down quarantine.
	State uint8 `json:"state"`
}

// NATLogEventWire carries one RFC 8158 CGNAT attribution / quota event drained
// from userspace-dp's non-blocking sharded event ring (#19581).
type NATLogEventWire struct {
	// Kind: "block-alloc", "block-free", "block-active", "pool-exhausted", "quota-exceeded".
	Kind         string `json:"kind"`
	PoolName     string `json:"pool_name"`
	SubscriberIP string `json:"subscriber_ip"`
	ExternalIP   string `json:"external_ip"`
	RoutingScope uint32 `json:"routing_scope"`
	PortLow      uint16 `json:"port_low"`
	PortHigh     uint16 `json:"port_high"`
	Limit        uint32 `json:"limit"`
	TimestampNS  uint64 `json:"timestamp_ns"`
}

// NATConsistencyViolationWire describes one confirmed NAT allocator or session
// invariant drift detected by `nat_consistency_audit` (#19581).
type NATConsistencyViolationWire struct {
	Check    string `json:"check"`
	PoolName string `json:"pool_name,omitempty"`
	Detail   string `json:"detail"`
}

// NATConsistencyReportWire is the response payload of `nat_consistency_audit` (#19581).
type NATConsistencyReportWire struct {
	Consistent        bool                          `json:"consistent"`
	PoolsAudited      uint64                        `json:"pools_audited"`
	ActiveSessions    uint64                        `json:"active_sessions"`
	AllocatedPorts    uint64                        `json:"allocated_ports"`
	ActivePBABlocks   uint64                        `json:"active_pba_blocks"`
	QuarantinedBlocks uint64                        `json:"quarantined_blocks"`
	PCPPins           uint64                        `json:"pcp_pins"`
	TransientFindings uint64                        `json:"transient_findings"`
	Violations        []NATConsistencyViolationWire `json:"violations,omitempty"`
}
