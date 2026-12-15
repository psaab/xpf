package userspace

// PCPFilterWire mirrors userspace-dp's PcpFilterWire (#19582).
type PCPFilterWire struct {
	RemoteIP   string `json:"remote_ip"`
	PrefixLen  uint8  `json:"prefix_len"`
	RemotePort uint16 `json:"remote_port"`
}

// PCPPinControlRequest mirrors userspace-dp's PcpPinControlRequest (#19582).
type PCPPinControlRequest struct {
	PoolName      string           `json:"pool_name"`
	RuleName      string           `json:"rule_name,omitempty"`
	Protocol      uint8            `json:"protocol"`
	InternalIP    string           `json:"internal_ip"`
	InternalPort  uint16           `json:"internal_port"`
	RoutingScope  uint32           `json:"routing_scope"`
	RemoteIP      string           `json:"remote_ip,omitempty"`
	RemotePort    uint16           `json:"remote_port,omitempty"`
	SuggestedIP   string           `json:"suggested_ip,omitempty"`
	SuggestedPort uint16           `json:"suggested_port"`
	PreferFailure bool             `json:"prefer_failure"`
	LifetimeSec   uint32           `json:"lifetime_sec"`
	Nonce         WireFixed12Bytes `json:"nonce"`
	Opcode        uint8            `json:"opcode"`
	Filters       []PCPFilterWire  `json:"filters,omitempty"`
}

// PCPPinControlResponse mirrors userspace-dp's PcpPinControlResponse (#19582).
type PCPPinControlResponse struct {
	Status       string `json:"status"`
	PoolName     string `json:"pool_name,omitempty"`
	ExternalIP   string `json:"external_ip,omitempty"`
	ExternalPort uint16 `json:"external_port"`
	Created      bool   `json:"created"`
	Incarnation  uint64 `json:"incarnation"`
}

// PCPUnpinControlRequest mirrors userspace-dp's PcpUnpinControlRequest (#19582).
type PCPUnpinControlRequest struct {
	PoolName            string            `json:"pool_name"`
	Protocol            uint8             `json:"protocol"`
	InternalIP          string            `json:"internal_ip"`
	InternalPort        uint16            `json:"internal_port"`
	RoutingScope        uint32            `json:"routing_scope"`
	RemoteIP            string            `json:"remote_ip,omitempty"`
	RemotePort          uint16            `json:"remote_port,omitempty"`
	Nonce               *WireFixed12Bytes `json:"nonce,omitempty"`
	ExpectedIncarnation *uint64           `json:"expected_incarnation,omitempty"`
}

// PCPSyncWire mirrors userspace-dp's PcpSyncWire (#19582).
type PCPSyncWire struct {
	PoolName       string           `json:"pool_name"`
	RuleName       string           `json:"rule_name,omitempty"`
	Protocol       uint8            `json:"protocol"`
	InternalIP     string           `json:"internal_ip"`
	InternalPort   uint16           `json:"internal_port"`
	RoutingScope   uint32           `json:"routing_scope"`
	RemoteIP       string           `json:"remote_ip,omitempty"`
	RemotePort     uint16           `json:"remote_port,omitempty"`
	TranslatedIP   string           `json:"translated_ip"`
	TranslatedPort uint16           `json:"translated_port"`
	Nonce          WireFixed12Bytes `json:"nonce"`
	Opcode         uint8            `json:"opcode"`
	Filters        []PCPFilterWire  `json:"filters,omitempty"`
	RemainingNS    uint64           `json:"remaining_ns"`
}
