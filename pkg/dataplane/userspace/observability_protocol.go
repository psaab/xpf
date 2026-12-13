package userspace

// Go wire mirror of userspace-dp/src/protocol/observability.rs (#19586).

// ObservabilityControlRequest wraps capture, stage-trace, and cycle-profiler
// control verbs on the shared control socket.
type ObservabilityControlRequest struct {
	Action  string                 `json:"action,omitempty"`
	Capture *CaptureControlRequest `json:"capture,omitempty"`
	Trace   *TraceControlRequest   `json:"trace,omitempty"`
	Profile *ProfileControlRequest `json:"profile,omitempty"`
}

// CaptureControlRequest configures or drains an in-dataplane AF_XDP capture.
type CaptureControlRequest struct {
	SessionID   uint64  `json:"session_id,omitempty"`
	Interface   string  `json:"interface,omitempty"`
	Ifindexes   []int32 `json:"ifindexes,omitempty"`
	Direction   string  `json:"direction,omitempty"`
	Snaplen     uint16  `json:"snaplen,omitempty"`
	MaxPackets  uint64  `json:"max_packets,omitempty"`
	TimeoutSecs uint64  `json:"timeout_secs,omitempty"`
	DrainMax    uint32  `json:"drain_max,omitempty"`
	Protocol    string  `json:"protocol,omitempty"`
	Host        string  `json:"host,omitempty"`
	SrcPrefix   string  `json:"src_prefix,omitempty"`
	DstPrefix   string  `json:"dst_prefix,omitempty"`
	Port        uint16  `json:"port,omitempty"`
	SrcPort     uint16  `json:"src_port,omitempty"`
	DstPort     uint16  `json:"dst_port,omitempty"`
}

// TraceControlRequest configures an on-demand per-packet stage trace.
type TraceControlRequest struct {
	Interface      string `json:"interface,omitempty"`
	IngressIfindex int32  `json:"ingress_ifindex,omitempty"`
	Zone           string `json:"zone,omitempty"`
	Protocol       string `json:"protocol,omitempty"`
	SrcPrefix      string `json:"src_prefix,omitempty"`
	DstPrefix      string `json:"dst_prefix,omitempty"`
	SrcPort        uint16 `json:"src_port,omitempty"`
	DstPort        uint16 `json:"dst_port,omitempty"`
	MaxPackets     uint32 `json:"max_packets,omitempty"`
	TimeoutSecs    uint64 `json:"timeout_secs,omitempty"`
}

// ProfileControlRequest configures the armable per-stage RDTSCP cycle profiler.
type ProfileControlRequest struct {
	Stride      uint32 `json:"stride,omitempty"`
	TimeoutSecs uint64 `json:"timeout_secs,omitempty"`
	Reset       bool   `json:"reset,omitempty"`
}

// ObservabilityControlResponse carries the helper's reply for observability verbs.
type ObservabilityControlResponse struct {
	Capture *CaptureControlResponse `json:"capture,omitempty"`
	Trace   *TraceControlResponse   `json:"trace,omitempty"`
	Profile *ProfileControlResponse `json:"profile,omitempty"`
}

// CapturePacketWire is one captured packet drained from a worker SPSC ring.
type CapturePacketWire struct {
	TsSec     uint64 `json:"ts_sec"`
	TsNsec    uint32 `json:"ts_nsec"`
	Ifindex   int32  `json:"ifindex"`
	Interface string `json:"interface,omitempty"`
	QueueID   uint32 `json:"queue_id"`
	Direction string `json:"direction"`
	LinkType  uint16 `json:"link_type"`
	OrigLen   uint16 `json:"orig_len"`
	DataHex   string `json:"data_hex,omitempty"`
}

// CaptureControlResponse reports capture state and any drained packets.
type CaptureControlResponse struct {
	SessionID      uint64              `json:"session_id"`
	Armed          bool                `json:"armed"`
	CapturedTotal  uint64              `json:"captured_total"`
	DroppedTotal   uint64              `json:"dropped_total"`
	PendingPackets uint64              `json:"pending_packets"`
	MaxPackets     uint64              `json:"max_packets"`
	Snaplen        uint16              `json:"snaplen"`
	RemainingMs    uint64              `json:"remaining_ms"`
	Packets        []CapturePacketWire `json:"packets,omitempty"`
}

// TraceStageWire is one ordered pipeline decision in a traced packet.
type TraceStageWire struct {
	Stage    string `json:"stage"`
	Outcome  string `json:"outcome"`
	DetailA  uint32 `json:"detail_a,omitempty"`
	DetailB  uint32 `json:"detail_b,omitempty"`
	DetailC  uint32 `json:"detail_c,omitempty"`
	DetailIP string `json:"detail_ip,omitempty"`
}

// TraceRecordWire is one traced packet's full stage-by-stage verdict chain.
type TraceRecordWire struct {
	Seq              uint64           `json:"seq"`
	TimestampNs      uint64           `json:"timestamp_ns"`
	WorkerID         uint32           `json:"worker_id"`
	IngressIfindex   int32            `json:"ingress_ifindex"`
	IngressInterface string           `json:"ingress_interface,omitempty"`
	IngressQueue     uint32           `json:"ingress_queue"`
	VLANID           uint16           `json:"vlan_id,omitempty"`
	IngressZone      string           `json:"ingress_zone,omitempty"`
	EgressZone       string           `json:"egress_zone,omitempty"`
	Protocol         uint8            `json:"protocol"`
	PktLen           uint16           `json:"pkt_len"`
	SrcIP            string           `json:"src_ip"`
	DstIP            string           `json:"dst_ip"`
	SrcPort          uint16           `json:"src_port"`
	DstPort          uint16           `json:"dst_port"`
	NATApplied       bool             `json:"nat_applied,omitempty"`
	NATKind          string           `json:"nat_kind,omitempty"`
	NATRuleID        uint32           `json:"nat_rule_id,omitempty"`
	NATSrcIP         string           `json:"nat_src_ip,omitempty"`
	NATDstIP         string           `json:"nat_dst_ip,omitempty"`
	NATSrcPort       uint16           `json:"nat_src_port,omitempty"`
	NATDstPort       uint16           `json:"nat_dst_port,omitempty"`
	SessionHit       bool             `json:"session_hit,omitempty"`
	SessionID        uint64           `json:"session_id,omitempty"`
	PolicyID         uint32           `json:"policy_id,omitempty"`
	FIBTableID       uint32           `json:"fib_table_id,omitempty"`
	FIBNextHop       string           `json:"fib_nexthop,omitempty"`
	EgressIfindex    int32            `json:"egress_ifindex"`
	EgressInterface  string           `json:"egress_interface,omitempty"`
	EgressCoSQueue   uint8            `json:"egress_cos_queue"`
	Verdict          string           `json:"verdict"`
	DropReason       string           `json:"drop_reason,omitempty"`
	Stages           []TraceStageWire `json:"stages,omitempty"`
}

// TraceControlResponse reports trace session state and captured records.
type TraceControlResponse struct {
	SessionID       uint64            `json:"session_id"`
	Armed           bool              `json:"armed"`
	MaxPackets      uint32            `json:"max_packets"`
	CapturedPackets uint32            `json:"captured_packets"`
	RemainingMs     uint64            `json:"remaining_ms"`
	Records         []TraceRecordWire `json:"records,omitempty"`
}

// ProfileStageWire is one stage's overhead-corrected cycle/ns attribution.
type ProfileStageWire struct {
	Stage           string  `json:"stage"`
	Calls           uint64  `json:"calls"`
	Packets         uint64  `json:"packets"`
	RawCycles       uint64  `json:"raw_cycles"`
	CorrectedCycles uint64  `json:"corrected_cycles"`
	CyclesPerPkt    float64 `json:"cycles_per_pkt"`
	NsPerPkt        float64 `json:"ns_per_pkt"`
	CPUSharePct     float64 `json:"cpu_share_pct"`
}

// ProfileControlResponse reports the helper's per-stage cycle profiler snapshot.
type ProfileControlResponse struct {
	Armed                 bool               `json:"armed"`
	Generation            uint64             `json:"generation"`
	Stride                uint32             `json:"stride"`
	ClockSource           string             `json:"clock_source"`
	Unit                  string             `json:"unit"`
	TSCGHz                float64            `json:"tsc_ghz"`
	BracketOverheadCycles uint64             `json:"bracket_overhead_cycles"`
	RemainingMs           uint64             `json:"remaining_ms"`
	TotalCyclesPerPkt     float64            `json:"total_cycles_per_pkt"`
	TotalNsPerPkt         float64            `json:"total_ns_per_pkt"`
	Stages                []ProfileStageWire `json:"stages,omitempty"`
}
