package lb

import "fmt"

// VIPNotFoundError is returned when a health agent syncs backends for a VIP
// that is not defined in committed config (REST maps to 404).
type VIPNotFoundError struct {
	VIP string
}

func (e *VIPNotFoundError) Error() string {
	return fmt.Sprintf("no load-balancer vip %q in config", e.VIP)
}

// AgentNotFoundError is returned when unregistering or referencing an unknown
// health agent (REST maps to 404 on DELETE, 400 on sync).
type AgentNotFoundError struct {
	Agent string
}

func (e *AgentNotFoundError) Error() string {
	return fmt.Sprintf("no load-balancer agent %q", e.Agent)
}

// DataplanePushError wraps a dataplane sync failure (REST maps to 502 Bad Gateway).
type DataplanePushError struct {
	Err error
}

func (e *DataplanePushError) Error() string {
	return fmt.Sprintf("dataplane LB sync failed: %v", e.Err)
}

func (e *DataplanePushError) Unwrap() error {
	return e.Err
}

// BackendInput is one backend entry pushed by an external health agent.
type BackendInput struct {
	Address    string `json:"address"`
	Weight     uint16 `json:"weight"`
	TargetPort uint16 `json:"target_port,omitempty"`
	MAC        string `json:"mac,omitempty"`
	Drain      bool   `json:"drain,omitempty"`
}

// AgentInfo is the API/CLI view of one registered external health agent.
type AgentInfo struct {
	Name       string `json:"name"`
	TTLSeconds int    `json:"ttl_seconds"`
	ExpiresAt  string `json:"expires_at,omitempty"`
	Backends   int    `json:"backends"`
	VIPs       int    `json:"vips"`
}

// Program is the compiled, family-tagged LB program pushed to userspace-dp.
type Program struct {
	VIPs []ProgramVIP `json:"vips"`
}

// ProgramVIP is one VIP in the pushed dataplane program.
type ProgramVIP struct {
	Name            string           `json:"name"`
	Address         string           `json:"address"`
	Protocol        string           `json:"protocol"`
	Port            uint16           `json:"port"`
	Mode            string           `json:"mode"`
	EncapSource     string           `json:"encap_source,omitempty"`
	SNATSource      string           `json:"snat_source,omitempty"`
	RedundancyGroup int32            `json:"redundancy_group,omitempty"`
	Backends        []ProgramBackend `json:"backends"`
}

// ProgramBackend is one resolved backend in the pushed dataplane program.
type ProgramBackend struct {
	Address       string `json:"address"`
	Weight        uint16 `json:"weight"`
	TargetPort    uint16 `json:"target_port,omitempty"`
	MAC           string `json:"mac,omitempty"`
	EgressIfIndex int32  `json:"egress_ifindex,omitempty"`
}

// DataplaneStats mirrors the live per-VIP/per-backend counters from userspace-dp.
type DataplaneStats struct {
	VIPs               []DataplaneVIPStat `json:"vips,omitempty"`
	DNATSessionsActive uint64             `json:"dnat_sessions_active"`
}

type DataplaneVIPStat struct {
	Name     string                 `json:"name"`
	Address  string                 `json:"address"`
	Protocol string                 `json:"protocol"`
	Port     uint16                 `json:"port"`
	Mode     string                 `json:"mode"`
	Backends []DataplaneBackendStat `json:"backends,omitempty"`
}

type DataplaneBackendStat struct {
	Address     string `json:"address"`
	Weight      uint16 `json:"weight"`
	TargetPort  uint16 `json:"target_port,omitempty"`
	Packets     uint64 `json:"packets"`
	Bytes       uint64 `json:"bytes"`
	Connections uint64 `json:"connections"`
}

// StateSnapshot is the unified observability view for REST (`GET /api/v1/state/lb`),
// CLI (`show services load-balancer`), and Prometheus metrics.
type StateSnapshot struct {
	Enabled            bool       `json:"enabled"`
	DataplaneStatsOK   bool       `json:"dataplane_stats_ok"`
	DNATDrainPending   bool       `json:"dnat_drain_pending,omitempty"`
	DNATSessionsActive uint64     `json:"dnat_sessions_active"`
	AgentsActive       int        `json:"agents_active"`
	VIPs               []VIPState `json:"vips,omitempty"`
}

// VIPState is one configured VIP with its effective backends and counters.
type VIPState struct {
	Name            string         `json:"name"`
	Address         string         `json:"address"`
	Protocol        string         `json:"protocol"`
	Port            uint16         `json:"port"`
	Mode            string         `json:"mode"`
	EncapSource     string         `json:"encap_source,omitempty"`
	SNATSource      string         `json:"snat_source,omitempty"`
	RedundancyGroup int            `json:"redundancy_group,omitempty"`
	Source          string         `json:"source"` // "health-agent" | "static-seed" | "empty"
	Backends        []BackendState `json:"backends,omitempty"`
}

// BackendState is one backend's effective state and dataplane counters.
type BackendState struct {
	Address          string `json:"address"`
	Weight           uint16 `json:"weight"`
	TargetPort       uint16 `json:"target_port,omitempty"`
	Drained          bool   `json:"drained"`
	StatsUnavailable bool   `json:"stats_unavailable,omitempty"`
	Packets          uint64 `json:"packets"`
	Bytes            uint64 `json:"bytes"`
	Connections      uint64 `json:"connections"`
}
