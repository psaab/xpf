package config

// LoadBalancerConfig holds `services load-balancer` VIP definitions (#19580).
type LoadBalancerConfig struct {
	VIPs map[string]*LoadBalancerVIP
}

// LoadBalancerVIP is one L4 load-balancer service keyed by (address, protocol, port).
type LoadBalancerVIP struct {
	Name            string
	Address         string // IPv4 or IPv6 address
	Protocol        string // "tcp" | "udp"
	Port            int    // 1..65535
	Mode            string // "dsr-l2" | "dsr-encap" | "dnat"
	EncapSource     string // outer source IP for dsr-encap (must match VIP family)
	SNATSource      string // optional SNAT source IP for dnat (must match VIP family)
	RedundancyGroup int    // optional HA RG ownership binding (0 = standalone/always active)
	Backends        []*LoadBalancerBackend
}

// LoadBalancerBackend is one static backend seed for a VIP.
type LoadBalancerBackend struct {
	Address    string // backend IPv4/IPv6 matching VIP family
	Weight     int    // 0 = graceful drain; default 100
	HasWeight  bool   `json:"-"` // distinguishes explicit weight 0 from omitted
	TargetPort int    // optional DNAT target port (0 = preserve VIP port)
	MAC        string // optional static backend MAC for DSR-L2
	Interface  string // optional egress interface hint
	Drain      bool   // true forces effective weight 0 (graceful drain)
}

// EffectiveWeight returns the backend's Maglev weight (0 when drained).
func (b *LoadBalancerBackend) EffectiveWeight() uint16 {
	if b == nil || b.Drain {
		return 0
	}
	if !b.HasWeight {
		return 100
	}
	if b.Weight < 0 {
		return 0
	}
	if b.Weight > 65535 {
		return 65535
	}
	return uint16(b.Weight)
}
