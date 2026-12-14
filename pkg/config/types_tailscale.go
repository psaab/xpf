package config

import (
	"encoding/json"
	"net/netip"
	"sort"
)

// TailscaleConfig holds native Tailscale node termination settings (#19578).
// Configurable under `services tailscale { ... }` or `interfaces <name> tailscale { ... }`.
type TailscaleConfig struct {
	// Interface names the logical Tailscale tunnel interface (default "ts0").
	Interface string
	// Hostname is the node name presented to the tailnet (defaults to Interface).
	Hostname string
	// AuthKeyFile is a path to a file containing the tailnet auth key
	// (preferred over inline AuthKey so config files stay secret-free).
	AuthKeyFile string
	// AuthKey is an optional inline tailnet auth key (redacted on JSON/YAML marshal).
	AuthKey Secret
	// StateDir persists node identity (keys, peer state, DERP cache) across restarts.
	StateDir string
	// LoginServer is the coordination server URL (empty = Tailscale SaaS, or a
	// self-hosted Headscale / local lab control server URL).
	LoginServer string
	// ControlProtocol selects the coordination wire protocol: "" / "auto"
	// (default, auto-detects ts2021 vs lab HTTP), "ts2021" (Tailscale/Headscale
	// Noise IK + HTTP/2), or "http" (legacy lab JSON endpoints).
	ControlProtocol string
	// Ephemeral registers a throwaway node (in-memory state; deregistered on stop).
	Ephemeral bool
	// AdvertiseRoutes are CIDR prefixes this node advertises as a subnet router.
	AdvertiseRoutes []string
	// AdvertiseExitNode advertises 0.0.0.0/0 and ::/0 as a tailnet exit node.
	AdvertiseExitNode bool
	// AcceptRoutes installs subnet routes advertised by other tailnet peers.
	AcceptRoutes bool
	// ListenPort is the fixed UDP transport port claimed in AF_XDP (default 41641).
	ListenPort int
	// TransportAddress is the explicit IPv4 outer transport address for AF_XDP claims.
	TransportAddress string
	// TransportAddress6 is the explicit IPv6 outer transport address for AF_XDP claims.
	TransportAddress6 string
	// RoutingInstance binds the tunnel and its routes to a named routing-instance / VRF.
	RoutingInstance string
	// Zone binds the tunnel interface to a security zone for policy/NAT/CoS enforcement.
	Zone string
	// NoTransportChecksum zeros the outer IPv4 UDP checksum on encapped WG datagrams.
	NoTransportChecksum bool
	// RedundancyGroup is the HA redundancy-group ID governing active/standby gating (0 = standalone).
	RedundancyGroup int
}

// MarshalJSON redacts any embedded credentials in LoginServer via RedactURL (#6733/#19578).
func (t TailscaleConfig) MarshalJSON() ([]byte, error) {
	type tailscaleConfigAlias TailscaleConfig
	cp := tailscaleConfigAlias(t)
	cp.LoginServer = RedactURL(cp.LoginServer)
	return json.Marshal(cp)
}

// EffectiveTailscaleConfig resolves the active Tailscale configuration from
// either `services tailscale` or an `interfaces <name> tailscale` block.
// When both exist, `services tailscale` takes precedence unless unset.
// Interface map keys are sorted so selection is deterministic.
func (c *Config) EffectiveTailscaleConfig() *TailscaleConfig {
	if c == nil {
		return nil
	}
	if c.Services.Tailscale != nil {
		return c.Services.Tailscale
	}
	if len(c.Interfaces.Interfaces) == 0 {
		return nil
	}
	names := make([]string, 0, len(c.Interfaces.Interfaces))
	for name := range c.Interfaces.Interfaces {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ifc := c.Interfaces.Interfaces[name]
		if ifc != nil && ifc.Tailscale != nil && !ifc.Disable {
			return ifc.Tailscale
		}
	}
	return nil
}

// EffectiveAdvertisePrefixes returns the deduplicated, masked prefixes this
// node advertises, expanding AdvertiseExitNode into 0.0.0.0/0 and ::/0.
func (t *TailscaleConfig) EffectiveAdvertisePrefixes() []netip.Prefix {
	if t == nil {
		return nil
	}
	seen := make(map[netip.Prefix]bool, len(t.AdvertiseRoutes)+2)
	out := make([]netip.Prefix, 0, len(t.AdvertiseRoutes)+2)
	add := func(p netip.Prefix) {
		p = p.Masked()
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, raw := range t.AdvertiseRoutes {
		if p, err := netip.ParsePrefix(raw); err == nil {
			add(p)
		}
	}
	if t.AdvertiseExitNode {
		add(netip.MustParsePrefix("0.0.0.0/0"))
		add(netip.MustParsePrefix("::/0"))
	}
	return out
}
