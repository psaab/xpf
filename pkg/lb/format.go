package lb

import (
	"fmt"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

// StateFromConfig builds a fallback StateSnapshot directly from committed
// config when the daemon LB manager is unavailable.
func StateFromConfig(cfg *config.LoadBalancerConfig) StateSnapshot {
	if cfg == nil || len(cfg.VIPs) == 0 {
		return StateSnapshot{}
	}
	state := StateSnapshot{
		Enabled: len(cfg.VIPs) > 0,
	}
	names := make([]string, 0, len(cfg.VIPs))
	for name := range cfg.VIPs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		v := cfg.VIPs[name]
		if v == nil {
			continue
		}
		vs := VIPState{
			Name:            v.Name,
			Address:         v.Address,
			Protocol:        v.Protocol,
			Port:            uint16(v.Port),
			Mode:            v.Mode,
			EncapSource:     v.EncapSource,
			SNATSource:      v.SNATSource,
			RedundancyGroup: v.RedundancyGroup,
			Source:          "static-seed",
		}
		for _, b := range v.Backends {
			w := b.EffectiveWeight()
			vs.Backends = append(vs.Backends, BackendState{
				Address:          b.Address,
				Weight:           w,
				TargetPort:       uint16(b.TargetPort),
				Drained:          w == 0,
				StatsUnavailable: true,
			})
		}
		state.VIPs = append(state.VIPs, vs)
	}
	return state
}

// FormatState renders `show services load-balancer [summary]` identically across
// local console CLI and remote gRPC CLI.
func FormatState(state StateSnapshot, summary bool) string {
	if !state.Enabled || len(state.VIPs) == 0 {
		return "No load-balancer VIPs configured\n"
	}
	var b strings.Builder
	if state.DataplaneStatsOK {
		fmt.Fprintf(&b, "Maglev L4 Load Balancer: %d VIP(s), %d active health agent(s), %d active DNAT session(s)\n",
			len(state.VIPs), state.AgentsActive, state.DNATSessionsActive)
	} else {
		fmt.Fprintf(&b, "Maglev L4 Load Balancer: %d VIP(s), %d active health agent(s), active DNAT sessions: unavailable\n",
			len(state.VIPs), state.AgentsActive)
	}
	if summary {
		fmt.Fprintf(&b, "%-20s %-39s %-6s %-6s %-10s %-12s %s\n",
			"VIP", "Address", "Proto", "Port", "Mode", "Source", "Backends")
		for _, v := range state.VIPs {
			live := 0
			for _, be := range v.Backends {
				if !be.Drained && be.Weight > 0 {
					live++
				}
			}
			fmt.Fprintf(&b, "%-20s %-39s %-6s %-6d %-10s %-12s %d/%d live\n",
				v.Name, v.Address, v.Protocol, v.Port, v.Mode, v.Source, live, len(v.Backends))
		}
		return b.String()
	}

	for _, v := range state.VIPs {
		fmt.Fprintf(&b, "\nVIP: %s (%s %s:%d, mode=%s, source=%s",
			v.Name, v.Protocol, v.Address, v.Port, v.Mode, v.Source)
		if v.EncapSource != "" {
			fmt.Fprintf(&b, ", encap-source=%s", v.EncapSource)
		}
		if v.SNATSource != "" {
			fmt.Fprintf(&b, ", snat-source=%s", v.SNATSource)
		}
		if v.RedundancyGroup > 0 {
			fmt.Fprintf(&b, ", rg=%d", v.RedundancyGroup)
		}
		b.WriteString(")\n")
		if len(v.Backends) == 0 {
			b.WriteString("  (no backends)\n")
			continue
		}
		fmt.Fprintf(&b, "  %-39s %-7s %-6s %-8s %-12s %-14s %s\n",
			"Backend", "Weight", "Port", "State", "Packets", "Bytes", "Connections")
		for _, be := range v.Backends {
			beState := "active"
			if be.Drained || be.Weight == 0 {
				beState = "draining"
			}
			portStr := "-"
			if be.TargetPort > 0 {
				portStr = fmt.Sprintf("%d", be.TargetPort)
			}
			if state.DataplaneStatsOK && !be.StatsUnavailable {
				fmt.Fprintf(&b, "  %-39s %-7d %-6s %-8s %-12d %-14d %d\n",
					be.Address, be.Weight, portStr, beState, be.Packets, be.Bytes, be.Connections)
			} else {
				fmt.Fprintf(&b, "  %-39s %-7d %-6s %-8s %-12s %-14s %s\n",
					be.Address, be.Weight, portStr, beState, "unavailable", "unavailable", "unavailable")
			}
		}
	}
	return b.String()
}

// FormatAgents renders `show services load-balancer agents` identically across
// local console CLI and remote gRPC CLI.
func FormatAgents(agents []AgentInfo) string {
	if len(agents) == 0 {
		return "No load-balancer health agents registered\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%-24s %-8s %-6s %-10s %s\n", "Agent", "TTL(s)", "VIPs", "Backends", "Expires At")
	for _, a := range agents {
		exp := a.ExpiresAt
		if exp == "" {
			exp = "never"
		}
		fmt.Fprintf(&b, "%-24s %-8d %-6d %-10d %s\n", a.Name, a.TTLSeconds, a.VIPs, a.Backends, exp)
	}
	return b.String()
}
