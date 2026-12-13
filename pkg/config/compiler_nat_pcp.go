package config

import (
	"fmt"
	"net/netip"
	"strconv"
)

const (
	defaultPCPListenPort    = 5351
	defaultPCPMinLifetime   = 120
	defaultPCPMaxLifetime   = 86400
	defaultPCPMaxMappings   = 32
	defaultPCPRatePerClient = 4
	defaultPCPRateGlobal    = 2000
)

func compileNATPCP(node *Node, sec *SecurityConfig) error {
	if sec.NAT.PCP == nil {
		sec.NAT.PCP = &PCPConfig{
			Enabled:       true,
			ListenPort:    defaultPCPListenPort,
			MinLifetime:   defaultPCPMinLifetime,
			MaxLifetime:   defaultPCPMaxLifetime,
			AllowPeer:     true,
			MaxMappings:   defaultPCPMaxMappings,
			RatePerClient: defaultPCPRatePerClient,
			RateGlobal:    defaultPCPRateGlobal,
		}
	}
	p := sec.NAT.PCP
	for _, child := range node.Children {
		switch child.Name() {
		case "disable":
			p.Disable = true
			p.Enabled = false
		case "listen-port":
			v, err := parsePCPInt(child, 1, 65535)
			if err != nil {
				return fmt.Errorf("listen-port: %w", err)
			}
			p.ListenPort = v
		case "listen-interface":
			p.ListenInterfaces = append(p.ListenInterfaces, collectMultiValues(child)...)
		case "listen-vrf":
			p.ListenVRFs = append(p.ListenVRFs, collectMultiValues(child)...)
		case "min-lifetime":
			v, err := parsePCPInt(child, 1, 86400)
			if err != nil {
				return fmt.Errorf("min-lifetime: %w", err)
			}
			p.MinLifetime = v
		case "max-lifetime":
			v, err := parsePCPInt(child, 1, 86400)
			if err != nil {
				return fmt.Errorf("max-lifetime: %w", err)
			}
			p.MaxLifetime = v
		case "allow-third-party":
			p.AllowThirdParty = true
		case "third-party-allowed-prefix":
			for _, raw := range collectMultiValues(child) {
				if _, err := parsePCPPrefix(raw); err != nil {
					return fmt.Errorf("third-party-allowed-prefix %q: %w", raw, err)
				}
				p.ThirdPartyPrefixes = append(p.ThirdPartyPrefixes, raw)
			}
		case "allow-peer":
			p.AllowPeer = true
			p.DisablePeer = false
		case "disable-peer":
			p.AllowPeer = false
			p.DisablePeer = true
		case "max-mappings-per-subscriber":
			v, err := parsePCPInt(child, 1, 65535)
			if err != nil {
				return fmt.Errorf("max-mappings-per-subscriber: %w", err)
			}
			p.MaxMappings = v
		case "rate-limit-per-client":
			v, err := parsePCPInt(child, 0, 100000)
			if err != nil {
				return fmt.Errorf("rate-limit-per-client: %w", err)
			}
			p.RatePerClient = v
			p.RatePerClientSet = true
		case "rate-limit-global":
			v, err := parsePCPInt(child, 0, 1000000)
			if err != nil {
				return fmt.Errorf("rate-limit-global: %w", err)
			}
			p.RateGlobal = v
			p.RateGlobalSet = true
		default:
			return fmt.Errorf("unknown pcp statement %q", child.Name())
		}
	}
	if p.MinLifetime > p.MaxLifetime {
		return fmt.Errorf("min-lifetime (%d) must not exceed max-lifetime (%d)", p.MinLifetime, p.MaxLifetime)
	}
	return nil
}

func parsePCPInt(n *Node, minVal, maxVal int) (int, error) {
	if len(n.Keys) < 2 {
		return 0, fmt.Errorf("missing integer value")
	}
	if len(n.Keys) > 2 {
		return 0, fmt.Errorf("unexpected trailing token %q", n.Keys[2])
	}
	v, err := strconv.Atoi(n.Keys[1])
	if err != nil {
		return 0, fmt.Errorf("invalid integer %q: %w", n.Keys[1], err)
	}
	if v < minVal || v > maxVal {
		return 0, fmt.Errorf("value %d out of range [%d..%d]", v, minVal, maxVal)
	}
	return v, nil
}

func collectMultiValues(n *Node) []string {
	var out []string
	if len(n.Keys) > 1 {
		out = append(out, n.Keys[1:]...)
	}
	for _, c := range n.Children {
		if len(c.Keys) > 0 {
			out = append(out, c.Keys...)
		}
	}
	return out
}

func parsePCPPrefix(raw string) (netip.Prefix, error) {
	if pfx, err := netip.ParsePrefix(raw); err == nil {
		return pfx, nil
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	return netip.Prefix{}, fmt.Errorf("invalid CIDR prefix or IP address")
}
