package config

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

const DefaultTailscaleListenPort = 41641

// compileTailscale compiles a `services tailscale` or `interfaces <name> tailscale`
// AST block into a TailscaleConfig (#19578).
func compileTailscale(node *Node, dst **TailscaleConfig, defaultIface string) error {
	if node == nil {
		return nil
	}
	if *dst == nil {
		*dst = &TailscaleConfig{
			Interface:  defaultIface,
			ListenPort: DefaultTailscaleListenPort,
		}
	}
	tc := *dst
	if tc.Interface == "" {
		tc.Interface = defaultIface
	}
	if tc.Interface == "" {
		tc.Interface = "ts0"
	}
	if tc.ListenPort == 0 {
		tc.ListenPort = DefaultTailscaleListenPort
	}

	rawChildren := node.Children
	// Support inline packed statement form (e.g. `set services tailscale ephemeral`).
	if len(node.Keys) > 1 {
		synthetic := &Node{Keys: append([]string(nil), node.Keys[1:]...), Line: node.Line, Column: node.Column}
		rawChildren = append([]*Node{synthetic}, rawChildren...)
	}
	children := expandFlatRun(rawChildren, tailscaleSchema())

	seenRoutes := make(map[string]bool, len(tc.AdvertiseRoutes))
	for _, r := range tc.AdvertiseRoutes {
		seenRoutes[r] = true
	}

	for _, c := range children {
		if len(c.Keys) == 0 {
			continue
		}
		switch c.Keys[0] {
		case "interface":
			if v := strings.TrimSpace(nodeVal(c)); v != "" {
				tc.Interface = v
			}
		case "hostname":
			tc.Hostname = strings.TrimSpace(nodeVal(c))
		case "auth-key-file":
			tc.AuthKeyFile = strings.TrimSpace(nodeVal(c))
		case "auth-key":
			tc.AuthKey = NewSecret(strings.TrimSpace(nodeVal(c)))
		case "state-dir":
			tc.StateDir = strings.TrimSpace(nodeVal(c))
		case "login-server":
			v := strings.TrimSpace(nodeVal(c))
			if v == "" {
				continue
			}
			if err := validateTailscaleLoginServer(v); err != nil {
				return fmt.Errorf("tailscale login-server: %w", err)
			}
			tc.LoginServer = v
		case "control-protocol":
			v := strings.ToLower(strings.TrimSpace(nodeVal(c)))
			if err := validateTailscaleControlProtocol(v); err != nil {
				return fmt.Errorf("tailscale control-protocol: %w", err)
			}
			tc.ControlProtocol = v
		case "ephemeral":
			tc.Ephemeral = true
		case "advertise-routes":
			vals := tailscaleMultiValues(c)
			for _, raw := range vals {
				pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
				if err != nil {
					return fmt.Errorf("tailscale advertise-routes %q: %w", raw, err)
				}
				canon := pfx.Masked().String()
				if !seenRoutes[canon] {
					seenRoutes[canon] = true
					tc.AdvertiseRoutes = append(tc.AdvertiseRoutes, canon)
				}
			}
		case "advertise-exit-node":
			tc.AdvertiseExitNode = true
		case "accept-routes":
			tc.AcceptRoutes = true
		case "listen-port":
			raw := strings.TrimSpace(nodeVal(c))
			if raw == "" {
				continue
			}
			p, err := strconv.Atoi(raw)
			if err != nil || p < 1 || p > 65535 {
				return fmt.Errorf("tailscale listen-port %q: expected 1..65535", raw)
			}
			tc.ListenPort = p
		case "transport-address":
			v := strings.TrimSpace(nodeVal(c))
			if v == "" {
				continue
			}
			if err := validateTailscaleIPv4(v); err != nil {
				return fmt.Errorf("tailscale transport-address: %w", err)
			}
			tc.TransportAddress = v
		case "transport-address6":
			v := strings.TrimSpace(nodeVal(c))
			if v == "" {
				continue
			}
			if err := validateTailscaleIPv6(v); err != nil {
				return fmt.Errorf("tailscale transport-address6: %w", err)
			}
			tc.TransportAddress6 = v
		case "routing-instance":
			tc.RoutingInstance = strings.TrimSpace(nodeVal(c))
		case "zone":
			tc.Zone = strings.TrimSpace(nodeVal(c))
		case "no-transport-checksum":
			tc.NoTransportChecksum = true
		case "redundancy-group":
			raw := strings.TrimSpace(nodeVal(c))
			if raw == "" {
				continue
			}
			rg, err := strconv.Atoi(raw)
			if err != nil || rg < 0 || rg > 128 {
				return fmt.Errorf("tailscale redundancy-group %q: expected 0..128", raw)
			}
			tc.RedundancyGroup = rg
		}
	}

	if tc.Hostname == "" {
		tc.Hostname = tc.Interface
	}
	return nil
}

func tailscaleMultiValues(c *Node) []string {
	if c == nil {
		return nil
	}
	var out []string
	if len(c.Keys) > 1 {
		out = append(out, c.Keys[1:]...)
	}
	for _, ch := range c.Children {
		if len(ch.Keys) > 0 {
			out = append(out, ch.Keys...)
		}
	}
	return out
}
