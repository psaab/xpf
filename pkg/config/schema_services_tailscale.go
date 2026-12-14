package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// tailscaleSchema returns the typed-leaf schema for `services tailscale` and
// `interfaces <name> tailscale` (#19578). Returned as a fresh node per call so
// parents never share a mutable map.
func tailscaleSchema() *schemaNode {
	return &schemaNode{
		desc:             "Native Tailscale dataplane termination (tsnet over AF_XDP)",
		packedStatements: true,
		children: map[string]*schemaNode{
			"interface": {
				desc:        "Logical Tailscale tunnel interface name (default ts0)",
				args:        1,
				scalar:      true,
				placeholder: "<interface-name>",
				children:    nil,
			},
			"hostname": {
				desc:        "Node hostname presented to the tailnet",
				args:        1,
				scalar:      true,
				placeholder: "<hostname>",
				children:    nil,
			},
			"auth-key-file": {
				desc:        "Path to file holding tailnet auth key (secretfile)",
				args:        1,
				scalar:      true,
				placeholder: "<path>",
				children:    nil,
			},
			"auth-key": {
				desc:        "Inline tailnet auth key (prefer auth-key-file)",
				args:        1,
				scalar:      true,
				placeholder: "<auth-key>",
				children:    nil,
			},
			"state-dir": {
				desc:        "Directory for persistent Tailscale node state",
				args:        1,
				scalar:      true,
				placeholder: "<directory>",
				children:    nil,
			},
			"login-server": {
				desc:          "Coordination server URL (Tailscale SaaS or Headscale)",
				args:          1,
				placeholder:   "<url>",
				valueType:     ValueString,
				valueDesc:     "HTTP(S) coordination server URL without embedded credentials",
				valueExamples: []string{"https://controlplane.tailscale.com", "https://headscale.example.com"},
				validator:     validateTailscaleLoginServer,
				children:      nil,
			},
			"control-protocol": {
				desc:          "Coordination control protocol (auto, ts2021, http)",
				args:          1,
				scalar:        true,
				placeholder:   "<auto|ts2021|http>",
				valueType:     ValueString,
				valueDesc:     "Control protocol mode (auto, ts2021, or http)",
				valueExamples: []string{"auto", "ts2021", "http"},
				validator:     validateTailscaleControlProtocol,
				children:      nil,
			},
			"ephemeral": {
				desc:     "Register an ephemeral node (in-memory state; deregistered on exit)",
				children: nil,
			},
			"advertise-routes": {
				desc:          "CIDR prefix to advertise to the tailnet as a subnet router",
				args:          1,
				multi:         true,
				placeholder:   "<prefix>",
				valueType:     ValueCIDR,
				valueDesc:     "IPv4 or IPv6 CIDR prefix",
				valueExamples: []string{"10.10.0.0/24", "fd00:10::/48"},
				validator:     validateTailscalePrefix,
				children:      nil,
			},
			"advertise-exit-node": {
				desc:     "Advertise this node as a tailnet exit node (0.0.0.0/0 and ::/0)",
				children: nil,
			},
			"accept-routes": {
				desc:     "Install subnet routes advertised by other tailnet peers",
				children: nil,
			},
			"listen-port": {
				desc:          "UDP transport port claimed directly in AF_XDP (default 41641)",
				args:          1,
				placeholder:   "<port>",
				valueType:     ValueInteger,
				valueDesc:     "UDP port number (1..65535)",
				valueExamples: []string{"41641", "41642"},
				validator:     ValidateInteger(1, 65535),
				children:      nil,
			},
			"transport-address": {
				desc:          "Explicit IPv4 outer transport address for AF_XDP UDP claim",
				args:          1,
				placeholder:   "<ipv4-address>",
				valueType:     ValueIPAddress,
				valueDesc:     "IPv4 address",
				valueExamples: []string{"203.0.113.10", "203.0.113.11"},
				validator:     validateTailscaleIPv4,
				children:      nil,
			},
			"transport-address6": {
				desc:          "Explicit IPv6 outer transport address for AF_XDP UDP claim",
				args:          1,
				placeholder:   "<ipv6-address>",
				valueType:     ValueIPAddress,
				valueDesc:     "IPv6 address",
				valueExamples: []string{"2001:db8::10", "2001:db8::11"},
				validator:     validateTailscaleIPv6,
				children:      nil,
			},
			"routing-instance": {
				desc:        "Routing instance / VRF for tunnel and learned routes",
				args:        1,
				scalar:      true,
				placeholder: "<instance>",
				children:    nil,
			},
			"zone": {
				desc:        "Security zone binding for policy, NAT, and CoS enforcement",
				args:        1,
				scalar:      true,
				placeholder: "<zone-name>",
				children:    nil,
			},
			"no-transport-checksum": {
				desc:     "Zero outer IPv4 UDP checksum on encapped WireGuard datagrams",
				children: nil,
			},
			"redundancy-group": {
				desc:          "HA redundancy group governing active/standby Tailscale gating",
				args:          1,
				placeholder:   "<rg-id>",
				valueType:     ValueInteger,
				valueDesc:     "Redundancy group ID (0..128; 0 = standalone)",
				valueExamples: []string{"1", "2"},
				validator:     ValidateInteger(0, 128),
				children:      nil,
			},
		},
	}
}

func validateTailscaleControlProtocol(raw string) error {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto", "ts2021", "http":
		return nil
	default:
		return fmt.Errorf("invalid control-protocol %q (expected auto, ts2021, or http)", raw)
	}
}

func validateTailscaleLoginServer(raw string) error {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("invalid login-server URL %q (expected http:// or https:// with host)", RedactURL(trimmed))
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("invalid login-server URL %q (embedded credentials, query, and fragment are not permitted)", RedactURL(trimmed))
	}
	return nil
}

func validateTailscalePrefix(raw string) error {
	if _, err := netip.ParsePrefix(strings.TrimSpace(raw)); err != nil {
		return fmt.Errorf("invalid CIDR prefix %q: %w", raw, err)
	}
	return nil
}

func validateTailscaleIPv4(raw string) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || !addr.Is4() {
		return fmt.Errorf("invalid IPv4 address %q", raw)
	}
	return nil
}

func validateTailscaleIPv6(raw string) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || !addr.Is6() || addr.Is4In6() {
		return fmt.Errorf("invalid IPv6 address %q", raw)
	}
	return nil
}
