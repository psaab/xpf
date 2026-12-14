package config

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

const (
	// MinMPLSLocalLabel is the first unreserved 20-bit MPLS label (RFC 3032).
	MinMPLSLocalLabel = 16
	// MaxMPLSLabel is the maximum 20-bit MPLS label (0xfffff = 1048575).
	MaxMPLSLabel = 1048575
	// MaxMPLSStackDepth caps pushed/swapped MPLS label stacks (dataplane DoS guard).
	MaxMPLSStackDepth = 12
)

// ValidateMPLSLocalLabel validates an operator-configurable incoming label (16..=1048575).
func ValidateMPLSLocalLabel(val string) error {
	n, err := strconv.ParseUint(val, 10, 32)
	if err != nil {
		return fmt.Errorf("invalid MPLS local label %q: expected integer %d..%d", val, MinMPLSLocalLabel, MaxMPLSLabel)
	}
	if n < MinMPLSLocalLabel || n > MaxMPLSLabel {
		return fmt.Errorf("MPLS local label %d out of range (%d..%d; 0..15 are reserved)", n, MinMPLSLocalLabel, MaxMPLSLabel)
	}
	return nil
}

// ValidateMPLSOutLabel validates an outgoing MPLS swap label: allows explicit-null
// (0 = IPv4, 2 = IPv6), implicit-null PHP (3), and 16..=1048575. Rejects wire-illegal
// reserved labels (1 = router alert, 4..15) and values > 1048575.
func ValidateMPLSOutLabel(val string) error {
	n, err := strconv.ParseUint(val, 10, 32)
	if err != nil {
		return fmt.Errorf("invalid MPLS outgoing label %q: expected integer 0, 2, 3, or %d..%d", val, MinMPLSLocalLabel, MaxMPLSLabel)
	}
	if n > MaxMPLSLabel {
		return fmt.Errorf("MPLS outgoing label %d out of range (0..%d)", n, MaxMPLSLabel)
	}
	if n == 1 || (n >= 4 && n < MinMPLSLocalLabel) {
		return fmt.Errorf("MPLS outgoing label %d is reserved and wire-illegal (use 0, 2, 3, or %d..%d)", n, MinMPLSLocalLabel, MaxMPLSLabel)
	}
	return nil
}

// ValidateMPLSImpositionLabel validates a label pushed during IP-to-MPLS imposition
// (LSPs and labelled static routes): allows explicit-null (0, 2) and 16..=1048575,
// rejecting implicit-null (3) and wire-illegal reserved labels (1, 4..15).
func ValidateMPLSImpositionLabel(val string) error {
	n, err := strconv.ParseUint(val, 10, 32)
	if err != nil {
		return fmt.Errorf("invalid MPLS imposition label %q: expected integer 0, 2, or %d..%d", val, MinMPLSLocalLabel, MaxMPLSLabel)
	}
	if n > MaxMPLSLabel {
		return fmt.Errorf("MPLS imposition label %d out of range (0..%d)", n, MaxMPLSLabel)
	}
	if n == 1 || n == 3 || (n >= 4 && n < MinMPLSLocalLabel) {
		return fmt.Errorf("MPLS imposition label %d is reserved/implicit-null and cannot be pushed on the wire", n)
	}
	return nil
}

// ValidateMPLSNextHop validates an MPLS next-hop token (`<ip>` or `<ip>@<interface>`).
func ValidateMPLSNextHop(val string) error {
	ipPart := val
	if idx := strings.IndexByte(val, '@'); idx >= 0 {
		ipPart = val[:idx]
		if strings.TrimSpace(val[idx+1:]) == "" {
			return fmt.Errorf("invalid MPLS next-hop %q: empty interface after '@'", val)
		}
	}
	if _, err := netip.ParseAddr(strings.TrimSpace(ipPart)); err != nil {
		return fmt.Errorf("invalid MPLS next-hop IP %q: %w", val, err)
	}
	return nil
}

// ValidateMPLSLSPDestination validates an LSP `to` target as either a bare
// IPv4/IPv6 host address or a valid IPv4/IPv6 CIDR prefix, matching Rust
// prefix-bound LPM imposition parsing (parse_cidr_v4/parse_cidr_v6, #19668).
func ValidateMPLSLSPDestination(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("missing value (expected an IP address or CIDR prefix, e.g. 10.0.0.2 or 10.0.0.0/24)")
	}
	if strings.Contains(trimmed, "/") {
		p, err := netip.ParsePrefix(trimmed)
		if err != nil {
			return fmt.Errorf("invalid LSP destination prefix %q: %w", raw, err)
		}
		if p.Addr().Zone() != "" {
			return fmt.Errorf("invalid LSP destination prefix %q: IPv6 zone is not allowed", raw)
		}
		return nil
	}
	a, err := netip.ParseAddr(trimmed)
	if err != nil {
		return fmt.Errorf("invalid LSP destination address %q: %w", raw, err)
	}
	if a.Zone() != "" {
		return fmt.Errorf("invalid LSP destination address %q: IPv6 zone is not allowed", raw)
	}
	return nil
}

// schemaMPLS defines the configuration hierarchy shared by `protocols mpls`
// and top-level `mpls`.
var schemaMPLS = &schemaNode{
	desc:        "MPLS label switching configuration",
	closedWorld: true,
	children: map[string]*schemaNode{
		"interface": {
			desc:        "Enable MPLS on interface",
			args:        1,
			multi:       true,
			placeholder: "<interface-name>",
			children:    nil,
		},
		"label-switched-path": {
			desc:        "Static MPLS label-switched path (LSP)",
			args:        1,
			placeholder: "<lsp-name>",
			closedWorld: true,
			children: map[string]*schemaNode{
				"to": {
					desc:          "LSP egress destination address or prefix",
					args:          1,
					placeholder:   "<address-or-prefix>",
					valueType:     ValueIPAddress,
					valueExamples: []string{"10.0.0.2", "10.0.0.0/24", "2001:db8::2", "2001:db8:1::/64"},
					validator:     ValidateMPLSLSPDestination,
					children:      nil,
				},
				"next-hop": {
					desc:          "Next-hop gateway for LSP imposition",
					args:          1,
					placeholder:   "<gateway>",
					valueType:     ValueIPAddress,
					valueExamples: []string{"10.0.0.2", "2001:db8::2"},
					validator:     ValidateMPLSNextHop,
					children:      nil,
				},
				"interface": {
					desc:        "Egress interface for LSP",
					args:        1,
					placeholder: "<interface-name>",
					children:    nil,
				},
				"label": {
					desc:          "Outgoing MPLS label stack (outermost first)",
					args:          1,
					multi:         true,
					placeholder:   "<label>",
					valueType:     ValueInteger,
					valueExamples: []string{"100", "200"},
					validator:     ValidateMPLSImpositionLabel,
					children:      nil,
				},
				"out-labels": {
					desc:          "Outgoing MPLS label stack (outermost first)",
					args:          1,
					multi:         true,
					placeholder:   "<label>",
					valueType:     ValueInteger,
					valueExamples: []string{"100", "200"},
					validator:     ValidateMPLSImpositionLabel,
					children:      nil,
				},
				"ttl-mode": {
					desc:          "TTL propagation mode (uniform or pipe)",
					args:          1,
					placeholder:   "<uniform|pipe>",
					valueType:     ValueEnumOf,
					valueExamples: []string{"uniform", "pipe"},
					validator:     ValidateEnum([]string{"uniform", "pipe"}),
					children:      nil,
				},
			},
		},
		"label-route": {
			desc:             "Static MPLS LFIB label route",
			args:             1,
			placeholder:      "<in-label>",
			closedWorld:      true,
			keyValueType:     ValueInteger,
			keyValueDesc:     "Incoming 20-bit MPLS label (16..1048575)",
			keyValueExamples: []string{"100", "1000"},
			keyValidator:     ValidateMPLSLocalLabel,
			children: map[string]*schemaNode{
				"swap": {
					desc:          "Swap incoming label with outgoing label(s); 3 = implicit-null PHP",
					args:          1,
					multi:         true,
					placeholder:   "<out-label>",
					valueType:     ValueInteger,
					valueExamples: []string{"200", "3"},
					validator:     ValidateMPLSOutLabel,
					children:      nil,
				},
				"pop": {
					desc:     "Pop label and route exposed IP payload",
					children: nil,
				},
				"php": {
					desc:     "Penultimate hop popping (pop top label and forward to next-hop)",
					children: nil,
				},
				"vrf": {
					desc:        "Pop bottom-of-stack label and dispatch inner IP into VRF/routing-instance",
					args:        1,
					placeholder: "<routing-instance>",
					children:    nil,
				},
				"table": {
					desc:        "Target routing table for pop disposition (e.g. vrf-a.inet.0)",
					args:        1,
					placeholder: "<table>",
					children:    nil,
				},
				"payload": {
					desc:          "Inner IP payload family (ipv4, ipv6, or any)",
					args:          1,
					placeholder:   "<ipv4|ipv6|any>",
					valueType:     ValueEnumOf,
					valueExamples: []string{"ipv4", "ipv6", "any"},
					validator:     ValidateEnum([]string{"ipv4", "ipv6", "any"}),
					children:      nil,
				},
				"next-hop": {
					desc:          "Egress next-hop gateway (repeated for ECMP/WCMP)",
					args:          1,
					multi:         true,
					placeholder:   "<gateway>",
					valueType:     ValueIPAddress,
					valueExamples: []string{"10.0.0.2", "2001:db8::2"},
					validator:     ValidateMPLSNextHop,
					children:      nil,
				},
				"interface": {
					desc:        "Explicit egress interface",
					args:        1,
					multi:       true,
					placeholder: "<interface-name>",
					children:    nil,
				},
				"weight": {
					desc:          "Optional WCMP weight per next-hop (1..65535)",
					args:          1,
					multi:         true,
					placeholder:   "<weight>",
					valueType:     ValueInteger,
					valueExamples: []string{"1", "4"},
					validator:     ValidateInteger(1, 65535),
					children:      nil,
				},
				"ttl-mode": {
					desc:          "TTL propagation mode (uniform or pipe)",
					args:          1,
					placeholder:   "<uniform|pipe>",
					valueType:     ValueEnumOf,
					valueExamples: []string{"uniform", "pipe"},
					validator:     ValidateEnum([]string{"uniform", "pipe"}),
					children:      nil,
				},
				"exp": {
					desc:          "CoS EXP/TC remark value (0..7)",
					args:          1,
					placeholder:   "<0..7>",
					valueType:     ValueInteger,
					valueExamples: []string{"0", "5"},
					validator:     ValidateInteger(0, 7),
					children:      nil,
				},
			},
		},
	},
}

// staticRouteLabelSchemaNode defines the `label [ ... ]` leaf for IP-to-MPLS
// imposition on `routing-options static route <prefix>`.
func staticRouteLabelSchemaNode() *schemaNode {
	return &schemaNode{
		desc:          "Outgoing MPLS label stack to impose (outermost first)",
		args:          1,
		multi:         true,
		placeholder:   "<label>",
		valueType:     ValueInteger,
		valueExamples: []string{"100", "1000"},
		validator:     ValidateMPLSImpositionLabel,
		children:      nil,
	}
}
