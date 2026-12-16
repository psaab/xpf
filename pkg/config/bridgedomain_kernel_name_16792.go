package config

import (
	"fmt"
	"sort"
)

const bridgeDevicePrefix = "br-"

// bridgeDomainBridgeDeviceNameIssue reports an invalid derived Linux bridge
// device name. It mirrors routingInstanceVRFDeviceNameIssue (#11391) and
// systemd-networkd's ifname_valid_full (#20517): "br-"+name must fit
// maxLinuxIfNameLen (15 bytes, IFNAMSIZ incl. NUL), pass dev_valid_name (no
// slash, colon, ASCII whitespace, NUL), and pass systemd-networkd's ifname
// character set (printable non-space ASCII 0x21..0x7e excluding '/', ':', '%').
func bridgeDomainBridgeDeviceNameIssue(name string) (deviceName, reason string) {
	if len(name) > maxLinuxIfNameLen-len(bridgeDevicePrefix) {
		deviceName = bridgeDevicePrefix + name
		return deviceName, fmt.Sprintf(
			"it is %d bytes, exceeding the Linux IFNAMSIZ limit of %d bytes",
			len(deviceName), maxLinuxIfNameLen)
	}
	for i := range len(name) {
		b := name[i]
		switch {
		case b == '/', b == ':', b == ' ', b == '\t', b == '\n', b == '\v', b == '\f', b == '\r', b == '\x00':
			deviceName = bridgeDevicePrefix + name
			return deviceName, fmt.Sprintf(
				"byte 0x%02x is rejected by Linux dev_valid_name", b)
		case b == '%', b < 0x21, b > 0x7e:
			deviceName = bridgeDevicePrefix + name
			return deviceName, fmt.Sprintf(
				"byte 0x%02x is rejected by systemd-networkd ifname_valid (#20517)", b)
		}
	}
	return "", ""
}

// validateBridgeDomainKernelNameAST refuses bridge domains whose name cannot
// become the br-<name> Linux device the runtime creates (#16792). Unlike
// routing instances, EVERY bridge domain creates that device (L2-only and
// IRB-backed alike), so no type exemption applies.
func validateBridgeDomainKernelNameAST(tree *ConfigTree, compiledNode *int) error {
	names := bridgeDomainNameUnionAST(tree, compiledNode)
	ordered := make([]string, 0, len(names))
	for name := range names {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)
	for _, name := range ordered {
		deviceName, reason := bridgeDomainBridgeDeviceNameIssue(name)
		if reason != "" {
			return fmt.Errorf(
				"bridge-domains: bridge-domain %q derives invalid Linux bridge device name %q: %s (#16792)",
				name, deviceName, reason)
		}
	}
	return nil
}

func bridgeDomainNameUnionAST(tree *ConfigTree, compiledNode *int) map[string]struct{} {
	names := make(map[string]struct{})
	for _, view := range effectiveNodeViewsForNodes(tree, compiledNode, false, true) {
		for _, bdNode := range view.FindChildren("bridge-domains") {
			collectBridgeDomainNamesAST(bdNode, names)
		}
	}
	return names
}

func collectBridgeDomainNamesAST(bdNode *Node, names map[string]struct{}) {
	if bdNode == nil {
		return
	}
	bdSchema := bridgeDomainSchema9792()
	collectChild := func(child *Node) {
		if child == nil || len(child.Keys) == 0 || isApplyStatementNode(child) {
			return
		}
		// Mirror compileBridgeDomains: expand packed bodies through packedBody
		// so valid packed leaves (`domain-type`, `routing-interface`,
		// `interface`, `vlan-id-list`, ...) are gated identically to braced
		// domains while bare or declined-tail leaves (`bd0;`, `bd0 bogus;`)
		// are skipped (#16792, #18771).
		bdBody := packedBody(child, bdSchema)
		if child.IsLeaf && len(bdBody.Children) == 0 {
			return
		}
		if child.Keys[0] != "" {
			names[child.Keys[0]] = struct{}{}
		}
	}
	if len(bdNode.Keys) > 1 && !isApplyStatementKeyword(bdNode.Keys[1]) {
		collectChild(&Node{
			Keys:          bdNode.Keys[1:],
			KeysQuoted:    maskSlice(keyMask(bdNode.KeysQuoted, len(bdNode.Keys)), 1, len(bdNode.Keys)),
			KeysBracketed: maskSlice(keyMask(bdNode.KeysBracketed, len(bdNode.Keys)), 1, len(bdNode.Keys)),
			IsLeaf:        bdNode.IsLeaf && len(bdNode.Children) == 0,
			Children:      bdNode.Children,
		})
		return
	}
	for _, child := range bdNode.Children {
		collectChild(child)
	}
}

// quarantineInvalidBridgeDomains16792 drops bridge domains whose derived
// br-<name> device is invalid, on tolerant paths only. Returns kept slice.
func quarantineInvalidBridgeDomains16792(cfg *Config) []*BridgeDomainConfig {
	kept := cfg.BridgeDomains[:0]
	for _, bd := range cfg.BridgeDomains {
		if bd == nil {
			kept = append(kept, bd)
			continue
		}
		deviceName, reason := bridgeDomainBridgeDeviceNameIssue(bd.Name)
		if reason != "" {
			cfg.Warnings = append(cfg.Warnings, fmt.Sprintf(
				"bridge-domain %q QUARANTINED: derived Linux bridge device name %q is invalid: %s — "+
					"no bridge created and its members are not enslaved until the name is fixed (#16792)",
				bd.Name, deviceName, reason))
			cfg.QuarantinedBridgeDomains = append(cfg.QuarantinedBridgeDomains, bd)
			continue
		}
		kept = append(kept, bd)
	}
	return kept
}
