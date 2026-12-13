package config

import (
	"fmt"
	"slices"
)

// appendUniqueNonEmpty19484 appends each non-empty value not already present
// in dst, preserving author order so merged DHCP relay blocks never install
// duplicate upstream servers (which would amplify relayed UDP packets) or
// duplicate interface bindings (#19484).
func appendUniqueNonEmpty19484(dst []string, values ...string) []string {
	for _, v := range values {
		if v == "" || slices.Contains(dst, v) {
			continue
		}
		dst = append(dst, v)
	}
	return dst
}

// findOrCreateFlowServer19484 returns the existing FlowServer for addr in sf
// or appends a new entry in author order so split sampling blocks merge into
// one collector record per address rather than duplicating or overwriting it.
func findOrCreateFlowServer19484(sf *SamplingFamily, addr string) *FlowServer {
	for _, existing := range sf.FlowServers {
		if existing != nil && existing.Address == addr {
			return existing
		}
	}
	fs := &FlowServer{Address: addr}
	sf.FlowServers = append(sf.FlowServers, fs)
	return fs
}

// finalizeForwardingOptions19484 completes cross-root forwarding-options
// derivations and validations once every forwarding-options root has merged
// (#19484, #15650 residual):
//   - Sampling: resolves the output-level source-address fallback onto
//     inline-jflow when inline-jflow has no explicit source-address of its own.
//   - DHCPv4 relay: inherits the final relay-level active-server-group into
//     groups without their own (#16580), then validates the merged v4 config
//     (#11693).
//   - DHCPv6 relay: validates the merged v6 config (#9553), clearing V6 on
//     tolerant validation failure while preserving any valid v4 relay.
func finalizeForwardingOptions19484(fo *ForwardingOptionsConfig, opts compileOpts, warnings *[]string) error {
	if fo == nil {
		return nil
	}
	if fo.Sampling != nil {
		for _, inst := range fo.Sampling.Instances {
			if inst == nil {
				continue
			}
			for _, sf := range []*SamplingFamily{inst.FamilyInet, inst.FamilyInet6} {
				if sf != nil && sf.InlineJflow && sf.InlineJflowSourceAddress == "" && sf.SourceAddress != "" {
					sf.InlineJflowSourceAddress = sf.SourceAddress
				}
			}
		}
	}
	if fo.DHCPRelay != nil {
		// #16580: inherit the relay-level default into groups lacking their
		// own, mirroring validateDHCPRelayV6Config9553's fallback. Running
		// once after all forwarding-options roots merge guarantees that a
		// later root overriding active-server-group applies uniformly.
		if fo.DHCPRelay.ActiveServerGroup != "" {
			for _, g := range fo.DHCPRelay.Groups {
				if g != nil && g.ActiveServerGroup == "" {
					g.ActiveServerGroup = fo.DHCPRelay.ActiveServerGroup
				}
			}
		}
		if err := validateDHCPRelayV4Config11693(fo.DHCPRelay); err != nil {
			if opts.lenientDHCPRelayV4Config {
				if warnings != nil {
					*warnings = append(*warnings,
						fmt.Sprintf("DHCPRelay v4 validation (downgraded to warning on tolerant path): %v", err))
				}
			} else {
				return err
			}
		}
		if fo.DHCPRelay.V6 != nil {
			if err := validateDHCPRelayV6Config9553(fo.DHCPRelay.V6); err != nil {
				if opts.lenientDHCPRelayDHCPv6 {
					// The tolerant path must not brick a persisted
					// configuration; record the semantic remainder and drop
					// only the invalid v6 half (#1960, #9553).
					if warnings != nil {
						*warnings = append(*warnings, err.Error())
					}
					fo.DHCPRelay.V6 = nil
					if len(fo.DHCPRelay.ServerGroups) == 0 && len(fo.DHCPRelay.Groups) == 0 && fo.DHCPRelay.ActiveServerGroup == "" {
						fo.DHCPRelay = nil
					}
				} else {
					return err
				}
			}
		}
	}
	if err := validateForwardingGroupsAndPolicies(fo); err != nil {
		return err
	}
	return nil
}
