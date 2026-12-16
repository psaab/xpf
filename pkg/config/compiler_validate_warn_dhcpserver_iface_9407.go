package config

import (
	"fmt"
	"strings"
)

// validateDHCPServerInterfaceRefWarnings is the ValidateConfig twin of
// the #15206 strict gate.
//
// `system services dhcp-local-server group <g> interface <ref>` (and the
// DHCPv6 twin) names the segment Kea serves. The daemon resolves it to a
// kernel device through Config.ResolveKernelIfName (#9407), and that
// resolver has an honest limit: when the ref names a unit the config
// never declares, it cannot know what device was meant and returns the
// ref verbatim — `reth1.7` stays `reth1.7`, which is not a device.
//
// #9407 left this advisory-only, saying "the segment gets no leases".
// #15206 added both the strict commit gate
// (validateDHCPServerInterfaceRefStrict) and the daemon render belt
// (dhcpserver.FilterKeaInterfaces15206) invoked on both standalone and
// clustered render paths. Because the render belt drops unresolved
// interfaces before Kea sees the rendered file (logging a warning while
// keeping surviving groups' pools active), a tolerated config with one
// healthy group and one phantom interface does NOT cause a whole-family
// Kea load failure — only the phantom segment (or the family when no
// valid interface survives) gets no leases (#20561). This advisory
// remains because alarm surfaces recompute ValidateConfig from the
// ACTIVE config rather than reading cfg.Warnings (#4788/#4785), so a
// box carrying a leniently loaded bad ref still reports its real blast
// radius.
//
// The ref walk is shared with the strict gate
// (dhcpServerGroupIfaceRefs15206) and families/groups are walked in
// sorted order, so the message set is deterministic and the two
// surfaces can never disagree about which refs exist.
func validateDHCPServerInterfaceRefWarnings(cfg *Config) []string {
	if cfg == nil || len(cfg.Interfaces.Interfaces) == 0 {
		return nil
	}
	refs := dhcpServerGroupIfaceRefs15206(cfg)
	if len(refs) == 0 {
		return nil
	}
	declared := declaredInterfaceIndex(cfg)
	lifelines := HostInboundLifelineSet(cfg)
	familyHasValid := make(map[string]bool, 2)
	reasons := make([]string, len(refs))
	for i, r := range refs {
		if strings.HasSuffix(r.ref, "*") || HostInboundLifelineInterface(r.ref, lifelines) {
			familyHasValid[r.family] = true
			continue
		}
		reason := unresolvedInterfaceRef(declared, r.ref)
		if reason == "" {
			familyHasValid[r.family] = true
			continue
		}
		reasons[i] = reason
	}
	var warnings []string
	for i, r := range refs {
		if reasons[i] == "" {
			continue
		}
		if familyHasValid[r.family] {
			warnings = append(warnings, fmt.Sprintf(
				"system services %s group %s interface %s %s — the render belt "+
					"drops this unresolved interface from the rendered Kea config "+
					"with a warning log, so this segment gets no leases while "+
					"surviving %s groups keep serving (#15206).",
				r.family, r.group, r.ref, reasons[i], r.family))
		} else {
			warnings = append(warnings, fmt.Sprintf(
				"system services %s group %s interface %s %s — the render belt "+
					"drops this unresolved interface from the rendered Kea config "+
					"with a warning log; no valid interfaces remain in %s, so this "+
					"segment and the family receive no leases (#15206).",
				r.family, r.group, r.ref, reasons[i], r.family))
		}
	}
	return warnings
}
