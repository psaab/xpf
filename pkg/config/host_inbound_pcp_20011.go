package config

import (
	"fmt"
	"sort"
	"strings"
)

// hostInboundAdmitsPCP reports whether a zone or interface effective
// `host-inbound-traffic system-services` set admits PCP ("pcp" or the
// packet-wide "any-service"). Because "pcp" is an xpf-only extension excluded
// from Junos `system-services all`, "all" alone does NOT admit PCP (#20011).
func hostInboundAdmitsPCP(services []string) bool {
	for _, raw := range services {
		tok := strings.ToLower(strings.TrimSpace(raw))
		if tok == "pcp" || HostInboundFullAdmitService(tok) {
			return true
		}
	}
	return false
}

// validateHostInboundPCPWarnings emits a commit-time advisory when RFC 6887
// PCP (`security nat pcp`) is enabled and a subscriber/listen zone does not
// admit `system-services pcp` (or `any-service`) (#20011).
func validateHostInboundPCPWarnings(cfg *Config) []string {
	if cfg == nil || cfg.Security.NAT.PCP == nil || !cfg.Security.NAT.PCP.Enabled || cfg.Security.NAT.PCP.Disable {
		return nil
	}
	if len(cfg.Security.Zones) == 0 {
		return nil
	}
	pcpCfg := cfg.Security.NAT.PCP
	port := pcpCfg.ListenPort
	if port <= 0 {
		port = defaultPCPListenPort
	}

	excludedZones := ZoneQuarantineExclusionsForConfig(cfg)
	conflictedInterfaces := QuarantinedZoneInterfaceKeys(cfg)
	lifelines := HostInboundLifelineSet(cfg)

	ifZone := make(map[string]string)
	znames := make([]string, 0, len(cfg.Security.Zones))
	for name := range cfg.Security.Zones {
		znames = append(znames, name)
	}
	sort.Strings(znames)
	for _, zname := range znames {
		if _, excluded := excludedZones[zname]; excluded {
			continue
		}
		z := cfg.Security.Zones[zname]
		if z == nil || z.Functional {
			continue
		}
		for _, ifEntry := range z.Interfaces {
			for _, key := range zoneIfaceLogicalKeys(cfg, ifEntry) {
				if _, conflicted := conflictedInterfaces[key]; conflicted {
					continue
				}
				if _, seen := ifZone[key]; !seen {
					ifZone[key] = zname
				}
			}
		}
	}

	var warnings []string
	seen := make(map[string]bool)
	emit := func(msg string) {
		if !seen[msg] {
			seen[msg] = true
			warnings = append(warnings, msg)
		}
	}

	// Case 1: explicit `listen-interface` list — check each zoned non-lifeline interface.
	if len(pcpCfg.ListenInterfaces) > 0 {
		ifaces := append([]string(nil), pcpCfg.ListenInterfaces...)
		sort.Strings(ifaces)
		for _, ifn := range ifaces {
			if HostInboundLifelineInterface(ifn, lifelines) {
				continue
			}
			zname, ok := ifZone[ifn]
			if !ok {
				continue
			}
			z := cfg.Security.Zones[zname]
			if z == nil {
				continue
			}
			effSvc, _, _ := z.InterfaceHostInboundEffective(ifn)
			if !hostInboundAdmitsPCP(effSvc) {
				emit(fmt.Sprintf(
					"security nat pcp: zone %q (interface %q) does not admit system-service \"pcp\" (udp/%d); PCP requests will be dropped by host-inbound policy (configure `set security zones security-zone %s host-inbound-traffic system-services pcp`)",
					zname, ifn, port, zname,
				))
			}
		}
		return warnings
	}

	// Case 2: infer inside/subscriber zones from source-NAT rule-sets when
	// present; otherwise inspect all active non-functional zones with at least
	// one non-lifeline interface.
	targetZones := make(map[string]bool)
	for _, rs := range cfg.Security.NAT.Source {
		if rs != nil && rs.FromZone != "" {
			if z := cfg.Security.Zones[rs.FromZone]; z != nil && !z.Functional {
				if _, excluded := excludedZones[rs.FromZone]; !excluded {
					targetZones[rs.FromZone] = true
				}
			}
		}
	}
	if len(targetZones) == 0 {
		for ifn, zname := range ifZone {
			if HostInboundLifelineInterface(ifn, lifelines) {
				continue
			}
			targetZones[zname] = true
		}
	}

	targetList := make([]string, 0, len(targetZones))
	for zname := range targetZones {
		targetList = append(targetList, zname)
	}
	sort.Strings(targetList)
	for _, zname := range targetList {
		z := cfg.Security.Zones[zname]
		if z == nil {
			continue
		}
		// #20011: inspect every non-lifeline member interface's effective
		// host-inbound set (which reflects per-interface replace overrides,
		// #6515) instead of short-circuiting on zone-level system-services.
		// Fall back to zone-level only when the zone has no non-lifeline interfaces.
		anyNonLifeline := false
		allIfacesAdmit := true
		for _, ifEntry := range z.Interfaces {
			if HostInboundLifelineInterface(ifEntry, lifelines) {
				continue
			}
			anyNonLifeline = true
			effSvc, _, _ := z.InterfaceHostInboundEffective(ifEntry)
			if !hostInboundAdmitsPCP(effSvc) {
				allIfacesAdmit = false
				break
			}
		}
		if anyNonLifeline {
			if allIfacesAdmit {
				continue
			}
		} else {
			var zoneSvc []string
			if z.HostInboundTraffic != nil {
				zoneSvc = z.HostInboundTraffic.SystemServices
			}
			if hostInboundAdmitsPCP(zoneSvc) {
				continue
			}
		}
		emit(fmt.Sprintf(
			"security nat pcp: zone %q does not admit system-service \"pcp\" (udp/%d); PCP requests will be dropped by host-inbound policy (configure `set security zones security-zone %s host-inbound-traffic system-services pcp`)",
			zname, port, zname,
		))
	}
	return warnings
}
