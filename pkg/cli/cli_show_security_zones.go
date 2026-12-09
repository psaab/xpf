package cli

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/hostinbound"
	"github.com/psaab/xpf/pkg/policymatch"
	"github.com/psaab/xpf/pkg/zonecounters"
)

func (c *CLI) showZonesDisplay(cfg *config.Config, detail bool, filterZone string) error {
	// Sort zone names for stable output
	zoneNames := make([]string, 0, len(cfg.Security.Zones))
	for name := range cfg.Security.Zones {
		zoneNames = append(zoneNames, name)
	}
	sort.Strings(zoneNames)
	cr := c.applyResult()
	quarantineNames := config.ZoneQuarantineNamesForConfig(cfg)
	quarantined := config.ZoneQuarantineExclusions(quarantineNames)
	if cr != nil && config.ZoneInventoryDiffers(zoneNames, cr.ZoneIDs) {
		fmt.Println(config.ZoneQuarantineDriftNote)
	}

	var appliedSnap hostinbound.Applied
	if c.hostInboundAppliedFn != nil {
		appliedSnap = c.hostInboundAppliedFn()
	}

	// #3408: surface a per-zone counter read failure as a warning AFTER all
	// zones are rendered, rather than silently dropping the traffic-statistics
	// block (which would read like a true zero).
	var readErr error
	for _, name := range zoneNames {
		if filterZone != "" && name != filterZone {
			continue
		}
		zone := cfg.Security.Zones[name]
		if zone == nil { // #3493: tolerant/HA-sync path may carry a nil zone value
			continue
		}

		// Resolve the zone ID used for display and counter lookup. A
		// quarantined name retains its stable ID for attribution, but that
		// ID is not installed for this name and its live counters are not
		// attributable.
		var zoneID uint32
		reason := config.ZoneQuarantineExcludedReason(name, cfg)
		if _, excluded := quarantined[name]; excluded {
			zoneID = config.StableZoneID(name)
		} else if cr != nil {
			zoneID = cr.ZoneIDs[name]
		}
		survivor := ""
		if reason != "" {
			survivor = config.ZoneQuarantineSurvivorName(name, quarantineNames)
		}

		// Junos format: "Security zone: <name>"
		fmt.Printf("Security zone: %s\n", name)
		if reason != "" {
			// Keep the #10490 canary's original reason line while adding the
			// shared prospective marker required by the text contract.
			fmt.Printf("  Quarantine: %s\n", reason)
			fmt.Println(config.ZoneQuarantineHeadlineFor(zoneID, survivor))
		}
		if zoneID > 0 {
			if reason != "" {
				fmt.Printf("  Zone ID: %d %s\n", zoneID,
					config.ZoneQuarantineIDQualifierFor(survivor))
			} else {
				fmt.Printf("  Zone ID: %d\n", zoneID)
			}
		}
		if zone.Description != "" {
			fmt.Printf("  Description: %s\n", zone.Description)
		}
		tcpRstStr := "Off"
		if zone.TCPRst {
			tcpRstStr = "On"
		}
		fmt.Printf("  Send reset for non-SYN session TCP packets: %s\n", tcpRstStr)
		fmt.Printf("  Policy configurable: Yes\n")
		if zone.ScreenProfile != "" {
			// #16568: qualify an undefined/inert profile so the zone view
			// does not claim the named profile's protection when the
			// dataplane substituted conservative_default().
			if q := dpuserspace.ScreenZoneDispositionFor(cfg, name).Qualifier(); q != "" {
				fmt.Printf("  Screen: %s %s\n", zone.ScreenProfile, q)
			} else {
				fmt.Printf("  Screen: %s\n", zone.ScreenProfile)
			}
		}
		// #16556: a member claimed by two zones is bound to NEITHER at
		// runtime (quarantined, fails closed) — exclude it from the bound
		// count and mark it, instead of listing it as bound under both.
		boundCount := 0
		for _, ifName := range zone.Interfaces {
			if config.ZoneInterfaceQuarantineReason(cfg, name, ifName) == "" {
				boundCount++
			}
		}
		fmt.Printf("  Interfaces bound: %d\n", boundCount)
		interfaceHeader := "  Interfaces:"
		if reason != "" {
			interfaceHeader += " " + config.ZoneQuarantineInterfacesQualifier
		}
		fmt.Println(interfaceHeader)
		for _, ifName := range zone.Interfaces {
			if claimants := config.ZoneInterfaceQuarantineClaimants(cfg, ifName); claimants != nil {
				fmt.Printf("    %s %s\n", ifName,
					config.ZoneInterfaceQuarantineUnboundQualifierFor(claimants))
			} else {
				fmt.Printf("    %s\n", ifName)
			}
		}
		// #3654: render the zone-level admitted set, the no-stanza default-deny
		// posture line, AND any per-interface host-inbound override through the
		// shared config presenter so this surface can no longer hide overrides
		// or a default-deny zone (H04/M03). #3682: the presenter also renders
		// the management/cluster-control lifeline interfaces excluded from
		// host-inbound deny scoping, so the implicit exemption is auditable.
		for _, line := range zone.HostInboundViewWithLifelines(
			config.HostInboundLifelineSet(cfg)).Render(config.HostInboundLabels{
			Indent:         "  ",
			Sep:            " ",
			ServicesLabel:  "Allowed host-inbound traffic",
			ProtocolsLabel: "Allowed host-inbound protocols",
		}) {
			fmt.Println(line)
		}
		// #7181/#17323: the lines above are DESIRED config. Render the APPLIED
		// kernel state right next to the stanza in BOTH non-detail and detail
		// modes so an operator reading a default-deny posture sees whether the
		// kernel table is current, stale, or not-established. Unwired/unknown
		// renders nothing (absence claims nothing).
		if appliedSnap.IsKnown() {
			fmt.Printf("  Host-inbound applied: %s (generation %d)\n",
				appliedSnap.StateLabel(), appliedSnap.Generation)
			if appliedSnap.GapFenceActive {
				fmt.Println("  Host-inbound gap fence: ACTIVE " +
					"(an address is denied by the additive fence, not the main table)")
			}
			if appliedSnap.BarrierRetained {
				if appliedSnap.BarrierPendingDetail != "" {
					fmt.Printf("  Host-inbound barrier: RETAINED (early input barrier still dropping new host-bound connections; pending: %s)\n",
						appliedSnap.BarrierPendingDetail)
				} else {
					fmt.Println("  Host-inbound barrier: RETAINED (early input barrier still dropping new host-bound connections)")
				}
			}
		}

		// Per-zone traffic counters (xpf extension, not in Junos)
		if reason != "" {
			fmt.Println(config.ZoneQuarantineCountersLine)
		} else if c.dp != nil && c.dp.IsLoaded() && zoneID > 0 {
			ingress, errIn := c.dp.ReadZoneCounters(zoneID, 0)
			egress, errOut := c.dp.ReadZoneCounters(zoneID, 1)
			switch {
			case errors.Is(errIn, dataplane.ErrCounterNotPopulated) ||
				errors.Is(errOut, dataplane.ErrCounterNotPopulated):
				// #6843: per-zone accounting IS implemented and populated
				// (#3651). ErrCounterNotPopulated now means the helper has
				// published nothing for THIS zone, which has three causes: a
				// pre-#3651 helper, a zone past the helper's hot-path slot
				// capacity (its traffic really is uncounted), or an idle zone.
				// Naming "not implemented" was accurate under the #3643 HIDE
				// and is now actively misleading — with 64+ zones one `show
				// security zones` prints real byte counts for slotted zones and
				// "not implemented" for overflowed ones, pointing the operator
				// at the wrong cause.
				// #6845: when the helper reports its slot table has OVERFLOWED,
				// say so instead of listing three causes the operator has no way
				// to choose between. Overflow is the only one of the three that
				// needs action — traffic is genuinely being missed — and the bit
				// that identifies it is already on the wire
				// (ProcessStatus.ZoneCounterOverflowActive) and was read by
				// nothing. The generic line stays for the other two causes,
				// because with no overflow they remain genuinely ambiguous and
				// naming one would be a guess.
				// #6895: one canonical spelling for all three surfaces.
				// #14619: per-zone form — under overflow a slotted zone
				// is idle, only a past-capacity zone is uncounted.
				fmt.Println(zonecounters.UnavailableLineForZone(
					zoneCounterLayoutVersion(c), zoneCounterOverflowActive(c),
					zoneCounterSlotted(c, zoneID)))
			case errIn == nil && errOut == nil:
				fmt.Println("  Traffic statistics:")
				fmt.Printf("    Input:  %d packets, %d bytes\n",
					ingress.Packets, ingress.Bytes)
				fmt.Printf("    Output: %d packets, %d bytes\n",
					egress.Packets, egress.Bytes)
			default:
				if readErr == nil {
					if errIn != nil {
						readErr = errIn
					} else {
						readErr = errOut
					}
				}
			}
		}

		// Detail mode: per-interface breakdown, per-policy details, screen profile summary
		if detail {
			// Per-interface detail
			if len(zone.Interfaces) > 0 {
				fmt.Println("  Interface details:")
				for _, ifName := range zone.Interfaces {
					if claimants := config.ZoneInterfaceQuarantineClaimants(cfg, ifName); claimants != nil {
						fmt.Printf("    %s: %s\n", ifName,
							config.ZoneInterfaceQuarantineUnboundQualifierFor(claimants))
					} else {
						fmt.Printf("    %s:\n", ifName)
					}
					// #5325/#12898: a zone binds a LOGICAL interface such as
					// "ge-0/0/9.0" or "reth0.50", but
					// cfg.Interfaces.Interfaces is keyed by the BASE name
					// ("ge-0/0/9" / "reth0"). The split + base lookup +
					// per-unit filter + nil-safe unit walk (#5910) now live
					// in config.ZoneMemberDetailLines, the ONE shared
					// presenter the gRPC-text zones-detail renderer also
					// uses, so the two surfaces cannot drift. A bare member
					// still renders all units, byte-identical (#5325).
					for _, line := range config.ZoneMemberDetailLines(cfg, ifName) {
						fmt.Println(line)
					}
				}
			}

			// Screen profile details
			if zone.ScreenProfile != "" {
				// #3476: a present-but-nil screen-profile map value (tolerant
				// / HA-sync config path) must not panic on profile.TCP.Land.
				if profile, ok := cfg.Security.Screen[zone.ScreenProfile]; ok && profile != nil {
					fmt.Printf("  Screen profile details (%s):\n", zone.ScreenProfile)
					// #3327: route the enabled-check inventory through the
					// cross-package SSOT (config.ScreenEnabledCheckListForConfig ->
					// config.ScreenChecks / config.ScreenThresholds) instead of a
					// hand-built list that omitted port-scan, ip-sweep, the
					// source/destination session limits, and icmp-fragment. This
					// is the local-CLI peer of the gRPC showZonesDetail renderer
					// and shares the same SSOT so neither can drift.
					// #16568: an inert profile's list is only the
					// alarm-without-drop modifier — never present it as
					// enabled checks; say what is actually enforced.
					disp := dpuserspace.ScreenZoneDispositionFor(cfg, name)
					if checks := config.ScreenEnabledCheckListForConfig(profile, cfg); len(checks) > 0 && disp != dpuserspace.ScreenZoneDispositionInert {
						fmt.Printf("    Enabled checks: %s\n", strings.Join(checks, ", "))
						if _, src := config.EffectiveProfileSourceSessionLimit(profile, cfg); src == config.SourceSessionLimitUnlimited {
							fmt.Printf("    %s\n", config.ZoneSourceSessionLimitLine(profile, cfg))
						}
					} else if disp == dpuserspace.ScreenZoneDispositionInert {
						fmt.Printf("    Enabled checks: (none) — %s\n", dpuserspace.ScreenInertDisposition)
						fmt.Printf("    %s\n", config.ZoneSourceSessionLimitLine(profile, cfg))
					} else {
						fmt.Printf("    Enabled checks: (none)\n")
						fmt.Printf("    %s\n", config.ZoneSourceSessionLimitLine(profile, cfg))
					}
				} else {
					fmt.Printf("  %s\n", config.ZoneSourceSessionLimitLine(nil, cfg))
				}
			} else {
				fmt.Printf("  %s\n", config.ZoneSourceSessionLimitLine(nil, cfg))
			}

			// Policy detail breakdown. #3658 (M04/M05): the summary spans all
			// THREE tiers the runtime evaluates in order — zone-pair, then
			// applicable GLOBAL policies, then the effective default-policy
			// catch-all — so a zone-centric audit can no longer hide a global
			// rule that permits/denies the zone's traffic (M04) nor collapse to
			// a bare "(no policies)" that obscures whether unmatched transit is
			// denied or permitted (M05). #3684: it now also threads the per-rule
			// inventory metadata the name+action summary dropped — runtime
			// policy id (M11), scheduler binding + runtime-inactive state
			// (H03/#3624), log/count/address-exclusion modifiers (M12), and the
			// default-policy log posture + sentinel id (M13). The rendering is
			// delegated to policymatch.ZoneDetailPolicySummary, the SSOT shared
			// with the gRPC-text renderer (L10) so the two surfaces cannot
			// drift. Parity with the REST inventory (pkg/api/security.go) and
			// gRPC GetPolicies (#3363).
			// #10530 block-level qualifier: it speaks about the VIEWED zone
			// (quarantined). The per-row scrub marks for individual rules are
			// the SSOT's own (#12896), so the two never duplicate.
			if reason != "" {
				fmt.Println("  " + config.ZoneQuarantinePoliciesQualifier)
			}
			schedActive, haveSched := c.policySchedulerActiveState()
			for _, line := range policymatch.ZoneDetailPolicySummary(cfg, name, schedActive, haveSched) {
				fmt.Println(line)
			}
		}

		fmt.Println()
	}
	if readErr != nil {
		fmt.Printf("warning: zone counter read failed (traffic statistics may be incomplete): %v\n", readErr)
	}
	if filterZone != "" {
		if _, ok := cfg.Security.Zones[filterZone]; !ok {
			fmt.Printf("Zone '%s' not found\n", filterZone)
		}
	}
	return nil
}

// zoneCounterLayoutVersion reports the helper's per-zone counter layout version,
// or unknownToCaller when no status could be read.
//
// #7087: it returns the SENTINEL rather than 0 on a failed read, because 0 is a
// meaningful value on this wire — absent field means a pre-#3651 helper. A read
// failure and an old helper are different states and must not render the same
// sentence; that conflation is the defect this accessor exists to avoid.
func zoneCounterLayoutVersion(c *CLI) uint32 {
	if c == nil {
		return zonecounters.LayoutVersionUnknown
	}
	status, err := c.userspaceDataplaneStatus()
	if err != nil {
		return zonecounters.LayoutVersionUnknown
	}
	return status.ZoneCounterLayoutVersion
}

// zoneCounterOverflowActive reports whether the helper says its per-zone
// hot-path slot table has overflowed (#6845).
//
// Fails to FALSE on any error, deliberately: the caller uses it to REPLACE a
// truthful three-cause message with a specific one-cause message, so a wrong
// true would tell the operator to go reduce their zone count when the real cause
// might be an idle zone. An unreachable helper means "cannot say", and "cannot
// say" must fall back to the honest ambiguous line rather than guess.
//
// The status read is per-invocation of `show security zones` and only on the
// branch that has already decided the zone is unpopulated, so it costs nothing on
// the healthy path.
func zoneCounterOverflowActive(c *CLI) bool {
	if c == nil {
		return false
	}
	status, err := c.userspaceDataplaneStatus()
	if err != nil {
		return false
	}
	return status.ZoneCounterOverflowActive
}

// zoneCounterSlotted reports whether zoneID holds a live traffic-counter
// slot (#14619). Fails to false on any read error: with overflow active
// that yields the EXHAUSTED line only when overflow is actually reported;
// without overflow the renderer treats unslotted as idle, so a failed
// read never manufactures an "uncounted" claim.
func zoneCounterSlotted(c *CLI, zoneID uint32) bool {
	if c == nil || zoneID == 0 {
		return false
	}
	status, err := c.userspaceDataplaneStatus()
	if err != nil {
		return false
	}
	for _, id := range status.ZoneCounterSlottedZoneIDs {
		if uint32(id) == zoneID {
			return true
		}
	}
	return false
}
