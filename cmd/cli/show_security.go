package main

import (
	"fmt"
	"github.com/psaab/xpf/pkg/cmdtree"
	"github.com/psaab/xpf/pkg/config"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/policymatch"
	"github.com/psaab/xpf/pkg/zonecounters"
	"sort"
	"strings"
)

// policyShowQuery is the parsed tail of a `show security policies` command:
// the from-zone/to-zone selector pair, the display keyword that selects the
// view ("" = the standard view), whether `global` scopes the output to
// global policies, and the selector tail in operator order — the exact
// string forwarded to a daemon text topic.
type policyShowQuery struct {
	fromZone, toZone string
	view             string // "", "brief", "detail", "hit-count"
	globalOnly       bool
	filterText       string
}

// parsePolicyShowQuery walks the whole argument tail in ONE
// position-independent pass and returns everything the dispatcher must
// honour: the selector pair, the display keyword, and `global`.
//
// #12902 (D9-12): the validator admitted brief/detail/hit-count/global at
// any unconsumed position while the dispatch tested only args[1], so a
// modifier after the zone selectors (`from-zone X to-zone Y detail`) or a
// second keyword (`brief global`) was validated and then silently
// DISCARDED — the wrappers below forwarded only the from-zone/to-zone
// pair, so the operator got the standard, unscoped view and a success
// return. One walk for admission AND dispatch removes the mismatch:
// everything the parse admits is honoured wherever it sits, and a
// combination no view can render — two display keywords, or a display
// keyword with `global` — is REJECTED (fail-closed) instead of narrowed. A
// display keyword repeated verbatim is idempotent and therefore admitted.
// This is the local CLI's parsePolicyShowQuery twin
// (pkg/cli/cli_show_security_dispatch.go); keep the two in lockstep.
//
// The token following from-zone/to-zone is consumed as its value
// unconditionally, so a zone literally named "detail" is a selector value,
// never a display keyword. The loop stays a classic counted for: the body
// advances i past a consumed value, which a range loop cannot do.
func parsePolicyShowQuery(args []string) (q policyShowQuery, err error) {
	var filterParts []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "from-zone", "to-zone":
			if i+1 >= len(args) || args[i+1] == "from-zone" || args[i+1] == "to-zone" {
				return q, fmt.Errorf("missing zone name after %q", args[i])
			}
			filterParts = append(filterParts, args[i], args[i+1])
			if args[i] == "from-zone" {
				q.fromZone = args[i+1]
			} else {
				q.toZone = args[i+1]
			}
			i++ // skip the consumed value
		case "brief", "detail", "hit-count":
			if q.view != "" && q.view != args[i] {
				return q, fmt.Errorf("conflicting display keywords %q and %q (choose one of brief, detail, hit-count)",
					q.view, args[i])
			}
			q.view = args[i]
		case "global":
			q.globalOnly = true
		default:
			return q, fmt.Errorf("unrecognized filter token %q (expected from-zone/to-zone)", args[i])
		}
	}
	if q.view != "" && q.globalOnly {
		return q, fmt.Errorf("keyword %q cannot be combined with %q", q.view, "global")
	}
	q.filterText = strings.Join(filterParts, " ")
	return q, nil
}

func (c *ctl) handleShowSecurity(args []string) error {
	if len(args) == 0 {
		printRemoteTreeHelp("show security:", "show", "security")
		return nil
	}

	switch args[0] {
	case "zones":
		// #9065: this was `args[1] == "detail"`, so `show security zones trust
		// detail` matched neither arm and fell through to the unfiltered,
		// non-detail inventory — BOTH the zone name and the modifier silently
		// discarded. The local console has bound a zone selector here since it
		// was written (cli_show_security_dispatch.go `filterZone = args[1]`)
		// and pkg/cmdtree offers zone NAMES as the completion set at this node
		// (tree.go:407), so the tree offered a selector two of its three
		// consumers honoured. Position-independent split, from the tree.
		zsplit := cmdtree.SplitModifiers(
			cmdtree.OperationalTree["show"].Children["security"].Children["zones"].Children,
			args[1:])
		if len(zsplit.Ambiguous) > 0 {
			return fmt.Errorf("ambiguous keyword %q after `show security zones`",
				zsplit.Ambiguous[0])
		}
		if len(zsplit.Extra) > 0 {
			return fmt.Errorf("unexpected argument %q: `show security zones` takes at "+
				"most one zone name", zsplit.Extra[0])
		}
		if len(zsplit.Modifiers) > 1 {
			return fmt.Errorf("`show security zones` takes one modifier, got %v", zsplit.Modifiers)
		}
		switch {
		case zsplit.Has("detail"):
			return c.showTextFiltered("zones-detail", zsplit.Selector)
		}
		return c.showZones(zsplit.Selector)
	case "policies":
		// #4908 (C175-HC-126) rejects a from-zone/to-zone selector missing
		// its zone value, and #5557 an unrecognized token — both inside
		// parsePolicyShowQuery. #12902: the SAME walk now owns dispatch, so
		// a view keyword or `global` after the selectors
		// (`from-zone X to-zone Y detail`, `brief global`) is honoured —
		// or rejected when no view can render it — instead of silently
		// dropped the way the args[1] ladder above did.
		q, err := parsePolicyShowQuery(args[1:])
		if err != nil {
			return err
		}
		switch q.view {
		case "brief":
			return c.showPoliciesBriefFiltered(q.fromZone, q.toZone)
		case "detail":
			return c.showTextFiltered("policies-detail", q.filterText)
		case "hit-count":
			return c.showTextFiltered("policies-hit-count", q.filterText)
		}
		// #8321 finding 10: honour `global` instead of silently widening.
		return c.showPoliciesFiltered(q.fromZone, q.toZone, q.globalOnly)
	case "screen":
		// #14687: a dangling ids-option/zone selector must error, not widen
		// to the all-profiles / all-zones listing.
		if len(args) >= 2 && args[1] == "ids-option" {
			if len(args) < 3 {
				return fmt.Errorf("usage: show security screen ids-option <name> [detail]")
			}
			if len(args) >= 4 && args[3] == "detail" {
				return c.showText("screen-ids-option-detail:" + args[2])
			}
			return c.showText("screen-ids-option:" + args[2])
		}
		if len(args) >= 2 && args[1] == "statistics" {
			if len(args) >= 3 && args[2] == "zone" {
				if len(args) < 4 {
					return fmt.Errorf("usage: show security screen statistics zone <zone>")
				}
				return c.showText("screen-statistics:" + args[3])
			}
			return c.showCommand("show security screen statistics")
		}
		return c.showScreen()
	case "flow":
		if len(args) >= 2 && args[1] == "session" {
			return c.showFlowSession(args[2:])
		}
		if len(args) >= 2 && args[1] == "traceoptions" {
			return c.showCommand("show security flow traceoptions")
		}
		if len(args) >= 2 && args[1] == "statistics" {
			return c.showCommand("show security flow statistics")
		}
		if len(args) == 1 {
			return c.showCommand("show security flow")
		}
		return fmt.Errorf("usage: show security flow {session|statistics|traceoptions}")
	case "nat":
		return c.handleShowNAT(args[1:])
	case "log":
		return c.showEvents(args[1:])
	case "statistics":
		detail := len(args) >= 2 && args[1] == "detail"
		return c.showStatistics(detail)
	case "ipsec":
		return c.showIPsec(args[1:])
	case "ike":
		return c.showIKE(args[1:])
	case "match-policies":
		return c.showMatchPolicies(args[1:])
	case "vrrp":
		return c.showVRRP()
	case "wireguard":
		if len(args) >= 2 && args[1] == "detail" {
			return c.showCommand("show security wireguard detail")
		}
		if len(args) >= 2 && args[1] == "public-key" {
			return c.showCommand("show security wireguard public-key")
		}
		return c.showCommand("show security wireguard")
	case "alarms":
		if len(args) >= 2 && args[1] == "detail" {
			return c.showCommand("show security alarms detail")
		}
		return c.showCommand("show security alarms")
	case "alg":
		return c.showCommand("show security alg")
	case "user-identification":
		// #16078: share the services renderer via its own topic so the
		// security spelling is priced as `show security user-identification status`.
		if len(args) >= 2 && args[1] != "status" {
			return fmt.Errorf("unknown user-identification target: %s (expected `status`)", args[1])
		}
		return c.showCommand("show security user-identification status")
	case "dynamic-address":
		return c.showCommand("show security dynamic-address")
	case "address-book":
		return c.showCommand("show security address-book")
	case "applications":
		return c.showCommand("show security applications")
	case "packet-trace":
		if len(args) > 1 {
			return fmt.Errorf("show security packet-trace does not accept arguments (%q)", strings.Join(args[1:], " "))
		}
		return c.showCommand("show security packet-trace")
	default:
		return fmt.Errorf("unknown show security target: %s", args[0])
	}
}

// zoneHostInboundView projects a gRPC ZoneInfo onto the shared host-inbound
// presenter (#3654). The structured response already carries the split
// system-services / protocols set and the per-interface overrides (#3328), so
// the remote CLI renders exactly what the local and gRPC-text surfaces do. The
// wire response cannot distinguish a no-stanza zone from an explicit empty
// stanza (both are deny-all with empty lists post-#3405), so ZoneConfigured is
// left false and the posture line reads "(no stanza)".
func zoneHostInboundView(z *pb.ZoneInfo) config.HostInboundView {
	v := config.HostInboundView{
		ZoneSystemServices: z.GetHostInboundSystemServices(),
		ZoneProtocols:      z.GetHostInboundProtocols(),
		// #3682: carry the lifeline-exempt interface list from the structured
		// response so the remote CLI renders the same "excluded from
		// host-inbound deny" line as the local and gRPC-text surfaces.
		LifelineInterfaces: z.GetLifelineInterfaces(),
	}
	// #6515: an interface that declares a host-inbound-traffic stanza REPLACES the
	// zone-level set, so the effective set for each of these rows is the row's own
	// tokens. Every element of InterfaceHostInbound is by construction a ref that
	// declares one (the server projects SortedInterfaceHostInboundRefs), which is
	// why `overridden` is unconditionally true here.
	for _, ih := range z.GetInterfaceHostInbound() {
		v.Interfaces = append(v.Interfaces, config.InterfaceHostInboundView{
			Interface:               ih.GetInterface(),
			SystemServices:          ih.GetSystemServices(),
			Protocols:               ih.GetProtocols(),
			EffectiveSystemServices: config.EffectiveHostInboundTokens(z.GetHostInboundSystemServices(), ih.GetSystemServices(), true),
			EffectiveProtocols:      config.EffectiveHostInboundTokens(z.GetHostInboundProtocols(), ih.GetProtocols(), true),
		})
	}
	return v
}

// showZones renders the zone inventory, optionally narrowed to one zone.
//
// #9065: the filter is applied CLIENT-SIDE because this view is assembled
// client-side from GetZones + GetPolicies — there is no selector to send. What
// matters is that a zone name the operator typed reaches SOMETHING; before
// this it reached nothing at all and the operator was shown every zone with no
// indication their selector had been dropped.
func (c *ctl) showZones(filter string) error {
	resp, err := c.client.GetZones(c.ctx(), &pb.GetZonesRequest{})
	if err != nil {
		return fmt.Errorf("%v", err)
	}

	// #3669: do NOT swallow the GetPolicies error. GetZones succeeded, so the
	// zone bodies are valid and worth printing, but if the policy inventory RPC
	// failed the per-zone "Policies:" references are silently omitted — which
	// reads identically to "these zones have no policies". On a firewall a
	// partial policy view must fail loud: an operator (or automation scraping
	// exit status) must be able to tell a control-plane degradation apart from
	// genuinely policy-free zones. We render the zones, then surface the error so
	// the command exits non-zero (see main.go dispatch) and the degraded state
	// is visible rather than reported as success.
	polResp, polErr := c.client.GetPolicies(c.ctx(), &pb.GetPoliciesRequest{})

	// #19294: index live (non-quarantined) functional zones across the full
	// GetZones inventory so regular-zone summaries drop dead functional
	// stanzas/globals in parity with policymatch.ZoneDetailPolicySummary.
	functionalZones := make(map[string]struct{})
	knownZones := make(map[string]struct{}, len(resp.Zones))
	for _, zi := range resp.Zones {
		q := zi.GetQuarantineState() == pb.ZoneQuarantineState_ZONE_QUARANTINE_STATE_QUARANTINED
		if !q {
			knownZones[zi.GetName()] = struct{}{}
			if zi.GetFunctional() {
				functionalZones[zi.GetName()] = struct{}{}
			}
		}
	}
	scopeOnlyFunctional := func(scope []string) bool {
		if len(scope) == 0 || config.IsWildcardZoneSet(scope) {
			return false
		}
		hasFunctional := false
		for _, name := range scope {
			if _, ok := functionalZones[name]; ok {
				hasFunctional = true
				continue
			}
			if name == policymatch.JunosHostZone {
				return false
			}
			if _, ok := knownZones[name]; ok {
				return false
			}
		}
		return hasFunctional
	}

	matched := false
	for _, z := range resp.Zones {
		if filter != "" && z.Name != filter {
			continue
		}
		matched = true
		// #12899: the structured response carries the quarantine verdict
		// (QuarantineState + survivor name) that the local and gRPC-text
		// surfaces derive from config; consume it here so the remote standard
		// summary stops presenting a collision loser as an ordinary installed
		// zone. UNKNOWN (a pre-quarantine-wire server) degrades to the
		// historical unqualified view rather than guessing a verdict.
		quarantined := z.GetQuarantineState() == pb.ZoneQuarantineState_ZONE_QUARANTINE_STATE_QUARANTINED
		survivor := z.GetQuarantineSurvivorZone()
		if z.Id > 0 {
			if quarantined {
				fmt.Printf("Zone: %s (id: %d) %s\n", z.Name, z.Id,
					config.ZoneQuarantineIDQualifierFor(survivor))
			} else {
				fmt.Printf("Zone: %s (id: %d)\n", z.Name, z.Id)
			}
		} else {
			fmt.Printf("Zone: %s\n", z.Name)
		}
		if quarantined {
			// Same shared spellings the local/gRPC-text detail renderers use
			// (config/zone_quarantine_show.go), so the surfaces stay identical.
			fmt.Println(config.ZoneQuarantineHeadlineFor(z.Id, survivor))
		}
		if z.Description != "" {
			fmt.Printf("  Description: %s\n", z.Description)
		}
		if quarantined {
			fmt.Printf("  Interfaces: %s %s\n", strings.Join(z.Interfaces, ", "),
				config.ZoneQuarantineInterfacesQualifier)
		} else {
			fmt.Printf("  Interfaces: %s\n", strings.Join(z.Interfaces, ", "))
		}
		if z.TcpRst {
			fmt.Println("  TCP RST: enabled")
		}
		if z.ScreenProfile != "" {
			// #16568: qualify from the structured disposition; UNKNOWN
			// (old server) stays bare rather than guessing.
			switch z.GetScreenDisposition() {
			case pb.ZoneScreenDisposition_ZONE_SCREEN_DISPOSITION_UNDEFINED:
				fmt.Printf("  Screen: %s [UNDEFINED — conservative default applies]\n", z.ScreenProfile)
			case pb.ZoneScreenDisposition_ZONE_SCREEN_DISPOSITION_INERT:
				fmt.Printf("  Screen: %s [ENFORCES NOTHING — conservative default applies]\n", z.ScreenProfile)
			default:
				fmt.Printf("  Screen: %s\n", z.ScreenProfile)
			}
		}
		// #3654 (H09/M03/M06): consume the structured split system-services /
		// protocols and per-interface overrides from the gRPC response and
		// render them through the SAME shared presenter the local/gRPC-text
		// surfaces use, instead of collapsing everything into one legacy
		// "Host-inbound services" line that dropped the service-vs-protocol
		// split, the per-interface overrides, and the default-deny posture.
		for _, line := range zoneHostInboundView(z).Render(config.HostInboundLabels{
			Indent:         "  ",
			Sep:            ", ",
			ServicesLabel:  "Host-inbound system-services",
			ProtocolsLabel: "Host-inbound protocols",
		}) {
			fmt.Println(line)
		}
		// #7181/#17323: render the APPLIED kernel state alongside the DESIRED
		// host-inbound stanza above. Nil means an older server or unwired
		// daemon callback — absence renders nothing rather than fabricating
		// "not-established".
		if ap := z.GetHostInboundApplied(); ap != nil && ap.GetState() != "" {
			fmt.Printf("  Host-inbound applied: %s (generation %d)\n",
				ap.GetState(), ap.GetGeneration())
			if ap.GetGapFenceActive() {
				fmt.Println("  Host-inbound gap fence: ACTIVE " +
					"(an address is denied by the additive fence, not the main table)")
			}
			if ap.GetBarrierRetained() {
				if detail := ap.GetBarrierPendingDetail(); detail != "" {
					fmt.Printf("  Host-inbound barrier: RETAINED (early input barrier still dropping new host-bound connections; pending: %s)\n", detail)
				} else {
					fmt.Println("  Host-inbound barrier: RETAINED (early input barrier still dropping new host-bound connections)")
				}
			}
		}
		// #12899: a quarantined zone has no attributable counters — the builder
		// omits the zone, so the survivor's live volume must never read under
		// the quarantined name (the F4 rule the local/gRPC-text surfaces
		// follow). The generic unavailable line stays for a healthy zone whose
		// counters the server could not populate.
		if quarantined {
			fmt.Println(config.ZoneQuarantineCountersLine)
		} else {
			renderZoneTraffic6895(z)
		}

		// #3683 (M01): render all THREE policy tiers the runtime evaluates, in
		// order — zone-pair, applicable global, then the effective
		// default-policy catch-all — mirroring the local zone-detail summary
		// (pkg/cli/cli_show_security_zones.go) and gRPC text
		// (pkg/grpcapi/server_show_zones_text.go), both from #3658. The old
		// remote summary listed ONLY zone-pair groups whose group-level zones
		// matched the zone, so the "*"/"*" global group and the synthetic
		// default-policy row (#3363) were both hidden — an operator scraping the
		// ctl binary could miss a global or default-policy rule that governs the
		// zone's transit.
		//
		// #12899: three residuals of that hand-rolled walk, fixed by mirroring
		// policymatch.ZoneDetailPolicySummary's selection and ordering:
		//
		//   - a WILDCARD zone-pair side ("any") governs this zone too, but the
		//     literal `FromZone == z.Name || ToZone == z.Name` test dropped
		//     `any -> zone`, `zone -> any`, and `any -> any` rows entirely;
		//   - tier-one rows now print in runtime precedence order (exact, then
		//     single-wildcard, then both-any; config order within each bucket)
		//     instead of raw response order;
		//   - the per-rule Quarantined scrub verdict the server already stamps
		//     on every row (and the zone-level QuarantineState above) are
		//     rendered, so a scrubbed rule can no longer read as a live
		//     participant.
		if polResp != nil {
			// #16831/#19294: a live (non-quarantined) functional zone is
			// host-only and policy-exempt — mirror ZoneDetailPolicySummary.
			if z.GetFunctional() && !quarantined {
				for _, line := range policymatch.FunctionalZonePolicySummaryLines() {
					fmt.Println(line)
				}
				fmt.Println()
				continue
			}
			// #10530/#12899 block-level qualifier when the VIEWED zone is
			// quarantined: it speaks about the zone, while the per-row scrub
			// marks below speak about individual rules — the same split the
			// local/gRPC-text zones renderers use.
			if quarantined {
				fmt.Println("  " + config.ZoneQuarantinePoliciesQualifier)
			}
			fmt.Println("  Policy summary (evaluation order: zone-pair, global, default-policy):")
			var zonePairLines, globalLines []string
			zonePairPolicies := 0
			globalPolicies := 0
			var defaultName, defaultAction string
			// #17075: collect zone-pair stanzas for the shared stream; globals
			// and the default row are handled in the loop below, then zone-pair
			// lines print in stream tier order.
			var zpStanzas []policymatch.ZonePairStanza
			for _, pi := range polResp.Policies {
				switch {
				case pi.FromZone == "-" && pi.ToZone == "-":
					// #3363 synthetic default-policy row: from/to zone "-" with a
					// single rule named dataplane.DefaultPolicyName. Captured here
					// and printed last so it always closes the summary (M05),
					// independent of its position in the response.
					if len(pi.Rules) > 0 {
						defaultName = pi.Rules[0].Name
						defaultAction = pi.Rules[0].Action
					}
				case pi.FromZone == "*" && pi.ToZone == "*":
					// #3357 global group: filter PER-RULE by the rule's scope
					// (#3148 MatchFromZone/MatchToZone). A scoped global narrows
					// the all-zones group to a zone pair; an unscoped or
					// explicit-"any" scope is the all-zones wildcard
					// (config.IsWildcardZone), so the global is listed whenever
					// the zone can appear on either side of a pair it matches.
					// #12899: the predicate is the SSOT's live-zone-aware
					// variant (policymatch.GlobalPolicyAppliesToZoneAfterQuarantine)
					// — an unscoped global cannot govern a quarantined zone the
					// builder omits; only a scope that literally names it stays,
					// matching the detail summary row for row.
					for _, rule := range pi.Rules {
						mFrom := effectiveMatchFromZones(rule)
						mTo := effectiveMatchToZones(rule)
						if !policymatch.GlobalPolicyAppliesToZoneAfterQuarantine(config.PolicyMatch{
							FromZones: mFrom,
							ToZones:   mTo,
						}, z.Name, quarantined) {
							continue
						}
						if !quarantined && (scopeOnlyFunctional(mFrom) || scopeOnlyFunctional(mTo)) {
							continue
						}
						line := fmt.Sprintf("    [global] %s -> %s: %s (%s)",
							config.ZoneScopeSetLabel(mFrom),
							config.ZoneScopeSetLabel(mTo),
							rule.Name, rule.Action)
						if rule.GetQuarantined() {
							line += " " + config.ZoneQuarantinePoliciesQualifier
						}
						globalLines = append(globalLines, line)
						globalPolicies++
					}
				default:
					// Zone-pair stanza: collect for the shared stream below
					// (#17075). Applicability (literal name or live wildcard,
					// #12899) and tier order are the stream's.
					st := policymatch.ZonePairStanza{From: pi.FromZone, To: pi.ToZone}
					for idx, rule := range pi.Rules {
						if rule == nil {
							continue
						}
						st.Rules = append(st.Rules, policymatch.StanzaRef{
							SliceIdx: idx, From: pi.FromZone, To: pi.ToZone,
							Rule: policymatch.InventoryRule{Name: rule.Name, Quarantined: rule.GetQuarantined(), Rule: rule},
						})
					}
					zpStanzas = append(zpStanzas, st)
				}
			}
			for ref := range policymatch.ZonePairZoneSummaryStream(policymatch.InventoryStanzas(zpStanzas), z.Name, quarantined) {
				if !quarantined {
					if _, dead := functionalZones[ref.From]; dead {
						continue
					}
					if _, dead := functionalZones[ref.To]; dead {
						continue
					}
				}
				rule := ref.Rule.Rule.(*pb.PolicyRule)
				line := fmt.Sprintf("    [zone-pair] %s -> %s: %s (%s)",
					ref.From, ref.To, rule.Name, rule.Action)
				if rule.GetQuarantined() {
					line += " " + config.ZoneQuarantinePoliciesQualifier
				}
				zonePairLines = append(zonePairLines, line)
				zonePairPolicies++
			}
			// Tier-one buckets in runtime precedence order (the response is
			// config-ordered, so a both-any set authored FIRST would otherwise
			// print above the exact set that actually shadows it), then the
			// global tier — collected above because the summary must read
			// tier-by-tier regardless of group positions in the response.
			for _, line := range zonePairLines {
				fmt.Println(line)
			}
			for _, line := range globalLines {
				fmt.Println(line)
			}
			if zonePairPolicies == 0 && globalPolicies == 0 {
				fmt.Println("    (no zone-pair or global policies affecting this zone)")
			}
			// M05: always surface the effective default-policy catch-all when the
			// inventory carries it, so unmatched-transit disposition is never
			// hidden behind an absent "(no policies)" line.
			if defaultName != "" {
				fmt.Printf("    [default] %s: %s\n", defaultName, defaultAction)
			}
		}

		fmt.Println()
	}
	// A selector that matched nothing must FAIL, not print an empty inventory.
	// Silence is what the pre-#9065 dropped selector already looked like, and
	// an operator cannot tell "no such zone" from "this zone is empty" — the
	// same reasoning as the #3669 policy-error branch below.
	if filter != "" && !matched {
		return fmt.Errorf("zone %q not found", filter)
	}
	if polErr != nil {
		return fmt.Errorf("policy inventory unavailable (zone policy references omitted): %w", polErr)
	}
	return nil
}

// showPoliciesFiltered renders the policy inventory, optionally narrowed.
//
// #8321 finding 10: `globalOnly` exists because `show security policies global`
// was VALIDATED as a keyword by the selector validator and then had no branch —
// so the remote CLI accepted it, dropped it, and returned the ENTIRE policy
// database. An operator asking which global policies exist got every zone-pair
// policy too, with nothing saying the filter had been ignored.
//
// The local CLI has handled it since #3357 (now `q.globalOnly` from
// parsePolicyShowQuery, cli_show_security_dispatch.go), so this was a
// local/remote divergence rather than a missing feature — the discriminator
// was already here, in the `FromZone == "*" && ToZone == "*"` branch below.
func (c *ctl) showPoliciesFiltered(fromZone, toZone string, globalOnly bool) error {
	resp, err := c.client.GetPolicies(c.ctx(), &pb.GetPoliciesRequest{})
	if err != nil {
		return fmt.Errorf("%v", err)
	}
	filtered := fromZone != "" || toZone != ""
	zoneFilterConfig := (*config.Config)(nil)
	if filtered {
		zonesResp, err := c.client.GetZones(c.ctx(), &pb.GetZonesRequest{})
		if err != nil {
			return fmt.Errorf("resolving policy filter zones: %v", err)
		}
		zones := make(map[string]*config.ZoneConfig, len(zonesResp.GetZones()))
		for _, zone := range zonesResp.GetZones() {
			// Include quarantined names too: the shared filter constructor
			// derives the same quarantine projection from the complete inventory,
			// preserving exact authored rows without expanding wildcard tiers.
			zones[zone.GetName()] = &config.ZoneConfig{Name: zone.GetName(), Functional: zone.GetFunctional()}
		}
		zoneFilterConfig = &config.Config{Security: config.SecurityConfig{Zones: zones}}
	}
	// #14363: apply the server-stamped per-rule Quarantined verdict
	// (PolicyRule.quarantined, #11072/#12897) the zone-detail summary in
	// this file already renders: qualify the zone columns/headers of a
	// scrubbed rule and give its hit cell the quarantine disposition, so
	// it cannot read as live enforcement with a merely unpublished
	// counter. A mixed-scope global keeps Quarantined=false (stays
	// enforced for its live members), so its scope/counters stay live.
	qualifyZonePB := func(name string, quarantined bool) string {
		if quarantined {
			return name + " " + config.ZoneQuarantinePoliciesQualifier
		}
		return name
	}
	qualifyScopeLabelPB := func(zones []string, quarantined bool) string {
		if !quarantined || len(zones) == 0 || config.IsWildcardZoneSet(zones) {
			return config.ZoneScopeSetLabel(zones)
		}
		// The dropped verdict emptied a configured side, so every member
		// of that side is quarantined; qualify each in place on the
		// canonical sorted label.
		parts := strings.Fields(config.ZoneScopeSetLabel(zones))
		for i, name := range parts {
			parts[i] = qualifyZonePB(name, true)
		}
		return strings.Join(parts, " ")
	}
	renderRule := func(rule *pb.PolicyRule) {
		fmt.Printf("  Rule: %s\n", rule.Name)
		if rule.Description != "" {
			fmt.Printf("    Description: %s\n", rule.Description)
		}
		// #3672 (M01): annotate "(except)" when the match sense is inverted
		// (source-address-excluded / destination-address-excluded). Without it
		// an exclusive ("all EXCEPT these") match reads identical to an
		// inclusive one, inverting the rule's reachability meaning. Mirrors the
		// local CLI detail "(except)" annotation and the gRPC/REST inventory
		// booleans.
		src := fmt.Sprintf("%v", rule.SrcAddresses)
		if rule.SourceAddressExcluded {
			src += " (except)"
		}
		dst := fmt.Sprintf("%v", rule.DstAddresses)
		if rule.DestinationAddressExcluded {
			dst += " (except)"
		}
		fmt.Printf("    Match: src=%s dst=%s app=%v\n", src, dst, rule.Applications)
		fmt.Printf("    Action: %s\n", rule.Action)
		// #3672 (M02): surface per-rule session logging. The wire carries the
		// independent init/close modes (#3336); the collapsed `log` bool alone
		// made a logged permit indistinguishable from an unlogged one and hid
		// init-only vs close-only. Mirrors the local CLI "Session log:
		// at-create, at-close".
		if rule.Log || rule.LogSessionInit || rule.LogSessionClose {
			var modes []string
			if rule.LogSessionInit {
				modes = append(modes, "at-create")
			}
			if rule.LogSessionClose {
				modes = append(modes, "at-close")
			}
			if len(modes) > 0 {
				fmt.Printf("    Log: %s\n", strings.Join(modes, ", "))
			} else {
				fmt.Printf("    Log: enabled\n")
			}
		}
		// #3672 (M03): surface scheduler binding and runtime-inactive state
		// (#3624). A scheduled rule outside its active window prints
		// "Action: permit" while the dataplane skips/denies it (scheduler
		// fail-closed) — the inactive annotation makes that visible.
		switch {
		case rule.SchedulerName != "" && rule.Inactive:
			fmt.Printf("    Scheduler: %s (inactive)\n", rule.SchedulerName)
		case rule.SchedulerName != "":
			fmt.Printf("    Scheduler: %s\n", rule.SchedulerName)
		case rule.Inactive:
			fmt.Printf("    Inactive: true\n")
		}
		// #3672 (M04): a "then count" rule prints its hit count even at zero, so
		// counted-but-idle is distinguishable from not-counted. A rule with hits
		// prints them regardless (unchanged); an uncounted idle rule prints
		// nothing (unchanged).
		switch {
		case rule.GetQuarantined():
			// #14363/#12901: a quarantined rule's counter was scrubbed
			// with the rule — it is never coming, so the quarantine
			// disposition replaces both the generic #7016 wording and
			// any published-looking numbers.
			fmt.Printf("    Hit count: %s\n", config.ZoneQuarantineLiveCountersUnavailable)
		case rule.HitCountersUnavailable:
			// #7016: the rule is counter-eligible but no runtime counter source
			// answered for it (dataplane unloaded, or the helper has published
			// nothing for this rule id yet -- warm-up / config skew). Say so
			// rather than printing an authoritative-looking "0 packets, 0
			// bytes" an operator would read as "this rule matched no traffic".
			fmt.Printf("    Hit count: not available (no counter published for this rule)\n")
		case rule.Count || rule.HitPackets > 0 || rule.HitBytes > 0:
			fmt.Printf("    Hit count: %d packets, %d bytes\n", rule.HitPackets, rule.HitBytes)
		}
	}
	renderGlobalGroup := func(pi *pb.PolicyInfo) {
		for _, rule := range pi.Rules {
			if !policymatch.GlobalPolicyAppliesToZonePairForConfig(zoneFilterConfig, effectiveMatchFromZones(rule), effectiveMatchToZones(rule), fromZone, toZone) {
				continue
			}
			// #3683 (M02) / #4626: render the effective zone SET through
			// config.ZoneScopeSetLabel (empty -> "any") so an unscoped global
			// prints "From zone: any, To zone: any". #14363: when the
			// server dropped this global for quarantine, qualify every
			// scoped member; an unscoped side stays "any".
			fmt.Printf("From zone: %s, To zone: %s\n",
				qualifyScopeLabelPB(effectiveMatchFromZones(rule), rule.GetQuarantined()),
				qualifyScopeLabelPB(effectiveMatchToZones(rule), rule.GetQuarantined()))
			renderRule(rule)
			fmt.Println()
		}
	}
	renderZonePairGroup := func(pi *pb.PolicyInfo) {
		quarantined := false
		for _, rule := range pi.Rules {
			if rule.GetQuarantined() {
				quarantined = true
				break
			}
		}
		fmt.Printf("From zone: %s, To zone: %s\n",
			qualifyZonePB(pi.FromZone, quarantined), qualifyZonePB(pi.ToZone, quarantined))
		for _, rule := range pi.Rules {
			renderRule(rule)
		}
		fmt.Println()
	}
	if filtered && !globalOnly {
		pairFilter := policymatch.NewZonePairPolicyFilter(zoneFilterConfig, fromZone, toZone)
		// #17075: tier order + applicability from the shared stream over the
		// inventory adapter. Globals render after this loop below.
		var stanzas []policymatch.ZonePairStanza
		keptIdx := []int{}
		for gi, pi := range resp.Policies {
			if pi.FromZone == "*" && pi.ToZone == "*" {
				continue
			}
			keptIdx = append(keptIdx, gi)
			st := policymatch.ZonePairStanza{From: pi.FromZone, To: pi.ToZone}
			for idx, rule := range pi.Rules {
				if rule == nil {
					continue
				}
				st.Rules = append(st.Rules, policymatch.StanzaRef{
					SliceIdx: idx, From: pi.FromZone, To: pi.ToZone,
					Rule: policymatch.InventoryRule{Name: rule.Name, Quarantined: rule.GetQuarantined(), Rule: rule},
				})
			}
			stanzas = append(stanzas, st)
		}
		for stanza := range policymatch.ZonePairStanzasOrdered(policymatch.InventoryStanzas(stanzas), pairFilter) {
			renderZonePairGroup(resp.Policies[keptIdx[stanza.SetIdx]])
		}
	}
	for _, pi := range resp.Policies {
		// #3357: the global group is exposed by GetPolicies with the group-level
		// zones "*"/"*"; its per-rule scope is carried in MatchFromZone/ToZone.
		// Process it after filtered zone-pair groups so it remains the final tier.
		if pi.FromZone == "*" && pi.ToZone == "*" {
			renderGlobalGroup(pi)
			continue
		}
		// #8321 finding 10: `global` excludes zone-pair groups. A filtered
		// request already rendered those groups in runtime tier order above.
		if globalOnly || filtered {
			continue
		}
		renderZonePairGroup(pi)
	}
	return nil
}

func (c *ctl) showScreen() error {
	return c.showCommand("show security screen")
}

func (c *ctl) showMatchPolicies(args []string) error {
	// #3696: parse the selector grammar through the single strict SSOT parser
	// (policymatch.ParseSelectorArgs) shared by the local CLI, the remote CLI,
	// and the gRPC test-policy bridge. A value-taking selector present WITHOUT a
	// value, an UNKNOWN selector token, an explicit-empty typed value, and a
	// malformed IP / port / protocol / ICMP value are hard errors; they cannot
	// silently become an omitted (unspecified) selector. The remote CLI returns
	// the parse error rather than sending a MatchPolicies RPC with that selector
	// omitted. Per-value validation (#3354 / #3108 / #3284 / #1711) lives in the
	// parser, so this surface fails closed before any RPC.
	sel, err := policymatch.ParseSelectorArgs(args)
	if err != nil {
		return err
	}

	if sel.FromZone == "" || sel.ToZone == "" {
		// #3628: shared SSOT selector list (policymatch) — advertise every
		// selector the request parser accepts, including icmp-type/icmp-code and
		// protocol by name or number.
		fmt.Println(policymatch.MatchPoliciesUsage)
		return nil
	}

	req := &pb.MatchPoliciesRequest{
		FromZone:      sel.FromZone,
		ToZone:        sel.ToZone,
		SourceIp:      sel.SrcIP,
		DestinationIp: sel.DstIP,
		Protocol:      sel.Protocol,
		// #5572: forward the non-first-fragment (l4_present == false)
		// discriminator so the typed MatchPolicies RPC reproduces the #4569
		// fragment-associated deny; false is a normal L4 packet.
		NonFirstFragment: sel.NonFirstFragment,
		// #5579: forward the ingress-interface selector so the daemon scopes the
		// host-inbound classifier to one interface's effective view (the server
		// validates zone membership + lifeline reject). "" = zone-scoped.
		IngressInterface: sel.IngressInterface,
		// #19638: forward optional L7 DPI classification selectors.
		DynamicApplication:  sel.DynamicApplication,
		ApplicationCategory: sel.ApplicationCategory,
	}
	// #17081: forward port presence via proto3 optional — present 0 is
	// literal, absent stays omitted.
	if sel.SrcPort != nil {
		u := int32(*sel.SrcPort)
		req.SourcePort = &u
	}
	if sel.DstPort != nil {
		u := int32(*sel.DstPort)
		req.DestinationPort = &u
	}
	if sel.ICMPType != nil {
		u := uint32(*sel.ICMPType)
		req.IcmpType = &u
	}
	if sel.ICMPCode != nil {
		u := uint32(*sel.ICMPCode)
		req.IcmpCode = &u
	}

	resp, err := c.client.MatchPolicies(c.ctx(), req)
	if err != nil {
		return fmt.Errorf("%v", err)
	}
	if note := resp.GetPostNatInputNote(); note != "" {
		fmt.Printf("NOTE: %s\n", note)
	}
	if resp.FeedPublicationDebt {
		fmt.Println(resp.FeedPublicationDebtNote)
		return nil
	}
	if resp.GetGeoipUnresolved() {
		fmt.Println(resp.GetGeoipUnresolvedNote())
		return nil
	}
	if resp.GetDynamicAppIndeterminate() {
		fmt.Println(resp.GetDynamicAppNote())
		return nil
	}
	// #14362: typed fail-closed verdicts the server now carries (proto fields
	// 32-34 + unzoned_egress) — render the dedicated verdicts the local CLI
	// prints instead of falling through to the "No matching policy found
	// (<action>)" default line, which names the default-policy as the cause
	// of denies it did not produce (or buries the fail-closed posture in a
	// parenthesised action string).
	if resp.GetContentRejected() {
		fmt.Printf("Policy content rejected for %s -> %s\n", req.FromZone, req.ToZone)
		fmt.Printf("  %s\n", policymatch.ContentRejectedShowLine)
		return nil
	}
	if resp.GetHostOriginated() {
		// #16805: from-zone junos-host is host-ORIGINATED — the traffic
		// egresses via the kernel TX path and no security policy is
		// consulted; it must not read as an unknown-ingress-zone deny.
		fmt.Printf("Host-originated (from-zone junos-host -> %s): not evaluated by security policy\n", req.ToZone)
		fmt.Printf("  %s\n", policymatch.HostOriginatedShowLine)
		return nil
	}
	if resp.GetFunctionalZoneTransit() || (!resp.Matched && !resp.DefaultUsed && resp.Action == policymatch.FunctionalZoneTransitActionString) {
		fmt.Printf("Functional zone transit denied (%s -> %s): functional zone is host-only\n", req.FromZone, req.ToZone)
		fmt.Printf("  %s\n", policymatch.FunctionalZoneTransitShowLine)
		if note := resp.GetRouteDropNote(); note != "" {
			fmt.Printf("  %s\n", note)
		}
		return nil
	}
	if resp.GetUnzonedIngress() {
		fmt.Printf("Ingress zone unknown (%s -> %s): transit denied\n", req.FromZone, req.ToZone)
		fmt.Printf("  %s\n", policymatch.UnzonedIngressShowLine)
		return nil
	}
	if resp.GetUnzonedEgress() {
		fmt.Printf("Egress zone unknown (%s -> %s): transit denied\n", req.FromZone, req.ToZone)
		fmt.Printf("  %s\n", policymatch.UnzonedEgressShowLine)
		return nil
	}
	if resp.GetUnsupportedTupleFamily() {
		fmt.Printf("%s\n", resp.Action)
		return nil
	}
	if resp.GetV4MappedCompatIngressDrop() {
		fmt.Printf("%s\n", resp.Action)
		return nil
	}

	if resp.Matched {
		if resp.Global {
			fmt.Printf("Matching policy (global):\n")
		} else {
			fmt.Printf("Matching policy:\n")
		}
		fmt.Printf("  From zone: %s, To zone: %s\n", req.FromZone, req.ToZone)
		fmt.Printf("  Policy: %s\n", resp.PolicyName)
		// #3331: identify WHICH scoped/global policy matched so a verdict maps
		// back to the runtime policy / session-table ID / audit record when the
		// same policy name repeats across zone pairs or global scope.
		fmt.Printf("    Policy ID: %d\n", resp.GetPolicyId())
		// #3668: also print the stable rule identity so a hit joins to the
		// inventory / logs / tests even after a policy reorder shifts Policy ID.
		if resp.GetRuleId() != "" {
			fmt.Printf("    Rule ID: %s\n", resp.GetRuleId())
		}
		if resp.Global {
			fmt.Printf("    Scope: global (match from-zone: %s, to-zone: %s)\n",
				matchScopeZone(resp.FromZone), matchScopeZone(resp.ToZone))
		} else {
			fmt.Printf("    Scope: zone-pair (from-zone: %s, to-zone: %s)\n", resp.FromZone, resp.ToZone)
		}
		// #3668: annotate "(except)" for a source/destination-address-excluded
		// rule so a positive verdict conveys the negation instead of reading as
		// if the printed address list caused the match. Same SSOT suffix helper
		// the local CLI uses, so the two surfaces cannot drift.
		fmt.Printf("    Source addresses%s: %v\n", policymatch.ExceptSuffix(resp.GetSourceAddressExcluded()), resp.SrcAddresses)
		fmt.Printf("    Destination addresses%s: %v\n", policymatch.ExceptSuffix(resp.GetDestinationAddressExcluded()), resp.DstAddresses)
		fmt.Printf("    Applications: %v\n", resp.Applications)
		fmt.Printf("    Action: %s\n", resp.Action)
		// #14362 (#5649 parity): a MATCHED to-zone junos-host fine policy still
		// needs the coarse host-inbound-traffic admission gate — the server
		// already carries it (proto field 21) but this renderer never printed
		// it, so a permit whose gate DENIES read as an unqualified permit.
		if hi := resp.GetHostInbound(); hi != nil && hi.GetDescription() != "" {
			fmt.Printf("    host-inbound-traffic (zone %s): %s\n", req.FromZone, hi.GetDescription())
		}
		// #5572: a non-first fragment whose permit was overridden to this
		// overlapping port-bearing deny — explain the over-drop, mirroring the
		// local CLI + REST surfaces.
		if note := resp.GetFragmentDenyNote(); note != "" {
			fmt.Printf("    %s\n", note)
		}
	} else if resp.HostInboundUnmatched {
		// #3285: host-bound traffic — no transit global/default fallback.
		// #3655: render the SSOT policymatch.HostInboundShowLine (as the local
		// CLI / REST / gRPC surfaces already do post-#3647) instead of the old
		// hard-coded "local delivery proceeds" wording. That literal read as an
		// unconditional admit even though a no-stanza zone now default-DENIES
		// host-inbound (#3405); the shared const states delivery is subject to
		// host-inbound-traffic service admission so remote clients see the same
		// accurate verdict as every other transport.
		fmt.Printf("No matching to-zone junos-host policy for %s -> junos-host\n", req.FromZone)
		fmt.Printf("  %s\n", policymatch.HostInboundShowLine)
		// #14362 (#3627 B1a parity): name the admitting token / deny, as the
		// local CLI does — the generic line above alone hides WHICH verdict
		// the coarse gate returns for this tuple.
		if hi := resp.GetHostInbound(); hi != nil && hi.GetDescription() != "" {
			fmt.Printf("  host-inbound-traffic (zone %s): %s\n", req.FromZone, hi.GetDescription())
		}
	} else {
		// #3283: render the SERVER-provided default verdict (resp.Action carries
		// "<action> (default)" from the configured default-policy), NOT a
		// hard-coded "default deny". Under `default-policy permit-all` the old
		// literal reported the OPPOSITE of the dataplane — the same simulator
		// drift class #3283 fixes — and diverged from the local CLI / gRPC text
		// surfaces, which already report resp.Action.
		fmt.Printf("No matching policy found for %s -> %s (%s)\n", req.FromZone, req.ToZone, resp.Action)
	}
	// #4373 (E4/H2/H7): the server flags a multicast/broadcast/unspecified/
	// loopback destination that the forwarding path drops at route lookup before
	// policy runs. Print the SSOT advisory it carries so a remote-CLI verdict is
	// not read as real forwarding — parity with the local CLI + REST surfaces
	// over the same policymatch.RouteDropNote wording.
	if note := resp.GetRouteDropNote(); note != "" {
		fmt.Printf("  %s\n", note)
	}
	return nil
}

// matchScopeZone renders a global policy's match from-zone/to-zone scope for the
// match-policies output (#3331). An empty scope means the global policy applies
// to every zone, shown as "any" to match the Junos / `show policies` convention.
func matchScopeZone(z string) string {
	if z == "" {
		return "any"
	}
	return z
}

// effectiveMatchFromZones / effectiveMatchToZones resolve a scoped-global zone
// SET (#4626 M03) from a gRPC PolicyRule, preferring the plural
// match_*_zones field and falling back to the singular match_*_zone for an
// older daemon that only emits the singular value (additive-wire safety).
func effectiveMatchFromZones(rule *pb.PolicyRule) []string {
	if z := rule.GetMatchFromZones(); len(z) > 0 {
		return z
	}
	if s := rule.GetMatchFromZone(); s != "" {
		return []string{s}
	}
	return nil
}

func effectiveMatchToZones(rule *pb.PolicyRule) []string {
	if z := rule.GetMatchToZones(); len(z) > 0 {
		return z
	}
	if s := rule.GetMatchToZone(); s != "" {
		return []string{s}
	}
	return nil
}

func (c *ctl) showVRRP() error {
	resp, err := c.client.GetVRRPStatus(c.ctx(), &pb.GetVRRPStatusRequest{})
	if err != nil {
		return fmt.Errorf("%v", err)
	}

	if len(resp.Instances) == 0 {
		fmt.Println("No VRRP groups configured")
		return nil
	}

	if resp.ServiceStatus != "" {
		fmt.Println(resp.ServiceStatus)
	}

	fmt.Printf("%-14s %-6s %-8s %-10s %-10s %-8s %-16s %-8s\n",
		"Interface", "Group", "State", "EffPrio", "CfgPrio", "Track", "VIP", "Preempt")
	for _, inst := range resp.Instances {
		eff := inst.EffectivePriority
		if eff == 0 && !inst.TrackDown && inst.Priority > 0 && inst.State != "UNBUILT" {
			eff = inst.Priority
		}
		track := "ok"
		if inst.TrackDown {
			track = "down"
		}
		preempt := "no"
		if inst.Preempt {
			preempt = "yes"
		}
		vip := strings.Join(inst.VirtualAddresses, ",")
		fmt.Printf("%-14s %-6d %-8s %-10d %-10d %-8s %-16s %-8s\n",
			inst.Interface, inst.GroupId, inst.State, eff, inst.Priority, track, vip, preempt)
		if inst.FailureReason != "" {
			fmt.Printf("  Error: %s\n", inst.FailureReason)
		}
	}
	return nil
}

func (c *ctl) showEvents(args []string) error {
	// Forward the FULL argument string — count AND any zone/protocol/action
	// selector — to the daemon, which parses it through the shared
	// logging.ParseEventFilterArgs (#3547). Before #3547 this only picked out
	// a numeric count and dropped every other token, so `show security log
	// zone <name>` (including the unknown/none/0 zone-0 selector #3338) was a
	// silent no-op on the remote `cli`: the daemon saw an empty filter and
	// dumped every event, never isolating the requested zone the way the
	// local CLI does.
	return c.showTextFiltered("security-log", strings.Join(args, " "))
}

func (c *ctl) showStatistics(detail bool) error {
	resp, err := c.client.GetGlobalStats(c.ctx(), &pb.GetGlobalStatsRequest{})
	if err != nil {
		return fmt.Errorf("%v", err)
	}
	// #17193: counters the server names in unavailable_counters are
	// known-unsourced (#13274); render "unavailable", never the
	// non-authoritative numeric 0 the server left in the field.
	unavailable := make(map[string]bool, len(resp.UnavailableCounters))
	for _, name := range resp.UnavailableCounters {
		unavailable[name] = true
	}
	line := func(label, name string, v uint64) {
		if unavailable[name] {
			fmt.Printf("  %-25s %s\n", label, "unavailable")
			return
		}
		fmt.Printf("  %-25s %d\n", label, v)
	}
	fmt.Println("Global statistics:")
	line("RX packets:", "rx_packets", resp.RxPackets)
	line("TX packets:", "tx_packets", resp.TxPackets)
	line("Drops:", "drops", resp.Drops)
	line("Sessions created:", "sessions_created", resp.SessionsCreated)
	line("Sessions closed:", "sessions_closed", resp.SessionsClosed)
	line("Screen drops:", "screen_drops", resp.ScreenDrops)
	line("Policy denies:", "policy_denies", resp.PolicyDenies)
	line("NAT alloc failures:", "nat_alloc_failures", resp.NatAllocFailures)
	line("Host-inbound denies:", "host_inbound_denies", resp.HostInboundDenies)
	line("Host-inbound allowed:", "host_inbound_allowed", resp.HostInboundAllowed)
	line("TC egress packets:", "tc_egress_packets", resp.TcEgressPackets)
	line("NAT64 translations:", "nat64_translations", resp.Nat64Translations)
	if !detail {
		return nil
	}

	if resp.ScreenDrops > 0 {
		fmt.Printf("\nScreen drop details:\n")
		names := make([]string, 0, len(resp.ScreenDropDetails))
		for name := range resp.ScreenDropDetails {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			fmt.Printf("  %-25s %d\n", name+":", resp.ScreenDropDetails[name])
		}
	}

	// #5328 (A10-b1-F4): propagate the supplemental buffers RPC error instead
	// of swallowing it in the success predicate. Reading the error only inside
	// `if err == nil && ...` and returning nil meant a degraded buffers read
	// silently omitted the buffer section and still exited 0 — the base
	// GetGlobalStats error above is surfaced, so this must be too.
	text, err := c.client.ShowText(c.ctx(), &pb.ShowTextRequest{Topic: "buffers"})
	if err != nil {
		return err
	}
	if text.Output != "" {
		fmt.Printf("\n%s", text.Output)
	}
	return nil
}

func (c *ctl) showIKE(args []string) error {
	if len(args) > 0 && args[0] == "security-associations" {
		resp, err := c.client.GetIPsecSA(c.ctx(), &pb.GetIPsecSARequest{})
		if err != nil {
			return fmt.Errorf("%v", err)
		}
		if resp.Output == "" {
			fmt.Println("No IKE security associations")
		} else {
			fmt.Print(resp.Output)
		}
		return nil
	}
	return c.showCommand("show security ike")
}

func (c *ctl) showIPsec(args []string) error {
	if len(args) > 0 && args[0] == "security-associations" {
		resp, err := c.client.GetIPsecSA(c.ctx(), &pb.GetIPsecSARequest{})
		if err != nil {
			return fmt.Errorf("%v", err)
		}
		fmt.Print(resp.Output)
		return nil
	}
	if len(args) > 0 && args[0] == "statistics" {
		return c.showCommand("show security ipsec statistics")
	}
	printRemoteTreeHelp("show security ipsec:", "show", "security", "ipsec")
	return nil
}

func (c *ctl) showPoliciesBriefFiltered(fromZone, toZone string) error {
	resp, err := c.client.GetPolicies(c.ctx(), &pb.GetPoliciesRequest{})
	if err != nil {
		return fmt.Errorf("%v", err)
	}
	filtered := fromZone != "" || toZone != ""
	var pairFilter policymatch.ZonePairPolicyFilter
	zoneFilterConfig := (*config.Config)(nil)
	if filtered {
		zonesResp, err := c.client.GetZones(c.ctx(), &pb.GetZonesRequest{})
		if err != nil {
			return fmt.Errorf("resolving policy filter zones: %v", err)
		}
		zones := make(map[string]*config.ZoneConfig, len(zonesResp.GetZones()))
		for _, zone := range zonesResp.GetZones() {
			zones[zone.GetName()] = &config.ZoneConfig{Name: zone.GetName(), Functional: zone.GetFunctional()}
		}
		zoneFilterConfig = &config.Config{Security: config.SecurityConfig{Zones: zones}}
		pairFilter = policymatch.NewZonePairPolicyFilter(zoneFilterConfig, fromZone, toZone)
	}
	fmt.Printf("%-12s %-12s %-20s %-8s %s\n",
		"From", "To", "Name", "Action", "Hits")
	renderRule := func(pi *pb.PolicyInfo, rule *pb.PolicyRule) {
		// #14363: a quarantined rule's counter was scrubbed with the
		// rule, so the Hits cell carries the quarantine disposition
		// (never the generic #7016 "n/a") and its zone columns carry
		// the qualifier — a dropped global qualifies its scoped
		// members, a zone-pair rule qualifies the group's endpoints.
		quarantined := rule.GetQuarantined()
		hits := "-"
		switch {
		case quarantined:
			hits = config.ZoneQuarantineLiveCountersUnavailable
		case rule.HitCountersUnavailable:
			hits = "n/a" // #7016: no counter published for this rule
		case rule.HitPackets > 0:
			hits = fmt.Sprintf("%d", rule.HitPackets)
		}
		qualify := func(name string) string {
			if quarantined {
				return name + " " + config.ZoneQuarantinePoliciesQualifier
			}
			return name
		}
		qualifyScope := func(zones []string) string {
			label := config.ZoneScopeSetLabel(zones)
			if !quarantined || len(zones) == 0 || config.IsWildcardZoneSet(zones) {
				return label
			}
			parts := strings.Fields(label)
			for i, name := range parts {
				parts[i] = qualify(name)
			}
			return strings.Join(parts, " ")
		}
		from, to := qualify(pi.FromZone), qualify(pi.ToZone)
		if zs := effectiveMatchFromZones(rule); len(zs) > 0 {
			from = qualifyScope(zs)
		}
		if zs := effectiveMatchToZones(rule); len(zs) > 0 {
			to = qualifyScope(zs)
		}
		fmt.Printf("%-12s %-12s %-20s %-8s %s\n",
			from, to, rule.Name, rule.Action, hits)
	}
	renderGlobals := func(pi *pb.PolicyInfo) {
		for _, rule := range pi.Rules {
			if filtered && !policymatch.GlobalPolicyAppliesToZonePairForConfig(
				zoneFilterConfig, effectiveMatchFromZones(rule), effectiveMatchToZones(rule), fromZone, toZone) {
				continue
			}
			renderRule(pi, rule)
		}
	}
	renderZonePair := func(pi *pb.PolicyInfo) {
		for _, rule := range pi.Rules {
			renderRule(pi, rule)
		}
	}
	if filtered {
		// #17075: tier order + applicability from the shared stream.
		var stanzas []policymatch.ZonePairStanza
		keptIdx := []int{}
		for gi, pi := range resp.Policies {
			if pi.FromZone == "*" && pi.ToZone == "*" {
				continue
			}
			keptIdx = append(keptIdx, gi)
			st := policymatch.ZonePairStanza{From: pi.FromZone, To: pi.ToZone}
			for idx, rule := range pi.Rules {
				if rule == nil {
					continue
				}
				st.Rules = append(st.Rules, policymatch.StanzaRef{
					SliceIdx: idx, From: pi.FromZone, To: pi.ToZone,
					Rule: policymatch.InventoryRule{Name: rule.Name, Quarantined: rule.GetQuarantined(), Rule: rule},
				})
			}
			stanzas = append(stanzas, st)
		}
		for stanza := range policymatch.ZonePairStanzasOrdered(policymatch.InventoryStanzas(stanzas), pairFilter) {
			renderZonePair(resp.Policies[keptIdx[stanza.SetIdx]])
		}
	}
	for _, pi := range resp.Policies {
		if pi.FromZone == "*" && pi.ToZone == "*" {
			renderGlobals(pi)
			continue
		}
		if !filtered {
			renderZonePair(pi)
		}
	}
	return nil
}

// renderZoneTraffic6895 prints a zone's traffic section from the structured
// GetZones reply (#6895).
//
// WHAT WAS WRONG. The old body was `if z.IngressPackets > 0 || z.EgressPackets
// > 0`, so the section was omitted whenever both counts were zero — and the
// wire carried no way to tell a real zero from the absence of a reading. A zone
// whose counters are unavailable therefore rendered identically to an idle one:
// SILENCE, which an operator reads as "this zone has no traffic". That is a
// wrong answer, not a missing one, and it is the surface an operator is most
// likely holding. With 64+ zones, slot exhaustion means the overflowed zones are
// exactly the ones that render as idle.
//
// WHAT THIS DOES AND DOES NOT FIX. It converts that wrong answer into an honest
// one. It does NOT distinguish an idle zone from an unavailable one, and no
// surface does: the helper's status snapshot is sparse and omits all-zero rows,
// so a pre-#3651 helper, a zone past hot-path slot capacity and a merely idle
// zone are indistinguishable at the source. The ambiguity is INHERITED, and the
// shared line says so in as many words rather than naming a cause it cannot
// know. The one case that IS knowable and actionable — the helper reporting
// slot overflow — gets its own line via the same shared helper the local CLI
// and the gRPC text renderer use.
//
// UNKNOWN RENDERS EXACTLY AS BEFORE #6895. An old server omits the field, which
// decodes to UNKNOWN, and this falls back to the historical
// omit-when-both-zero. That is the whole reason the wire field is a three-state
// enum instead of a bool: a bool has no absence to observe, so either polarity
// would make a version-skewed pair produce a NEW wrong answer — every zone
// reported unavailable, or an unpopulated zone reported as a real 0.
func renderZoneTraffic6895(z *pb.ZoneInfo) {
	if z == nil {
		return
	}
	switch z.PerZoneCounterAvailability {
	case pb.ZoneCounterAvailability_ZONE_COUNTER_AVAILABILITY_UNAVAILABLE:
		// The server told us it had no reading. Say so, with the same wording
		// every other surface uses. The overflow specialisation is decided
		// server-side in the text renderer; here the generic line is correct,
		// because this reply carries no overflow bit.
		fmt.Println(zonecounters.UnavailableLine(false))
	case pb.ZoneCounterAvailability_ZONE_COUNTER_AVAILABILITY_AVAILABLE:
		// A real reading, INCLUDING a zero one — print it rather than omitting,
		// so "the server measured zero" is visibly different from "the server
		// had nothing to measure".
		fmt.Println("  Traffic statistics:")
		fmt.Printf("    Input:  %d packets, %d bytes\n", z.IngressPackets, z.IngressBytes)
		fmt.Printf("    Output: %d packets, %d bytes\n", z.EgressPackets, z.EgressBytes)
	default:
		// UNKNOWN: an old server. Historical behaviour, byte for byte.
		if z.IngressPackets > 0 || z.EgressPackets > 0 {
			fmt.Println("  Traffic statistics:")
			fmt.Printf("    Input:  %d packets, %d bytes\n", z.IngressPackets, z.IngressBytes)
			fmt.Printf("    Output: %d packets, %d bytes\n", z.EgressPackets, z.EgressBytes)
		}
	}
}
