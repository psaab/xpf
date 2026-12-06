package userspace

import (
	"fmt"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

// Policy content-rejection detection and human-readable reasons.
// Split from policies.go (#4421) with no logic change.

// offendingAddressTokens returns the configured address tokens the userspace
// matcher cannot represent (#3376). Used to name the exact poisoned object in a
// fail-closed content-rejection reason rather than the bare "an address". The
// returned tokens are the operator-configured strings (an undefined book name,
// or a book that resolves to no representable prefix), in config order.
func offendingAddressTokens(addrRepresentable func(tok string) bool, addrs []string) []string {
	var bad []string
	for _, tok := range addrs {
		if !addrRepresentable(tok) {
			bad = append(bad, tok)
		}
	}
	return bad
}

// offendingApplicationTokens returns the configured application tokens the
// userspace matcher cannot represent (#3376), identified by re-running the
// snapshot application expansion on each token individually. A token whose
// single-element expansion fails (protocol-less app, unrepresentable
// protocol/port, undefined name, or an application-set with such a member) is
// reported by its configured name, so the reason names the exact poisoned
// application rather than the bare "an application".
func offendingApplicationTokens(cfg *config.Config, apps []string) []string {
	var bad []string
	for _, app := range apps {
		if _, ok := expandUserspacePolicyApplications(cfg, []string{app}); !ok {
			bad = append(bad, app)
		}
	}
	return bad
}

// collectPolicyContentRejections scans built rules for whole-snapshot
// fail-closed sentinels and returns a human-readable reason per refusal.
// It is feed-aware: a healthy dynamic-address feed policy does not
// false-positive after its overlay is folded into the rules.
func collectPolicyContentRejections(policies []PolicyRuleSnapshot) []string {
	var reasons []string
	for i := range policies {
		rule := &policies[i]
		appBad := false
		for _, term := range rule.ApplicationTerms {
			if term.Protocol == unsupportedApplicationSentinel || term.Name == unsupportedApplicationSentinel {
				appBad = true
				break
			}
		}
		schedulerBad := rule.rejectedScheduler != ""
		genericCarrier := len(rule.rejectedApplications) == 1 &&
			rule.rejectedApplications[0] == lenientDroppedConstraintToken
		// #9570 / #12249 / #12244 / #12288 / #12234: these causes use the
		// unsupported-application term as a wire carrier. Do not misreport the
		// carrier token as an actual application when its compile-time metadata
		// identifies the cause.
		hasCarrierCause := schedulerBad || len(rule.malformedZonePairShapes) > 0 ||
			len(rule.unknownSecurityPoliciesChildren) > 0 ||
			rule.zonePairGlobalSentinelSide != "" || rule.zonePairDefinedAnySide != ""
		if appBad && genericCarrier && hasCarrierCause {
			appBad = false
		}
		srcBad := addressListHasSentinel(rule.SourceLiterals) || addressListHasSentinel(rule.SourceAddresses)
		dstBad := addressListHasSentinel(rule.DestinationLiterals) || addressListHasSentinel(rule.DestinationAddresses)
		// #12288/#12234 can co-occur with address causes and with each other;
		// each compile-time carrier cause must be reported independently.
		if len(rule.malformedZonePairShapes) > 0 {
			reasons = append(reasons, fmt.Sprintf("names content the userspace matcher cannot represent: %s was skipped; the userspace helper rejects the whole policy snapshot (synthetic carrier %s)",
				rejectionCause("malformed zone-pair context", rule.malformedZonePairShapes), policyRejectionScope(rule)))
		}
		if len(rule.unknownSecurityPoliciesChildren) > 0 {
			reasons = append(reasons, fmt.Sprintf("%s was skipped; the userspace helper rejects the whole policy snapshot (synthetic carrier %s)",
				rejectionCause("unknown security policies child", rule.unknownSecurityPoliciesChildren), policyRejectionScope(rule)))
		}
		// #9570 / #12249: the zone arm reports these sentinel causes.
		if appBad && (rule.zonePairGlobalSentinelSide != "" || rule.zonePairDefinedAnySide != "") &&
			len(rule.rejectedApplications) == 0 {
			appBad = false
		}
		// DNS quarantines are accepted by Rust, so they are not snapshot
		// rejection reasons. collectPolicyContentDiagnostics adds their
		// operator-facing warning separately.
		if !appBad && !srcBad && !dstBad && !schedulerBad {
			continue
		}
		// #3376: name the stable rule identity (scope-qualified, so duplicate
		// policy names across distinct zone pairs / global scope are
		// distinguishable) AND the offending side + configured object(s), so the
		// operator can jump straight to the poisoned token on the fail-closed
		// keep-armed path instead of hand-auditing every source/destination/app.
		var causes []string
		if srcBad {
			causes = append(causes, rejectionCause("source-address", rule.rejectedSourceAddresses))
		}
		if dstBad {
			causes = append(causes, rejectionCause("destination-address", rule.rejectedDestAddresses))
		}
		if appBad {
			causes = append(causes, rejectionCause("application", rule.rejectedApplications))
		}
		if schedulerBad {
			causes = append(causes, rejectionCause("scheduler", []string{rule.rejectedScheduler}))
		}
		reasons = append(reasons, fmt.Sprintf("policy %s names content the userspace matcher cannot represent: %s",
			policyRejectionScope(rule), strings.Join(causes, "; ")))
	}
	return reasons
}

// collectPolicyContentDiagnostics combines whole-snapshot refusal reasons with
// per-rule quarantine warnings for the operator-facing snapshot diagnostics.
// DNS quarantine warnings are intentionally absent from
// PolicyContentRejectionReasons, which gates operations such as rollback.
func collectPolicyContentDiagnostics(policies []PolicyRuleSnapshot) []string {
	reasons := collectPolicyContentRejections(policies)
	for i := range policies {
		rule := &policies[i]
		if rule.dnsUnavailableFailClosed {
			var causes []string
			if len(rule.rejectedSourceAddresses) > 0 {
				causes = append(causes, rejectionCause("source-address", rule.rejectedSourceAddresses))
			}
			if len(rule.rejectedDestAddresses) > 0 {
				causes = append(causes, rejectionCause("destination-address", rule.rejectedDestAddresses))
			}
			reason := "address"
			if len(causes) > 0 {
				reason = strings.Join(causes, "; ")
			}
			reasons = append(reasons, fmt.Sprintf("policy %s has unavailable DNS address resolution for %s; rule quarantined to deny while sibling rules remain active",
				policyRejectionScope(rule), reason))
		}
	}
	return reasons
}

// PolicyContentRejectionReasons is the config-level SSOT for whether a built
// userspace policy snapshot may be published. It mirrors the runtime
// fail-closed policy-content set and applies the helper-compatible CIDR-mask
// spelling guard, shared with the `request security match-policies` simulator
// (pkg/policymatch) so it reports snapshot retention instead of a fabricated
// permit/deny/default verdict (#4394) — the same SSOT-reuse pattern as
// RuntimePolicyIDs and ClassifyHostInbound (#4352).
//
// It mirrors the Go-visible whole-snapshot rejection checks, including:
//
//   - PER-RULE SENTINELS (collectPolicyContentRejections over the BUILT rules):
//     the policy snapshot builder poisons a rule with the __unsupported__
//     application term or the __unsupported_address__ literal when it names
//
//   - a protocol-less application (proto == "" ->
//     expandUserspacePolicyApplications ok=false, #3323),
//
//   - an unrepresentable protocol or port (appid.ProtocolNumber /
//     userspacePortSpecRepresentable rejects it, #2124/#4345),
//
//   - an undefined application reference (resolveUserspaceApplicationNames
//     ok=false),
//
//   - an unresolvable address (an undefined address-book / prefix-list name,
//     or a defined book/set whose value is a non-literal dns-name / wildcard
//     / range or resolves to no concrete prefix — addrRepresentable false,
//     #3261).
//     The Rust integrity preflight rejects any such rule
//     (UnrepresentableApplicationProtocol / UnrepresentableAddress), so the
//     helper retains its previous-good snapshot or fresh-boots default-deny.
//     This scan is feed-aware — a healthy dynamic-address feed policy resolves
//     through feedOverlay and does NOT false-positive.
//
//   - APP-CATALOG BUILD (buildAppCatalogSnapshot): pkg/appid BuildCatalog walks
//     EVERY configured application-set and errors on the first it cannot expand,
//     which fails the whole snapshot closed REGARDLESS of a leading `any` token
//     in the referencing policy. A referenced bad set is already named by the
//     per-rule scan in either list order (#12223); this arm remains the
//     order-insensitive backstop for any configured set it cannot expand,
//     including unreferenced ones, and is consulted only when the per-rule scan
//     is empty, so a bad set already named with a scoped per-rule reason is not
//     double-reported.
//   - WRONG-FAMILY ADDRESS-BOOK PREFIXES: the helper enforces that each
//     address-book row's prefixes_v4 / prefixes_v6 array agrees with Rust's
//     literal-family parser. Go's To4 folding can file an IPv4-mapped IPv6
//     prefix into prefixes_v4; the helper rejects the whole snapshot.
//   - HELPER-REFUSED PADDED CIDR MASKS (#12047/#12178): strict commit rejects
//     only leading-zero spellings the pinned parser cannot accept; the mirror
//     prevents a tolerant load from publishing those raw tokens.
//   - HELPER-REFUSED STATIC-ROUTE DESTINATIONS AND BIND-LESS IPSEC SELECTORS
//     (#12507): a published route whose mask the helper's ipnet parser cannot
//     read fails the whole snapshot (RouteDestinationUnparseable), as does a
//     bind-less selector fence row (InvalidBindlessSelector). Only rows the
//     builder actually publishes are named. A route excluded from the FIB or a
//     route-based VPN's selector never reaches the helper, so it is not a
//     refusal; helper-supported padding is written canonically by the compiler.
//     See policies_reject_route_mask_12507.go.

// A non-empty result means publication is refused before the helper receives
// this snapshot; helper-rejection arms mirror its fail-closed checks. An empty
// result means none of these conditions was observed. feedOverlay is the live
// dynamic-address feed-prefix overlay (nil = no live feeds); callers MUST pass
// the same overlay the production builder uses so the simulator agrees with the
// helper on feed-backed address-names.

func PolicyContentRejectionReasons(cfg *config.Config, feedOverlay map[string][]string) []string {
	reasons, _ := PolicyContentValidation(cfg, feedOverlay)
	return reasons
}

// PolicyDNSQuarantine describes per-rule #17722 DNS-unavailable quarantine
// computed by the snapshot builder: when either side is flagged, the dataplane
// neutralizes the flagged address side(s) (match-any, clearing exclusion) and
// forces the rule's action to deny while keeping sibling rules active.
type PolicyDNSQuarantine struct {
	NeutralizeSource      bool
	NeutralizeDestination bool
}

func policyRuleDNSQuarantine(rule *PolicyRuleSnapshot) (PolicyDNSQuarantine, bool) {
	if rule == nil || !rule.dnsUnavailableFailClosed {
		return PolicyDNSQuarantine{}, false
	}
	var q PolicyDNSQuarantine
	for _, term := range rule.ApplicationTerms {
		// Mirror Rust dns_unavailable_quarantine_side (userspace-dp/src/policy.rs):
		// require exact sentinel protocol and empty L4/ICMP/timeout fields so a
		// custom application literally named after a sentinel cannot neutralize
		// an address side.
		if term.SourcePort != "" || term.DestinationPort != "" ||
			term.ICMPType != nil || term.ICMPCode != nil ||
			term.InactivityTimeout != 0 || term.Protocol != term.Name {
			continue
		}
		switch term.Name {
		case dnsUnavailableSourceApplicationSentinel:
			q.NeutralizeSource = true
		case dnsUnavailableDestinationApplicationSentinel:
			q.NeutralizeDestination = true
		}
	}
	return q, q.NeutralizeSource || q.NeutralizeDestination
}

// PolicyContentValidation returns the whole-snapshot rejection reasons
// (identical to PolicyContentRejectionReasons) plus any per-rule #17722
// DNS-unavailable quarantine dispositions keyed by runtime PolicyID, computed
// from one snapshot build so pkg/policymatch mirrors both whole-snapshot
// refusal and per-rule DNS quarantine without duplicating builder logic.
func PolicyContentValidation(cfg *config.Config, feedOverlay map[string][]string) ([]string, map[uint32]PolicyDNSQuarantine) {
	if cfg == nil {
		return nil, nil
	}
	books, nameToID, err := buildAddressBookTableWithFeeds(cfg, feedOverlay)
	if err != nil {
		return []string{fmt.Sprintf("policy snapshot cannot be built (fail-closed): %v", err)}, nil
	}
	policies, err := buildPolicySnapshotsWithAddressBook(cfg, nil, feedOverlay, nameToID)
	if err != nil {
		// A policy-snapshot build error (e.g. a total-expansion overflow)
		// is itself fail-closed: buildSnapshot returns the error, the apply path
		// rejects the config, and the helper retains its previous state.
		return []string{fmt.Sprintf("policy snapshot cannot be built (fail-closed): %v", err)}, nil
	}
	// Mirror the exact post-quarantine policy/zone view published to the helper.
	// This prevents removed rules leaving phantom reasons and catches global
	// scopes whose authored zone was omitted from the published zone set.
	policies, zones := policySnapshotAfterZoneQuarantine(cfg, policies)
	reasons := collectPolicyContentRejections(policies)
	// #9410: the ZONE-RESOLUTION arm. The helper rejects the WHOLE snapshot on an
	// unresolvable policy zone reference (SnapshotIntegrityError::Unresolvable-
	// ZoneReference), not just the offending rule, so without this arm the
	// simulator certified a concrete permit/deny for a config the dataplane
	// enforces no part of. Appended to the same slice so every existing caller --
	// pkg/policymatch's single gate included -- inherits the arm unchanged.
	//
	// It reads the ZONE SNAPSHOT rather than cfg.Security.Zones on purpose; see
	// policies_reject_zone_9410.go for why a config-side predicate answers the
	// wrong question.
	reasons = append(reasons, collectPolicyZoneRejections(policies, zones)...)
	// #9584: the RULE-IDENTITY arm. The helper also rejects the whole snapshot
	// when two rules resolve to one stable identity (DuplicateRuleId) or share a
	// non-zero policy_id (DuplicatePolicyId). A duplicate policy name written in
	// separate stanzas loads on the tolerant path unmerged, so without this arm
	// the simulator and every #3261 surface reported a snapshot the helper
	// refuses as healthy. See policies_reject_identity_9584.go.
	reasons = append(reasons, collectPolicyIdentityRejections(policies)...)
	// #10688: the helper also validates each address-book prefix against its
	// family-specific wire array. Go's To4 folds IPv4-mapped IPv6 literals into
	// v4, while Rust parses their colon-bearing spelling as v6; the helper
	// rejects the entire snapshot. Inspect the built rows so this arm follows
	// the same feed-aware expansion and family split as publication.
	reasons = append(reasons, collectAddressBookFamilyRejections(books)...)
	// #12047/#12178: refuse publication if a built policy literal or address-book
	// row retains a leading-zero mask spelling the helper cannot parse. The Go
	// builders preserve that spelling on the wire; strict commits reject it and
	// this arm keeps tolerant loads from handing it to the helper.
	reasons = append(reasons, collectAddressBookCIDRMaskRejections(books)...)
	reasons = append(reasons, collectPolicyCIDRMaskRejections(policies)...)
	// #12507: the same refusal for the published static-route destinations and
	// bind-less IPsec selector fence rows. Both helpers walk exactly what the
	// snapshot builder publishes, so this arm, the full-build stamp and the
	// scheduler-republish stamp agree with the helper.
	reasons = append(reasons, collectStaticRouteCIDRMaskRejections(cfg)...)
	reasons = append(reasons, collectBindlessSelectorCIDRMaskRejections(cfg)...)
	if len(reasons) == 0 {
		if _, cerr := buildAppCatalogSnapshot(cfg); cerr != nil {
			reasons = append(reasons, fmt.Sprintf(
				"application catalog cannot be built (fail-closed): %v", cerr))
		}
	}
	var dnsQuarantine map[uint32]PolicyDNSQuarantine
	if len(reasons) == 0 {
		for i := range policies {
			if q, ok := policyRuleDNSQuarantine(&policies[i]); ok {
				if dnsQuarantine == nil {
					dnsQuarantine = make(map[uint32]PolicyDNSQuarantine)
				}
				dnsQuarantine[policies[i].PolicyID] = q
			}
		}
	}
	return reasons, dnsQuarantine
}

// policyRejectionScope returns the stable, scope-qualified rule identity used in
// a content-rejection reason (#3376). A zone-pair rule renders as
// "from-zone->to-zone/name"; a global rule (FromZone == ToZone ==
// "junos-global") renders as "global/name", appending its optional
// from-zone/to-zone match context ("global(a->b)/name") when present. The bare
// name alone is ambiguous because duplicate policy names across distinct zone
// pairs / global scope are valid and common.
func policyRejectionScope(rule *PolicyRuleSnapshot) string {
	if isGlobalPolicyRule9410(rule) {
		// #4626 M03: render the FULL scoped-global zone SET (from the plural
		// wire fields, singular fallback). ZoneScopeSetLabel maps an empty side
		// to "any", preserving the pre-#4626 "" -> "any" fallback.
		from := rule.effectiveMatchFromZones()
		to := rule.effectiveMatchToZones()
		if len(from) > 0 || len(to) > 0 {
			return fmt.Sprintf("global(%s->%s)/%s",
				config.ZoneScopeSetLabel(from), config.ZoneScopeSetLabel(to), rule.Name)
		}
		return fmt.Sprintf("global/%s", rule.Name)
	}
	return fmt.Sprintf("%s->%s/%s", rule.FromZone, rule.ToZone, rule.Name)
}

// rejectionCause renders one side's content-rejection cause for #3376, naming
// the exact offending tokens when known (e.g. `source-address "missing-book"`).
// It falls back to the bare side label when the offending tokens were not
// captured (e.g. the snapshot was decoded from the wire, which does not carry
// the build-time-only detail).
func rejectionCause(side string, tokens []string) string {
	if len(tokens) == 0 {
		return side
	}
	quoted := make([]string, len(tokens))
	for i, t := range tokens {
		quoted[i] = fmt.Sprintf("%q", t)
	}
	return fmt.Sprintf("%s %s", side, strings.Join(quoted, ", "))
}

func addressListHasSentinel(addrs []string) bool {
	for _, a := range addrs {
		if a == unsupportedAddressSentinel {
			return true
		}
	}
	return false
}

// collectAddressBookFamilyRejections mirrors the userspace helper's
// family-enforcing address-book preflight. In particular, net.ParseCIDR plus
// net.IP.To4 classifies an IPv4-mapped IPv6 prefix as v4 in Go, while Rust
// parses the same colon-bearing literal as IPv6.
func collectAddressBookFamilyRejections(books []AddressBookSnapshot) []string {
	var reasons []string
	for _, book := range books {
		for _, prefix := range book.PrefixesV4 {
			if family := config.NATAddrFamily(config.NATCIDRIPPart(prefix)); family != "" && family != "v4" {
				reasons = append(reasons, fmt.Sprintf(
					"address-book %q prefix %q is stored in prefixes_v4 but the userspace helper parses it as IPv6; the helper rejects the entire policy snapshot (#10688)",
					book.Name, prefix))
			}
		}
		for _, prefix := range book.PrefixesV6 {
			if family := config.NATAddrFamily(config.NATCIDRIPPart(prefix)); family != "" && family != "v6" {
				reasons = append(reasons, fmt.Sprintf(
					"address-book %q prefix %q is stored in prefixes_v6 but the userspace helper parses it as IPv4; the helper rejects the entire policy snapshot",
					book.Name, prefix))
			}
		}
	}
	return reasons
}

func collectAddressBookCIDRMaskRejections(books []AddressBookSnapshot) []string {
	var reasons []string
	for _, book := range books {
		for _, prefix := range book.PrefixesV4 {
			if config.CIDRMaskHelperRefusesPadding(prefix) {
				reasons = append(reasons, fmt.Sprintf(
					"address-book %q prefix %q has redundant leading-zero CIDR mask digits the userspace helper cannot parse; userspace publication is refused (#12047/#12178)",
					book.Name, prefix))
			}
		}
		for _, prefix := range book.PrefixesV6 {
			if config.CIDRMaskHelperRefusesPadding(prefix) {
				reasons = append(reasons, fmt.Sprintf(
					"address-book %q prefix %q has redundant leading-zero CIDR mask digits the userspace helper cannot parse; userspace publication is refused (#12047/#12178)",
					book.Name, prefix))
			}
		}
	}
	return reasons
}

func collectPolicyCIDRMaskRejections(policies []PolicyRuleSnapshot) []string {
	var reasons []string
	check := func(rule *PolicyRuleSnapshot, side string, bookIDs []uint32, literals, legacy []string) {
		addrs := literals
		if len(bookIDs) == 0 && len(literals) == 0 {
			addrs = legacy
		}
		for _, addr := range addrs {
			if config.CIDRMaskHelperRefusesPadding(addr) {
				reasons = append(reasons, fmt.Sprintf(
					"policy %s %s %q has redundant leading-zero CIDR mask digits the userspace helper cannot parse; userspace publication is refused (#12047/#12178)",
					policyRejectionScope(rule), side, addr))
			}
		}
	}
	for i := range policies {
		rule := &policies[i]
		check(rule, "source-address", rule.SourceBookIDs, rule.SourceLiterals, rule.SourceAddresses)
		check(rule, "destination-address", rule.DestinationBookIDs, rule.DestinationLiterals, rule.DestinationAddresses)
	}
	return reasons
}
