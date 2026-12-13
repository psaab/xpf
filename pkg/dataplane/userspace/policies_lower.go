package userspace

import (
	"github.com/psaab/xpf/pkg/config"
)

// Policy snapshot lowering: Junos policy config -> PolicyRuleSnapshot.
// Split from policies.go (#4421) with no logic change.

func buildPolicySnapshots(cfg *config.Config) ([]PolicyRuleSnapshot, error) {
	return buildPolicySnapshotsWithSchedulerStateAndFeeds(cfg, nil, nil)
}

func buildPolicySnapshotsWithSchedulerState(cfg *config.Config, activeState map[string]bool) ([]PolicyRuleSnapshot, error) {
	return buildPolicySnapshotsWithSchedulerStateAndFeeds(cfg, activeState, nil)
}

// buildPolicySnapshotsWithSchedulerStateAndFeeds builds the policy snapshots,
// classifying address tokens against the address-book ID map that INCLUDES the
// dynamic-address feed-prefix overlay (#2049). A policy token that names a
// feed-backed address-name resolves through nameToID to a SourceBookIDs /
// DestinationBookIDs reference (instead of falling through to a no-match
// literal), so the helper enforces the feed prefixes.
func buildPolicySnapshotsWithSchedulerStateAndFeeds(cfg *config.Config, activeState map[string]bool, feedOverlay map[string][]string) ([]PolicyRuleSnapshot, error) {
	if cfg == nil || (len(cfg.Security.Policies) == 0 && len(cfg.Security.GlobalPolicies) == 0) {
		return nil, nil
	}
	_, nameToID, err := buildAddressBookTableWithFeeds(cfg, feedOverlay)
	if err != nil {
		return nil, err
	}
	return buildPolicySnapshotsWithAddressBook(cfg, activeState, feedOverlay, nameToID)
}

func buildPolicySnapshotsWithAddressBook(cfg *config.Config, activeState map[string]bool, feedOverlay map[string][]string, nameToID map[string]uint32) ([]PolicyRuleSnapshot, error) {
	return buildPolicySnapshotsWithAddressBookAndFailClosed(cfg, activeState, feedOverlay, nameToID, false)
}

func buildPolicySnapshotsWithAddressBookAndFailClosed(cfg *config.Config, activeState map[string]bool, feedOverlay map[string][]string, nameToID map[string]uint32, failClosed bool) ([]PolicyRuleSnapshot, error) {
	if cfg == nil || (len(cfg.Security.Policies) == 0 && len(cfg.Security.GlobalPolicies) == 0) {
		return nil, nil
	}
	// addrRepresentable reports whether the userspace matcher can represent a
	// single policy address token. A token is representable iff it is match-any,
	// a valid literal CIDR/IP, a feed-bound name (in the overlay — an empty feed
	// is MatchNone BY DESIGN per #2049, NOT unrepresentable), or a known book/
	// address-set that is STRUCTURALLY representable (nameRepresentable: every
	// resolved member parses to a concrete prefix or is itself feed-bound).
	//
	// #3261: the structural check (not "row has >=1 prefix") is what closes the
	// two fail-opens Codex caught. (A) An address-book entry whose value is a
	// Junos dns-name / wildcard-address / range-address compiles to Value==""
	// (compiler_validate_warn.go) and expandBookNameToCIDRs USED to widen "" to
	// 0.0.0.0/0 — so a `deny <dns-name-book>` installed an overbroad deny-all
	// and a `permit` widened to permit-any. (B) A book MIXING a literal and a
	// dns-name member had row content from the literal, so a "row non-empty"
	// check called it representable while the dns-name member was silently
	// dropped (deny narrowing / under-match). nameRepresentable rejects BOTH
	// (any unrepresentable member taints the name) so the address sentinel is
	// emitted and the Rust preflight rejects the whole snapshot (previous-good
	// retained / fresh-boot default-deny). A set that CONTAINS a feed-bound
	// member stays representable (the member resolves via the overlay) and
	// #3294 (A′) now merges that member's live feed prefixes INTO the set's row,
	// so a `deny <set-with-a-feed>` enforces the feed portion instead of
	// under-denying it.
	representabilityCache := make(map[string]bool)
	resolveRepresentability := func(tok string) bool {
		// #17314: an explicit empty-string token fails closed; an empty slice
		// (len(addrs) == 0) never enters addrRepresentable and stays match-any.
		if tok == "" {
			return false
		}
		if config.IsPolicyAddressWildcardKeyword(tok) {
			return true
		}
		// An address-book collision takes precedence over literal/feed resolution:
		// names like CIDRs and feed-bound names still denote ambiguous book entries.
		if ab := cfg.Security.AddressBook; ab != nil {
			if _, collision := ab.CollidingNames[tok]; collision {
				return false
			}
		}
		if isUserspaceLiteralAddress(tok) {
			return true
		}
		// Zone-local names are synthetic address-book keys, but dynamic
		// address bindings remain keyed by their authored global name.
		feedName := dynamicAddressLookupName(tok)
		if _, feedBound := feedOverlay[feedName]; feedBound {
			return true
		}
		if cfg.Security.DynamicAddress.AddressBindings[feedName] != nil {
			return false
		}
		if _, known := nameToID[tok]; known {
			return nameRepresentable(cfg.Security.AddressBook, feedOverlay, cfg.Security.DynamicAddress.AddressBindings, tok, make(map[string]bool))
		}
		return false
	}
	addrRepresentable := func(tok string) bool {
		if cached, ok := representabilityCache[tok]; ok {
			return cached
		}
		result := resolveRepresentability(tok)
		representabilityCache[tok] = result
		return result
	}
	out := make([]PolicyRuleSnapshot, 0)
	_, definedAny := cfg.Security.Zones[config.ReservedWildcardZoneName]
	// walkPolicyRuleSlots is the single source of truth for the runtime
	// policy-ID namespace (#3143/#3145). Using it on the snapshot WRITE side
	// guarantees the IDs assigned here decode back to the same policy on the
	// counter READ side (policyRuleIDForCounter), and enforces the
	// contiguous allocation so IDs stay unique across sets.
	// policy set's contiguous range (#16560).
	if err := walkPolicyRuleSlots(cfg, func(slot policyRuleSlot) error {
		policyID := slot.policyID()
		snap := buildOneRuleSnapshot(cfg, nameToID, feedOverlay, addrRepresentable, slot.Policy, slot.FromZone, slot.ToZone, policyID, activeState, failClosed)
		// #9570: a ZONE-PAIR stanza naming the reserved `junos-global` sentinel
		// must fail closed rather than be enforced as a device-wide global rule.
		// Only the builder can decide this, because only it knows which list the
		// rule came from.
		if !slot.Global {
			poisonZonePairGlobalSentinel(&snap)
		}
		out = append(out, snap)
		return nil
	}); err != nil {
		return nil, err
	}
	poisonDefinedAnyZonePairPolicies(out, definedAny)
	return out, nil
}

func buildOneRuleSnapshot(
	cfg *config.Config,
	nameToID map[string]uint32,
	feedOverlay map[string][]string,
	addrRepresentable func(tok string) bool,
	pol *config.Policy,
	fromZone, toZone string,
	policyID uint32,
	activeState map[string]bool,
	failClosed bool,
) PolicyRuleSnapshot {
	// #1606/#17314: v3 fields reference address-book content once on the
	// snapshot and carry only IDs and literals on each rule. The legacy
	// SourceAddresses/DestinationAddresses fields hold nil for representable
	// rules (including empty slices, which Rust treats as EmptyMeans::MatchAny)
	// and [unsupportedAddressSentinel] when a side is unrepresentable.
	srcBookIDs, srcLiterals := classifyPolicyAddresses(cfg, nameToID, pol.Match.SourceAddresses)
	dstBookIDs, dstLiterals := classifyPolicyAddresses(cfg, nameToID, pol.Match.DestinationAddresses)
	var srcDroppedFeedRefs, dstDroppedFeedRefs []string
	if pol.Match.SourceAddressExcluded {
		srcDroppedFeedRefs = emptyDroppedFeedReferences(cfg, feedOverlay, pol.Match.SourceAddresses)
	}
	if pol.Match.DestinationAddressExcluded {
		dstDroppedFeedRefs = emptyDroppedFeedReferences(cfg, feedOverlay, pol.Match.DestinationAddresses)
	}
	srcDropExcludedEmpty := pol.Match.SourceAddressExcluded &&
		len(srcDroppedFeedRefs) > 0 &&
		!policyAddressSideHasConcretePrefix(cfg, feedOverlay, nameToID, pol.Match.SourceAddresses)
	dstDropExcludedEmpty := pol.Match.DestinationAddressExcluded &&
		len(dstDroppedFeedRefs) > 0 &&
		!policyAddressSideHasConcretePrefix(cfg, feedOverlay, nameToID, pol.Match.DestinationAddresses)
	// #16595/#17782: a side that is empty ONLY because DNS resolution is
	// unavailable (lookup failed or has not run yet) must not carry the
	// address sentinel. For a positive PERMIT side the empty book row is
	// already match-none: the permit simply never matches (fail-closed for
	// that rule), so no sentinel is needed and the rest of the snapshot loads.
	// For a DENY / REJECT rule, or an excluded side, match-none would fall
	// through to a later permit or invert to match-all, so just this rule is
	// poisoned below via its application terms (dnsFailClosed).
	srcDNSMatchNone := sideDNSMatchNone(cfg, feedOverlay, addrRepresentable, ruleSideAddressTokens(pol, false))
	dstDNSMatchNone := sideDNSMatchNone(cfg, feedOverlay, addrRepresentable, ruleSideAddressTokens(pol, true))
	denyClass := pol.Action == config.PolicyDeny || pol.Action == config.PolicyReject
	srcDNSFailClosed := srcDNSMatchNone && (denyClass || pol.Match.SourceAddressExcluded)
	dstDNSFailClosed := dstDNSMatchNone && (denyClass || pol.Match.DestinationAddressExcluded)
	dnsFailClosed := srcDNSFailClosed || dstDNSFailClosed
	srcUnrepresentable := (!allAddressTokensRepresentable(addrRepresentable, pol.Match.SourceAddresses) && !srcDNSMatchNone) || srcDropExcludedEmpty
	dstUnrepresentable := (!allAddressTokensRepresentable(addrRepresentable, pol.Match.DestinationAddresses) && !dstDNSMatchNone) || dstDropExcludedEmpty
	var sourceAddresses, destinationAddresses []string
	if srcUnrepresentable {
		sourceAddresses = []string{unsupportedAddressSentinel}
	}
	if dstUnrepresentable {
		destinationAddresses = []string{unsupportedAddressSentinel}
	}
	// #3376: capture the exact offending tokens BEFORE the side collapses to
	// the sentinel so collectPolicyContentRejections can name them per side.
	var rejectedSrc, rejectedDst, rejectedApps []string
	if srcUnrepresentable {
		rejectedSrc = offendingAddressTokens(addrRepresentable, pol.Match.SourceAddresses)
		if srcDropExcludedEmpty {
			rejectedSrc = append(rejectedSrc, srcDroppedFeedRefs...)
		}
	}
	if dstUnrepresentable {
		rejectedDst = offendingAddressTokens(addrRepresentable, pol.Match.DestinationAddresses)
		if dstDropExcludedEmpty {
			rejectedDst = append(rejectedDst, dstDroppedFeedRefs...)
		}
	}
	applicationTerms, ok := expandUserspacePolicyApplications(cfg, pol.Match.Applications)
	if !ok {
		rejectedApps = offendingApplicationTokens(cfg, pol.Match.Applications)
		// #2124: the rule cites application terms the userspace matcher cannot
		// honor (unrepresentable protocol or port). Emit a reserved unparseable
		// sentinel term instead of nil. nil would decode on the Rust side as
		// GENUINE match-any (no application constraint), so even though the
		// capability gate sets ForwardingSupported=false the published snapshot
		// could fail OPEN in the window before the helper is disarmed (and on a
		// same-plan refresh). The sentinel makes Rust drop the only term, see
		// an all-dropped non-empty term list, and reject the WHOLE snapshot via
		// SnapshotIntegrityError (keeping the previous good state) — an
		// action-agnostic fail-closed for both permit and deny rules.
		applicationTerms = []PolicyApplicationSnapshot{{
			Name:     unsupportedApplicationSentinel,
			Protocol: unsupportedApplicationSentinel,
		}}
	}
	// #17722: a DENY/REJECT (or excluded-side) rule with unavailable DNS
	// carries a side-specific control term. Rust forces the rule to deny and
	// neutralizes only unavailable sides, preserving representable matches and
	// siblings. Preserve generic sentinels for independent representability
	// causes.
	dnsRuleQuarantined := dnsFailClosed && ok && !srcUnrepresentable && !dstUnrepresentable &&
		!pol.LenientContentDropped && len(pol.MalformedZonePairShapes) == 0 &&
		len(pol.UnknownSecurityPoliciesChildren) == 0
	schedulerName := pol.SchedulerName
	// #5575 / #11013 / #11014 / #12234: a policy the tolerant load / peer-sync
	// compile path accepted only by DOWNGRADING a reject for dropped
	// enforcement content had its constraint silently discarded, leaving an
	// empty match dimension, an unconditional direct permit, or an incomplete
	// policy subtree / unknown direct policy child. #12244: that path also
	// keeps a DENY/REJECT that references an undefined scheduler, which would
	// otherwise publish as an inactive rule and let traffic fall through to a
	// later permit. Poison the rule with the __unsupported__ application
	// sentinel so the Rust integrity preflight rejects the WHOLE snapshot
	// (previous-good retained; fresh-boot default-deny) — an action-agnostic
	// fail-CLOSED instead of publishing incomplete policy content. A strict
	// commit rejects these policies outright, so this only fires on tolerant
	// load / peer-sync ingress.
	if pol.LenientContentDropped || len(pol.Match.UnknownCountries) > 0 || len(pol.Match.UnknownASNs) > 0 {
		if len(rejectedApps) == 0 {
			rejectedApps = []string{lenientDroppedConstraintToken}
		}
		applicationTerms = []PolicyApplicationSnapshot{{
			Name:     unsupportedApplicationSentinel,
			Protocol: unsupportedApplicationSentinel,
		}}
	}
	rejectedScheduler := ""
	// #12244: an undefined scheduler on DENY/REJECT must poison the rule even
	// when a programmatic/partial config bypassed the tolerant-compiler marker.
	// Otherwise policyRuleInactiveForAction marks it inactive and traffic can
	// fall through to a later permit.
	if (pol.Action == config.PolicyDeny || pol.Action == config.PolicyReject) &&
		schedulerName != "" {
		if _, ok := cfg.Schedulers[schedulerName]; !ok {
			rejectedScheduler = schedulerName
			applicationTerms = []PolicyApplicationSnapshot{{
				Name:     unsupportedApplicationSentinel,
				Protocol: unsupportedApplicationSentinel,
			}}
			if len(rejectedApps) == 0 {
				rejectedApps = []string{lenientDroppedConstraintToken}
			}
		}
	}
	if rejectedScheduler != "" {
		dnsRuleQuarantined = false
	}
	// #1606 v3 fields classify each address token as a named book reference or
	// a free-form literal.
	// #3261: force the unrepresentable-address sentinel onto BOTH the v3
	// (book-ids + literals) and the legacy (sourceAddresses, set above) address
	// shapes, clearing the book IDs, so the Rust preflight raises
	// UnrepresentableAddress no matter which shape it reads. Covers an undefined
	// book name (classified as a literal Rust would drop) AND a static
	// non-literal book (classified as a book ID whose table entry is empty).
	if srcUnrepresentable {
		srcBookIDs, srcLiterals = nil, []string{unsupportedAddressSentinel}
	}
	if dstUnrepresentable {
		dstBookIDs, dstLiterals = nil, []string{unsupportedAddressSentinel}
	}
	srcExcluded := pol.Match.SourceAddressExcluded
	dstExcluded := pol.Match.DestinationAddressExcluded
	// #19252/#19445: for a DENY/REJECT rule whose excluded side contains ONLY
	// authoritative successful-empty dns-name entries (NXDOMAIN, NODATA, or
	// family-scoped opposite-family filtering — zero concrete prefixes in both
	// families), mathematically `addr ∉ ∅` is always true. Leaving the empty
	// book row with `*_excluded = true` would trip Rust's #2008 empty-excluded
	// fail-closed guard (`!(v4_empty && v6_empty)`), turning the DENY into
	// match-none (fail-open). Lower that side to non-excluded `any` so the
	// DENY/REJECT enforces `addr ∉ ∅` while preserving the opposite side,
	// zones, application terms, and action. For a PERMIT rule, keep the empty
	// book row with `*_excluded = true` so Rust fails closed (matches nothing).
	if denyClass && !srcUnrepresentable && !srcDNSMatchNone && srcExcluded &&
		!policyAddressSideHasConcretePrefix(cfg, feedOverlay, nameToID, pol.Match.SourceAddresses) &&
		cfg.Security.AddressBook.SideIsPureSuccessfulEmptyDNS(pol.Match.SourceAddresses, feedOverlay, cfg.Security.DynamicAddress.AddressBindings) {
		srcBookIDs, srcLiterals = nil, []string{"any"}
		srcExcluded = false
	}
	if denyClass && !dstUnrepresentable && !dstDNSMatchNone && dstExcluded &&
		!policyAddressSideHasConcretePrefix(cfg, feedOverlay, nameToID, pol.Match.DestinationAddresses) &&
		cfg.Security.AddressBook.SideIsPureSuccessfulEmptyDNS(pol.Match.DestinationAddresses, feedOverlay, cfg.Security.DynamicAddress.AddressBindings) {
		dstBookIDs, dstLiterals = nil, []string{"any"}
		dstExcluded = false
	}
	if dnsRuleQuarantined {
		if srcDNSMatchNone {
			rejectedSrc = offendingAddressTokens(addrRepresentable, pol.Match.SourceAddresses)
			applicationTerms = append(applicationTerms, PolicyApplicationSnapshot{
				Name:     dnsUnavailableSourceApplicationSentinel,
				Protocol: dnsUnavailableSourceApplicationSentinel,
			})
		}
		if dstDNSMatchNone {
			rejectedDst = offendingAddressTokens(addrRepresentable, pol.Match.DestinationAddresses)
			applicationTerms = append(applicationTerms, PolicyApplicationSnapshot{
				Name:     dnsUnavailableDestinationApplicationSentinel,
				Protocol: dnsUnavailableDestinationApplicationSentinel,
			})
		}
	}
	// #2508: carry the per-policy `then log session-init`/`session-close`
	// selection into the snapshot so the dataplane can gate the per-policy
	// RT_FLOW SYSLOG records. The global NetFlow/IPFIX close exporter
	// (#2460) is independent of these flags.
	var logSessionInit, logSessionClose bool
	if pol.Log != nil {
		logSessionInit = pol.Log.SessionInit
		logSessionClose = pol.Log.SessionClose
	}
	return PolicyRuleSnapshot{
		RuleID:                stablePolicyRuleID(fromZone, toZone, pol.Name),
		PolicyID:              policyID,
		Name:                  pol.Name,
		FromZone:              fromZone,
		ToZone:                toZone,
		SchedulerName:         schedulerName,
		Inactive:              policyRuleInactiveForScheduler(cfg, schedulerName, pol.Action, activeState, failClosed),
		SourceAddresses:       sourceAddresses,
		DestinationAddresses:  destinationAddresses,
		SourceBookIDs:         srcBookIDs,
		DestinationBookIDs:    dstBookIDs,
		SourceLiterals:        srcLiterals,
		DestinationLiterals:   dstLiterals,
		Applications:          append([]string(nil), pol.Match.Applications...),
		ApplicationTerms:      applicationTerms,
		DynamicApplications:   append([]string(nil), pol.Match.DynamicApplications...),
		ApplicationCategories: append([]string(nil), pol.Match.ApplicationCategories...),
		CoSForwardingClass:    pol.CoSForwardingClass,
		PBRRoutingInstance:    pol.PBRRoutingInstance,
		Action:                policyActionString(pol.Action),
		// #2008 H2: carry the match-inversion flags to the dataplane.
		SourceAddressExcluded:      srcExcluded,
		DestinationAddressExcluded: dstExcluded,
		// #2508: per-policy RT_FLOW SYSLOG log selection.
		LogSessionInit:  logSessionInit,
		LogSessionClose: logSessionClose,
		// #3148/#4626: a global policy keeps fromZone/toZone == "junos-global"
		// (preserving global-tier classification + ordering) and carries its
		// optional zone SCOPE out-of-band in these fields. The singular fields
		// carry the first zone for backward compatibility with an old helper
		// during a rolling upgrade; the plural fields carry the full set. For a
		// zone-pair policy pol.Match.FromZones/ToZones are empty, so this is
		// inert.
		MatchFromZone:              config.ScopeSingular(pol.Match.FromZones),
		MatchToZone:                config.ScopeSingular(pol.Match.ToZones),
		MatchFromZones:             pol.Match.FromZones,
		MatchToZones:               pol.Match.ToZones,
		SourceCountries:            append([]string(nil), pol.Match.SourceCountries...),
		DestinationCountries:       append([]string(nil), pol.Match.DestinationCountries...),
		SourceCountryExcluded:      pol.Match.SourceCountryExcluded,
		DestinationCountryExcluded: pol.Match.DestinationCountryExcluded,
		SourceASNs:                 append([]uint32(nil), pol.Match.SourceASNs...),
		DestinationASNs:            append([]uint32(nil), pol.Match.DestinationASNs...),
		SourceASNExcluded:          pol.Match.SourceASNExcluded,
		DestinationASNExcluded:     pol.Match.DestinationASNExcluded,
		// #3376: build-time-only offending-token detail (not serialized).
		rejectedSourceAddresses: rejectedSrc,
		rejectedDestAddresses:   rejectedDst,
		rejectedApplications:    rejectedApps,
		// #12288: the malformed shape exists only in compile-time metadata.
		malformedZonePairShapes: pol.MalformedZonePairShapes,
		// #12217: carry the skipped policy-container children as
		// build-time-only rejection metadata.
		unknownSecurityPoliciesChildren: pol.UnknownSecurityPoliciesChildren,
		rejectedScheduler:               rejectedScheduler,
		dnsUnavailableFailClosed:        dnsRuleQuarantined,
	}
}

// effectiveMatchFromZones returns the FULL scoped-global from-zone SET carried
// by a snapshot (#4626 M03), preferring the plural MatchFromZones field and
// falling back to the singular MatchFromZone for an old-Go snapshot that omits
// the plural (additive-wire safety). Empty for an unscoped / zone-pair rule.
func (s *PolicyRuleSnapshot) effectiveMatchFromZones() []string {
	if len(s.MatchFromZones) > 0 {
		return s.MatchFromZones
	}
	if s.MatchFromZone != "" {
		return []string{s.MatchFromZone}
	}
	return nil
}

// effectiveMatchToZones is the to-side of effectiveMatchFromZones (#4626 M03).
func (s *PolicyRuleSnapshot) effectiveMatchToZones() []string {
	if len(s.MatchToZones) > 0 {
		return s.MatchToZones
	}
	if s.MatchToZone != "" {
		return []string{s.MatchToZone}
	}
	return nil
}

// policyActionString lowers the config-side typed action to the wire
// token via the typed policyAction vocabulary (#16153 P2). The default
// arm is deny: config.PolicyAction's zero value is PolicyPermit, but
// the compiler guarantees Action is always explicitly set (a policy
// with no terminal action is forced to PolicyDeny at compile), and any
// out-of-range value must fail closed to deny rather than permit. The
// tokens returned are exactly typedPolicyAction's vocabulary, so a
// lowered snapshot always satisfies the send-site invariant.
func policyActionString(action config.PolicyAction) string {
	switch action {
	case config.PolicyPermit:
		return string(policyActionPermit)
	case config.PolicyReject:
		return string(policyActionReject)
	default:
		return string(policyActionDeny)
	}
}
