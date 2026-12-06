package config

import (
	"fmt"
	"net/netip"
	"strings"
)

// leadingZeroPoolAddressReason renders the operator-facing reason for a pool
// member that is rejected ONLY because it spells an octet with a leading zero
// (#6812 F1 round 4).
//
// The generic reason ("is not a valid CIDR") is actively unhelpful here:
// `010.0.0.0/24` LOOKS like a valid CIDR, so an operator reading it has no way
// to see that the fix is deleting one character. This one names the canonical
// spelling and says why the ambiguous one is refused.
//
// It matters most on the TOLERANT path. A pool carrying such a member is
// marked unusable and stops translating, and the config reached that path
// precisely because it was persisted (or peer-synced from a primary) that
// predates the #5627 grammar gate — so the operator meets this as a NAT outage
// after an upgrade, not as a commit error they can iterate on.
func leadingZeroPoolAddressReason(addr, canonical string) string {
	return fmt.Sprintf(
		"spells an octet with a leading zero (%q); write it as %q — a leading zero is "+
			"octal to some parsers, so the dataplane refuses the ambiguous spelling rather "+
			"than guessing, and marks the whole pool unusable (this pool translates nothing "+
			"until the address is corrected)",
		addr, canonical)
}

// canonicalPoolAddressHint returns the canonical spelling of a pool address
// literal that differs from `addr` ONLY by leading zeros in its dotted-decimal
// octets, or "" when no such rewrite makes it parseable (#6812 F1 round 4).
//
// The result is a DIAGNOSTIC, never a substitution: nothing in the compiler or
// the snapshot builder installs it. #5875 settled that doctrine for the
// structurally identical `%zone` case — "stripping the %zone silently would
// change the modeled address, so the fix rejects rather than rewrites" — and a
// leading zero is the weaker case of the two, since `010` has two readings
// (decimal 10, octal 8) where `fe80::1%eth0` has one. Rewriting it silently
// would install a NAT pool on a guess that `show configuration` would never
// reveal.
//
// Only a rewrite that turns an UNPARSEABLE literal into a parseable one is
// reported, so the hint can never suggest a change to an address that already
// works, and never invents a suggestion for an unrelated malformation
// (`not-an-ip`, `10.0.0.256/24`, a bad mask).
func canonicalPoolAddressHint(addr string) string {
	if !strings.Contains(addr, ".") {
		return ""
	}
	addrPart, maskPart, hasMask := strings.Cut(addr, "/")
	fields := strings.Split(addrPart, ".")
	changed := false
	for i, f := range fields {
		// Strip leading zeros from the TRAILING digit run only, so the
		// `::ffff:010.0.0.0` form (whose first field carries the v6 prefix)
		// is handled without touching the hextets.
		start := len(f)
		for start > 0 && f[start-1] >= '0' && f[start-1] <= '9' {
			start--
		}
		digits := f[start:]
		if len(digits) < 2 || digits[0] != '0' {
			continue
		}
		trimmed := strings.TrimLeft(digits, "0")
		if trimmed == "" {
			trimmed = "0"
		}
		fields[i] = f[:start] + trimmed
		changed = true
	}
	if !changed {
		return ""
	}
	candidate := strings.Join(fields, ".")
	if hasMask {
		candidate += "/" + maskPart
	}
	// Report only if the rewrite is what made it parseable.
	if hasMask {
		if _, err := netip.ParsePrefix(addr); err == nil {
			return ""
		}
		if _, err := netip.ParsePrefix(candidate); err != nil {
			return ""
		}
		return candidate
	}
	if _, err := netip.ParseAddr(addr); err == nil {
		return ""
	}
	if _, err := netip.ParseAddr(candidate); err != nil {
		return ""
	}
	return candidate
}

// NAT context-specificity tiers (#4161, #19254). LOWER = more specific =
// higher precedence, matching Junos rule-set selection (interface most
// specific).
//
// The SourceNATTier* names are retained for the source-NAT API; the same
// single-axis values also rank destination- and static-NAT `from` contexts.
const (
	SourceNATTierInterface       = 0
	SourceNATTierZone            = 1
	SourceNATTierRoutingInstance = 2
	SourceNATTierUnscoped        = 3

	// sourceNATScopeTierStride is the radix used to pack the Junos SRX
	// lexicographic (to-tier, from-tier) source-NAT rule-set precedence rank
	// into one integer: rank = to*sourceNATScopeTierStride + from (#19254).
	sourceNATScopeTierStride = SourceNATTierUnscoped + 1
)

// sourceNATScopeRank combines single-axis from- and to-context specificity
// tiers into the Junos SRX lexicographic (to-tier, from-tier) source-NAT
// rule-set precedence rank (#19254). LOWER = more specific = higher
// precedence.
//
// Per Junos SRX source-NAT rule-set precedence, destination (`to`) context
// dominates source (`from`) context, with interface (0) > zone (1) >
// routing-instance (2) > unscoped (3) on each axis:
//
//	to=interface        (0): from=interface (0), zone (1), ri (2), unscoped (3)
//	to=zone             (1): from=interface (4), zone (5), ri (6), unscoped (7)
//	to=routing-instance (2): from=interface (8), zone (9), ri (10), unscoped (11)
//	to=unscoped         (3): from=interface (12), zone (13), ri (14), unscoped (15)
//
// On the 3x3 scoped matrix (interface/zone/routing-instance on each axis),
// this reproduces the documented 9-row Junos priority table monotonically.
func sourceNATScopeRank(fromTier, toTier int) int {
	return toTier*sourceNATScopeTierStride + fromTier
}

// SourceNATScopeTier returns the Junos SRX context-specificity precedence rank
// of a source-NAT rule-set's from/to scope (#4161, #19254): lexicographic
// (to-tier, from-tier) = to*4 + from, where destination (`to`) context
// dominates source (`from`) context and each axis ranks interface (0) < zone
// (1) < routing-instance (2) < unscoped (3). Equal ranks preserve config
// declaration order via sort.SliceStable.
//
// TWO callers share this single definition so they cannot drift (#6812 F3,
// #19254):
//
//  1. the userspace snapshot builder STABLE-SORTS its emitted rules by this
//     rank via SourceNATScopeTierWire (pkg/dataplane/userspace/nat_source.go),
//     which is the order the Rust allocator resolver walks — exactly so on a
//     first apply; on a re-apply it reserves the REUSED allocator keys before
//     walking the remainder in slice order, a difference that provably cannot
//     change which pools live (see the ORDER note on
//     SourceNATAggregateOverBudgetPools); and
//  2. sourceNATAggregateReferencedCharges walks referenced pools in this same
//     order via natRuleSetScopeTier, so the pool Go admits first is the pool
//     the dataplane charges first.
//
// (2) is the #6812 F3 fix. The walk previously ordered rule-sets by NAME, which
// is neither the emitted order nor any Junos semantic: with two pools that each
// fit alone but not together, an alphabetically-earlier ZONE-scoped rule-set
// took the budget and the more-specific INTERFACE-scoped rule-set was poisoned
// `aggregate_over_budget` — the reverse of the precedence the builder enforces
// for matching one function later, and it made the PR's own "same order as
// resolve_pool_allocators" claim false.
func SourceNATScopeTier(fromIface, fromZone, fromRI, toIface, toZone, toRI string) int {
	from := NATContextScopeTier(fromIface, fromZone, fromRI)
	to := NATContextScopeTier(toIface, toZone, toRI)
	return sourceNATScopeRank(from, to)
}

// SourceNATScopeTierScoped is SourceNATScopeTier for callers holding
// the #16604 explicit-master provenance flags: an explicit
// `routing-instance default` side ranks at the routing-instance tier
// (it IS a routing-instance scope), where the lowered "" alone would
// read as unscoped.
func SourceNATScopeTierScoped(fromIface, fromZone, fromRI string, fromDefault bool, toIface, toZone, toRI string, toDefault bool) int {
	from := NATContextScopeTier(fromIface, fromZone, fromRI)
	if fromDefault && from > SourceNATTierRoutingInstance {
		from = SourceNATTierRoutingInstance
	}
	to := NATContextScopeTier(toIface, toZone, toRI)
	if toDefault && to > SourceNATTierRoutingInstance {
		to = SourceNATTierRoutingInstance
	}
	return sourceNATScopeRank(from, to)
}

// SourceNATScopeTierWire is SourceNATScopeTier for callers holding lowered
// wire context strings (post-#16604, where NATDefaultRoutingInstanceWire marks
// an explicit `routing-instance default` scope). The userspace snapshot
// builder delegates here so builder emission order and the #6812 aggregate
// pool budget walk share ONE canonical ranking helper (#19254).
func SourceNATScopeTierWire(fromIface, fromZone, fromRI, toIface, toZone, toRI string) int {
	from := NATContextScopeTierWire(fromIface, fromZone, fromRI)
	to := NATContextScopeTierWire(toIface, toZone, toRI)
	return sourceNATScopeRank(from, to)
}

// natRuleSetScopeTier is SourceNATScopeTier over a rule-set, nil-safe. A nil
// rule-set sorts LAST (strictly after the unscoped/unscoped rank 15; the
// budget walk skips it); it can never outrank a real rule-set for a budget
// slot. #16604: explicit-master flags rank at the routing-instance tier via
// SourceNATScopeTierScoped.
func natRuleSetScopeTier(rs *NATRuleSet) int {
	if rs == nil {
		return sourceNATScopeTierStride * sourceNATScopeTierStride
	}
	return SourceNATScopeTierScoped(
		rs.FromInterface, rs.FromZone, rs.FromRoutingInstance, rs.FromRoutingInstanceDefault,
		rs.ToInterface, rs.ToZone, rs.ToRoutingInstance, rs.ToRoutingInstanceDefault,
	)
}

// NATContextScopeTierWire maps a WIRE context (post-#16604 lowering,
// where the explicit-master token may appear) to its tier: the token
// ranks at the routing-instance tier exactly like a named instance.
func NATContextScopeTierWire(iface, zone, routingInstance string) int {
	if IsNATDefaultRoutingInstanceWire(routingInstance) {
		if iface != "" {
			return SourceNATTierInterface
		}
		if zone != "" {
			return SourceNATTierZone
		}
		return SourceNATTierRoutingInstance
	}
	return NATContextScopeTier(iface, zone, routingInstance)
}

// NATContextScopeTier maps a single NAT from/to context to its Junos
// specificity tier: interface=0, zone=1, routing-instance=2, unscoped=3.
//
// The wildcard / match-any context is the EMPTY string on every axis (all
// three args ""), which falls through to SourceNATTierUnscoped. A literal zone
// named "any" is a specific zone and therefore ranks at the zone tier. This
// matches the Rust eligibility gates, which only special-case the empty string.
//
// A valid Junos NAT context names exactly one kind; if a hostile or legacy
// config sets more than one, the most-specific present field ranks the context.
// Runtime matching still ANDs every present scope field, so this only governs
// precedence and never widens eligibility.
func NATContextScopeTier(iface, zone, routingInstance string) int {
	switch {
	case iface != "":
		return SourceNATTierInterface
	case zone != "":
		return SourceNATTierZone
	case routingInstance != "":
		return SourceNATTierRoutingInstance
	default:
		return SourceNATTierUnscoped
	}
}
