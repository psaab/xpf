package config

import (
	"fmt"
	"sort"
	"strings"
)

// The EFFECTIVE host-inbound view, shared by the dataplane enforcement builders
// and the commit-time advisories (#6640).
//
// These three functions used to live in pkg/dataplane/userspace, which imports
// this package — so the commit-time advisory in compiler_validate_warn.go could
// not call them and re-derived its own approximation of enforcement instead:
// a union of the zone stanza with each RAW interface stanza, with no
// physical->unit resolution at all. The two therefore reasoned about DIFFERENT
// OBJECTS, and every divergence found so far (#3226, #6616, #6640) has been a
// place where enforcement grew a rule the advisory did not copy. Three rounds of
// copying one more rule is the signal that copying is the wrong shape: the view
// moves HERE, the enforcement builders delegate, and the advisory calls the same
// function. A change to the resolution rule now moves both at once or neither.
//
// Nothing about the resolution changed in the move. The userspace names
// (buildInterfaceZoneMap / buildInterfaceHostInboundMap / mergeHostInboundTraffic)
// remain as one-line delegations so their call sites and the doc trail are
// unchanged.

// InterfaceUnitRefKeys returns the runtime map keys a cross-subsystem interface
// reference binds, in a stable order: the reference AS WRITTEN first, then the
// units a BARE reference fans down onto, in ascending unit order.
//
// This is the ONE fan-down rule for the reference family
// CanonicalInterfaceUnitRef names in its own doc comment — buildInterfaceZoneMap,
// buildInterfaceRoutingInstances, buildInterfaceRouteTables. Before #9132 only
// the zone binder implemented it; the two routing binders keyed a BARE reference
// on the bare name alone. The per-unit snapshot rows that carry the ADDRESSES
// are named "<base>.<unit>", so a routine, accepted, strict-commit-clean
// `set routing-instances <ri> interface ge-0/0/0` bound no addressed unit at
// all: the box reported the interface as a VRF member on every show surface
// while the dataplane installed its connected prefix into inet.0 with a working
// egress ifindex.
//
// The rules, each load-bearing:
//
//   - a UNIT reference ("ge-0/0/0.1") binds EXACTLY that unit. It must NOT fan
//     UP to the base: the base snapshot row inherits the kernel netdev's
//     addresses, which belong to unit 0, so binding the base from a unit-1
//     reference would move unit 0's prefix into unit 1's routing instance —
//     the #9063 hazard pointed the other way.
//   - a BARE reference ("ge-0/0/0") binds the base key AND every configured
//     unit, because in xpf a bare reference MEANS "every unit of this
//     interface" (the #6722 cells say so for zones). With no interface stanza,
//     daemon-materialized IPsec bind-interface units are fanned down instead;
//     a colliding or unbound tunnel never adds a unit. The base key remains so
//     consumers of a physical row still resolve.
//   - a trailing-dot form ("ge-0/0/0.") binds the literal only. The #5933
//     strict gate skips it as bare and no subsystem's runtime has ever fanned
//     it down; changing that here would be an unreviewed behaviour change on a
//     spelling nothing in the tree produces.
//   - a malformed suffix is returned unchanged, exactly as
//     CanonicalInterfaceUnitRef leaves it: the strict gate rejects it at commit
//     and it stays inert on the tolerant-load path.
//
// The zone binder's EXTRA "a unit reference also binds the base key" write is
// deliberately NOT here. It is right for zones — host-inbound on the physical
// interface must resolve — and wrong for routing, for the reason in the first
// rule. Each consumer states that policy at its own call site so the difference
// stays visible instead of being buried in a shared helper (levelling the three
// to one behaviour would be consistency achieved in the wrong direction).
func InterfaceUnitRefKeys(cfg *Config, rawRef string) []string {
	if rawRef == "" {
		return nil
	}
	// #9821: resolve the RAW ref against declared interfaces before deciding
	// bare-vs-unit (#8994 precedence). A ref naming a declared interface IS
	// that interface — even dotted — and fans down like any bare ref; a unit
	// of a declared dotted base binds its canonical Literal. cfg-free and
	// undeclared non-tunnel inputs degrade to the legacy canon-then-cut.
	s := cfg.SplitInterfaceUnitRef(rawRef)
	if s.HasUnit {
		// A unit reference, a degenerate ".<unit>", or the trailing-dot form:
		// all bind the literal key only.
		return []string{s.Literal}
	}
	keys := []string{s.Literal}
	if cfg == nil {
		return keys
	}
	ifCfg := cfg.Interfaces.Interfaces[s.Base]
	var units []int
	if ifCfg != nil {
		units = make([]int, 0, len(ifCfg.Units))
		for unitNum := range ifCfg.Units {
			units = append(units, unitNum)
		}
	}
	// #14351: a bare parent stanza (`interfaces st0 { description ... }`
	// with no unit) must not hide daemon-materialized bound secure-tunnel
	// units. The bind walk below used to run only when ifCfg==nil, so
	// `InterfaceUnitRefKeys(st0)` returned [st0] and junos-host scoping
	// named the nonexistent `st0` netdev instead of `st0.0`.
	if IsSecureTunnelIfName(s.Base) && len(cfg.Security.IPsec.VPNs) > 0 {
		for _, vpn := range cfg.Security.IPsec.VPNs {
			if vpn == nil {
				continue
			}
			base, suffix, dotted := strings.Cut(vpn.BindInterface, ".")
			if base != s.Base {
				continue
			}
			unitNum := 0
			if dotted {
				var err error
				unitNum, _, err = CanonicalLogicalUnit(suffix)
				if err != nil {
					continue
				}
			}
			unitRef := fmt.Sprintf("%s.%d", s.Base, unitNum)
			if _, bound := cfg.SecureTunnelNetdevForRef(unitRef); bound {
				units = append(units, unitNum)
			}
		}
	} else if ifCfg == nil {
		return keys
	}
	if len(units) == 0 {
		return keys
	}
	if len(units) > 1 {
		sort.Ints(units)
	}
	for i, unitNum := range units {
		if i > 0 && unitNum == units[i-1] {
			continue
		}
		keys = append(keys, fmt.Sprintf("%s.%d", s.Base, unitNum))
	}
	return keys
}

func InterfaceZoneMap(cfg *Config) map[string]string {
	if cfg == nil || len(cfg.Security.Zones) == 0 {
		return nil
	}
	out := make(map[string]string, len(cfg.Security.Zones))
	zoneNames := make([]string, 0, len(cfg.Security.Zones))
	for name := range cfg.Security.Zones {
		zoneNames = append(zoneNames, name)
	}
	sort.Strings(zoneNames)
	excludedZones := ZoneQuarantineExclusionsForConfig(cfg)
	conflictedInterfaces := QuarantinedZoneInterfaceKeys(cfg)
	for _, zoneName := range zoneNames {
		if _, excluded := excludedZones[zoneName]; excluded {
			continue
		}
		zone := cfg.Security.Zones[zoneName]
		if zone == nil {
			continue
		}
		for _, rawIface := range zone.Interfaces {
			if rawIface == "" {
				continue
			}
			// #5878 phase 2: bind the zone reference on its CANONICAL logical-unit
			// identity so ge-0/0/0.01 and ge-0/0/0.1 resolve to the same runtime
			// unit as the interface's `unit 1` definition. The per-unit snapshot
			// consumer (buildInterfaceSnapshots) keys this map by the canonical
			// "%s.%d" unit name, so a raw ".01" key would miss and the unit would
			// bind to NO zone. A bare ref or a malformed suffix is unchanged.
			//
			// #9132: the bare-ref fan-down uses InterfaceUnitRefKeys, shared with
			// routing binders. Ordinary repeated references stay deterministic;
			// keys claimed by multiple zones are omitted below.
			for _, key := range InterfaceUnitRefKeys(cfg, rawIface) {
				if _, conflicted := conflictedInterfaces[key]; conflicted {
					continue
				}
				if _, exists := out[key]; !exists {
					out[key] = zoneName
				}
			}
			// ZONE-SPECIFIC, and deliberately outside the shared helper: a UNIT
			// reference ALSO binds the PHYSICAL interface key, so host-inbound
			// on the port resolves (#6722 case A: zoning st0.1 zones st0). The
			// routing binders must NOT do this — the base row inherits unit 0's
			// kernel addresses, so a unit-1 reference would drag unit 0's prefix
			// into unit 1's routing instance. See InterfaceUnitRefKeys.
			// #9821: the base comes from the split, not a first-dot cut — a
			// declared-unit `p.0.1` binds base `p.0` (was bogus `p`), and a
			// declared bare `p.0` skips this (the fan-down already bound it).
			if s := cfg.SplitInterfaceUnitRef(rawIface); s.HasUnit && s.Base != "" {
				if _, conflicted := conflictedInterfaces[s.Literal]; conflicted {
					continue
				}
				if _, conflicted := conflictedInterfaces[s.Base]; conflicted {
					continue
				}
				// #19424: a unit owning a dedicated tunnel netdev distinct
				// from the base device (e.g. wg0.3 -> wg0u3 or wg0.0 -> wg0u0
				// under interface-level WireGuard) is an independent L3 tunnel
				// and must not bleed its security zone onto the unzoned base.
				if unitOwnsDedicatedTunnelNetdev(cfg, s.Base, s.UnitTok) {
					continue
				}
				if _, exists := out[s.Base]; !exists {
					out[s.Base] = zoneName
				}
			}
		}
	}
	return out
}

// unitOwnsDedicatedTunnelNetdev reports whether (base, unitTok) identifies a
// unit with a compiled tunnel device distinct from the base interface's kernel
// device (#19424). Dedicated tunnel netdevs (such as wg0u3 / wg0u0) are
// independent L3 interfaces rather than logical subinterfaces of the base.
func unitOwnsDedicatedTunnelNetdev(cfg *Config, base, unitTok string) bool {
	if cfg == nil || base == "" || unitTok == "" {
		return false
	}
	ifc := cfg.Interfaces.Interfaces[base]
	if ifc == nil {
		return false
	}
	unitNum, _, err := CanonicalLogicalUnit(unitTok)
	if err != nil {
		return false
	}
	unit := ifc.Units[unitNum]
	if unit == nil || unit.Tunnel == nil || unit.Tunnel.Name == "" {
		return false
	}
	return unit.Tunnel.Name != cfg.resolveBareKernelIfName(base)
}

// MergeHostInboundTraffic returns a NEW *HostInboundTraffic whose token
// lists are the order-preserving UNION of a and b (a's tokens first, then any of
// b's not already present, exact-string dedup). It underpins the #3720
// physical→unit override resolution: a physical-interface override and a
// more-specific unit-level override on the same unit are BOTH INTERFACE-level
// statements and union. #6515 changed how the RESULT combines with the zone
// level — it replaces it — not this merge.
//
// #12317: the exclusion provenance unions too, and each input's positives are
// filtered by the OTHER input's exclusions before the union. An `except` in
// either scope therefore removes every token of the other scope whose tuples
// it excludes — an alias (`netconf-ssh` against `ssh except`) and an
// explicitly named service or protocol alike. An input never needs its own
// exclusions reapplied: the compiler filtered every stanza by them
// (parseHostInboundNode, mergeHostInbound) and an earlier merge filtered its
// result here, so a single input is copied without filtering, and a physical
// override fanning down to many units is not re-filtered once per unit.
// Filtering expands a literal `all`, which can repeat a token the other input
// already lists; the union still drops the repeat.
//
// Returns nil only when BOTH inputs are nil; a fresh struct is always allocated
// so the shared config-owned override objects are never mutated in place.
func MergeHostInboundTraffic(a, b *HostInboundTraffic) *HostInboundTraffic {
	if a == nil && b == nil {
		return nil
	}
	appendUnique := func(dst *[]string, src []string) {
		for _, t := range src {
			dup := false
			for _, e := range *dst {
				if e == t {
					dup = true
					break
				}
			}
			if !dup {
				*dst = append(*dst, t)
			}
		}
	}
	crossFiltered := func(tokens, otherExcept []string, protocols bool) []string {
		if len(tokens) == 0 {
			return nil
		}
		return hostInboundFilterExcept(tokens, otherExcept, protocols)
	}
	var none HostInboundTraffic
	if a == nil {
		a = &none
	}
	if b == nil {
		b = &none
	}
	out := &HostInboundTraffic{}
	appendUnique(&out.SystemServices, crossFiltered(a.SystemServices, b.systemServicesExcept, false))
	appendUnique(&out.SystemServices, crossFiltered(b.SystemServices, a.systemServicesExcept, false))
	appendUnique(&out.Protocols, crossFiltered(a.Protocols, b.protocolsExcept, true))
	appendUnique(&out.Protocols, crossFiltered(b.Protocols, a.protocolsExcept, true))
	appendUnique(&out.systemServicesExcept, a.systemServicesExcept)
	appendUnique(&out.systemServicesExcept, b.systemServicesExcept)
	appendUnique(&out.protocolsExcept, a.protocolsExcept)
	appendUnique(&out.protocolsExcept, b.protocolsExcept)
	// #16000: an unknown except operand on either contributor poisons the
	// unioned dimension, so a sibling's `all` cannot resurrect admission.
	out.SystemServices = poisonUnknownExceptDimension(out.SystemServices, out.systemServicesExcept, KnownHostInboundSystemServices)
	out.Protocols = poisonUnknownExceptDimension(out.Protocols, out.protocolsExcept, KnownHostInboundProtocols)
	out.systemServicesHasAll = a.systemServicesHasAll || b.systemServicesHasAll
	out.protocolsHasAll = a.protocolsHasAll || b.protocolsHasAll
	out.systemServicesHasFullAdmit = a.systemServicesHasFullAdmit || b.systemServicesHasFullAdmit
	appendUnique(&out.nonCanonicalSystemServices, a.nonCanonicalSystemServices)
	appendUnique(&out.nonCanonicalSystemServices, b.nonCanonicalSystemServices)
	appendUnique(&out.nonCanonicalProtocols, a.nonCanonicalProtocols)
	appendUnique(&out.nonCanonicalProtocols, b.nonCanonicalProtocols)
	return out
}

// ResolveInterfaceHostInbound resolves per-interface host-inbound overrides
// (#3362) keyed by the interface ref as it appears on a resolved interface
// snapshot (InterfaceSnapshot.Name).
//
// Precedence / merge rule (#3720). A physical-interface override and a
// unit-level override are BOTH interface-level statements, so the EFFECTIVE
// override for a unit is the UNION of any physical-interface-level override that
// applies to it and its own unit-level override — never the less-specific
// physical ref shadowing the more-specific unit ref. (#6515 changed how this
// result combines with the ZONE level — it REPLACES it — and did not change this
// within-level union.):
//   - A ref naming a logical unit (contains ".") is the MOST specific override.
//     It maps ONLY itself — never a sibling unit — and is MERGED (unioned) onto
//     whatever physical-inherited set already sits on that unit key, BUT only
//     when THIS zone is the unit's authoritative owner (#5489 quarantine — a
//     unit-level override on a zone that lost ownership must not leak its tokens
//     into the winning zone's effective set on the lenient multi-owner warn
//     path). This mirrors the physical branch's #3720 cross-zone guard below.
//   - A ref naming a physical interface (no unit suffix) expands to each of its
//     configured or daemon-materialized secure-tunnel units (mirroring
//     InterfaceZoneMap), but NOT onto a unit
//     resolved to a DIFFERENT zone (#3720 M01 quarantine — a physical override
//     must not leak its tokens cross-zone on the lenient multi-owner warn path).
//     The expansion MERGES so a same-zone unit override unions rather than being
//     dropped.
//
// Before #3720 the loop wrote every key first-writer-wins in sorted ref order:
// a bare physical ref (a prefix of, and therefore sorting before, its units)
// filled out["ifN.M"] first, so the later exact unit override was skipped and
// the less-specific physical ref silently decided the unit (fail-open or
// fail-closed). Zones are still walked in sorted order and the bare physical key
// itself stays first-writer-wins across ordinary single-owner refs, while
// contested logical keys are omitted from the effective view.
func ResolveInterfaceHostInbound(cfg *Config) map[string]*HostInboundTraffic {
	return resolveInterfaceHostInbound(cfg, func(_, _, _ string, prev, hib *HostInboundTraffic) *HostInboundTraffic {
		return MergeHostInboundTraffic(prev, hib)
	})
}

// hostInboundOverrideMerge folds the override authored at (zone, ref) onto the
// override already resolved for key; prev is nil for the first contributor.
type hostInboundOverrideMerge func(key, zone, ref string, prev, hib *HostInboundTraffic) *HostInboundTraffic

// resolveInterfaceHostInbound is ResolveInterfaceHostInbound with the per-key
// merge injected, so the #12317 advisory can replay the identical walk —
// ownership, quarantine and canonicalization included — with a
// provenance-free union and record which stanzas contributed to each key.
func resolveInterfaceHostInbound(cfg *Config, merge hostInboundOverrideMerge) map[string]*HostInboundTraffic {
	if cfg == nil || len(cfg.Security.Zones) == 0 {
		return nil
	}
	// Resolved logical-interface → zone lookup so the physical→unit expansion can
	// skip a unit owned by a different zone (#3720 M01).
	zoneByIface := InterfaceZoneMap(cfg)
	out := make(map[string]*HostInboundTraffic)
	zoneNames := make([]string, 0, len(cfg.Security.Zones))
	for name := range cfg.Security.Zones {
		zoneNames = append(zoneNames, name)
	}
	sort.Strings(zoneNames)
	conflictedInterfaces := QuarantinedZoneInterfaceKeys(cfg)
	excludedZones := ZoneQuarantineExclusionsForConfig(cfg)
	for _, zn := range zoneNames {
		if _, excluded := excludedZones[zn]; excluded {
			continue
		}
		zone := cfg.Security.Zones[zn]
		if zone == nil || len(zone.InterfaceHostInbound) == 0 {
			continue
		}
		refs := make([]string, 0, len(zone.InterfaceHostInbound))
		for ref := range zone.InterfaceHostInbound {
			refs = append(refs, ref)
		}
		sort.Strings(refs)
		for _, ref := range refs {
			hib := zone.InterfaceHostInbound[ref]
			if ref == "" || hib == nil {
				continue
			}
			// #9821: bare-vs-unit decided by the split (declared-first). A
			// dotted-physical override fans down; a declared-unit override
			// binds its canonical Literal. Trailing-dot stays unit-branch
			// (legacy). Refs stay single-sorted-loop: undotted bare always
			// sorts before its units, so physical ∪ unit order is unchanged
			// there; alias spellings may order unit-first, but grouping
			// canonicalizes token order (sorted+deduped sig) so only the
			// SET is load-bearing — pinned as sets.
			s := cfg.SplitInterfaceUnitRef(ref)
			if s.HasUnit {
				// #5878 phase 2: resolve the unit ref on its canonical identity
				// so reth0.050 AND p.0.01 overrides land on the canonical key
				// the per-unit snapshot consumer looks up, and the #5489 owner
				// guard compares the canonical unit against the (now canonical)
				// zone map.
				// #5489: a unit-level override is applied only when the unit has
				// one unambiguous zone owner. QuarantinedZoneInterfaceKeys omits
				// contested keys from InterfaceZoneMap and rejects both
				// claimants' overrides, so no first-sorted zone becomes an owner.
				if _, conflicted := conflictedInterfaces[s.Literal]; conflicted {
					continue
				}
				if z := zoneByIface[s.Literal]; z != "" && z != zn {
					continue
				}
				// Logical unit ref: the most specific override. Merge (union) it
				// onto any physical-inherited set already on this unit key. Because
				// refs are walked sorted and a bare physical ref sorts before its
				// units, a same-zone physical expansion below has already run, so
				// this yields physical ∪ unit.
				out[s.Literal] = merge(s.Literal, zn, ref, out[s.Literal], hib)
				continue
			}
			// Bare physical ref: keep the ordinary first-writer-wins behavior,
			// but do not expose an ambiguous physical key.
			if _, conflicted := conflictedInterfaces[s.Literal]; !conflicted {
				if _, ok := out[s.Literal]; !ok {
					out[s.Literal] = hib
				}
			}
			for _, un := range InterfaceUnitRefKeys(cfg, ref)[1:] {
				// #3720 M01: do not leak a physical override onto a unit that
				// resolves to a different zone.
				if _, conflicted := conflictedInterfaces[un]; conflicted {
					continue
				}
				if z := zoneByIface[un]; z != "" && z != zn {
					continue
				}
				out[un] = merge(un, zn, ref, out[un], hib)
			}
		}
	}
	return out
}
