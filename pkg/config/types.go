package config

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// LinuxIfName translates a Junos-style interface name (e.g. "ge-0/0/0")
// to a valid Linux interface name (e.g. "ge-0-0-0"). Linux IFNAMSIZ
// forbids "/" so we replace with "-".
func LinuxIfName(name string) string {
	return strings.ReplaceAll(name, "/", "-")
}

// ConfiguredLinuxNames returns the Linux names of every interface stanza in
// the config. RETH member recovery must exclude all of them (#16860): a
// configured standalone port that happens to carry a stale RETH virtual MAC
// is the operator's port, not an unnamed kernel device awaiting recovery.
func (c *Config) ConfiguredLinuxNames() map[string]struct{} {
	names := make(map[string]struct{})
	if c == nil {
		return names
	}
	for name := range c.Interfaces.Interfaces {
		names[LinuxIfName(name)] = struct{}{}
	}
	return names
}

// SplitIfaceRef splits an interface reference at the FIRST dot into
// (name, suffix, hasSuffix), returning the suffix RAW and uninterpreted
// (#16144). It is the single first-dot split shared by the resolvers in
// this file whose callers treat the suffix as an opaque suffix to copy,
// discard, or look up structurally — never as a parsed integer unit:
//
//   - ResolveReth / ResolveFab copy the raw suffix verbatim onto the
//     resolved name (arbitrary text, incl. non-decimal or multi-dot
//     suffixes such as "reth0.50.60" → member + ".50.60"), so a
//     (name, unit int, hasUnit) parser would normalize or refuse refs
//     they currently carry.
//   - DHCPLeaseKey discards the suffix entirely (its unit/VLAN identity
//     comes from the separately supplied unitNum argument).
//
// Suffix-semantics table (per-caller adoption, #16144 decisive check):
//
//	caller              suffix semantic
//	ResolveReth         raw copy onto resolved member
//	ResolveFab          raw copy onto LocalFabricMember
//	DHCPLeaseKey        discard (unitNum arg supplies identity)
//	resolveKernelIfName declared-name-wins (exact stanza match first,
//	                    see ResolveKernelIfNameWith) then
//	                    SplitInterfaceUnitRef long-declared-prefix —
//	                    NOT this first-dot split, and NOT adopted here:
//	                    its base must outrank a parse (#8994/#9821), so
//	                    it must not downgrade to SplitIfaceRef.
//	flowexport.parseIfaceRef
//	                    parses the FINAL-dot suffix as a strict decimal
//	                    unit (rejects "1abc2", "-1", leading sign/space)
//	                    and has no *Config — a DIFFERENT grammar (cfg-free,
//	                    last-dot, int-typed); NOT adopted: folding it into
//	                    SplitIfaceRef would either lose its strictness or
//	                    force an int parse onto raw-copy callers.
//
// A bare ref (no dot) returns (ref, "", false); a trailing dot returns
// (base, "", true), exactly as strings.Cut does. Newtypes are deferred
// by #16144; this plain triple is the agreed equivalent.
func SplitIfaceRef(ref string) (name string, suffix string, hasSuffix bool) {
	return strings.Cut(ref, ".")
}

// RethIndex returns the numeric index of a canonical RETH interface name.
// The supported range follows the chassis cluster reth-count bound.
func RethIndex(name string) (int, bool) {
	const prefix = "reth"
	if !strings.HasPrefix(name, prefix) {
		return 0, false
	}
	suffix := strings.TrimPrefix(name, prefix)
	index, err := strconv.Atoi(suffix)
	if err != nil || index < 0 || index >= MaxRethCount || strconv.Itoa(index) != suffix {
		return 0, false
	}
	return index, true
}

// RethMACIndexes assigns each structurally owned RETH with a positive
// redundancy-group ID a unique index for its virtual MAC. Canonical rethN names
// retain N; other accepted owner names receive the lowest unused indexes in
// sorted-name order.
func (c *Config) RethMACIndexes() map[string]int {
	owners := c.rethMACOwners()
	indexes := make(map[string]int, len(owners))
	var used [MaxRethCount]bool
	for _, name := range owners {
		if index, ok := RethIndex(name); ok {
			indexes[name] = index
			used[index] = true
		}
	}
	next := 0
	for _, name := range owners {
		if _, ok := indexes[name]; ok {
			continue
		}
		for next < MaxRethCount && used[next] {
			next++
		}
		if next == MaxRethCount {
			break
		}
		indexes[name] = next
		used[next] = true
	}
	return indexes
}

// rethMACOwners returns the active structural RETH owner names in stable order.
func (c *Config) rethMACOwners() []string {
	if c == nil || c.Interfaces.Interfaces == nil {
		return nil
	}
	owners := make(map[string]struct{})
	for _, member := range c.Interfaces.Interfaces {
		if member == nil || member.RedundantParent == "" {
			continue
		}
		parent := c.Interfaces.Interfaces[member.RedundantParent]
		if parent == nil || parent.RedundancyGroup <= 0 {
			continue
		}
		owners[member.RedundantParent] = struct{}{}
	}
	names := make([]string, 0, len(owners))
	for name := range owners {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// DHCPLeaseIfName returns the Linux interface name under which the
// DHCP manager keys the lease for the given configured interface unit:
// LinuxIfName(ifName), plus a ".<vlan-id>" suffix when the unit is
// 802.1Q tagged. Note the suffix is the unit's VLAN ID, NOT its unit
// number — the two coincide by convention but are distinct concepts,
// bridged only here. Shared by the daemon's buildDHCPClientSpecs and
// the ip-monitoring interface-typed next-hop compiler (#1844) so the
// two derivations can never drift.
func DHCPLeaseIfName(ifName string, unit *InterfaceUnit) string {
	base := LinuxIfName(ifName)
	if unit != nil && unit.VlanID > 0 {
		return fmt.Sprintf("%s.%d", base, unit.VlanID)
	}
	return base
}

// InterfaceSlot extracts the FPC slot number from an interface name, in BOTH
// spellings this codebase uses:
//
//	"ge-0/0/7" → 0   "ge-7/0/7" → 7   "xe-3/1/2" → 3   (Junos config spelling)
//	"ge-0-0-7" → 0   "ge-7-0-7" → 7                    (operational spelling)
//
// Returns -1 for a name carrying no FPC slot at all ("fab0", "em0", "reth0",
// "st0.1"), which is what every caller's `>= 0` guard is testing for.
//
// #8829: THE DASH SPELLING IS NOT AN ALIAS, IT IS THE ONE OPERATORS SEE.
// linksetup.go emits `ge-%d-0-%d`, so `show interfaces`, the `.link` files and
// the topology tables all render dashes, while config and this function spoke
// only slashes. An operator copying a name out of an operational surface wrote
// the spelling that did not resolve. Two conventions both exist deliberately;
// what was wrong was that only one of them was parseable here.
//
// TWO DEFECTS FOLLOWED, and the second is the dangerous one:
//
//   - RethToPhysical scores members 2=local, 0=peer, 1=slot-unknown. A dash
//     name returned -1, so BOTH members scored 1 and the tie broke
//     ALPHABETICALLY: on node 1, `reth0` resolved to `ge-0-0-0` — node 0's
//     member. Measured before this change.
//   - Every alignment gate is `InterfaceSlot(...) >= 0` (compiler_chassis.go,
//     and the #8444 fabric-member validator), so THE SPELLING THAT NEEDED
//     VALIDATION WAS THE ONE THAT SKIPPED IT. A wrong-node dash name committed
//     clean while its slash twin was rejected. Normalising the parse without
//     that gate firing would have left the fail-open in place.
//
// Measured after: the dash form now behaves IDENTICALLY to the slash form on
// both paths — strict commit rejects a wrong-node name, the tolerant load path
// warns and continues — so a persisted config still boots (#1319) and nothing
// that committed before is newly unbootable.
func InterfaceSlot(name string) int {
	// Find the first "-" separator, then parse the FPC number up to the next
	// separator, which is "/" in the config spelling and "-" in the
	// operational one.
	dashIdx := strings.Index(name, "-")
	if dashIdx < 0 || dashIdx+1 >= len(name) {
		return -1
	}
	rest := name[dashIdx+1:]
	sepIdx := strings.Index(rest, "/")
	if sepIdx < 0 {
		sepIdx = strings.Index(rest, "-")
	}
	if sepIdx < 0 {
		return -1
	}
	slot, err := strconv.Atoi(rest[:sepIdx])
	if err != nil {
		return -1
	}
	return slot
}

// SlotToNodeID maps a vSRX FPC slot to a cluster node-id.
// Convention: slot 0 → node0, slot 7 → node1.
func SlotToNodeID(slot int) int {
	if slot == 7 {
		return 1
	}
	return 0
}

// rethMemberLocalityScore scores one redundant-parent member candidate for the
// local cluster node. Returns (0, false) when localNodeID is known and the
// member belongs to the remote slot, omitting remote-only candidates.
func rethMemberLocalityScore(localNodeID int, memberName string) (int, bool) {
	score := 1
	if localNodeID >= 0 {
		slot := InterfaceSlot(memberName)
		if slot >= 0 {
			if SlotToNodeID(slot) == localNodeID {
				score = 2
			} else {
				return 0, false
			}
		}
	}
	return score, true
}

// RethToPhysical returns a map of reth name → local physical member name.
// Built from interfaces that have RedundantParent set.
func (c *Config) RethToPhysical() map[string]string {
	m := make(map[string]string)
	bestScore := make(map[string]int)
	localNodeID := -1
	if c.Chassis.Cluster != nil {
		localNodeID = c.Chassis.Cluster.NodeID
	}
	for _, ifc := range c.Interfaces.Interfaces {
		if ifc == nil {
			continue
		}
		if ifc.RedundantParent != "" {
			// A known cluster node cannot use a member scored as remote.
			// Omitting score-0 candidates leaves a remote-only RETH unresolved,
			// while unknown-slot candidates (score 1) and all single-node
			// candidates (localNodeID == -1) retain their existing behavior.
			score, ok := rethMemberLocalityScore(localNodeID, ifc.Name)
			if !ok {
				continue
			}
			prev, exists := m[ifc.RedundantParent]
			if !exists || score > bestScore[ifc.RedundantParent] ||
				(score == bestScore[ifc.RedundantParent] && ifc.Name < prev) {
				m[ifc.RedundantParent] = ifc.Name
				bestScore[ifc.RedundantParent] = score
			}
		}
	}
	return m
}

// ResolveRethBase resolves a bare interface name (either nominal `reth*` or a
// structural RETH owner such as `bond0`) to its local physical member name when
// any local member names it as its `gigether-options redundant-parent`
// (#19437). Unlike ResolveReth, it matches the exact interface name without
// splitting on ".", so a declared dotted interface name is never confused with
// a unit ref of another RETH base (#8994). Uses the same locality scoring and
// lexical tie-breaking as RethToPhysical without allocating intermediate maps.
func (c *Config) ResolveRethBase(name string) (string, bool) {
	if c == nil || name == "" || len(c.Interfaces.Interfaces) == 0 {
		return name, false
	}
	localNodeID := -1
	if c.Chassis.Cluster != nil {
		localNodeID = c.Chassis.Cluster.NodeID
	}
	var bestPhys string
	bestScore := -1
	found := false
	for _, ifc := range c.Interfaces.Interfaces {
		if ifc == nil || ifc.RedundantParent != name {
			continue
		}
		score, ok := rethMemberLocalityScore(localNodeID, ifc.Name)
		if !ok {
			continue
		}
		if !found || score > bestScore || (score == bestScore && ifc.Name < bestPhys) {
			bestPhys = ifc.Name
			bestScore = score
			found = true
		}
	}
	if !found {
		return name, false
	}
	return bestPhys, true
}

// HasRedundantMembers reports whether any other configured interface in c
// names name as its `gigether-options redundant-parent`, independent of
// cluster node locality (#19437). Unlike ResolveRethBase, this answers
// structural RETH ownership identically on both HA nodes even when the only
// declared member belongs to the peer slot. Zero allocations.
func (c *Config) HasRedundantMembers(name string) bool {
	if c == nil || name == "" {
		return false
	}
	for otherName, ifc := range c.Interfaces.Interfaces {
		if ifc != nil && otherName != name && ifc.RedundantParent == name {
			return true
		}
	}
	return false
}

// ResolveReth resolves "reth0" or "reth0.50" to the physical member equivalent.
// Returns input unchanged if not a RETH name.
func (c *Config) ResolveReth(ref string) string {
	return ResolveRethWith(ref, c.RethToPhysical())
}

// ResolveRethWith resolves a RETH reference using a caller-supplied
// RethToPhysical map, matching ResolveReth without rebuilding the map (#19907).
func ResolveRethWith(ref string, rethMap map[string]string) string {
	base, suffix, hasSuffix := SplitIfaceRef(ref)
	if phys, ok := rethMap[base]; ok {
		if hasSuffix {
			return phys + "." + suffix
		}
		return phys
	}
	return ref
}

// ResolveFab resolves "fab0" or "fab0.0" to the backing physical member
// interface using LocalFabricMember. Returns input unchanged if not a fab name
// or the interface has no LocalFabricMember set.
func (c *Config) ResolveFab(ref string) string {
	base, suffix, hasSuffix := SplitIfaceRef(ref)
	if c.Interfaces.Interfaces == nil {
		return ref
	}
	ifc, ok := c.Interfaces.Interfaces[base]
	if !ok || ifc == nil || ifc.LocalFabricMember == "" {
		return ref
	}
	resolved := ifc.LocalFabricMember
	if hasSuffix {
		return resolved + "." + suffix
	}
	return resolved
}

// resolveBareKernelIfName is the BARE-ref arm of ResolveKernelIfName, split out
// so callers that already know structurally that they hold an interface name —
// not a unit ref — can reach it without round-tripping through the dotted
// parse (#6861 F1/F3).
//
// The distinction is load-bearing, not cosmetic. ResolveKernelIfName decides
// which arm to take by splitting the string on ".", so an interface whose
// AUTHORED name contains a dot (`ip-0/0/0.0` is a legal interface name in the
// config tree even though Junos would read it as a unit ref) takes the dotted
// arm and can consume an unrelated unit's TunnelNameMap entry. The dataplane's
// snapshotLinuxName has no such ambiguity because it branches on `unit != nil`
// — a structural fact. A caller holding the structure must be able to say so.
func (c *Config) resolveBareKernelIfName(name string) string {
	if phys, ok := c.ResolveRethBase(name); ok {
		return LinuxIfName(phys)
	}
	return LinuxIfName(name)
}

// ResolveKernelIfName converts a Junos-style interface reference
// (as found in zone declarations and the keys of
// cfg.Interfaces.Interfaces) to the Linux kernel ifname it should
// resolve to on the LOCAL node.
//
// It builds the tunnel-name map itself; a caller resolving MANY refs
// should hoist that map once and use ResolveKernelIfNameWith instead (#8862).
//
// This is a DISPLAY-name resolver for API readers — it is NOT the
// same as ResolveFab (which returns the fabric overlay's parent
// physical member for BPF attachment). fab0 itself is a real kernel
// IPVLAN device, so API queries on fab0 must look up "fab0", not
// its parent. st0.x resolves to the xfrmi device derived from the
// AUTHORED bind-interface, which is not always the ref itself.
//
// Resolution semantics, in order:
//  1. Bare refs (no "." suffix):
//     - structural or nominal RETH owner → ResolveRethBase → local physical
//     member, LinuxIfName (#19437).
//     - all others (fxp0, em0, fab0, lo, ge-0/0/0, gr-0/0/0, st0):
//     LinuxIfName(ref). Matches snapshotLinuxName for the no-unit
//     case.
//  2. Dotted refs (e.g. "ge-0/0/0.80", "reth0.50", "gr-0/0/0.0",
//     "irb.0", "st0.0"):
//     a. st<N>.<M>: resolve the xfrmi device from the AUTHORED
//     bind-interface via SecureTunnelUnitNetdev (#5619). A bare
//     `bind-interface st0` and an explicit `bind-interface st0.0`
//     derive the same if_id under DIFFERENT device names, while
//     the unit ref is `st0.0` either way — so it is read from the
//     config, NOT reconstructed from the ref. Falls back to the
//     verbatim ref only when no VPN binds the unit, since no xfrmi
//     device exists for it then. That whole rule lives in
//     SecureTunnelUnitNetdev, which is shared with snapshotLinuxName,
//     junosHostLinuxName, and the RI-member resolvers, keeping
//     consumers on one ownership rule rather than copies asserted to
//     agree (#6691).
//     b. IRB: look up via IRBToBridge(cfg.BridgeDomains) and return
//     the bridge device name (no suffix).
//     c. Tunnel: if TunnelNameMap[ref] is set, return that name
//     verbatim (covers gr-0/0/0.0 → gr-0-0-0 and
//     gr-0/0/0.1 → gr-0-0-0u1).
//     d. Otherwise look up cfg.Interfaces.Interfaces[base].Units[unit]:
//     - If unit has tunnel.Name set, return that.
//     - If unit.VlanID > 0, return
//     LinuxIfName(ResolveReth(base)) + "." + VlanID.
//     - If unit.Number == 0, return
//     LinuxIfName(ResolveReth(base)) (unit-0 collapse).
//     - Else return LinuxIfName(ResolveReth(base)) + "." + unit.Number.
//     e. Fallback: LinuxIfName(ResolveReth(ref)) — preserves suffix.
//
// NOTE: Keep in sync with snapshotLinuxName in
// pkg/dataplane/userspace/interfaces.go and resolveJunosIfName in
// pkg/daemon/daemon_dhcp.go. Migration to centralize all callers was
// tracked as a follow-up to #1565, which is CLOSED, so keeping them in step
// is a live obligation on anyone editing any of the three rather than
// something a pending migration is about to remove.
//
// #8994 MEASURED that obligation instead of restating it, and it is now
// enforced rather than requested: TestResolverAgreement8994 asserts these
// resolvers name the SAME kernel device for every declared interface in a
// corpus that includes the case they used to disagree on. Two of the three
// turned out not to be independent derivations at all — resolveJunosIfName
// is literally LinuxIfName(ResolveReth(x)), and a tunnel unit's name comes
// from TunnelNameMap on both sides — so what the guard actually protects is
// the arms below against snapshotLinuxName's VLAN/reth/unit-0 rules.
func (c *Config) ResolveKernelIfName(ref string) string {
	return c.ResolveKernelIfNameWith(ref, tunnelNameMapFn(c))
}

// ResolveKernelIfNameWith is ResolveKernelIfName with the tunnel-name map
// supplied by the caller.
//
// TunnelNameMap walks every interface and every unit, so building it per
// reference makes a per-interface loop quadratic: #8854 fixed one such loop and
// this is the same shape at the two sites that dominated the profile
// afterwards. The map is a pure function of c.Interfaces and does not change
// during validation — verified by instrumenting TunnelNameMap to compare its
// rendering against the first call for the same *Config across pkg/config and
// pkg/configstore, with a positive control that mutated a unit tunnel mid-walk
// and did fire.
//
// The map is a REQUIRED parameter rather than an optional nil: TunnelNameMap
// returns a non-nil EMPTY map for a config with no tunnels, so nil would be a
// sentinel that collides with a legitimate value.
//
// Exported for cross-package hoisters (#18923): pkg/dhcpserver's Kea belt
// (usableKeaDevices15206) resolves every declared interface and unit ref,
// per family per standalone commit, so it builds the map exactly once per
// filter call and passes it here. In-package hoisters have reached the same
// twin through tunnelNameMapFn since #8862.
func (c *Config) ResolveKernelIfNameWith(ref string, tunMap map[string]string) string {
	// #8994: A REF THAT NAMES A DECLARED INTERFACE IS THAT INTERFACE, even when
	// it contains a dot. This arm is placed FIRST because everything below
	// decides what the ref MEANS by parsing it, and an explicit declaration
	// outranks a parse -- the same precedence the secure-tunnel arm already
	// applies when an authored `bind-interface` outranks the tunnel-name map.
	//
	// Without it, `ResolveKernelIfName` split on "." and read a declared
	// interface named `gr-0/0/0.0` as unit 0 of `gr-0/0/0`, so when that unit
	// carried a tunnel the dotted arm returned the TUNNEL's device
	// (`gr-0-0-0`) while the dataplane's snapshotLinuxName returned the
	// interface's own (`gr-0-0-0.0`). Two subsystems named one configured
	// interface differently, and the config COMPILES, so it is operator-
	// reachable. Measured in TestResolverAgreement8994, which now expects an
	// EMPTY divergence set.
	//
	// The blast radius is narrower than this function's 15 callers suggest: a
	// ref with no dot already took the bare arm, and a genuine unit ref
	// (`ge-0/0/0.0` where only `ge-0/0/0` is declared) is not a key in
	// Interfaces, so neither changes. Only a config that DECLARES a dotted
	// interface name behaves differently, which is the defect case itself.
	if ifc, ok := c.Interfaces.Interfaces[ref]; ok && ifc != nil {
		return c.resolveBareKernelIfName(ref)
	}
	// #9821: parse the REMAINDER (non-exact refs) through the split so a unit
	// of a declared dotted base (`ge-0/0/5.0.10`) resolves against the right
	// stanza instead of first-dot-cutting to an undeclared base — agreeing
	// with snapshotLinuxName, which branches structurally. The exact arm
	// above is unchanged. Bare refs keep the bare arm.
	s := c.SplitInterfaceUnitRef(ref)
	base := s.Base

	// Bare refs.
	if !s.HasUnit {
		return c.resolveBareKernelIfName(base)
	}

	// XFRM (st<N>): the kernel device is the AUTHORED bind-interface, which
	// is not always the ref. A bare `bind-interface st0` and an explicit
	// `bind-interface st0.0` derive the same if_id under DIFFERENT device
	// names ("st0" vs "st0.0", pkg/routing/xfrm.go), and the unit ref is
	// `st0.0` either way — so resolve it from the config rather than
	// reconstructing it from the ref (#5619). Falls back to the verbatim ref
	// when no VPN binds this unit: no xfrmi device exists for it then, and
	// the verbatim ref is what this returned before.
	//
	// The whole rule lives in SecureTunnelUnitNetdev (xfrmi.go) so
	// snapshotLinuxName and junosHostLinuxName apply the IDENTICAL one
	// instead of hand-copied instances of it (#6691).
	//
	// The verbatim arm below is THIS function's own fallback, not part of the
	// shared rule: when no VPN binds the unit, SecureTunnelUnitNetdev declines
	// (ok=false) so the dataplane resolvers can name the ordinary interface —
	// the NIC, the VLAN device, the GRE device — while this one keeps
	// returning the ref, which is what it returned before #5619. The gate is
	// IsSecureTunnelIfName rather than the unbounded `Atoi(base[2:])` this
	// replaced, so an out-of-range `st65536.3` now falls through to the
	// ordinary unit resolution and agrees with the snapshot (#6691): a name
	// the xfrmi constructor rejects is an ordinary interface here too.
	if dev, ok := c.SecureTunnelUnitNetdev(ref); ok {
		return dev
	}
	if IsSecureTunnelIfName(base) {
		return LinuxIfName(ref)
	}

	// IRB.
	if base == "irb" {
		if bridges := IRBToBridge(c.BridgeDomains); bridges != nil {
			if bridge, ok := bridges[ref]; ok && bridge != "" {
				return bridge
			}
			if bridge, ok := bridges[s.Literal]; ok && bridge != "" {
				return bridge
			}
		}
		// Fall through if no bridge mapping; fallback handles it.
	}

	// Per-unit tunnel by ref.
	if tunMap != nil {
		if linuxName, ok := tunMap[s.Literal]; ok && linuxName != "" {
			return linuxName
		}
		// #9815: a cross-spelled unit ref misses the declared-spelling
		// tunnel-map key. Probe the matched stanza's exact key before
		// deriving a VLAN/base device, preserving interface-level tunnels.
		if stanzaKey, _, ok := LookupInterfaceByLinuxName(c, s.Base); ok && stanzaKey != s.Base {
			if suffix, ok := strings.CutPrefix(s.Literal, s.Base); ok {
				if linuxName, ok := tunMap[stanzaKey+suffix]; ok && linuxName != "" {
					return linuxName
				}
			}
		}
	}

	// Bail to fallback if the suffix isn't numeric (malformed ref
	// like "ge-0/0/0.foo" must not silently map to unit 0).
	unitNum, err := strconv.Atoi(s.UnitTok)
	if err != nil {
		return LinuxIfName(c.ResolveReth(ref))
	}
	if c.Interfaces.Interfaces == nil {
		return LinuxIfName(c.ResolveReth(ref))
	}
	if stanzaKey, ifc, ok := LookupInterfaceByLinuxName(c, base); ok {
		// #9815: resolve unit members by linux-spelled stanza identity,
		// while retaining the existing exact-first dotted and tunnel arms.
		if unit, ok := LookupUnit(ifc, unitNum); ok {
			if unit.Tunnel != nil && unit.Tunnel.Name != "" {
				return unit.Tunnel.Name
			}
			kernelBase := c.resolveBareKernelIfName(stanzaKey)
			if unit.VlanID > 0 {
				if unit.InnerVlanID > 0 {
					return QinQSubInterfaceName(kernelBase, unit.VlanID, unit.InnerVlanID)
				}
				return fmt.Sprintf("%s.%d", kernelBase, unit.VlanID)
			}
			if unit.Number == 0 {
				return kernelBase
			}
			return fmt.Sprintf("%s.%d", kernelBase, unit.Number)
		}
		// #19339: a unitless interface-level tunnel (e.g. `wg0` or `gr-0/0/0`
		// with no authored `unit` stanza) has an empty Units map, so it is
		// absent from TunnelNameMap and LookupUnit. Collapse implicit `.0`
		// (including `.00`) onto the tunnel's kernel device rather than
		// falling through to a nonexistent literal `"wg0.0"` / `"gr-0-0-0.0"`.
		if unitNum == 0 && ifc.Tunnel != nil && !ifc.AuthoredUnits &&
			(ifc.Tunnel.Source != "" || ifc.Tunnel.Mode == TunnelModeWireGuard) {
			if ifc.Tunnel.Name != "" {
				return ifc.Tunnel.Name
			}
			return c.resolveBareKernelIfName(stanzaKey)
		}
	}

	// Fallback for refs not modeled in cfg.Interfaces.Interfaces:
	// preserve the suffix and translate slashes only.
	return LinuxIfName(c.ResolveReth(ref))
}

// DHCPLeaseKey returns the lease-lookup key that pkg/dhcp.Manager
// keys leases by for the given config-level interface ref and unit
// number. Mirrors the construction in
// pkg/daemon/daemon_dhcp.go:56-95:
//
//	key = LinuxIfName(configRef) + ("." + strconv(unit.VlanID)) when > 0
//
// configRef is the CONFIG-LEVEL name (e.g. "reth0"), not the resolved
// physical member — the daemon's DHCP Start() is invoked with the
// config-level name.
//
// Returns ("", false) when the unit doesn't exist in cfg.
func (c *Config) DHCPLeaseKey(configRef string, unitNum int) (string, bool) {
	// #16144: suffix is DISCARDED here — the unit/VLAN identity comes from
	// the separately supplied unitNum argument, not from parsing ref.
	configRef, _, _ = SplitIfaceRef(configRef)
	if c.Interfaces.Interfaces == nil {
		return "", false
	}
	ifc, ok := c.Interfaces.Interfaces[configRef]
	if !ok || ifc == nil {
		return "", false
	}
	unit, ok := ifc.Units[unitNum]
	if !ok || unit == nil {
		return "", false
	}
	key := LinuxIfName(configRef)
	if unit.VlanID > 0 {
		key = key + "." + strconv.Itoa(unit.VlanID)
	}
	return key, true
}

// Config is the top-level typed configuration, compiled from the AST.
type Config struct {
	Security         SecurityConfig
	Interfaces       InterfacesConfig
	Applications     ApplicationsConfig
	RoutingOptions   RoutingOptionsConfig
	Protocols        ProtocolsConfig
	RoutingInstances []*RoutingInstanceConfig
	// QuarantinedRoutingInstances records the instances dropped from
	// RoutingInstances by #9622 (reserved name), #11391 (invalid kernel VRF
	// device name for a VRF-based instance), and #3855 (stable table-id
	// collision) quarantine passes in compileRoutingInstances, WITH their
	// interface membership. The snapshot
	// builders need the membership to bind (not drop) a quarantined member's
	// interfaces: without it the domain map misses and the interface inherits
	// the default session domain 0 (#9956 F-032). Drop-time objects (later phases
	// mutate survivors only; the binder reads Name/Interfaces, populated
	// pre-filter), APPENDED at all drop sites, rebuilt per compile like Warnings.
	//
	// `json:"-"` per the #9246 MalformedZonePairs precedent: a COMPILE-TIME
	// record consumed only by the Go snapshot builders. Nothing transmits it
	// (the quarantine itself is already reported via Warnings), so no helper
	// of any vintage can observe it — the v21 STANDS entry in
	// snapshot_shape_version_8892_test.go, not a version bump.
	QuarantinedRoutingInstances []*RoutingInstanceConfig `json:"-"`
	// QuarantinedBridgeDomains records bridge domains dropped by the #16792
	// derived br-<name> device-name quarantine on tolerant paths, with their
	// membership. Compile-time only; never serialized (`json:"-"`, same
	// precedent as QuarantinedRoutingInstances).
	QuarantinedBridgeDomains []*BridgeDomainConfig `json:"-"`
	// QuarantinedRIMemberDeviceConflicts records tolerant-load #11060 device
	// ownership conflicts after every ambiguous RI membership has been removed.
	// The userspace snapshot builders use this compile-time evidence to assign
	// contested rows the #9956 F-032 sentinel session domain instead of 0.
	// It also backs apply-time alarms and config-derived metrics; it is not part
	// of the wire/config shape.
	QuarantinedRIMemberDeviceConflicts []RoutingInstanceMemberDeviceConflict `json:"-"`
	// QuarantinedRIMemberPrimaryClaims preserves uncontested primary device
	// keys from bare refs whose fanout was partially quarantined. These typed
	// claims are consumed by the same kernel/userspace membership helpers but
	// never re-expand through the original bare-member string.
	QuarantinedRIMemberPrimaryClaims []RoutingInstanceMemberPrimaryClaim `json:"-"`
	// ZoneQuarantineNames is the sorted main/node0/node1 security-zone name set
	// (zoneRuntimeNameUnionAST): every top-level security root plus the node0
	// and node1 group expansions. Runtime quarantine consumes it so a node
	// cannot retain a peer-only colliding zone, while a name only a groups block
	// declares never quarantines a live zone. It is compile-time metadata only
	// and is never sent over the dataplane wire.
	ZoneQuarantineNames []string `json:"-"`
	// PhysicalInterfaces is the set of physical interface names (Linux
	// spelling) declared anywhere in the candidate tree BEFORE group
	// expansion — top level, every `groups` block, fabric members —
	// computed once per compile (#15037). The interface-monitor name
	// gate scans it: a shared cluster config declares each node's
	// members only in that node's group, so no single expanded view
	// names them all, and ExpandGroups removes the groups stanza the
	// peer's declarations live in. Compile-time only; never marshalled.
	PhysicalInterfaces map[string]bool `json:"-"`
	Firewall           FirewallConfig
	ClassOfService     *ClassOfServiceConfig
	Services           ServicesConfig
	ForwardingOptions  ForwardingOptionsConfig
	System             SystemConfig
	PolicyOptions      PolicyOptionsConfig
	Schedulers         map[string]*SchedulerConfig
	Chassis            ChassisConfig
	EventOptions       []*EventPolicy
	BridgeDomains      []*BridgeDomainConfig
	Warnings           []string // non-fatal validation warnings
	// Diagnostics is the structured, additive record of findings from
	// sub-runs converted to a gate registry (#16145, NAT first), plus the
	// report-only #18771 packed-tail gate on eligible strict commit views:
	// each entry carries the same prose as the Warnings string that gate
	// appended, plus the gate name. Other warnings appended outside a
	// registry (including the trailing warning-only NAT potential-shadow
	// appender) appear in Warnings only. Warnings remains the
	// prose surface every existing consumer reads. Compile-time only;
	// never serialized or compared (fingerprintIgnore).
	Diagnostics []Diagnostic `json:"-"`

	// LenientNATTerminalActionRules records every NAT rule the TOLERANT path
	// admitted despite validateNATTerminalActionCardinalityStrict rejecting it
	// (#7640/#17253), including rules with distinct pools collapsed within one
	// `then` block. It is populated ONLY on that path — the strict path returns
	// the error instead, so a non-empty slice means exactly "this config carries a
	// rule a commit would have refused".
	//
	// It exists because the warning alone has nowhere to go on the paths where
	// such a rule survives. cfg.Warnings reaches an operator through the commit
	// RESPONSE (pkg/api/config.go, pkg/grpcapi/server_config.go) and an
	// apply-time log line (pkg/daemon/daemon_apply.go) — and a tolerant LOAD
	// (boot, peer-sync, rollback) has no commit response. On exactly those
	// paths the only trace was one startup log line that nothing alerts on.
	//
	// Rebuilt per compile by construction: every CompileConfig produces a fresh
	// *Config, so fixing the config clears it without a separate clear path.
	// That matters — an alert that keeps firing after the fix gets muted, and a
	// muted alert is how the next real one is missed.
	//
	// Consumers: the xpf_nat_rules_lenient_terminal_action gauge (pkg/api) and
	// the per-rule annotation in `show security nat {source,destination} rule
	// detail` (pkg/natshow). Both read THIS field rather than re-deriving, so a
	// count, an annotation and the warning can never disagree about which rules
	// are affected.
	LenientNATTerminalActionRules []LenientNATTerminalActionRule
	// LenientNATUndefinedZoneRuleSets records every source/destination/
	// static NAT rule-set the TOLERANT path admitted despite an undefined
	// from/to zone (#15001/#16008). Populated only on that path (strict
	// returns the error), as NATRuleSetRef{Kind,Name} keys (#16146;
	// formerly "kind\x00name" strings). pkg/dataplane compileNAT skips
	// exactly these source/destination rule-sets and the userspace
	// snapshot builders drop exactly these static rule-sets, so a
	// leniently-loaded typo does not abort every apply or ship a
	// verbatim never-match row, while a config that never went through
	// tolerant compile (hand-built or JSON-round-tripped, losing the
	// record) still fails closed there.
	// Compile-time only; never serialized.
	LenientNATUndefinedZoneRuleSets map[NATRuleSetRef]bool `json:"-"`
	// userIdentificationStanzas records the user-identification sub-stanzas
	// (active-directory-access / identity-management /
	// local-authentication-table / device-information /
	// authentication-source) configured under either spelling, deduplicated
	// in first-seen order (#16078). The stanza is accepted-only (#10947):
	// no engine consumes it, so every recorded name is inert and its stored
	// credentials are unused. Compile-time only; never serialized — the
	// authored stanza remains in the raw AST for display/persistence.
	userIdentificationStanzas []string `json:"-"`
	// UnimplementedAAALeaves records every unimplemented Junos AAA leaf
	// (#10831: radius-server, tacplus-server, authentication-order,
	// accounting) the TOLERANT path admitted despite the strict path
	// refusing it (#16077). Populated only on that path — the strict path
	// returns the refusal instead, so a non-empty slice means exactly
	// "this config names AAA xpf does not implement, and authentication
	// is local-only despite the authored stanza".
	//
	// It exists because the lenient warning alone has nowhere persistent
	// to go: cfg.Warnings reaches an operator through the commit response
	// and one boot-time slog.Warn loop (pkg/daemon/daemon_apply.go), and
	// a tolerant LOAD (boot, peer-sync, rollback) has no commit response.
	// `show system alarms` / `show security alarms` recompute from the
	// compiled config, which has dropped the AAA tree, so without this
	// record the local-only posture was invisible after boot.
	//
	// Rebuilt per compile by construction: every compile produces a fresh
	// *Config, so removing the stanza clears it without a separate clear
	// path. Leaf names only — never values — so no AAA secret can reach
	// an alarm surface through it. Compile-time only; never serialized
	// (`json:"-"`).
	UnimplementedAAALeaves []string `json:"-"`
}

// LenientNATTerminalActionReason identifies the defect that caused one NAT rule
// to be admitted by the tolerant path despite strict validation rejecting it.
// Its values distinguish actionless, resolved multi-action, packed-mode, and
// duplicate-pool findings.
type LenientNATTerminalActionReason string

const (
	LenientNATTerminalActionReasonActionless          LenientNATTerminalActionReason = "actionless"
	LenientNATTerminalActionReasonMultiAction         LenientNATTerminalActionReason = "multi-action"
	LenientNATTerminalActionReasonPackedContradiction LenientNATTerminalActionReason = "packed-contradiction"
	LenientNATTerminalActionReasonDuplicatePools      LenientNATTerminalActionReason = "duplicate-pools"
)

// LenientNATTerminalActionRule identifies one NAT rule admitted by the tolerant
// path despite strict NAT-terminal validation rejecting it (#7640/#17253).
type LenientNATTerminalActionRule struct {
	// Reason describes why strict validation rejects this rule.
	Reason LenientNATTerminalActionReason
	// Kind is "source" or "destination".
	Kind string
	// RuleSet and Rule are the authored names, so an operator can go straight
	// to the offending stanza.
	RuleSet string
	Rule    string
	// Actions is the count associated with Reason: zero for actionless rules,
	// resolved actions for multi-action rules, authored modes for packed
	// contradictions, or distinct pool names for duplicate-pool rules.
	Actions int
}

// String renders the rule identity for the gauge hook and the operator-facing
// annotation. Stable and greppable: `source rule-set RS rule R (0 actions)`.
func (r LenientNATTerminalActionRule) String() string {
	return fmt.Sprintf("%s rule-set %s rule %s (%d actions)",
		r.Kind, r.RuleSet, r.Rule, r.Actions)
}

// IRBToBridge returns a mapping of IRB interface reference (e.g. "irb.0") to
// bridge device name (e.g. "br-bd0") for all bridge domains with a routing-interface.
func IRBToBridge(bds []*BridgeDomainConfig) map[string]string {
	m := make(map[string]string)
	for _, bd := range bds {
		if bd.RoutingInterface != "" {
			m[bd.RoutingInterface] = "br-" + bd.Name
		}
	}
	return m
}

// TunnelNameMap returns a mapping from Junos interface reference (e.g. "gr-0/0/0.0")
// to the Linux tunnel interface name. A unit WITH its own per-unit
// tunnel stanza always maps to its compiler-assigned TunnelConfig.Name
// (unit 0 = base Linux name, unit N>0 = "uN" suffix,
// compiler_interfaces.go) — even when an interface-level tunnel
// coexists, because the compiler creates BOTH devices and mapping the
// unit ref to the base name would shadow the real uN device (#1910 r1
// Codex/AGY convergent High).
//
// The compiler no longer assigns a "uN" name in ONE case: a unit that stays
// on an interface-level `tunnel mode wireguard` (#6941,
// unitSharesInterfaceWireguardDevice). There is no real uN device to shadow
// there — that interface has exactly ONE emitted endpoint (#1910), so at most
// one device can carry it, and the uN device could only ever hold the unit's
// addresses with no endpoint behind them. Nothing changes here for that case
// because this function reads TunnelConfig.Name and the compiler now sets it
// to the base name; a unit that OVERRIDES the mode still gets its own uN
// device and is unaffected. Units WITHOUT their own tunnel stanza
// under an interface-level tunnel share the interface device; the
// interface-level gate admits WireGuard despite its empty GRE-style
// `source` (the #1736 collectAppliedTunnels twin — the persistent wgN
// TUN is one shared device, so wg0.1 must resolve to wg0, not fall
// through to a literal ".1" name).
func (c *Config) TunnelNameMap() map[string]string {
	m := make(map[string]string)
	for ifName, ifc := range c.Interfaces.Interfaces {
		if ifc == nil {
			continue
		}
		ifaceTunnel := ifc.Tunnel != nil &&
			(ifc.Tunnel.Source != "" || ifc.Tunnel.Mode == TunnelModeWireGuard)
		baseName := LinuxIfName(ifName)
		for unitNum, unit := range ifc.Units {
			ref := ifName + "." + strconv.Itoa(unitNum)
			if unit != nil && unit.Tunnel != nil && unit.Tunnel.Name != "" {
				// Per-unit tunnel: its own Linux device, always.
				m[ref] = unit.Tunnel.Name
				continue
			}
			if ifaceTunnel {
				// Interface-level tunnel: unit shares the device.
				m[ref] = baseName
			}
		}
	}
	return m
}

// tunnelNameMapFn is the seam through which the hoisting call sites reach
// TunnelNameMap (#8862). Production always holds the method; the guard swaps it
// to COUNT builds, because the property being protected is "built a bounded
// number of times per validation, not once per interface or unit" and no
// correctness assertion can observe that. Same idiom as
// resolveInterfaceHostInboundFn (#8854) and pkg/daemon's deriveKernelNameFn.
var tunnelNameMapFn = (*Config).TunnelNameMap
