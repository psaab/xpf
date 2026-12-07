package config

import (
	"fmt"
	"sort"
	"strings"
)

// validateFabricMemberDefinedStrict hard-rejects a `interfaces fabN
// fabric-options member-interfaces` entry whose name cannot be attributed to a
// cluster node, because the consequence is a node with NO fabric link at all.
//
// THE DEFECT (#8444). A one-character typo commits clean and takes the fabric
// down silently. Measured through configstore.CheckText on the canonical
// two-fab shape from docs/ha-cluster-userspace.conf:
//
//	member fab0=ge-0/0/0 fab1=ge-7/0/0  node=0 -> FabricInterface="fab0"
//	member fab0=fabster  fab1=ge-7/0/0  node=0 -> FabricInterface=""      <-- outage
//	member fab0=ge-0-0-0 fab1=ge-7-0-0  node=0 -> FabricInterface="fab0"  (since #8829)
//	member fab0=ge-0-0-0 fab1=ge-7-0-0  node=1 -> FabricInterface="fab1"  (since #8829)
//
// The last two rows READ AS OUTAGES UNTIL #8829 and no longer are. This gate
// originally rejected the dash form `ge-0-0-0` on the premise, measured at the
// time, that it derived nothing on either node. #8829 removed that premise
// instead of working around it: `InterfaceSlot` now parses the operational
// dash spelling too, so the dash form derives exactly like the slash form, and
// every consumer normalises through `LinuxIfName` (idempotent on the dash
// form), so both spellings reach the SAME kernel netdev at bring-up. Keeping
// the rejection would have refused a config that demonstrably works — the
// #4191 over-rejection class this gate exists to stay out of. What the gate
// still catches is the case it was built for: a member that parses to no FPC
// slot at all, and therefore derives NOTHING.
//
// `deriveFabricInterface` (compiler_derivations.go) selects the fabric
// interface ONLY from a member for which `InterfaceSlot(member) >= 0` and
// `SlotToNodeID(slot) == cc.NodeID`. A name that does not parse to an FPC slot
// matches nothing, `cc.FabricInterface` stays EMPTY, and every fabric bring-up
// in daemon_run_bringup.go is gated on it — so cross-chassis forwarding,
// session sync and config sync are all silently skipped. The operator sees a
// connectivity failure, never a config one.
//
// WHAT THE GATE CHECKS, AND WHY NOT EXISTENCE. The obvious gate — "the member
// must be defined under `interfaces`", reusing zoneReferenceableInterfaceBases
// the way validateZoneInterfaceDefinedStrict does — is UNSOUND here, and
// measuring the canonical config is what showed it: neither `ge-0/0/0` nor
// `ge-7/0/0` has an `interfaces` stanza in docs/ha-cluster-userspace.conf.
// They appear exactly once each, as the member entry itself. A fabric member is
// a bare physical NIC; unlike a zone member it carries no unit, address or
// family of its own, so it has no reason to be declared separately. An
// existence gate would therefore hard-reject the working production config on
// BOTH nodes — the #4191 over-rejection class, with a cluster outage attached.
//
// The property that separates a valid fabric member from a typo (#8444 +
// #19423) has four parts, all derived directly from what
// `resolveDerivedConfig` actually consumes:
//
//  1. Every member must parse to a modelled cluster node FPC slot: slot 0
//     (node 0) or slot 7 (node 1). A token that parses to no slot (`fabster`,
//     #8444) or to an unmodelled slot (`ge-1/0/0`, #19423) collapses
//     unintendedly — `SlotToNodeID` maps every non-7 slot to node 0, so a
//     one-digit typo like `fab1 member-interfaces ge-1/0/0` silently leaves
//     the peer node without a derived fabric link.
//  2. When any `fab*` interface declares `member-interfaces`, THIS compiled
//     node (`cc.NodeID`) must resolve a local fabric interface
//     (`cc.FabricInterface != ""`) and any selected `fab*` interface
//     (`FabricInterface` / `Fabric1Interface`) with `member-interfaces` must
//     resolve a non-empty `LocalFabricMember`. When `cc.FabricInterface == ""`
//     despite an unselected `fab*` (such as `fab2`) resolving a local member,
//     report that auto-detection only selects `fab0`/`fab1`. This never
//     hardcodes `fab0 => node0, fab1 => node1` (dual-fabric configs validly
//     put both node-0 and node-1 members on each of `fab0` and `fab1`), and
//     preserves single-node node-0 test fixtures that configure only one
//     `fab*` interface for node 0. On cluster commits, `#9619` peer-strict
//     compile evaluates this check for the peer node as well.
//  3. When `cc.FabricInterface == "fab0"` is explicitly configured without
//     `member-interfaces` and `fab1` declares `member-interfaces`, `fab1` is
//     auto-detected as the secondary fabric (`compiler_derivations.go`), so
//     `fab1` must resolve locally on the compiled node and cover both nodes
//     so neither node silently drops `fab1`.
//  4. Count ONLY selectable `fab*` interfaces (`fab0`, `fab1`,
//     `cc.FabricInterface`, `cc.Fabric1Interface`) with `member-interfaces`.
//     When two or more distinct selectable `fab*` interfaces declare
//     `member-interfaces`, both cluster nodes must be covered symmetrically
//     (`fabNode0 == fabNode1` and both `> 0`, counting distinct selectable
//     stanzas per node so active-backup multi-member bonds stay 1 == 1).
//     This catches both missing-node typos (`fab0=ge-0/0/0, fab1=ge-0/0/3`)
//     and asymmetric dual-fabric typos (`fab0={ge-0/0/7, ge-7/0/7},
//     fab1={ge-0/0/8, ge-0/0/9}`).
//
// DELIBERATELY OUT OF SCOPE: a member that parses to slot 0 or 7 but names no
// real NIC (`ge-0/0/99`). Measured, that one DOES derive — FabricInterface is
// set and bring-up runs and fails at netlink with a visible error. It is a
// different, non-silent defect, and catching it would require exactly the
// existence check shown unsound above.
func validateFabricMemberDefinedStrict(cfg *Config) error {
	if cfg == nil || cfg.Chassis.Cluster == nil {
		return nil
	}
	cc := cfg.Chassis.Cluster
	names := make([]string, 0, len(cfg.Interfaces.Interfaces))
	for name := range cfg.Interfaces.Interfaces {
		if strings.HasPrefix(name, "fab") {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	fabWithMembers := 0
	selectableFabWithMembers := 0
	var fabSummaries []string
	var selectableSummaries []string
	var localMemberFabs []string
	fabNode0, fabNode1 := 0, 0
	fab1HasNode0, fab1HasNode1 := false, false

	for _, fabName := range names {
		ifc := cfg.Interfaces.Interfaces[fabName]
		if ifc == nil || len(ifc.FabricMembers) == 0 {
			continue
		}
		fabWithMembers++
		summary := fmt.Sprintf("%s=%v", fabName, ifc.FabricMembers)
		fabSummaries = append(fabSummaries, summary)
		if ifc.LocalFabricMember != "" {
			localMemberFabs = append(localMemberFabs, fabName)
		}

		stanzaHasNode0, stanzaHasNode1 := false, false
		for _, member := range ifc.FabricMembers {
			base := member
			if idx := strings.Index(base, "."); idx > 0 {
				base = base[:idx]
			}
			slot := InterfaceSlot(base)
			if slot < 0 {
				return fmt.Errorf(
					"chassis cluster: `interfaces %s fabric-options member-interfaces` "+
						"names %q, which is not a valid FPC-slotted interface name "+
						"(expected the `<type>-<fpc>/<pic>/<port>` form, e.g. ge-0/0/0 for "+
						"node 0 or ge-7/0/0 for node 1); the fabric interface is derived "+
						"from the member matching this node's slot, so a name that does not "+
						"parse selects nothing, leaves the fabric interface unset, and the "+
						"node comes up with NO fabric link — cross-chassis forwarding, "+
						"session sync and config sync are all gated on it",
					fabName, member)
			}
			if !isModelledClusterFabricSlot(slot) {
				extra := ""
				if cc.FabricInterface == "" {
					extra = fmt.Sprintf(" (node %d derived FabricInterface=\"\")", cc.NodeID)
				}
				return fmt.Errorf(
					"chassis cluster: `interfaces %s fabric-options member-interfaces` "+
						"names %q (FPC slot %d), which is not a modelled cluster node slot "+
						"(expected FPC slot 0 for node 0, e.g. ge-0/0/0, or FPC slot 7 for "+
						"node 1, e.g. ge-7/0/0); unmodelled slots collapse to node 0 in "+
						"slot-to-node attribution and leave the peer node without a "+
						"derived fabric link (FabricInterface=\"\")%s",
					fabName, member, slot, extra)
			}
			if SlotToNodeID(slot) == 1 {
				stanzaHasNode1 = true
			} else {
				stanzaHasNode0 = true
			}
		}

		if fabName == "fab1" {
			fab1HasNode0, fab1HasNode1 = stanzaHasNode0, stanzaHasNode1
		}
		if isSelectableFabricInterface(fabName, cc) {
			selectableFabWithMembers++
			selectableSummaries = append(selectableSummaries, summary)
			if stanzaHasNode0 {
				fabNode0++
			}
			if stanzaHasNode1 {
				fabNode1++
			}
		}
	}

	if fabWithMembers == 0 {
		return nil
	}

	if cc.FabricInterface == "" {
		if len(localMemberFabs) > 0 {
			return fmt.Errorf(
				"chassis cluster: node %d derived FabricInterface=\"\" even "+
					"though %s resolved a local member — auto-detection only "+
					"selects fab0 and fab1; configure `chassis cluster "+
					"fabric-interface %s` explicitly or rename it to fab0/fab1 "+
					"so node %d does not come up with NO fabric link",
				cc.NodeID, strings.Join(localMemberFabs, ", "),
				localMemberFabs[0], cc.NodeID)
		}
		expectedSlot := expectedClusterFabricSlotForNode(cc.NodeID)
		return fmt.Errorf(
			"chassis cluster: node %d has no local fabric member (derived "+
				"FabricInterface=\"\") — none of the configured `interfaces fab* "+
				"fabric-options member-interfaces` (%s) map to node %d (expected "+
				"FPC slot %d, e.g. ge-%d/0/0); node %d comes up with NO fabric "+
				"link and silently skips cross-chassis forwarding, session sync, "+
				"and startup sync holds",
			cc.NodeID, strings.Join(fabSummaries, ", "), cc.NodeID,
			expectedSlot, expectedSlot, cc.NodeID)
	}

	for _, pair := range [][2]string{
		{cc.FabricInterface, "fabric-interface"},
		{cc.Fabric1Interface, "fabric1-interface"},
	} {
		ifName, label := pair[0], pair[1]
		if ifName == "" {
			continue
		}
		ifc := cfg.Interfaces.Interfaces[ifName]
		if ifc == nil || len(ifc.FabricMembers) == 0 || ifc.LocalFabricMember != "" {
			continue
		}
		expectedSlot := expectedClusterFabricSlotForNode(cc.NodeID)
		return fmt.Errorf(
			"chassis cluster: node %d %s %q has `fabric-options "+
				"member-interfaces` %v, none of which map to node %d (expected "+
				"FPC slot %d, e.g. ge-%d/0/0); LocalFabricMember=\"\" leaves "+
				"node %d with NO fabric link on %s",
			cc.NodeID, label, ifName, ifc.FabricMembers, cc.NodeID,
			expectedSlot, expectedSlot, cc.NodeID, ifName)
	}

	// Explicit member-less `fabric-interface fab0` with member-bearing `fab1`:
	// `resolveDerivedConfig` auto-detects `fab1` as secondary fabric only when
	// `fab1.LocalFabricMember != ""`, so a one-node `fab1` leaves the other
	// node silently dropping `fab1` (`Fabric1Interface == ""`).
	if cc.FabricInterface == "fab0" {
		f0 := cfg.Interfaces.Interfaces["fab0"]
		f1 := cfg.Interfaces.Interfaces["fab1"]
		if (f0 == nil || len(f0.FabricMembers) == 0) && f1 != nil && len(f1.FabricMembers) > 0 {
			if f1.LocalFabricMember == "" {
				expectedSlot := expectedClusterFabricSlotForNode(cc.NodeID)
				return fmt.Errorf(
					"chassis cluster: node %d secondary fabric `interfaces fab1 "+
						"fabric-options member-interfaces` (%v) has no member "+
						"for node %d (expected FPC slot %d, e.g. ge-%d/0/0) "+
						"alongside member-less fabric-interface \"fab0\"; "+
						"node %d derives Fabric1Interface=\"\" and silently "+
						"drops fab1",
					cc.NodeID, f1.FabricMembers, cc.NodeID,
					expectedSlot, expectedSlot, cc.NodeID)
			}
			if !fab1HasNode0 || !fab1HasNode1 {
				missingNode := 1
				if !fab1HasNode0 {
					missingNode = 0
				}
				expectedSlot := expectedClusterFabricSlotForNode(missingNode)
				return fmt.Errorf(
					"chassis cluster: secondary fabric `interfaces fab1 "+
						"fabric-options member-interfaces` (%v) alongside "+
						"member-less fabric-interface \"fab0\" covers no member "+
						"for node %d (expected FPC slot %d, e.g. ge-%d/0/0); "+
						"node %d will derive Fabric1Interface=\"\" and silently "+
						"drop fab1",
					f1.FabricMembers, missingNode,
					expectedSlot, expectedSlot, missingNode)
			}
		}
	}

	if selectableFabWithMembers >= 2 {
		if fabNode0 == 0 || fabNode1 == 0 {
			missingNode := 1
			if fabNode0 == 0 {
				missingNode = 0
			}
			expectedSlot := expectedClusterFabricSlotForNode(missingNode)
			return fmt.Errorf(
				"chassis cluster: `interfaces fab* fabric-options member-interfaces` "+
					"(%s) cover no member for node %d (expected FPC slot %d, e.g. "+
					"ge-%d/0/0); node %d will derive FabricInterface=\"\" and come up "+
					"with NO fabric link",
				strings.Join(selectableSummaries, ", "), missingNode,
				expectedSlot, expectedSlot, missingNode)
		}
		if fabNode0 != fabNode1 {
			shortNode, shortCount, fullCount := 1, fabNode1, fabNode0
			if fabNode0 < fabNode1 {
				shortNode, shortCount, fullCount = 0, fabNode0, fabNode1
			}
			expectedSlot := expectedClusterFabricSlotForNode(shortNode)
			return fmt.Errorf(
				"chassis cluster: asymmetric fabric coverage across `interfaces "+
					"fab* fabric-options member-interfaces` (%s): node %d has "+
					"members on %d fabric interface(s) vs %d on the peer (expected "+
					"FPC slot %d, e.g. ge-%d/0/0, on each dual-fabric interface); "+
					"node %d will derive Fabric1Interface=\"\" and silently drop "+
					"the secondary fabric link",
				strings.Join(selectableSummaries, ", "), shortNode, shortCount,
				fullCount, expectedSlot, expectedSlot, shortNode)
		}
	}

	return nil
}

// isSelectableFabricInterface reports whether name can be selected as a
// cluster fabric link, either via auto-detection (fab0/fab1) or explicit
// chassis cluster fabric-interface / fabric1-interface configuration.
func isSelectableFabricInterface(name string, cc *ClusterConfig) bool {
	return name == "fab0" || name == "fab1" ||
		name == cc.FabricInterface || name == cc.Fabric1Interface
}

// isModelledClusterFabricSlot reports whether slot is one of the two modelled
// vSRX cluster node FPC slots (0 for node 0, 7 for node 1).
func isModelledClusterFabricSlot(slot int) bool {
	return slot == 0 || slot == 7
}

// expectedClusterFabricSlotForNode returns the modelled FPC slot for nodeID
// (slot 7 for node 1, slot 0 otherwise).
func expectedClusterFabricSlotForNode(nodeID int) int {
	if nodeID == 1 {
		return 7
	}
	return 0
}
