package daemon

import (
	"fmt"
	"net"
	"sort"
	"strconv"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
)

// clusterControlLocalAddressCommitPreflight refuses a LIVE renumber of THIS
// node's cluster control-link address (#18606), the local-end half #8965
// does not see.
//
// THE DEFECT IT PREVENTS. #8965 gates the PEER address: the commit that moves
// what this node dials. Renumbering this node's OWN control address (same
// interface, same peer) passed every gate. Applying it moves the heartbeat and
// session sync to an address the peer does not target, and the coherent
// version of the change — the peer's `peer-address` updated to match — is
// refused by #8965 on whichever node it is local to, so the pair cannot be
// re-keyed live from one side. Before #18597 the per-commit heartbeat restart
// made this LOUD by accident (the restart could not bind the stale address and
// the commit failed through #9751, after it had already been applied); after
// it the commit succeeded and the cluster partitioned silently. This gate makes
// it loud on purpose, BEFORE promotion, with #8965's procedure.
//
// THE PREDICATE is "this commit moves the address the running heartbeat is
// bound to, or WOULD bind to on a fresh start": the bound address
// (Manager.HeartbeatLocalAddr) is a configured static address of the RUNNING
// config's resolved control-link netdev, and either the candidate netdev no
// longer renders it, or a changed rendered address list/selection changes what
// a fresh bind would SELECT while still carrying it (#18623). Both halves of
// the original predicate matter:
//   - the running-config half: if the heartbeat is bound to an address
//     config never named — a DHCP lease (networkd renders no static IPv4 for a
//     DHCPv4 row, so a unit with dhcp and a static address binds the lease), or
//     a foreign address listed ahead of the configured one — no commit is
//     removing it, and comparing against the candidate alone would refuse EVERY
//     commit on that node (review seats AG and AH).
//
// The selection half (#18623) mirrors the fresh-bind path exactly: networkd
// orders primary addresses first (per family/subnet for dual-stack) and
// preferred addresses first within their subnet (#15222/#15653), then
// selectClusterBindAddr picks the first address of the peer's family. Compare
// that pick for the running and candidate configs whenever their effective
// rendered address/selection inputs differ, and refuse only when the
// candidate would select away from the bound address and changes the running
// selection. This catches selector edits and order/prefix changes without
// refusing an unrelated edit when the rendered selection stays the same.
//
// A candidate that removes every static address (static -> DHCP) and so strands
// the bound one is refused like any renumber.
//
// It abstains (returns nil), so boot, the first cluster commit and node-id
// changes cannot trip it:
//   - no running heartbeat (HeartbeatLocalAddr == ""): boot applies run before
//     comms start, a first cluster commit has no heartbeat yet, and a
//     fabric-transport epoch never starts one; node-id / cluster-id changes are
//     refused live by #6192 and land through the boot path;
//   - the candidate has no control link (control-interface or peer-address
//     unset): #8965 / the topology gate own those;
//   - the running bind is not a configured static address of the running
//     config (above).
//
// PEER-SYNC. Wired on the synced path too, like #8965, and for its reason: in
// every shipped cluster config the control address sits inside
// `groups node0`/`node1` (docs/ha-cluster*.conf), so a synced text compiles to
// THIS node's own address and the gate no-ops in steady state. A synced text
// that DOES change this node's address (an operator edited node0's em0 on node1)
// is refused here: applying it would move this node to an address the peer
// does not target, while refusing keeps the pair connected on the old one. The
// synced call site runs this gate INSIDE Store.SyncApplyGated, on the compiled
// peer text and BEFORE anything is promoted (review seat AH): a refusal after
// promotion left the renumber active, so the re-push after the nack, any later
// push, a later local commit (whose running-config arm then abstains) and
// every background applier would have applied it. It passes the config
// captured before SyncApply as oldCfg.
func clusterControlLocalAddressCommitPreflight(running *cluster.Manager, oldCfg, newCfg *config.Config) error {
	if running == nil || !clusterTopologyConfigured(newCfg) {
		return nil
	}
	cc := newCfg.Chassis.Cluster
	if cc.ControlInterface == "" || cc.PeerAddress == "" {
		return nil
	}
	var running18606 controlLinkAddrs18606
	var runningPeerAddress string
	if oldCfg != nil && oldCfg.Chassis.Cluster != nil {
		if oldCfg.Chassis.Cluster.ControlInterface != "" {
			running18606 = controlLinkState18606(oldCfg, oldCfg.Chassis.Cluster.ControlInterface)
		}
		runningPeerAddress = oldCfg.Chassis.Cluster.PeerAddress
	}
	return controlLocalAddressDecision18606(running.HeartbeatLocalAddr(), running18606,
		controlLinkState18606(newCfg, cc.ControlInterface), runningPeerAddress, cc.PeerAddress)
}

// controlLinkAddrs18606 is the resolved control-link netdev's ordered rendered
// static CIDRs plus its family-specific primary/preferred selections for a
// fresh bind (#18623). Empty primary/preferred means "no selection".
type controlLinkAddrs18606 struct {
	addrs       []string
	primary     string
	primaryV6   string
	preferred   string
	preferredV6 string
}

// controlLocalAddressDecision18606 is the DECISION, split from the accessors so
// every arm is unit testable without a running heartbeat. have is the running
// heartbeat's bound address; runningCfg and candidate are the running and
// candidate resolved control-link netdev states. Fresh-bind selection uses
// each config's own peer address, so a family change with no local bind is a
// move to no address rather than an abstention.
func controlLocalAddressDecision18606(have string, runningCfg, candidate controlLinkAddrs18606, runningPeerAddress, candidatePeerAddress string) error {
	haveIP := net.ParseIP(have)
	if haveIP == nil || !cidrListHasIP18606(runningCfg.addrs, haveIP) {
		return nil
	}
	if cidrListHasIP18606(candidate.addrs, haveIP) {
		// Prefixes and address order are inputs to networkd's selection
		// (including preferred-per-subnet grouping), even when the selector
		// strings themselves are unchanged.
		if sameFreshBindInputs18606(runningCfg, candidate) &&
			runningPeerAddress == candidatePeerAddress {
			return nil
		}
		oldWant := freshBindSelection18606(runningCfg, runningPeerAddress)
		want := freshBindSelection18606(candidate, candidatePeerAddress)
		if want == "" {
			if oldWant != "" || bindAddressFamilyChanged18606(runningPeerAddress, candidatePeerAddress) {
				return controlLocalAddressMoveRefusal18606(have, "no static address")
			}
			return nil
		}
		if want != have && want != oldWant {
			return controlLocalAddressMoveRefusal18606(have, want)
		}
		return nil
	}
	want := freshBindSelection18606(candidate, candidatePeerAddress)
	if want == "" {
		want = "no static address"
	}
	return controlLocalAddressMoveRefusal18606(have, want)
}

func bindAddressFamilyChanged18606(runningPeerAddress, candidatePeerAddress string) bool {
	runningIP, candidateIP := net.ParseIP(runningPeerAddress), net.ParseIP(candidatePeerAddress)
	return runningIP != nil && candidateIP != nil &&
		(runningIP.To4() == nil) != (candidateIP.To4() == nil)
}

// sameFreshBindInputs18606 recognizes changes to any input that can affect
// networkd's address ordering: selectors plus the rendered CIDR list in order.
// Comparing only selector strings misses both list reorders and prefix changes
// that alter preferred-address subnet grouping.
func sameFreshBindInputs18606(a, b controlLinkAddrs18606) bool {
	if a.primary != b.primary ||
		a.primaryV6 != b.primaryV6 ||
		a.preferred != b.preferred ||
		a.preferredV6 != b.preferredV6 ||
		len(a.addrs) != len(b.addrs) {
		return false
	}
	for i, addr := range a.addrs {
		if addr != b.addrs[i] {
			return false
		}
	}
	return true
}

// orderedControlLinkAddrs18606 returns candidate.addrs reordered in the exact
// deterministic order networkd renders Address= lines (each family's primary
// first, then preferred first within its subnet — pkg/networkd generateNetwork,
// #15222/#15653). Shared by both freshBindSelection18606 and runtime
// resolveClusterInterfaceAddr (#20206) so startup binding never diverges from
// preflight on Linux's newest-first IPv6 RTM_GETADDR ordering.
func orderedControlLinkAddrs18606(candidate controlLinkAddrs18606) []string {
	ordered := candidate.addrs
	// Mirror generateNetwork's ordering exactly: with any v6 selection,
	// primary is applied per-subnet for both families; otherwise the v4
	// primary goes first overall. Preferred then leads its own subnet.
	if candidate.primaryV6 != "" || candidate.preferredV6 != "" {
		ordered = orderPreferredFirstPerSubnet18606(ordered, candidate.primary)
		ordered = orderPreferredFirstPerSubnet18606(ordered, candidate.primaryV6)
	} else {
		ordered = orderAddresses18606(ordered, candidate.primary)
	}
	// Networkd orders primary first (overall for IPv4-only selection, per
	// subnet when IPv6 selectors exist), then filters DHCP-owned families,
	// then orders preferred first within each subnet. State extraction filters
	// first; this commutes with primary promotion, and subnet ordering cannot
	// cross families, so the resulting order is equivalent.
	ordered = orderPreferredFirstPerSubnet18606(ordered, candidate.preferred)
	if candidate.preferredV6 != "" {
		ordered = orderPreferredFirstPerSubnet18606(ordered, candidate.preferredV6)
	}
	return ordered
}

// freshBindSelection18606 reproduces what a fresh comms start would bind:
// the candidate's rendered addresses in orderedControlLinkAddrs18606 order,
// fed through the same selectClusterBindAddr the live resolver uses. Returns ""
// when the candidate selects nothing (the caller then has no fresh pick to
// compare).
func freshBindSelection18606(candidate controlLinkAddrs18606, peer string) string {
	ordered := orderedControlLinkAddrs18606(candidate)
	var nets []net.Addr
	for _, c := range ordered {
		if ip, ipNet, err := net.ParseCIDR(c); err == nil {
			nets = append(nets, &net.IPNet{IP: ip, Mask: ipNet.Mask})
		}
	}
	return selectClusterBindAddr(nets, peer, "")
}

// orderAddresses18606 mirrors pkg/networkd orderAddresses: primary first
// overall (if set and present). Kept in-package because the networkd
// helpers are unexported; the mirror is pinned by the same cases.
func orderAddresses18606(addrs []string, primaryAddr string) []string {
	if primaryAddr == "" || len(addrs) <= 1 {
		return addrs
	}
	ordered := make([]string, 0, len(addrs))
	found := false
	for _, a := range addrs {
		if a == primaryAddr {
			found = true
		} else {
			ordered = append(ordered, a)
		}
	}
	if found {
		ordered = append([]string{primaryAddr}, ordered...)
	}
	return ordered
}

// subnetKey18606 mirrors pkg/networkd subnetKey15222.
func subnetKey18606(addr string) string {
	_, ipNet, err := net.ParseCIDR(addr)
	if err != nil || ipNet == nil {
		return ""
	}
	return ipNet.String()
}

// orderPreferredFirstPerSubnet18606 mirrors pkg/networkd
// orderPreferredFirstPerSubnet (#15222): preferred leads its own subnet,
// every other address keeps its relative order.
func orderPreferredFirstPerSubnet18606(addrs []string, preferred string) []string {
	if preferred == "" || len(addrs) <= 1 {
		return addrs
	}
	key := subnetKey18606(preferred)
	if key == "" {
		return addrs
	}
	idx := -1
	firstInSubnet := -1
	for i, a := range addrs {
		if subnetKey18606(a) != key {
			continue
		}
		if firstInSubnet < 0 {
			firstInSubnet = i
		}
		if a == preferred {
			idx = i
		}
	}
	if idx < 0 || idx == firstInSubnet {
		return addrs
	}
	ordered := make([]string, 0, len(addrs))
	ordered = append(ordered, addrs[:firstInSubnet]...)
	ordered = append(ordered, preferred)
	for i, a := range addrs[firstInSubnet:] {
		if firstInSubnet+i == idx {
			continue
		}
		ordered = append(ordered, a)
	}
	return ordered
}

// cidrListHasIP18606 reports whether ip is the address of one of the CIDR
// strings (a bare address is accepted as well).
func cidrListHasIP18606(list []string, ip net.IP) bool {
	for _, c := range list {
		a, _, err := net.ParseCIDR(c)
		if err != nil {
			a = net.ParseIP(c)
		}
		if a != nil && a.Equal(ip) {
			return true
		}
	}
	return false
}

// controlLinkState18606 returns the rendered address/selection state of the
// control-link netdev. It follows ResolveKernelIfName's exact-declared-
// interface precedence (#8994) before splitting a genuine unit ref (#9821).
// A unit-0 suffix that resolves to the bare device uses its aggregate; VLAN-
// tagged units (including unit 0 with VlanID > 0, #20205) and secure tunnel
// units resolve to per-unit netdevs and use that unit's own rendered state.
func controlLinkState18606(cfg *config.Config, ref string) controlLinkAddrs18606 {
	if cfg == nil {
		return controlLinkAddrs18606{}
	}
	if declared, ok := cfg.Interfaces.Interfaces[ref]; ok && declared != nil {
		if config.IsSecureTunnelIfName(ref) {
			// Secure-tunnel interface units have per-unit netdevs.
			return controlLinkUnitState18606(declared.Units[0])
		}
		return controlLinkInterfaceState18606(cfg, declared)
	}
	split := cfg.SplitInterfaceUnitRef(ref)
	unit := 0
	if split.HasUnit {
		n, err := strconv.Atoi(split.UnitTok)
		if err != nil {
			return controlLinkAddrs18606{}
		}
		unit = n
	}
	ifc := cfg.Interfaces.Interfaces[split.Base]
	if ifc == nil {
		return controlLinkAddrs18606{}
	}
	if split.HasUnit {
		u := ifc.Units[unit]
		if unit != 0 || config.IsSecureTunnelIfName(split.Base) || (u != nil && u.VlanID > 0) {
			return controlLinkUnitState18606(u)
		}
	}
	return controlLinkInterfaceState18606(cfg, ifc)
}

// controlLinkInterfaceState18606 mirrors the address fold for the resolved
// bare device. VLAN-parent rows are further restricted to addresses selected
// by the resolved zone plan; an unplanned parent keeps the renderer's legacy
// untagged-address fallback.
func controlLinkInterfaceState18606(cfg *config.Config, ifc *config.InterfaceConfig) controlLinkAddrs18606 {
	if cfg == nil || ifc == nil {
		return controlLinkAddrs18606{}
	}
	tunnelNames := cfg.TunnelNameMap()
	bareDevice := cfg.ResolveKernelIfNameWith(ifc.Name, tunnelNames)
	var parentPlan controlLinkVLANParentPlan18606
	if ifc.TaggingEnabled() {
		parentPlan = controlLinkVLANParentPlan18606For(cfg, ifc, bareDevice, tunnelNames)
	}
	unitNumbers := make([]int, 0, len(ifc.Units))
	for n := range ifc.Units {
		unitNumbers = append(unitNumbers, n)
	}
	sort.Ints(unitNumbers)

	var out controlLinkAddrs18606
	dhcpv4, dhcpv6 := false, false
	for _, n := range unitNumbers {
		unit := ifc.Units[n]
		if unit == nil || unit.Disable ||
			(ifc.TaggingEnabled() && unit.VlanID > 0) ||
			(unit.Tunnel != nil && unit.Tunnel.Name != bareDevice) {
			continue
		}
		for _, addr := range unit.Addresses {
			if _, _, err := net.ParseCIDR(addr); err == nil {
				out.addrs = append(out.addrs, addr)
			}
		}
		dhcpv4 = dhcpv4 || unit.DHCP
		dhcpv6 = dhcpv6 || unit.DHCPv6 || unit.DHCPv6Client != nil
		// networkd's VLAN-parent row has no primary/preferred selectors.
		if !ifc.TaggingEnabled() {
			if v := unit.PrimaryAddressForFamily(false); out.primary == "" && v != "" {
				out.primary = v
			}
			if v := unit.PrimaryAddressForFamily(true); out.primaryV6 == "" && v != "" {
				out.primaryV6 = v
			}
			if v := unit.PreferredAddressForFamily(false); out.preferred == "" && v != "" {
				out.preferred = v
			}
			if v := unit.PreferredAddressForFamily(true); out.preferredV6 == "" && v != "" {
				out.preferredV6 = v
			}
		}
	}
	if ifc.TaggingEnabled() && parentPlan.active {
		kept := out.addrs[:0]
		for _, addr := range out.addrs {
			if _, planned := parentPlan.addrs[addr]; planned {
				kept = append(kept, addr)
			}
		}
		out.addrs = kept
	}
	if (dhcpv4 || dhcpv6) &&
		(!ifc.TaggingEnabled() || parentPlan.skipAddrs) {
		kept := out.addrs[:0]
		for _, addr := range out.addrs {
			ip, _, err := net.ParseCIDR(addr)
			if err != nil || ip.To4() != nil && dhcpv4 || ip.To4() == nil && dhcpv6 {
				continue
			}
			kept = append(kept, addr)
		}
		out.addrs = kept
	}
	return out
}

type controlLinkVLANParentPlan18606 struct {
	addrs     map[string]struct{}
	active    bool
	skipAddrs bool
}

// controlLinkVLANParentPlan18606For mirrors the address-relevant part of
// planPhysDesired. The config resolver supplies RETH/IRB/tunnel identity;
// untagged numbered units are normalized to their parent's device, while
// fabric refs keep the renderer's resolved-member identity.
func controlLinkVLANParentPlan18606For(cfg *config.Config, ifc *config.InterfaceConfig, bareDevice string, tunnelNames map[string]string) controlLinkVLANParentPlan18606 {
	plan := controlLinkVLANParentPlan18606{addrs: make(map[string]struct{})}
	if cfg == nil || ifc == nil || !ifc.TaggingEnabled() {
		return plan
	}
	excludedZones := config.ZoneQuarantineExclusionsForConfig(cfg)
	quarantined := config.QuarantinedZoneInterfaceKeys(cfg)
	rgOwners := cfg.RethRGOwners()
	for zoneName, zone := range cfg.Security.Zones {
		if zone == nil {
			continue
		}
		if _, excluded := excludedZones[zoneName]; excluded {
			continue
		}
		for _, ref := range zone.Interfaces {
			isQuarantined := false
			for _, key := range config.InterfaceUnitRefKeys(cfg, ref) {
				if _, ok := quarantined[key]; ok {
					isQuarantined = true
					break
				}
			}
			if isQuarantined {
				continue
			}
			split := cfg.SplitInterfaceUnitRef(ref)
			unitNumber := 0
			if split.HasUnit {
				n, err := strconv.Atoi(split.UnitTok)
				if err != nil {
					continue
				}
				unitNumber = n
			}
			plannedIfc := cfg.Interfaces.Interfaces[split.Base]
			if plannedIfc == nil {
				continue
			}
			unit := plannedIfc.Units[unitNumber]
			vlanID := 0
			if unit != nil {
				vlanID = unit.VlanID
			}
			if vlanID != 0 || controlLinkPlanDevice18623(cfg, ref, split.Base, split.HasUnit, plannedIfc, unit, tunnelNames) != bareDevice {
				continue
			}
			if rg, owned := cfg.RefRGFromOwners(ref, rgOwners); (owned && rg > 0) || plannedIfc.LocalFabricMember != "" {
				plan.skipAddrs = true
			}
			if unit == nil || unit.Disable {
				continue
			}
			if unit.DHCP || unit.DHCPv6 || unit.DHCPv6Client != nil {
				plan.skipAddrs = true
			}
			for _, addr := range unit.Addresses {
				plan.addrs[addr] = struct{}{}
			}
		}
	}
	plan.active = len(plan.addrs) > 0 || plan.skipAddrs
	return plan
}

// controlLinkPlanDevice18623 reuses config's kernel-name resolvers for aliased
// RETH, IRB, fabric, and tunnel refs; only the resolver's per-unit suffix is
// collapsed when the renderer folds an untagged unit onto its parent.
func controlLinkPlanDevice18623(cfg *config.Config, ref, configName string, hasUnit bool, ifc *config.InterfaceConfig, unit *config.InterfaceUnit, tunnelNames map[string]string) string {
	if configName == "irb" {
		if bridge, exists := config.IRBToBridge(cfg.BridgeDomains)[ref]; exists && bridge != "" {
			return bridge
		}
	}
	if hasUnit && config.IsSecureTunnelIfName(configName) && (unit == nil || unit.VlanID == 0) {
		return cfg.ResolveKernelIfNameWith(ref, tunnelNames)
	}
	device := cfg.ResolveKernelIfNameWith(configName, tunnelNames)
	if ifc != nil && ifc.LocalFabricMember != "" {
		device = config.LinuxIfName(cfg.ResolveFab(configName))
	}
	if unit != nil && unit.Tunnel != nil {
		device = unit.Tunnel.Name
	}
	return device
}

func controlLinkUnitState18606(unit *config.InterfaceUnit) controlLinkAddrs18606 {
	if unit == nil || unit.Disable {
		return controlLinkAddrs18606{}
	}
	dhcpv6 := unit.DHCPv6 || unit.DHCPv6Client != nil
	out := controlLinkAddrs18606{
		primary:     unit.PrimaryAddressForFamily(false),
		primaryV6:   unit.PrimaryAddressForFamily(true),
		preferred:   unit.PreferredAddressForFamily(false),
		preferredV6: unit.PreferredAddressForFamily(true),
	}
	for _, addr := range unit.Addresses {
		ip, _, err := net.ParseCIDR(addr)
		if err != nil || ip.To4() != nil && unit.DHCP || ip.To4() == nil && dhcpv6 {
			continue
		}
		out.addrs = append(out.addrs, addr)
	}
	return out
}

// controlLocalAddressMoveRefusal18606 is the operator-facing text. It names the
// procedure, in #8965's words, because a refusal that does not is a dead end.
func controlLocalAddressMoveRefusal18606(have, want string) error {
	return fmt.Errorf("commit rejected: changing this node's chassis cluster "+
		"control-link address from %s to %s cannot be done on a running cluster — "+
		"applying it moves this node's heartbeat and session sync to an address "+
		"the peer does not target, and the peer's matching peer-address change "+
		"cannot be applied live either, so the two nodes are durably partitioned.\n"+
		"To renumber the control link: set the new address on BOTH nodes and "+
		"restart xpfd on both, offline — stop xpfd on both nodes, put the new "+
		"address in each node's boot configuration, and start both; a boot apply "+
		"runs no preflight and the heartbeat starts fresh on the new address. Do NOT "+
		"commit the change on each node separately while both are running — that "+
		"produces the same partition by hand", have, want)
}
