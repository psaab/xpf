// Package daemon implements the xpf daemon lifecycle.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/dhcp"
	"github.com/psaab/xpf/pkg/frr"
	"github.com/psaab/xpf/pkg/logging"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// mgmtVRFIfaceSet returns the currently-published management-VRF interface
// set (nil before the first apply). The returned map is immutable — the apply
// path publishes a fresh map wholesale via publishMgmtVRFIfaces and never
// mutates it in place — so callers read it lock-free. See the
// mgmtVRFInterfaces field doc (daemon.go) for the #5113 concurrency contract.
func (d *Daemon) mgmtVRFIfaceSet() map[string]bool {
	if p := d.mgmtVRFInterfaces.Load(); p != nil {
		return *p
	}
	return nil
}

// publishMgmtVRFIfaces atomically publishes m as the management-VRF interface
// set. Called only from the apply path under applySem; the atomic Store makes
// the field publication safe for the lock-free DHCP-callback readers (#5113).
// m must be treated as immutable after this call.
func (d *Daemon) publishMgmtVRFIfaces(m map[string]bool) {
	d.mgmtVRFInterfaces.Store(&m)
}

// dhcpLeaseKeysForMember enumerates every interface-name spelling under which
// a DHCP lease learned on routing-instance member `member` can be keyed, so
// dhcpLeaseRoutingInstances's PRODUCER side is reachable by the CONSUMER's key.
//
// The two sides genuinely disagree on spelling and neither is free to change:
//
//   - the producer is `RoutingInstance.Interfaces`, which the compiler appends
//     VERBATIM from the config token (compiler_routing.go), so the canonical
//     Junos form carries SLASHES — `ge-0/0/1.0`;
//   - the consumer is `lease.Interface` = `config.DHCPLeaseIfName`, i.e.
//     `LinuxIfName` (slashes -> dashes) unconditionally, plus a `.<vlan-id>`
//     suffix for a TAGGED unit — so `ge-0-0-1`, or `ge-0-0-3.50`.
//
// #9135: keying on the raw member made the #8963 remedy INERT for the canonical
// slash spelling — every VRF-attached DHCP route fell back to `vrf == ""` and
// was emitted in the DEFAULT context, which is the behaviour #8963 was filed
// against. Only a dash-authored config ever resolved.
//
// Three things follow from `DHCPLeaseIfName` being the consumer's rule, and
// they are why this builds the keys it does and no others:
//
//  1. A lease key can NEVER contain a slash, so the raw config token is not a
//     candidate key at all. It is not inserted (pre-#9135 it was, uselessly);
//     a dash-authored member reaches the same key through LinuxIfName.
//  2. A lease key NEVER carries a unit NUMBER — DHCPLeaseIfName has no
//     unit-number fallback, and its own doc calls unit number and VLAN ID
//     "distinct concepts". So `logicalUnitDeviceKey`'s `base.<unit>` arm, which
//     is right for the netdev-name family (#8321/#8597), is wrong here.
//  3. A member naming the WHOLE DEVICE (`ge-0/0/3`, the #9063 reading) claims
//     every unit on it, and a tagged unit's lease is keyed `base.<vlan-id>` —
//     a key the base alone cannot produce. Those are enumerated.
//
// reth is deliberately NOT resolved. `buildDHCPClientSpecs` keys the lease on
// the CONFIG interface name with no `ResolveReth` (daemon_dhcp.go), so a reth
// DHCP client's lease is keyed `reth0` — which `base` already covers. Inserting
// the physical member's name would add a key no lease presents and could
// mis-attribute a lease genuinely learned on that member.
func dhcpLeaseKeysForMember(cfg *config.Config, member string) []string {
	if member == "" {
		return nil
	}
	// #9821 D16: resolve through the shared 4-level alias order (exact
	// split-Base → linux-match split-Base → linux-match RAW → linux-match
	// Literal) — the same order the D2 pool claims use, so DHCP keys and
	// pool ownership resolve a member identically. The member may be
	// authored in either spelling while cfg.Interfaces is keyed by the
	// spelling the `interfaces` stanza used (#8829); linux-name matching
	// lives in the helper, first-sorted for determinism.
	s := cfg.SplitInterfaceUnitRef(member)
	claim := config.ResolveRoutingInstanceMemberBase(cfg, member)
	base := config.LinuxIfName(s.Base)
	var ifc *config.InterfaceConfig
	if claim.OK {
		base = config.LinuxIfName(claim.Base)
		ifc = cfg.Interfaces.Interfaces[claim.Base]
	}
	whole := !s.HasUnit
	if claim.OK {
		whole = !claim.HasUnit
	}

	if whole {
		// Whole-device member: it claims every unit on the device (#9063's
		// reading of the same list), and each unit's lease is keyed
		// independently — a tagged one by its VLAN ID, which the device name
		// on its own cannot produce.
		if ifc == nil {
			// The instance names an interface with no `interfaces` stanza.
			// That is legal (bindRoutingInstanceMembers tolerates a member
			// absent on this chassis) and it also happens transiently, between
			// deleting the stanza and the DHCP client reconcile retiring the
			// lease. No unit is knowable, so the device name is the only key.
			return []string{base}
		}
		keys := make([]string, 0, len(ifc.Units))
		for _, u := range ifc.Units {
			keys = append(keys, config.DHCPLeaseIfName(base, u))
		}
		return keys
	}
	var unit *config.InterfaceUnit
	if claim.OK && claim.HasUnit && claim.Unit >= 0 && ifc != nil {
		unit = ifc.Units[claim.Unit]
	}
	// A nil unit (stanza absent, or an unparseable unit token) yields the bare
	// base — which is what an untagged lease is keyed by, so this degrades to
	// the pre-#9135 dash-spelling behaviour rather than to an empty key.
	return []string{config.DHCPLeaseIfName(base, unit)}
}

// dhcpLeaseRoutingInstances maps a lease's interface name to the routing
// instance that owns it, "" for the default context (#8963).
//
// This is the SINGLE authority for "which routing instance did this lease come
// from", shared by every lease consumer that has to answer it — the FRR route
// tagger (collectDHCPRoutes) and the resolver merge (mergeDNSInput, #9138).
// They are the same question about the same objects, and answering it twice
// invites the two to drift; a filter derived independently would also have to
// re-learn the #9135 key-shape rule below.
//
// Keyed on the KERNEL/lease interface name. #9135: the instance member list is
// stored in whatever spelling the operator authored (canonically Junos slashes),
// while the lease is keyed in the kernel spelling, so each member is inserted
// under every spelling a lease can actually present — see
// dhcpLeaseKeysForMember for why that set is what it is.
func dhcpLeaseRoutingInstances(cfg *config.Config) map[string]string {
	out := map[string]string{}
	if cfg == nil {
		return out
	}
	for _, ri := range cfg.RoutingInstances {
		if ri == nil || ri.Name == "" {
			continue
		}
		for _, member := range ri.Interfaces {
			for _, k := range dhcpLeaseKeysForMember(cfg, member) {
				out[k] = ri.Name
			}
		}
	}
	return out
}

// collectDHCPRoutes builds FRR DHCPRoute entries from active DHCP leases.
// Interfaces bound to the management VRF are excluded — their routes are
// programmed directly via netlink into the VRF table by applyMgmtVRFRoutes.
//
// A classless route whose destination falls inside a connected prefix of the
// SAME routing context is suppressed (#10762): the learned more-specific
// would otherwise win longest-prefix-match over the connected route, so a
// DHCP server on a day-0 DHCP data interface could divert internal traffic
// to its gateway. The default route is never filtered.
func (d *Daemon) collectDHCPRoutes() []frr.DHCPRoute {
	if d.dhcp == nil {
		return nil
	}
	var cfg *config.Config
	if d.store != nil {
		cfg = d.store.ActiveConfig()
	}
	mgmtSet := d.mgmtVRFIfaceSet()
	// #8963: the routing instance the LEARNING interface belongs to. Without
	// it every DHCP-learned route was emitted in the default FRR context, even
	// when its interface sat in a routing instance -- so the instance did not
	// get the route it learned and the default context got one it should not
	// have. Static routes have carried a `vrf <name>` clause since #5557.
	ifaceVRF := dhcpLeaseRoutingInstances(cfg)
	// #10762: collect connected prefixes before filtering so the outcome does
	// not depend on lease iteration order. Interface addresses are sourced
	// from the active config, and dynamic interface addresses from the in-scope
	// leases themselves (plus live PD-derived LAN sub-prefixes, #19359).
	connected := dhcpConnectedPrefixesByVRF(cfg, mgmtSet)
	leases := d.dhcp.Leases()
	for _, lease := range leases {
		if mgmtSet[lease.Interface] || !lease.Address.IsValid() {
			continue
		}
		vrf := ifaceVRF[lease.Interface]
		connected[vrf] = append(connected[vrf], lease.Address.Masked())
	}
	protectedPD := config.ConfiguredIPv6Prefixes(cfg)
	for _, mapping := range d.dhcp.DelegatedPrefixesForRA() {
		subPrefix := dhcp.DeriveSubPrefix(mapping.Prefix, mapping.SubPrefLen)
		if !subPrefix.IsValid() {
			continue
		}
		if !dhcpv6PDAllowedBySafety(mapping.Prefix, subPrefix, mapping.Pinned, d.dhcp.PinnedPrefixesForRA(mapping.Interface), protectedPD) {
			continue
		}
		if cfg == nil {
			continue
		}
		raKey := cfg.ResolveKernelIfName(mapping.RAIface)
		if mgmtSet[raKey] {
			continue
		}
		raVRF := ifaceVRF[raKey]
		if raVRF == "" {
			for _, k := range dhcpLeaseKeysForMember(cfg, mapping.RAIface) {
				if v := ifaceVRF[k]; v != "" {
					raVRF = v
					break
				}
			}
		}
		connected[raVRF] = append(connected[raVRF], subPrefix.Masked())
	}

	trust := dhcp.TrustClasslessOverride()
	var routes []frr.DHCPRoute
	for _, lease := range leases {
		if mgmtSet[lease.Interface] {
			continue
		}
		vrf := ifaceVRF[lease.Interface]
		isIPv6 := lease.Family == dhcp.AFInet6
		// Default route (option-3 gateway, or option-121 0.0.0.0/0 entry).
		if lease.Gateway.IsValid() {
			routes = append(routes, frr.DHCPRoute{
				Gateway:   lease.Gateway.String(),
				Interface: lease.Interface,
				IsIPv6:    isIPv6,
				VRF:       vrf,
			})
		}
		// RFC 3442 classless static routes (option 121 / legacy 249). A
		// lease may carry these with or without a default gateway.
		for _, cr := range lease.ClasslessRoutes {
			// Suppress only a connected prefix at least as broad as the
			// learned route via the shared classless evaluator (#10762, #17329).
			verdict := dhcp.EvaluateClasslessAdmitGate(dhcp.ClasslessGateConnected, dhcp.ClasslessAdmitFacts{
				Learned:   cr.Destination,
				Connected: connected[vrf],
			}, trust)
			dhcp.LogClasslessAdmitVerdict(verdict, dhcp.ClasslessAdmitLogContext{
				Backend:     dhcp.ClasslessBackendFRR,
				Destination: cr.Destination.String(),
				Gateway:     cr.Gateway.String(),
				Interface:   lease.Interface,
				VRF:         vrf,
			})
			if !verdict.Admit {
				continue
			}
			routes = append(routes, frr.DHCPRoute{
				Destination: cr.Destination.String(),
				Gateway:     cr.Gateway.String(),
				Interface:   lease.Interface,
				IsIPv6:      isIPv6,
				VRF:         vrf,
			})
		}
	}

	// #19359: RFC 7084 WPD-5 discard/blackhole route for every live delegated
	// prefix so traffic to unassigned sub-prefixes drops instead of looping
	// back out ::/0 toward the upstream ISP router. Scoped to the delegating
	// WAN interface's routing instance (and excluded for management-VRF links),
	// gated by the same #10856/#12533 safety rules, and sorted/deduplicated so
	// FRR config rendering is deterministic across map iterations.
	type pdDiscardKey struct {
		vrf    string
		prefix netip.Prefix
	}
	seenDiscard := make(map[pdDiscardKey]bool)
	var pdDiscards []frr.DHCPRoute
	for _, dp := range d.dhcp.DelegatedPrefixes() {
		if mgmtSet[dp.Interface] {
			continue
		}
		if !dp.Prefix.IsValid() || !dp.Prefix.Addr().Is6() || dp.Prefix.Addr().Is4In6() || dp.Prefix.Bits() <= 0 {
			continue
		}
		masked := dp.Prefix.Masked()
		if !dhcpv6PDAllowedBySafety(masked, netip.Prefix{}, dp.Pinned, d.dhcp.PinnedPrefixesForRA(dp.Interface), protectedPD) {
			continue
		}
		vrf := ifaceVRF[dp.Interface]
		k := pdDiscardKey{vrf: vrf, prefix: masked}
		if seenDiscard[k] {
			continue
		}
		seenDiscard[k] = true
		pdDiscards = append(pdDiscards, frr.DHCPRoute{
			Destination: masked.String(),
			IsIPv6:      true,
			Discard:     true,
			VRF:         vrf,
		})
	}
	sort.Slice(pdDiscards, func(i, j int) bool {
		if pdDiscards[i].VRF != pdDiscards[j].VRF {
			return pdDiscards[i].VRF < pdDiscards[j].VRF
		}
		return pdDiscards[i].Destination < pdDiscards[j].Destination
	})
	routes = append(routes, pdDiscards...)

	return routes
}

// dhcpConnectedPrefixesByVRF inventories the active config's interface
// addresses as connected prefixes, keyed by routing context (#10762). Static
// unit ownership is resolved structurally from routing-instance references;
// DHCPLeaseIfName cannot distinguish two untagged logical units on one device.
//
// Management-VRF-bound interfaces are excluded: their addresses are connected
// in table 999, not in any FRR routing context.
func dhcpConnectedPrefixesByVRF(cfg *config.Config, mgmtSet map[string]bool) map[string][]netip.Prefix {
	out := map[string][]netip.Prefix{}
	if cfg == nil {
		return out
	}
	type interfaceUnit struct {
		name string
		num  int
	}
	unitVRF := map[interfaceUnit]string{}
	for _, ri := range cfg.RoutingInstances {
		if ri == nil || ri.Name == "" {
			continue
		}
		for _, member := range ri.Interfaces {
			claim := config.ResolveRoutingInstanceMemberBase(cfg, member)
			if !claim.OK {
				continue
			}
			ifc := cfg.Interfaces.Interfaces[claim.Base]
			if ifc == nil {
				continue
			}
			if claim.HasUnit {
				if claim.Unit >= 0 && ifc.Units[claim.Unit] != nil {
					unitVRF[interfaceUnit{name: claim.Base, num: claim.Unit}] = ri.Name
				}
				continue
			}
			for num, unit := range ifc.Units {
				if unit != nil {
					unitVRF[interfaceUnit{name: claim.Base, num: num}] = ri.Name
				}
			}
		}
	}
	for name, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil {
			continue
		}
		for num, unit := range ifc.Units {
			if unit == nil || len(unit.Addresses) == 0 {
				continue
			}
			key := config.DHCPLeaseIfName(name, unit)
			if mgmtSet[key] {
				continue
			}
			vrf := unitVRF[interfaceUnit{name: name, num: num}]
			for _, raw := range unit.Addresses {
				prefix, err := netip.ParsePrefix(raw)
				if err == nil {
					out[vrf] = append(out[vrf], prefix.Masked())
				}
			}
		}
	}
	return out
}

// mgmtVRFAddressConnectedPrefixes gathers lease and configured management prefixes.
func mgmtVRFAddressConnectedPrefixes(cfg *config.Config, leases []*dhcp.Lease,
	mgmtSet map[string]bool, family int) []netip.Prefix {
	familyBits := net.IPv4len * 8
	if family == netlink.FAMILY_V6 {
		familyBits = net.IPv6len * 8
	}

	var prefixes []netip.Prefix
	for _, lease := range leases {
		if lease == nil || !mgmtSet[lease.Interface] ||
			!lease.Address.IsValid() || lease.Address.Addr().BitLen() != familyBits {
			continue
		}
		prefixes = append(prefixes, lease.Address.Masked())
	}
	if cfg == nil {
		return prefixes
	}
	for name, iface := range cfg.Interfaces.Interfaces {
		if iface == nil {
			continue
		}
		for _, unit := range iface.Units {
			if unit == nil || !mgmtSet[config.DHCPLeaseIfName(name, unit)] {
				continue
			}
			for _, raw := range unit.Addresses {
				prefix, err := netip.ParsePrefix(raw)
				if err != nil || prefix.Addr().BitLen() != familyBits {
					continue
				}
				prefixes = append(prefixes, prefix.Masked())
			}
		}
	}
	return prefixes
}

// mgmtVRFTableID is the kernel routing table backing the management VRF, for
// the netlink route reconcile below (#9622: config.ManagementVRFTableID).
const mgmtVRFTableID = config.ManagementVRFTableID

// The management-VRF route reconcile (applyMgmtVRFRoutes /
// applyMgmtVRFRoutesTo) programs configured management-scoped statics and the
// backup-router into table 999, plus DHCP-learned routes for management leases.
// FRR does not manage the management VRF: static routes whose next-hops all
// resolve through fxp*/fab*/em* interfaces, and the system backup-router, are
// installed directly via netlink.
// This is a full reconcile, not an append-only apply (#5108). Configured
// management statics and backup-router routes carry
// config.ManagementVRFMultipathStaticProtocol (0x58) as their ownership
// protocol in both families, plus the xpf realm when single-path (#12539,
// #14972: IPv6 stores no RTA_FLOW, so the realm alone never marked an IPv6
// single-path route); DHCP-learned routes use RTPROT_DHCP so each owner can
// reconcile without deleting the other.
// Each apply first reconciles configured management statics, then
// RouteReplaces each desired lease route (idempotent add-or-update) and, on
// SUCCESS, records the route's FULL identity (destination + gateway + output
// link, mgmtRouteAppliedKey) in the `applied` protect-set (#5867). It then lists
// xpf-owned RTPROT_DHCP routes in the table and RouteDels any whose full identity
// is NOT in `applied` — a withdrawn route OR a stale route whose replacement
// failed.
// Step 2 runs UNCONDITIONALLY — including when `applied` is empty (the management
// lease was disabled, or an option-121 route was withdrawn). Early-returning on
// an empty set was the #5108 bug (a stale route left in the table could blackhole
// or misdirect management/HA traffic to a prior DHCP router). Keying the
// protect-set on the FULL applied identity — and adding a route to it only after
// its RouteReplace succeeds — is the #5867 fix: a route that keeps its
// destination but changes gateway/output-interface and then FAILS to replace no
// longer keeps its stale predecessor protected. The delete is scoped to
// RTPROT_DHCP so operator routes are never touched; ESRCH (already gone) is
// tolerated, any other RouteDel error is surfaced into the returned error so the
// commit fails closed.
//
// mgmtRouteProgrammer is the netlink surface applyMgmtVRFRoutesTo needs: resolve
// interfaces, replace routes, and (via the embedded mgmtRouteReconciler)
// list+delete for the cleanup pass. *netlink.Handle satisfies it in production;
// a test injects a fake to drive a RouteReplace failure without a real handle
// (#5867).
type mgmtRouteProgrammer interface {
	LinkByName(name string) (netlink.Link, error)
	RouteReplace(route *netlink.Route) error
	mgmtRouteReconciler
}

// mgmtVRFRoutesApplyFn is the programmable core of applyMgmtVRFRoutes,
// overridable in tests so a RouteReplace failure can be driven without a
// privileged netlink handle (the #5867 pattern: applyMgmtVRFRoutesTo is
// the injectable core; this var lets the full applyConfigLocked path in
// apply_phase_errors_production_16170_test.go reach it). Production never
// overrides it.
var mgmtVRFRoutesApplyFn = func(d *Daemon, nlh mgmtRouteProgrammer, leases []*dhcp.Lease) error {
	return d.applyMgmtVRFRoutesTo(nlh, leases, d.mgmtVRFIfaceSet())
}

// applyMgmtVRFRoutes reconciles configured and DHCP-learned routes in the
// management VRF. It is a thin wrapper: it acquires a real netlink handle and
// delegates programming + cleanup to applyMgmtVRFRoutesTo (the injectable,
// unit-tested core). Static management routes still reconcile when DHCP is off.
func (d *Daemon) applyMgmtVRFRoutes() error {
	nlh, err := netlink.NewHandle()
	if err != nil {
		slog.Warn("mgmt VRF routes: failed to get netlink handle", "err", err)
		return fmt.Errorf("mgmt VRF routes: netlink handle: %w", err)
	}
	defer nlh.Close()
	var leases []*dhcp.Lease
	if d.dhcp != nil {
		leases = d.dhcp.Leases()
	}
	return mgmtVRFRoutesApplyFn(d, nlh, leases)
}

// applyMgmtVRFRoutesTo reconciles configured management statics and each
// management interface's DHCP-learned routes through nlh, then removes stale
// xpf-owned routes of each protocol. A test can inject a fake programmer and
// lease set to drive route replacement failures (#5867).
//
// #5867 (desired-vs-applied identity): the reconcile protect-set (`applied`) keys
// on the FULL managed-route identity — destination + gateway + output link index
// (mgmtRouteAppliedKey) — and a route joins it ONLY AFTER its RouteReplace
// SUCCEEDS. The pre-#5867 code keyed the protect-set on destination+family alone
// and inserted the key BEFORE RouteReplace ran, so a route that kept its
// destination but changed gateway or output interface and then FAILED to replace
// left the OLD (stale) route in the kernel yet STILL protected from cleanup —
// management traffic pinned to a stale gateway/interface (possibly a
// de-authorized tenant path) while the commit reported success. Keying `applied`
// on the full identity means a stale same-destination route (old gateway/ifindex)
// matches no applied identity, so the cleanup pass removes it; the RouteReplace
// error is also returned so the commit fails closed rather than silently
// acknowledging the stale pin. A SUCCESSFUL gateway change still replaces cleanly
// (RouteReplace overwrites the same-destination entry) and the new identity is
// protected — the happy path is unchanged.
func (d *Daemon) applyMgmtVRFRoutesTo(nlh mgmtRouteProgrammer, leases []*dhcp.Lease, mgmtSet map[string]bool) error {
	var errs []error
	var cfg *config.Config
	if d.store != nil {
		cfg = d.store.ActiveConfig()
	}
	if err := d.applyMgmtVRFStaticRoutesTo(nlh, cfg, mgmtSet); err != nil {
		errs = append(errs, err)
	}
	// applied records the FULL identity of each route whose RouteReplace SUCCEEDED
	// (#5867). When no management interface has a route-bearing lease it stays
	// empty and the reconcile deletes every xpf-owned route in the table.
	applied := make(map[string]struct{})
	trust := dhcp.TrustClasslessOverride()
	needsInventory := mgmtVRFNeedsOperatorInventory(leases, mgmtSet)
	needsControlFabricInventory := mgmtVRFNeedsControlFabricInventory(leases, mgmtSet)
	var operatorV4, operatorV6 []netlink.Route
	var dynamicV4, dynamicV6 []netlink.Route
	var controlConnectedV4, controlConnectedV6 []netlink.Route
	var connectedPrefixesV4, connectedPrefixesV6 []netip.Prefix
	var operatorInventoryErr, controlFabricInventoryErr error
	var controlFabricInterfaces []string
	var controlFabricLinks map[int]string
	if needsControlFabricInventory && cfg != nil {
		controlFabricInterfaces = mgmtVRFControlFabricInterfaces(cfg, mgmtSet)
		controlFabricLinks, controlFabricInventoryErr =
			mgmtVRFControlFabricLinkIndexes(nlh, controlFabricInterfaces)
		if controlFabricInventoryErr != nil {
			slog.Warn("SECURITY: refusing management-VRF DHCP classless routes "+
				"because cluster control/fabric interfaces cannot be resolved (#11362)",
				"interfaces", controlFabricInterfaces, "table", mgmtVRFTableID,
				"err", controlFabricInventoryErr)
			errs = append(errs, fmt.Errorf(
				"mgmt VRF control/fabric interface inventory: %w", controlFabricInventoryErr))
		}
	}
	if needsInventory {
		operatorV4, dynamicV4, controlConnectedV4, connectedPrefixesV4, operatorInventoryErr =
			mgmtVRFRouteInventory(nlh, netlink.FAMILY_V4, controlFabricLinks)
		if operatorInventoryErr == nil {
			operatorV6, dynamicV6, controlConnectedV6, connectedPrefixesV6, operatorInventoryErr =
				mgmtVRFRouteInventory(nlh, netlink.FAMILY_V6, controlFabricLinks)
		}
		if operatorInventoryErr != nil {
			// Only leave operatorInventoryErr overridable when the node is
			// positively proven standalone (cfg != nil && cfg.Chassis.Cluster == nil).
			// When active config is unavailable, cluster mode is active, or
			// control/fabric interfaces are present, promote the inventory
			// failure into the non-overridable #11362 fence.
			if needsControlFabricInventory &&
				(cfg == nil || cfg.Chassis.Cluster != nil || len(controlFabricInterfaces) > 0) &&
				controlFabricInventoryErr == nil {
				controlFabricInventoryErr = operatorInventoryErr
			}
			slog.Warn("SECURITY: refusing DHCP routes because management-VRF "+
				"route inventory failed (#9943)",
				"table", mgmtVRFTableID, "err", operatorInventoryErr)
			errs = append(errs, fmt.Errorf("mgmt VRF route inventory: %w", operatorInventoryErr))
		}
	}
	if needsControlFabricInventory {
		connectedPrefixesV4 = append(connectedPrefixesV4, mgmtVRFAddressConnectedPrefixes(cfg, leases, mgmtSet, netlink.FAMILY_V4)...)
		connectedPrefixesV6 = append(connectedPrefixesV6, mgmtVRFAddressConnectedPrefixes(cfg, leases, mgmtSet, netlink.FAMILY_V6)...)
	}

	// Resolve route-bearing management links before selecting defaults so a
	// missing interface cannot win and suppress a usable gateway.
	type resolvedLeaseLink struct {
		index int
		found bool
	}
	resolvedLinks := make([]resolvedLeaseLink, len(leases))
	for i, lease := range leases {
		if !mgmtSet[lease.Interface] ||
			(!lease.Gateway.IsValid() && len(lease.ClasslessRoutes) == 0) {
			continue
		}
		link, err := nlh.LinkByName(lease.Interface)
		if err != nil {
			// A missing interface (renaming churn) is not a route-apply failure;
			// any stale route for it is left OUT of `applied` and removed below.
			slog.Warn("mgmt VRF route: interface not found",
				"interface", lease.Interface, "err", err)
			continue
		}
		resolvedLinks[i] = resolvedLeaseLink{index: link.Attrs().Index, found: true}
	}

	// Operator defaults suppress DHCP defaults before they are considered
	// competitors. When several DHCP defaults remain, choose the lexically
	// first interface independently for each address family.
	var operatorDefaults [2]string
	if operatorInventoryErr == nil {
		operatorDefaults[0] = mgmtRouteCoveredByOperator(
			netip.PrefixFrom(netip.IPv4Unspecified(), 0), operatorV4, netlink.FAMILY_V4)
		operatorDefaults[1] = mgmtRouteCoveredByOperator(
			netip.PrefixFrom(netip.IPv6Unspecified(), 0), operatorV6, netlink.FAMILY_V6)
	}
	var defaultCandidates [2][]*dhcp.Lease
	if operatorInventoryErr == nil {
		for i, lease := range leases {
			if !mgmtSet[lease.Interface] || !lease.Gateway.IsValid() ||
				!resolvedLinks[i].found {
				continue
			}
			familyIndex := 0
			if lease.Family == dhcp.AFInet6 {
				familyIndex = 1
			}
			if operatorDefaults[familyIndex] == "" {
				defaultCandidates[familyIndex] = append(defaultCandidates[familyIndex], lease)
			}
		}
	}
	var defaultWinners [2]*dhcp.Lease
	for familyIndex, family := range [...]int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		candidates := defaultCandidates[familyIndex]
		if len(candidates) == 0 {
			continue
		}
		sort.Slice(candidates, func(i, j int) bool {
			if candidates[i].Interface != candidates[j].Interface {
				return candidates[i].Interface < candidates[j].Interface
			}
			return candidates[i].Gateway.Compare(candidates[j].Gateway) < 0
		})
		defaultWinners[familyIndex] = candidates[0]
		if len(candidates) == 1 {
			continue
		}
		familyName := "IPv4"
		if family == netlink.FAMILY_V6 {
			familyName = "IPv6"
		}
		candidateNames := make([]string, len(candidates))
		for i, candidate := range candidates {
			candidateNames[i] = fmt.Sprintf("%s via %s", candidate.Interface, candidate.Gateway)
		}
		selected := candidates[0]
		slog.Warn("competing management-VRF DHCP defaults; selecting the lexically first interface and ignoring the rest (#11363)",
			"family", familyName, "table", mgmtVRFTableID,
			"selected_interface", selected.Interface, "selected_gateway", selected.Gateway,
			"candidates", strings.Join(candidateNames, ", "))
	}
	for i, lease := range leases {
		if !mgmtSet[lease.Interface] {
			continue
		}
		// A lease may carry a default gateway (option 3 or the option-121
		// 0.0.0.0/0 entry) and/or RFC 3442 classless static routes (option
		// 121 / legacy 249). Program each into the management VRF table.
		if !lease.Gateway.IsValid() && len(lease.ClasslessRoutes) == 0 {
			continue
		}
		nlFamily := netlink.FAMILY_V4
		familyIndex := 0
		if lease.Family == dhcp.AFInet6 {
			nlFamily = netlink.FAMILY_V6
			familyIndex = 1
		}
		if !resolvedLinks[i].found {
			continue
		}
		linkIndex := resolvedLinks[i].index

		if lease.Gateway.IsValid() {
			var dst *net.IPNet
			if lease.Family == dhcp.AFInet6 {
				dst = &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
			} else {
				dst = &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}
			}
			suppressDefault := false
			if operatorInventoryErr != nil {
				suppressDefault = true
				slog.Warn("SECURITY: refusing management-VRF DHCP default "+
					"without a complete route inventory (#9943)",
					"table", mgmtVRFTableID)
			} else if staticDestination := operatorDefaults[familyIndex]; staticDestination != "" {
				suppressDefault = true
				slog.Warn("SECURITY: suppressing management-VRF DHCP default "+
					"covered by an operator route (#9943)",
					"interface", lease.Interface, "gw", lease.Gateway,
					"operator_destination", staticDestination, "table", mgmtVRFTableID)
			}
			if !suppressDefault && defaultWinners[familyIndex] == lease {
				gwSlice := lease.Gateway.AsSlice()
				route := &netlink.Route{
					LinkIndex: linkIndex,
					Dst:       dst,
					Gw:        net.IP(gwSlice),
					Table:     mgmtVRFTableID,
					Protocol:  unix.RTPROT_DHCP,
				}
				if err := nlh.RouteReplace(route); err != nil {
					slog.Warn("mgmt VRF route: failed to add default route",
						"interface", lease.Interface, "gw", lease.Gateway, "table", mgmtVRFTableID, "err", err)
					errs = append(errs, fmt.Errorf("mgmt VRF default route via %s dev %s: %w",
						lease.Gateway, lease.Interface, err))
				} else {
					// #5867: protect ONLY the identity that actually applied.
					applied[mgmtRouteAppliedKey(dst, nlFamily, route.Gw, route.LinkIndex)] = struct{}{}
					slog.Info("mgmt VRF default route installed",
						"interface", lease.Interface, "gw", lease.Gateway, "table", mgmtVRFTableID)
				}
			}
		}

		// RFC 3442 classless static routes.
		controlConnected := controlConnectedV4
		connectedPrefixes := connectedPrefixesV4
		operators := operatorV4
		dynamicRoutes := dynamicV4
		if nlFamily == netlink.FAMILY_V6 {
			controlConnected = controlConnectedV6
			connectedPrefixes = connectedPrefixesV6
			operators = operatorV6
			dynamicRoutes = dynamicV6
		}
		for _, cr := range lease.ClasslessRoutes {
			facts, meta := mgmtVRFClasslessAdmitFacts(
				cr.Destination, nlFamily,
				controlFabricInventoryErr, controlConnected, controlFabricLinks,
				connectedPrefixes,
				operatorInventoryErr, operators,
				dynamicRoutes,
			)
			verdict := dhcp.EvaluateClasslessAdmit(facts, trust)
			dhcp.LogClasslessAdmitVerdict(verdict, dhcp.ClasslessAdmitLogContext{
				Backend:         dhcp.ClasslessBackendMgmtVRF,
				Destination:     cr.Destination.String(),
				Interface:       lease.Interface,
				Table:           mgmtVRFTableID,
				FencedInterface: meta.fencedInterface,
				DynamicProtocol: meta.dynamicProtocol,
				InventoryErr:    controlFabricInventoryErr,
			})
			if !verdict.Admit {
				continue
			}

			dst := &net.IPNet{
				IP:   net.IP(cr.Destination.Addr().AsSlice()),
				Mask: net.CIDRMask(cr.Destination.Bits(), cr.Destination.Addr().BitLen()),
			}
			route := &netlink.Route{
				LinkIndex: linkIndex,
				Dst:       dst,
				Gw:        net.IP(cr.Gateway.AsSlice()),
				Table:     mgmtVRFTableID,
				Protocol:  unix.RTPROT_DHCP,
			}
			if err := nlh.RouteReplace(route); err != nil {
				slog.Warn("mgmt VRF route: failed to add classless route",
					"interface", lease.Interface, "dst", cr.Destination, "gw", cr.Gateway,
					"table", mgmtVRFTableID, "err", err)
				errs = append(errs, fmt.Errorf("mgmt VRF classless route %s via %s dev %s: %w",
					cr.Destination, cr.Gateway, lease.Interface, err))
			} else {
				// #5867: protect ONLY the identity that actually applied.
				applied[mgmtRouteAppliedKey(dst, nlFamily, route.Gw, route.LinkIndex)] = struct{}{}
				slog.Info("mgmt VRF classless route installed",
					"interface", lease.Interface, "dst", cr.Destination, "gw", cr.Gateway,
					"table", mgmtVRFTableID)
			}
		}
	}

	// Delete xpf-owned routes in the table whose FULL identity is not in
	// `applied` — a withdrawn route OR a stale route whose replacement failed
	// (#5867). Runs even when applied is empty (disabled lease / withdrawn route).
	if err := d.reconcileMgmtVRFRouteDeletes(nlh, mgmtVRFTableID, applied); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// mgmtRouteReconciler is the minimal netlink surface reconcileMgmtVRFRouteDeletes
// needs. *netlink.Handle satisfies it in production; tests inject a fake.
type mgmtRouteReconciler interface {
	RouteListFiltered(family int, filter *netlink.Route, filterMask uint64) ([]netlink.Route, error)
	RouteDel(route *netlink.Route) error
}

// reconcileMgmtVRFRouteDeletes removes xpf-owned (RTPROT_DHCP) routes from the
// management VRF table that are not in the desired destination-key set. It lists
// both address families (RouteListFiltered is per-family) scoped to
// table+protocol so operator/kernel routes are never considered. ESRCH (the
// route is already gone) is tolerated; route-listing errors (#20546) and any
// other delete error are joined and surfaced while continuing the other family
// so management-route retry debt remains owed.
func (d *Daemon) reconcileMgmtVRFRouteDeletes(nlh mgmtRouteReconciler, tableID int, applied map[string]struct{}) error {
	var errs []error
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		current, err := nlh.RouteListFiltered(family, &netlink.Route{
			Table:    tableID,
			Protocol: unix.RTPROT_DHCP,
		}, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL)
		if err != nil {
			slog.Warn("mgmt VRF route: failed to list routes for reconcile",
				"family", family, "table", tableID, "err", err)
			errs = append(errs, fmt.Errorf("mgmt VRF route list family %d table %d: %w", family, tableID, err))
			continue
		}
		for _, rt := range mgmtVRFRoutesToDelete(current, applied, family) {
			rt := rt
			if err := nlh.RouteDel(&rt); err != nil && !errors.Is(err, unix.ESRCH) {
				slog.Warn("mgmt VRF route: failed to delete withdrawn route",
					"dst", rt.Dst, "table", tableID, "err", err)
				// #5867: a stale route we resolved to remove could NOT be
				// deleted — surface it so the commit fails closed rather than
				// acknowledging a management route the reconcile could not clean up.
				errs = append(errs, fmt.Errorf("mgmt VRF route delete %v: %w", rt.Dst, err))
			} else {
				slog.Info("mgmt VRF route withdrawn",
					"dst", rt.Dst, "table", tableID)
			}
		}
	}
	return errors.Join(errs...)
}

// mgmtVRFRoutesToDelete returns the subset of current routes (already scoped to
// xpf-owned RTPROT_DHCP routes in the management VRF table) whose destination is
// not present in the desired set. Pure — the reconcile diff is unit-tested here
// so a regression to the pre-#5108 no-delete behavior fails the test.
func mgmtVRFRoutesToDelete(current []netlink.Route, applied map[string]struct{}, family int) []netlink.Route {
	var del []netlink.Route
	for i := range current {
		// #5867: match on the FULL identity (destination + gateway + output
		// link), not the destination alone, so a stale same-destination route
		// (old gateway/ifindex, left behind by a failed replacement) is NOT
		// protected and is eligible for cleanup.
		key := mgmtRouteAppliedKey(current[i].Dst, family, current[i].Gw, current[i].LinkIndex)
		if _, ok := applied[key]; !ok {
			del = append(del, current[i])
		}
	}
	return del
}

// mgmtRouteDstKey canonicalizes a route destination into a comparable key so a
// desired route (built from lease data) and a listed kernel route with the same
// destination match. A nil or all-zeros /0 destination is the family default
// route (netlink returns the default route with a nil Dst); everything else keys
// on the masked network address and prefix length.
func mgmtRouteDstKey(dst *net.IPNet, family int) string {
	if dst == nil {
		if family == netlink.FAMILY_V6 {
			return "::/0"
		}
		return "0.0.0.0/0"
	}
	ones, bits := dst.Mask.Size()
	if ones == 0 && bits != 0 {
		if bits == 128 || family == netlink.FAMILY_V6 {
			return "::/0"
		}
		return "0.0.0.0/0"
	}
	ip := dst.IP
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return fmt.Sprintf("%s/%d", ip.Mask(dst.Mask).String(), ones)
}

// mgmtRouteAppliedKey canonicalizes the FULL identity of an xpf-managed VRF route
// — destination (via mgmtRouteDstKey) PLUS gateway and output link index — into a
// comparable key (#5867). The cleanup protect-set keys on this full identity, not
// just the destination, so a route whose replacement FAILED (its stale
// predecessor — same destination, different gateway/ifindex — still in the
// kernel) matches no applied identity and is therefore eligible for cleanup.
// Table and protocol are constant for every managed route (the reconcile list is
// filtered on them), so they are not part of the discriminating key. The gateway
// is canonicalized through net.IP.String so a 4- vs 16-byte representation of the
// same address compares equal.
func mgmtRouteAppliedKey(dst *net.IPNet, family int, gw net.IP, linkIndex int) string {
	gwStr := ""
	if gw != nil {
		gwStr = gw.String()
	}
	return fmt.Sprintf("%s|gw=%s|if=%d", mgmtRouteDstKey(dst, family), gwStr, linkIndex)
}

// logFinalStats reads and logs global counter summary before shutdown.
//
// The signature uses the daemon-local dataplaneReadyProbe
// (runtime_probes.go) + dataplane.Telemetry runtime domain so the
// shutdown path no longer touches the legacy BPF-shaped DataPlane
// surface (#1519). Telemetry().GlobalCounter is structurally
// identical to the previous dp.ReadGlobalCounter call and routes
// to the same underlying BPF map read on both backends.
//
// Ordering invariant (see daemon_run.go shutdown sequence): this
// runs AFTER d.cluster.Stop() / d.sessionSync.Stop() and BEFORE
// the dataplane's Close()/Teardown(), so the Telemetry provider is
// still backed by a live bpfShim on the userspace path. AGY
// round-1 walked-trace confirmation: manager.bpfShim teardown
// only happens inside manager.Close()/Teardown().
func logFinalStats(ready dataplaneReadyProbe, telemetry dataplane.Telemetry) {
	if ready == nil || !ready.IsLoaded() {
		return
	}
	if telemetry == nil {
		return
	}
	indices := []struct {
		idx  uint32
		name string
	}{
		{dataplane.GlobalCtrRxPackets, "rx_packets"},
		{dataplane.GlobalCtrTxPackets, "tx_packets"},
		{dataplane.GlobalCtrDrops, "drops"},
		{dataplane.GlobalCtrSessionsNew, "sessions_created"},
		{dataplane.GlobalCtrSessionsClosed, "sessions_closed"},
		{dataplane.GlobalCtrScreenDrops, "screen_drops"},
		{dataplane.GlobalCtrPolicyDeny, "policy_denies"},
	}

	attrs := make([]any, 0, len(indices)*2)
	for _, n := range indices {
		v, err := telemetry.GlobalCounter(n.idx)
		if err != nil {
			continue
		}
		attrs = append(attrs, n.name, v)
	}

	slog.Info("final statistics", attrs...)
}

// parseAddrPair parses "ip:port" or "[ip]:port" into net.IPs and IPv6 flag.
func parseAddrPair(src, dst string) (srcIP, dstIP net.IP, isV6 bool) {
	srcIP = parseHost(src)
	dstIP = parseHost(dst)
	isV6 = srcIP != nil && srcIP.To4() == nil
	return
}

func parseHost(addr string) net.IP {
	// Handle "[ipv6]:port" format
	if len(addr) > 0 && addr[0] == '[' {
		end := 0
		for i, c := range addr {
			if c == ']' {
				end = i
				break
			}
		}
		if end > 1 {
			return net.ParseIP(addr[1:end])
		}
	}
	// Handle "ipv4:port" format
	for i := len(addr) - 1; i >= 0; i-- {
		if addr[i] == ':' {
			return net.ParseIP(addr[:i])
		}
	}
	return net.ParseIP(addr)
}

func parseSrcPort(addr string) uint16 {
	// Find last colon
	for i := len(addr) - 1; i >= 0; i-- {
		if addr[i] == ':' {
			// Accumulate into a wider integer so an out-of-range port
			// string does not silently wrap the uint16 accumulator mod
			// 65536 (e.g. "70000" -> 4464, #6214), which would corrupt
			// the source/destination port carried in NetFlow v9 / IPFIX
			// flow records. A real port never exceeds 65535, so treat
			// anything larger as unparseable and return the 0 "no port"
			// sentinel (the same value the no-colon path returns).
			var port uint32
			for _, c := range addr[i+1:] {
				if c >= '0' && c <= '9' {
					port = port*10 + uint32(c-'0')
					if port > 65535 {
						return 0
					}
				}
			}
			return uint16(port)
		}
	}
	return 0
}

// flowTraceCallback is the single, stable flow-traceoptions handler
// registered on the EventReader exactly ONCE (traceCBOnce). It reads the live
// TraceWriter lock-free from the atomic pointer, so a config commit can swap
// the writer — or clear it to nil on disable — without ever registering a
// second callback. This is the #3932 fix: the previous applyFlowTrace /
// updateFlowTrace called er.AddCallback on every commit touching traceoptions,
// so a long-lived daemon leaked one callback (and one TraceWriter) per commit,
// and every event was then dispatched to all N — a growing per-event cost plus
// a stale-writer drop storm. A nil pointer (traceoptions disabled) makes this a
// no-op.
func (d *Daemon) flowTraceCallback(rec logging.EventRecord, raw []byte) {
	tw := d.traceWriterPtr.Load()
	if tw == nil {
		return
	}
	tw.HandleEvent(rec, raw)
}

// applyFlowTrace sets up the initial flow trace writer from config at boot.
func (d *Daemon) applyFlowTrace(cfg *config.Config, er *logging.EventReader) {
	d.reconcileFlowTrace(cfg, er)
}

// updateFlowTrace reconciles the trace writer when config changes.
func (d *Daemon) updateFlowTrace(cfg *config.Config) {
	d.reconcileFlowTrace(cfg, d.eventReader)
}

// reconcileFlowTrace installs the flow trace writer described by cfg as the
// SINGLE live writer. The stable indirection callback (flowTraceCallback) is
// registered on er exactly once — the first time a writer is installed — and
// every later call only SWAPS the underlying writer, closing the one it
// replaced. So N commits touching traceoptions leave exactly one registered
// callback and one live TraceWriter (#3932). Closing the old writer on swap
// releases its file handle so it can no longer rotate the trace file (no
// double-rotation, no drop storm from a stale closed writer). Disabling
// traceoptions clears the writer to nil; the stable callback stays but becomes
// a no-op. er may be nil (no event reader yet) — then this is a no-op.
func (d *Daemon) reconcileFlowTrace(cfg *config.Config, er *logging.EventReader) {
	if er == nil {
		return
	}

	to := cfg.Security.Flow.Traceoptions
	enabled := to != nil && to.File != ""

	// Serialize build + pointer swap + old.Close() under traceReconMu so
	// concurrent reconciles hand off the advisory TraceFileLock cleanly and
	// never leak or double-close a writer (#3932, #19508, #20557).
	d.traceReconMu.Lock()
	var tw *logging.TraceWriter
	if enabled {
		w, err := logging.NewTraceWriter(to)
		if err != nil {
			d.traceReconMu.Unlock()
			// Keep the current writer running rather than dropping tracing on a
			// bad reconcile (mirrors the flowexport #3742 keep-old-on-build-
			// failure posture). Nothing is swapped, so no callback/writer leak.
			slog.Warn("failed to create trace writer", "err", err)
			return
		}
		tw = w
		// Register the single stable callback exactly once, the first time a
		// writer exists. A boot with traceoptions disabled registers nothing;
		// the first enable arms it.
		d.traceCBOnce.Do(func() {
			er.AddCallback(d.flowTraceCallback)
		})
	}

	// Swap the live writer (possibly nil), fold retired counters atomically
	// with the pointer swap (#19508), and close the one it replaced. The
	// callback reads the pointer lock-free; traceStats's internal leaf lock
	// linearizes Swap against /metrics scrapes without holding that lock
	// across old.Close().
	old := d.traceStats.Swap(&d.traceWriterPtr, tw)
	if old != nil && old != tw {
		old.Close()
		d.traceStats.FoldPending()
	}
	d.traceReconMu.Unlock()

	switch {
	case enabled:
		slog.Info("flow traceoptions active",
			"file", to.File,
			"filters", len(to.PacketFilters))
	case old != nil:
		slog.Info("flow traceoptions disabled")
	}
}

// monitorLinkState subscribes to netlink link updates and emits SNMP
// linkUp/linkDown traps on interface state changes.
//
// Resilience (#3950): a netlink multicast receive can fail with ENOBUFS
// when a burst of link events overflows the socket receive buffer.
// ENOBUFS is RECOVERABLE: the kernel dropped some notifications but the
// socket stays usable; the vishvananda/netlink subscribe goroutine,
// however, treats ANY receive error as terminal — it reports the error
// to the ErrorCallback and closes the update channel. The pre-#3950 loop
// returned on that channel close, permanently disabling link-state
// traps. The loop now runs through nlWatch (#17064), which RESUBSCRIBES
// on channel close and RE-SYNCS via LinkList after every (re)subscribe
// so transitions missed while unsubscribed are caught up — feeding the
// same emit path a streamed event would. It exits only on ctx cancel.
//
// seeded gates the re-sync's emit behaviour across resubscribes: the
// FIRST subscription seeds prevOper silently; every later resubscribe
// emits catch-up traps.
func (d *Daemon) monitorLinkState(ctx context.Context) {
	prevOper := make(map[int]bool) // ifindex -> up
	seeded := false
	slog.Info("SNMP link state monitor started")
	subscribe := d.linkStateSubscribe
	if subscribe == nil {
		subscribe = defaultLinkStateSubscribe
	}
	nlWatch[netlink.LinkUpdate]{
		Name:      "snmp-link",
		Subscribe: subscribe,
		Buf:       64,
		Backoff:   d.linkStateResubBackoff,
		OnGap: func() {
			if d.resyncLinkState(prevOper, seeded) {
				seeded = true
			}
		},
		OnEvent: func(update netlink.LinkUpdate) {
			attrs := update.Attrs()
			if attrs == nil || attrs.Name == "lo" {
				return
			}
			// #19512: invalidate cached ethtool speed for any non-lo link that
			// received a kernel link notification (carrier flap, speed
			// renegotiation, bond slave change, or RTM_DELLINK), plus its bond
			// master (MasterIndex) whose aggregate speed depends on slave state.
			if cache := d.snmpSpeedCache.Load(); cache != nil {
				cache.invalidate(attrs.Index)
				if attrs.MasterIndex > 0 {
					cache.invalidate(attrs.MasterIndex)
				}
			}
			if !seeded {
				// Retry initial seed before treating streamed events as live
				// transitions; if listing still fails, seed this link silently
				// (emit=false) so pre-start links do not get stamped non-zero
				// or emit bogus traps (#19513).
				if d.resyncLinkState(prevOper, false) {
					seeded = true
				}
			}
			if update.Header.Type == unix.RTM_DELLINK {
				// #20346: Linux bridge-port detach (nomaster) emits an
				// AF_BRIDGE RTM_DELLINK for the still-existing member
				// interface. Do not retire its oper state, emit a false
				// linkDown trap, or reset ifLastChange; only device-deletion
				// notifications (non-AF_BRIDGE) retire link state.
				if update.IfInfomsg.Family == unix.AF_BRIDGE {
					return
				}
				d.retireLinkState(prevOper, attrs.Index, attrs.Name, linkAdminUp(attrs), seeded)
				return
			}
			d.applyLinkState(prevOper, attrs.Index, attrs.Name,
				linkOperUp(attrs), linkAdminUp(attrs), seeded)
		},
	}.Run(ctx)
}

// resyncLinkState enumerates all current links via LinkList and reconciles
// prevOper against ground truth. When emit is true (a post-ENOBUFS
// catch-up) it emits an SNMP trap for every interface whose up/down state
// differs from prevOper — messages were dropped, so the current kernel
// state is authoritative for the transitions we missed. When emit is false
// (the boot seed) it only records current state without emitting. Returns true
// when enumeration succeeded so callers only advance seeded on a real seed.
func (d *Daemon) resyncLinkState(prevOper map[int]bool, emit bool) bool {
	lister := d.linkStateList
	if lister == nil {
		lister = netlink.LinkList
	}
	now := time.Now()
	links, err := lister()
	if err != nil {
		slog.Warn("SNMP link monitor: link re-sync failed", "err", err)
		return false
	}
	// #19512: on post-ENOBUFS/resubscribe catch-up (emit == true), netlink
	// events may have been dropped while unsubscribed, so a link could have
	// flapped and renegotiated speed while ending up in the same oper state.
	// Flush the speed cache so the next SNMP poll re-reads fresh speeds.
	if emit {
		if cache := d.snmpSpeedCache.Load(); cache != nil {
			cache.invalidateAll()
		}
	}
	live := make(map[int]struct{}, len(links))
	for _, l := range links {
		attrs := l.Attrs()
		if attrs == nil {
			continue
		}
		live[attrs.Index] = struct{}{}
		if attrs.Name == "lo" {
			continue
		}
		d.applyLinkState(prevOper, attrs.Index, attrs.Name,
			linkOperUp(attrs), linkAdminUp(attrs), emit)
	}
	for idx := range prevOper {
		if _, ok := live[idx]; !ok {
			delete(prevOper, idx)
		}
	}
	if tracker := d.snmpLastChange.Load(); tracker != nil {
		tracker.pruneKernel(live, now)
	}
	return true
}

// linkOperUp is the single "operationally up" predicate for the SNMP
// monitoring plane (#14614): the link-trap monitor (stream + resync)
// and buildSNMPIfData (ifTable ifOperStatus) both classify through it,
// so a trap's ifOperStatus can never contradict ifTable for the same
// ifIndex. It delegates to cluster.LinkAttrsUp — OperUp is up; an
// OperUnknown link (xfrm/gre/wg/ip6tnl and VLAN sub-interfaces report
// no independent carrier) is up only while admin-up (IFF_UP); every
// other state is down. Classifying UNKNOWN as unconditionally up (the
// pre-#14614 ifTable rule) reported an admin-down tunnel as up, and
// classifying it as down (the pre-#14614 trap rule) silenced tunnel
// traps and raised a false linkDown for every post-boot tunnel.
func linkOperUp(attrs *netlink.LinkAttrs) bool {
	return cluster.LinkAttrsUp(attrs)
}

// linkAdminUp is the administrative state (IFF_UP) of a link, encoded as
// ifAdminStatus in link traps (#16778). It mirrors the ifTable AdminStatus
// derivation in buildSNMPIfData so a trap can never contradict ifTable for
// the same ifIndex.
func linkAdminUp(attrs *netlink.LinkAttrs) bool {
	return attrs.Flags&net.FlagUp != 0
}

// applyLinkState records the up/down state for ifindex against prevOper,
// updates the running SNMP agent's ifLastChange tracker on the agent's
// sysUpTime clock (#19513), and — when the state changed from the last-known
// value AND emit is true — emits an SNMP linkUp/linkDown trap. adminUp carries
// the interface's IFF_UP state at event time so the trap's ifAdminStatus can
// distinguish an operator disable from a fault-down (#16778). Shared by the
// streamed-event path and the re-sync catch-up so both dedup identically
// against prevOper.
func (d *Daemon) applyLinkState(prevOper map[int]bool, index int, name string, up, adminUp, emit bool) {
	was, known := prevOper[index]
	if known && was == up {
		return // no change
	}
	prevOper[index] = up
	if cache := d.snmpSpeedCache.Load(); cache != nil {
		cache.invalidate(index)
	}
	if tracker := d.snmpLastChange.Load(); tracker != nil {
		now := time.Now()
		oper := 2
		if up {
			oper = 1
		}
		if emit {
			tracker.recordTransition(index, oper, now)
		} else {
			tracker.observe(index, oper, now)
		}
		for _, r := range d.daemonSNMPRethInfos() {
			if r.MemberName != name {
				continue
			}
			rethOper := 2
			if r.Primary && up {
				rethOper = 1
			}
			if emit {
				tracker.recordTransition(snmpRethIndexBase+r.Index, rethOper, now)
			} else {
				tracker.observe(snmpRethIndexBase+r.Index, rethOper, now)
			}
		}
	}
	if emit {
		d.emitLinkStateTrap(index, name, up, adminUp)
	}
}

// retireLinkState removes a deleted kernel link (RTM_DELLINK) from prevOper
// and the running SNMP agent's ifLastChange tracker (#19751). Synthetic RETH
// rows referencing the deleted member transition to oper-down rather than
// being retired, and a linkDown trap is emitted if the link was previously
// known up.
func (d *Daemon) retireLinkState(prevOper map[int]bool, index int, name string, adminUp, emit bool) {
	was, known := prevOper[index]
	delete(prevOper, index)
	if cache := d.snmpSpeedCache.Load(); cache != nil {
		cache.invalidate(index)
	}
	if tracker := d.snmpLastChange.Load(); tracker != nil {
		now := time.Now()
		tracker.retire(index, now)
		for _, r := range d.daemonSNMPRethInfos() {
			if r.MemberName != name {
				continue
			}
			if emit {
				tracker.recordTransition(snmpRethIndexBase+r.Index, 2, now)
			} else {
				tracker.observe(snmpRethIndexBase+r.Index, 2, now)
			}
		}
	}
	if emit && known && was {
		d.emitLinkStateTrap(index, name, false, adminUp)
	}
}

// emitLinkStateTrap dispatches one link up/down transition. The
// linkStateEmit seam (if set) captures it for tests; otherwise it emits an
// SNMP linkUp/linkDown trap via the snmp agent (a no-op when no agent).
func (d *Daemon) emitLinkStateTrap(index int, name string, up, adminUp bool) {
	if d.linkStateEmit != nil {
		d.linkStateEmit(index, name, up, adminUp)
		return
	}
	if d.snmpAgent == nil {
		return
	}
	if up {
		d.snmpAgent.NotifyLinkUp(index, name, adminUp)
	} else {
		d.snmpAgent.NotifyLinkDown(index, name, adminUp)
	}
}
