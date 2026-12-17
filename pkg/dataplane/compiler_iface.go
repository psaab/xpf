package dataplane

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/networkd"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// defaultSynFloodAttackThreshold is the Junos SRX default attack-threshold
// (SYN segments per second) used when a syn-flood screen is enabled without an
// explicit attack-threshold. The config compiler seeds this at parse time; the
// buildScreenConfig gate also applies it defensively (#3024). MUST match
// pkg/config defaultSynFloodAttackThreshold.
const defaultSynFloodAttackThreshold = 200

// protectedInterfaceResolver returns the #1922 management protected set — the
// interfaces (fxp0, the lifeline NIC, an explicit `system
// management-interface` leaf) that the reconcile path must NEVER mark
// Unmanaged / always-down / address-strip, EVEN when the active config is
// empty, absent, or rolled back. The set is resolved by the DAEMON (PCI→name
// sysfs I/O lives there) and injected out-of-band so it is config-independent
// (invariant 3): the designation cannot be removed by the very rollback it
// protects. nil (the default, and in unit tests / non-daemon embedders) means
// "no extra protection beyond what the config carries" — preserving the
// pre-#1922 behavior exactly for every caller that does not set it.
var protectedInterfaceResolver func() map[string]bool

// SetProtectedInterfaceResolver registers the daemon's #1922 protected-set
// provider (Item 4). Called once at daemon startup. Passing nil restores the
// pre-#1922 (no extra protection) behavior. The resolver is invoked during
// compileZones' unmanaged-interface strip; it must be cheap and side-effect
// free (it reads sysfs / the lifeline record).
func SetProtectedInterfaceResolver(fn func() map[string]bool) {
	protectedInterfaceResolver = fn
}

// stUnitCarriesVlanID9873 reports whether the named unit of a secure-tunnel-
// spelled base interface is a CONFIGURED VLAN child (#9873). The lexical
// fallback in resolveInterfaceRef consults it so a configured vlan-id is
// honoured; a missing base, a missing unit, a zero vlan-id, and a non-numeric
// suffix all answer false and keep the verbatim ref exactly as before.
func stUnitCarriesVlanID9873(cfg *config.Config, base, unitSuffix string) bool {
	ifCfg, ok := cfg.Interfaces.Interfaces[base]
	if !ok || ifCfg == nil {
		return false
	}
	unitNum, err := strconv.Atoi(unitSuffix)
	if err != nil {
		return false
	}
	unit := ifCfg.Units[unitNum]
	return unit != nil && unit.VlanID != 0
}

// resolveInterfaceRef parses an interface reference like "enp6s0" or "enp6s0.100"
// and returns the physical Linux name, config name, unit number, and VLAN ID.
// For RETH interfaces, configName stays as "reth0" (for config lookups) while
// physName resolves to the local physical member's Linux name.
func resolveInterfaceRef(ref string, cfg *config.Config) (physName string, configName string, unitNum int, vlanID int) {
	// #9821 D13: split DECLARED-aware, not first-dot. A ref that NAMES a
	// declared interface resolves against that stanza (configName = the
	// declared base, unit from the REMAINDER) instead of being cut onto an
	// undeclared first segment with vlanID 0 and a stanza-missing config
	// name — which mis-zoned maps and mis-selected AF_XDP attachments on
	// the userspace-shim path (strict-reachable in both-declared shapes).
	// Declared-bare short-circuits the IRB and st arms below (a declared
	// `irb.5`/`st0.1` is an ordinary interface); reth/fabric arms are
	// behavior-identical (dot-free bases split the same); multi-dot-invalid
	// falls to step-4 legacy, whose returned (base, unit) equal SplitN's.
	s := cfg.SplitInterfaceUnitRef(ref)
	configName = s.Base

	// Resolve IRB interfaces to their bridge device name.
	// "irb.0" → bridge device "br-bd0" (looked up via bridge-domains config).
	if configName == "irb" {
		irbMap := config.IRBToBridge(cfg.BridgeDomains)
		if bridge, ok := irbMap[ref]; ok {
			physName = bridge
			if s.HasUnit {
				unitNum, _ = strconv.Atoi(s.UnitTok)
			}
			return
		}
	}

	// Resolve RETH to local physical member
	rethToPhys := cfg.RethToPhysical()
	physBase := configName
	if phys, ok := rethToPhys[configName]; ok {
		physBase = phys
	}

	// Secure-tunnel units resolve through the SHARED rule, not a third
	// hand-copied instance of it (#6729).
	//
	// TWO DEFECTS LIVED IN THE `strings.HasPrefix(configName, "st")` TEST THIS
	// REPLACES, and they are independent:
	//
	//  1. It RECONSTRUCTED the device name from the unit REF. The reconciler
	//     creates the xfrmi under the AUTHORED bind-interface string verbatim
	//     (pkg/routing/xfrm.go), and a bare `bind-interface st0` and an
	//     explicit `bind-interface st0.0` derive the same if_id under
	//     DIFFERENT device names — while the unit ref is `st0.0` in both
	//     cases. So the device name is not a function of the ref and has to be
	//     read back from the config. Under the bare spelling this returned
	//     `st0.0`, `cachedInterfaceByName` failed, and mapZoneInterface logged
	//     "interface not found, skipping": the tunnel was dropped from the
	//     zone programming and from the SNAT egress-address walk.
	//  2. `HasPrefix("st")` is not the secure-tunnel predicate. It also
	//     matched an ordinary NIC whose name merely starts with those two
	//     letters — `start0.0` resolved to `start0.0` instead of the base
	//     netdev — which is the same raw-prefix mistake #6730 fixes in
	//     buildInterfaceNetworkdModels below.
	//
	// Config.SecureTunnelUnitNetdev is the single resolver behind the rule
	// (#6691, xfrmi.go); it declines for a name the xfrmi constructor would
	// reject, so an ordinary interface falls through to the resolution below.
	// The IsSecureTunnelIfName arm mirrors ResolveKernelIfName's own fallback:
	// an in-range st<N> unit that no VPN binds keeps the verbatim ref, which
	// is what this returned before. (An in-range st<N> PHYSICAL interface is a
	// separate, deliberate question — #6737 — and is deliberately unchanged
	// here. The one exception is an unbound unit whose configured stanza
	// carries a vlan-id, which falls through so the tag is honoured — #9873.)
	if s.HasUnit {
		if dev, ok := cfg.SecureTunnelUnitNetdev(ref); ok {
			physName = config.LinuxIfName(dev)
			unitNum, _ = strconv.Atoi(s.UnitTok)
			return
		}
		// #9873: an unbound unit whose configured stanza carries a vlan-id
		// is a VLAN child, not a physical netdev — it falls through to the
		// ordinary resolution below so the vlan-id is honoured and the
		// parent (not the dotted ref) is what gets planned. Anything else
		// keeps the verbatim ref: the unconfigured-base case this arm exists
		// for, and the configured-but-untagged case #6729 and
		// TestResolveInterfaceRefXFRMUnit pin. The bound arm above is
		// untouched (#6691 order).
		if config.IsSecureTunnelIfName(configName) && !stUnitCarriesVlanID9873(cfg, configName, s.UnitTok) {
			physName = config.LinuxIfName(ref)
			unitNum, _ = strconv.Atoi(s.UnitTok)
			return
		}
	}

	// Resolve fabric interface to local physical member for BPF attachment.
	// fab0 is an IPVLAN on ge-0-0-0; XDP/TC must attach to the parent.
	// Configured members with no local member (#9872) intentionally keep fab0
	// itself: that shape is the bond ApplyBonds creates, not an overlay, so
	// VLAN children and BPF attach to the bond, never to a slave.
	if ifCfg, ok := cfg.Interfaces.Interfaces[configName]; ok && ifCfg != nil && ifCfg.LocalFabricMember != "" {
		physBase = ifCfg.LocalFabricMember
	}

	physName = config.LinuxIfName(physBase)

	if s.HasUnit {
		unitNum, _ = strconv.Atoi(s.UnitTok)
	}

	// Per-unit tunnel interfaces have their own Linux interface name
	// (e.g. gr-0/0/0 unit 1 → "gr-0-0-0u1", or mode-overriding wg0 unit 0 →
	// "wg0u0", #19424). A bare interface ref (!s.HasUnit) must stay on its own
	// base device when unit 0 owns a distinct dedicated tunnel netdev.
	if ifCfg, ok := cfg.Interfaces.Interfaces[configName]; ok && ifCfg != nil {
		if unit, ok := ifCfg.Units[unitNum]; ok {
			vlanID = unit.VlanID
			if unit.Tunnel != nil && unit.Tunnel.Name != "" &&
				(s.HasUnit || unit.Tunnel.Name == physName) {
				physName = unit.Tunnel.Name
			}
		}
	}
	return
}

// errVLANCreateFailed marks the ONE VLAN failure that must fail the apply
// (#6893 part 2): netlink.LinkAdd itself refused, so the device the config
// asked for does not exist and nothing downstream can be correct.
//
// It is deliberately NOT attached to the other three error returns of
// ensureVLANSubInterface, and the reason is the harm rather than tidiness:
//
//   - "parent interface %s" is the absent-PHYSICAL case, which #6893 itself
//     hedges on as arguably legitimate (an interface configured but not present
//     on this chassis). Out of scope by decision, not oversight.
//   - "find created ..." and "set ... up" both report created=true, so the link
//     EXISTS. compileFirewallFilters then resolves it and the filter IS
//     assigned — the #6893 harm (a binding silently dropped) does not arise, so
//     failing the apply there would refuse a config for a reason this issue is
//     not about.
var errVLANCreateFailed = errors.New("VLAN sub-interface creation failed")

// ensureVLANSubInterfaceFn is ensureVLANSubInterface's test seam, mirroring
// teardownCleanupFn in loader.go: the paired proof for #6893 part 2 needs a
// CREATION FAILURE, which is not reachable in a unit test without netlink and
// CAP_NET_ADMIN. Production leaves it pointing at the real function.
// The disabled argument is the resolved unit/interface disable (#16590).
var ensureVLANSubInterfaceFn = ensureVLANSubInterface

// errVLANAdoptRefused marks a device that already occupies "<phys>.<vid>" but
// failed vlanAdoptionRefusal (#6916).
//
// It is deliberately NOT errVLANCreateFailed. #6893 part 2 fails the whole
// apply when LinkAdd itself refused, because the device the config asked for
// does not exist and a filter bound to it would be silently dropped. Here the
// config's device does not exist EITHER, but the reason is a foreign object
// squatting the name — refusing the entire commit for that would take a far
// larger blast radius than #6893 chose, on a condition an operator may not be
// able to clear from the xpf side. The surface takes the existing soft skip:
// WARN, an UnarmedSurface record naming the check that refused, and — the
// point of the fix — the squatter never enters genericXDPIfindexes at all, so
// it is neither adopted nor silently excluded from XDP attach.
var errVLANAdoptRefused = errors.New("VLAN sub-interface adoption refused")

// vlanLinkByNameSeam is ensureVLANSubInterface's lookup seam, mirroring
// linkByIndexSeam in proxyarp.go and linkLister in loader.go. The #6916 proof
// needs an EXISTING device of the wrong kind at "<phys>.<vid>", which is not
// reachable in a unit test without netlink and CAP_NET_ADMIN. Production
// leaves it pointing at the real function.
var vlanLinkByNameSeam = netlink.LinkByName

// interfaceLister and linkDelete are the host-facing operations used while
// stripping unmanaged links. They remain the real net/syscall functions in
// production; tests replace them to exercise reconciliation without mutating
// the host.
var (
	interfaceLister = net.Interfaces
	linkDelete      = netlink.LinkDel
)

// ensureVLANSubInterface creates a Linux VLAN sub-interface if it doesn't exist.
// Returns the sub-interface's ifindex and whether this call CREATED it.
// When disabled (#16590) it never brings the child up: an existing child is
// left down (best-effort LinkSetDown) and a newly created child stays down,
// so a disabled unit's segment cannot answer merely because its zone ref
// was visited. Networkd also renders the child always-down, but this writer
// must not fight it.
//
// #4960: the created bool is the host-mutation signal. This function runs in
// compile Phase 2, and every later phase — plus preflightCheckIfindexCaps and
// attachUserspaceShimXDP in CompileUserspaceShim — can still fail with no undo
// path. An apply that fails after this point has already moved the host, and
// the caller has to be able to say so. A flag that were merely "a VLAN was
// configured" would be true on every apply of a VLAN config and would report
// nothing; it is true only when this call actually added a link.
func ensureVLANSubInterface(parentName string, vlanID int, disabled bool) (int, bool, error) {
	parent, err := vlanLinkByNameSeam(parentName)
	if err != nil {
		return 0, false, fmt.Errorf("parent interface %s: %w", parentName, err)
	}

	subName := fmt.Sprintf("%s.%d", parentName, vlanID)

	// Check if sub-interface already exists
	existing, err := vlanLinkByNameSeam(subName)
	if err == nil {
		// #6916: PROVE it is ours before adopting it. A device merely NAMED
		// "<phys>.<vid>" is not necessarily an 802.1Q child of <phys> — see
		// vlanAdoptionRefusal for what each check stops. Adopting one that is
		// not puts a live foreign link into the delegated-VLAN-child set, and
		// the attach loop then skips it on the theory that its parent covers
		// it, which for a device that is not that parent's child means nothing
		// covers it.
		if why := vlanAdoptionRefusal(existing, parent.Attrs().Index, vlanID); why != "" {
			return 0, false, fmt.Errorf("%w: %s: %s",
				errVLANAdoptRefused, subName, why)
		}
		if disabled {
			if existing.Attrs().OperState == netlink.OperUp {
				if err := vlanLinkSetDownSeam(existing); err != nil {
					slog.Warn("disabled VLAN sub-interface is UP and could not be brought down",
						"name", subName, "parent", parentName, "vlan_id", vlanID, "err", err)
				}
			}
			return existing.Attrs().Index, false, nil
		}
		// Already exists, ensure it's up
		if existing.Attrs().OperState != netlink.OperUp {
			// The error is LOGGED, not returned. A failed nudge leaves the
			// child DOWN, so nothing forwards through it and the #6916 harm
			// (a live surface with no shim) does not arise; turning a
			// transient set-up failure into a skip would instead drop a
			// legitimate child out of the dataplane. Discarding it entirely,
			// which is what this line did before, left the operator with no
			// way to see why a configured child never came up.
			if err := vlanLinkSetUpSeam(existing); err != nil {
				// #8122: name the CONSEQUENCE, not just the call. The apply
				// goes on to report success and the child stays in the
				// dataplane and is armed, so the only thing that says traffic
				// is not moving through a configured surface is this line.
				slog.Warn("configured VLAN sub-interface is DOWN and the apply "+
					"will still report success: an adopted child could not be "+
					"brought up, so nothing forwards through it",
					"name", subName, "parent", parentName, "vlan_id", vlanID,
					"err", err)
			}
		}
		// #8122: apply accept_ra on the ADOPT path too. The create path below
		// writes it and this branch returned before reaching it, so a child
		// that pre-existed the daemon with accept_ra=1 kept it.
		//
		// Two other mechanisms already cover this on every SUCCESSFUL apply —
		// pkg/networkd emits IPv6AcceptRA=no for every managed interface
		// (path-independent), and daemon bring-up sets default/accept_ra=0 so a
		// child created after bring-up inherits 0. The reachable gap is exactly
		// a pre-existing child that is adopted, and it does not self-heal on an
		// ABORTED apply: d.networkd.Apply is guarded on applyResult != nil, so
		// the networkd re-assertion is skipped precisely when the abort leaves
		// the child adopted.
		//
		// Taken here only because this change already touches the create/adopt
		// symmetry; on its own a third writer of the same fact would be hard to
		// justify.
		disableAcceptRA(subName)
		// Not counted as a creation: the link was already present. Bringing an
		// existing link up is a state nudge the next apply repeats idempotently,
		// not a new object the operator would have to remove by hand.
		return existing.Attrs().Index, false, nil
	}

	// Create VLAN sub-interface
	vlan := &netlink.Vlan{
		LinkAttrs: netlink.LinkAttrs{
			Name:        subName,
			ParentIndex: parent.Attrs().Index,
		},
		VlanId: vlanID,
	}
	if err := vlanLinkAddSeam(vlan); err != nil {
		return 0, false, fmt.Errorf("create VLAN sub-interface %s: %w: %w",
			subName, errVLANCreateFailed, err)
	}

	// Every return from here on reports created=true: the LinkAdd above
	// SUCCEEDED, so the host carries a new link whether or not the follow-up
	// steps do. Reporting false on a later failure would understate exactly the
	// state #4960 is about.
	// Bring it up
	link, err := vlanLinkByNameSeam(subName)
	if err != nil {
		return 0, true, fmt.Errorf("find created VLAN sub-interface %s: %w: %w",
			subName, errVLANBringUpFailed, err)
	}
	if disabled {
		disableAcceptRA(subName)
		return link.Attrs().Index, true, nil
	}
	if err := vlanLinkSetUpSeam(link); err != nil {
		return 0, true, fmt.Errorf("set VLAN sub-interface %s up: %w: %w",
			subName, errVLANBringUpFailed, err)
	}

	disableAcceptRA(subName)

	slog.Info("created VLAN sub-interface",
		"name", subName, "parent", parentName, "vlan_id", vlanID,
		"ifindex", link.Attrs().Index)

	return link.Attrs().Index, true, nil
}

func isConfiguredVLANSubInterface(name string, cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	idx := strings.IndexByte(name, '.')
	if idx < 0 {
		return false
	}
	base := name[:idx]
	suffix := name[idx+1:]
	vid, err := strconv.Atoi(suffix)
	if err != nil {
		return false
	}
	for ifName, ifCfg := range cfg.Interfaces.Interfaces {
		if ifCfg == nil {
			continue
		}
		// Physical RETH members inherit their parent's VLAN settings and
		// units when buildInterfaceNetworkdModels emits subinterfaces.
		effective := ifCfg
		if effective.RedundantParent != "" {
			if parent, ok := cfg.Interfaces.Interfaces[effective.RedundantParent]; ok && parent != nil {
				effective = parent
			}
		}
		if !effective.TaggingEnabled() || config.LinuxIfName(ifName) != base {
			continue
		}
		for _, unit := range effective.Units {
			if unit == nil {
				continue
			}
			if unit.VlanID == vid {
				return true
			}
			if !unit.Disable && unit.FamilyBridge && unit.BridgeMode != "access" {
				for _, mvid := range unit.BridgeVLANMembers {
					if mvid == vid {
						return true
					}
				}
			}
		}
	}
	return false
}

// orderPrimariesFirst returns desired with each family's primary moved
// ahead of its same-subnet peers (#15653), so a fresh AddrAdd installs
// the primary before the kernel would mark it IFA_F_SECONDARY.
func orderPrimariesFirst(desired []string, primaryV4, primaryV6 string) []string {
	out := append([]string(nil), desired...)
	for _, prim := range []string{primaryV4, primaryV6} {
		if prim == "" {
			continue
		}
		pa, err := netlink.ParseAddr(prim)
		if err != nil || pa.IPNet == nil {
			continue
		}
		subnet := (&net.IPNet{IP: pa.IP.Mask(pa.IPNet.Mask), Mask: pa.IPNet.Mask}).String()
		idx, first := -1, -1
		for i, s := range out {
			a, err := netlink.ParseAddr(s)
			if err != nil || a.IPNet == nil {
				continue
			}
			if (&net.IPNet{IP: a.IP.Mask(a.IPNet.Mask), Mask: a.IPNet.Mask}).String() != subnet {
				continue
			}
			if first < 0 {
				first = i
			}
			if a.IPNet.String() == pa.IPNet.String() {
				idx = i
			}
		}
		if idx < 0 || first < 0 || idx == first {
			continue
		}
		v := out[idx]
		copy(out[first+1:idx+1], out[first:idx])
		out[first] = v
	}
	return out
}

// reconcileInterfaceAddresses ensures the interface has exactly the configured
// addresses. Stale addresses are removed and missing ones are added.
// Link-local (fe80::/10) addresses are left untouched since the kernel manages them.
//
// #4960: returns whether it actually CHANGED the host — a successful AddrDel or
// AddrAdd. A converged interface (every desired address already present, nothing
// stale) returns false, so the caller's host-mutation flag distinguishes an
// apply that moved the host from one that found it already correct. Without
// that distinction the flag would be true on essentially every apply and would
// carry no information.
//
// A FAILED AddrDel/AddrAdd does not set it: the address list is unchanged in
// that direction, and those failures already warn on their own line.
func reconcileInterfaceAddresses(ifaceName string, desired []string, keep []string, primaries ...string) bool {
	link, err := addrLinkByNameSeam(ifaceName)
	if err != nil {
		slog.Warn("cannot find interface for address reconciliation",
			"name", ifaceName, "err", err)
		return false
	}
	changed := false

	// List current kernel addresses (both v4 and v6)
	existing, err := addrListSeam(link, netlink.FAMILY_ALL)
	if err != nil {
		slog.Warn("failed to list addresses on interface",
			"name", ifaceName, "err", err)
		// Fall through to add-only mode
		existing = nil
	}

	// #4960: the DECISION of what to delete and add is a pure function of
	// (existing, desired) and is computed first, separately from the netlink
	// calls that act on it. That is #4960's "split pure planning from
	// actuation" clause at this one site — the full split across the compiler
	// is a redesign — and it is what makes the converged case testable without
	// root: an empty plan is the discriminator that keeps the host-mutation
	// flag meaningful.
	del, add, dadfailedCount := planAddressReconcile(existing, desired, keep, ifaceName, primaries...)
	if dadfailedCount > 0 {
		slog.Warn("repairing configured IPv6 addresses after DAD failure",
			"name", ifaceName, "dadfailed_count", dadfailedCount)
	}

	for _, addr := range del {
		key := addr.IPNet.String()
		if err := addrDelSeam(link, addr); err != nil {
			slog.Warn("failed to remove stale address from interface",
				"addr", key, "name", ifaceName, "err", err)
		} else {
			changed = true
			slog.Info("removed stale address from interface",
				"addr", key, "name", ifaceName)
		}
	}

	for _, addr := range add {
		if err := addrAddSeam(link, addr); err != nil {
			// EEXIST means the address was already there — the host did not
			// move, so it is NOT a mutation. errors.Is unwraps the netlink
			// errno even when annotated with NLMSGERR_ATTR TLV text; the
			// string check is a belt-and-suspenders match for wrappers that
			// only expose Error().
			if errors.Is(err, unix.EEXIST) ||
				strings.Contains(err.Error(), "file exists") {
				continue
			}
			slog.Warn("failed to add address to interface",
				"addr", addr.IPNet.String(), "name", ifaceName, "err", err)
			continue
		}
		changed = true
	}
	return changed
}

// planAddressReconcile computes, purely, which addresses must be DELETED from
// and ADDED to an interface to reach the desired set (#4960).
//
// It performs no I/O, so a converged interface (every desired address present,
// nothing stale) is provably an EMPTY plan without a live host. That is the
// property the host-mutation flag rests on: without it the flag would be set on
// every apply of an addressed interface and would tell the operator nothing
// about whether this apply actually moved anything.
//
// Link-local addresses are excluded from the delete set — the kernel manages
// them, and removing one would be a real outage for a config that never asked
// about it. An unparseable desired address is skipped with a warning rather
// than aborting: it was already skipped before this extraction, and turning it
// into a failure here would change apply behaviour for a defect this change
// does not own. A desired IPv6 address with IFA_F_DADFAILED is replaced with
// IFA_F_NODAD so a peer cannot keep winning DAD by answering each new probe.
//
// Both slices are ordered deterministically: deletes follow the kernel's list
// order, adds follow the order the addresses were authored, so the netlink call
// sequence does not vary run to run. dadfailedCount counts flagged desired
// IPv6 addresses the planner schedules for repair.
//
// #15653: primaries (optional per-family primary CIDRs) are ordered first
// within their subnet for adds, and a desired IPv4 primary that currently
// carries IFA_F_SECONDARY is deleted and re-added (after its subnet peers
// are deleted) so the kernel promotes it instead of leaving the primary
// flip a no-op.
//
// #15944 H4-01: a primary that is NOT YET INSTALLED but whose subnet
// already has a configured peer on the kernel can never promote under
// the rule above — AddrAdd appends it as IFA_F_SECONDARY behind the
// incumbent. The planner therefore also deletes the subnet's existing
// desired peers (they are re-added after the primary, in authored
// order) so the fresh primary lands first and the kernel marks it
// primary. Peers are only cycled when the primary itself is missing:
// a present non-secondary primary plans no churn.
// #16833: keep lists foreign addresses (standalone vrrp-group VIPs owned
// by pkg/vrrp) present on the interface that must survive the reconcile:
// they are excluded from del and never added (a BACKUP must not gain
// them from this path; pkg/vrrp withdraws them when the group goes).
func planAddressReconcile(existing []netlink.Addr, desired []string, keep []string, ifaceName string, primaries ...string) (del []*netlink.Addr, add []*netlink.Addr, dadfailedCount int) {
	var primaryV4, primaryV6 string
	if len(primaries) > 0 {
		primaryV4 = primaries[0]
	}
	if len(primaries) > 1 {
		primaryV6 = primaries[1]
	}
	desired = orderPrimariesFirst(desired, primaryV4, primaryV6)
	want := make(map[string]*netlink.Addr, len(desired))
	order := make([]string, 0, len(desired))
	for _, addrStr := range desired {
		addr, err := netlink.ParseAddr(addrStr)
		if err != nil {
			slog.Warn("invalid address for interface",
				"addr", addrStr, "name", ifaceName, "err", err)
			continue
		}
		key := addr.IPNet.String()
		if _, dup := want[key]; !dup {
			order = append(order, key)
		}
		want[key] = addr
	}
	// #16833: foreign addresses owned by another component (standalone
	// vrrp-group VIPs installed by pkg/vrrp) are never deleted and never
	// added by this planner. Canonicalised to the same key space.
	keepSet := make(map[string]bool, len(keep))
	for _, k := range keep {
		if addr, err := netlink.ParseAddr(k); err == nil && addr != nil && addr.IPNet != nil {
			keepSet[addr.IPNet.String()] = true
		} else {
			keepSet[k] = true
		}
	}
	primaryKeys := map[string]bool{}
	promoteSubnets := map[string]bool{}
	for _, prim := range []string{primaryV4, primaryV6} {
		if prim == "" {
			continue
		}
		if pa, err := netlink.ParseAddr(prim); err == nil && pa.IPNet != nil {
			primaryKeys[pa.IPNet.String()] = true
		}
	}
	promote := map[string]bool{}
	for i := range existing {
		a := &existing[i]
		if a.IP == nil || a.IP.To4() == nil || a.IPNet == nil {
			continue
		}
		key := a.IPNet.String()
		if _, ok := want[key]; ok && primaryKeys[key] && a.Flags&unix.IFA_F_SECONDARY != 0 {
			promote[key] = true
			promoteSubnets[(&net.IPNet{IP: a.IP.Mask(a.IPNet.Mask), Mask: a.IPNet.Mask}).String()] = true
		}
	}
	// #15944 H4-01: fresh-primary promotion. A desired primary absent
	// from the kernel, with a desired same-subnet peer already present,
	// would be appended as secondary; mark its subnet for the same
	// delete-cycle the secondary-primary arm uses.
	{
		presentKeys := make(map[string]bool, len(existing))
		for i := range existing {
			if existing[i].IPNet != nil {
				presentKeys[existing[i].IPNet.String()] = true
			}
		}
		for _, prim := range []string{primaryV4, primaryV6} {
			if prim == "" {
				continue
			}
			pa, err := netlink.ParseAddr(prim)
			if err != nil || pa.IPNet == nil || pa.IP == nil || pa.IP.To4() == nil {
				continue
			}
			if presentKeys[pa.IPNet.String()] {
				continue
			}
			subnet := (&net.IPNet{IP: pa.IP.Mask(pa.IPNet.Mask), Mask: pa.IPNet.Mask}).String()
			for i := range existing {
				a := &existing[i]
				if a.IP == nil || a.IP.To4() == nil || a.IPNet == nil {
					continue
				}
				if _, ok := want[a.IPNet.String()]; !ok {
					continue
				}
				if (&net.IPNet{IP: a.IP.Mask(a.IPNet.Mask), Mask: a.IPNet.Mask}).String() == subnet {
					promote[pa.IPNet.String()] = true
					promoteSubnets[subnet] = true
					break
				}
			}
		}
	}
	present := make(map[string]bool, len(want))
	var promoteDel []*netlink.Addr
	for i := range existing {
		addr := &existing[i]
		if addr.IP.IsLinkLocalUnicast() || addr.IP.IsLinkLocalMulticast() {
			continue
		}
		key := addr.IPNet.String()
		if keepSet[key] {
			continue
		}
		if desiredAddr, ok := want[key]; ok {
			if addr.IP.To4() == nil && addr.Flags&unix.IFA_F_DADFAILED != 0 {
				del = append(del, addr)
				desiredAddr.Flags = unix.IFA_F_NODAD
				dadfailedCount++
				continue
			}
			if promote[key] {
				promoteDel = append(promoteDel, addr)
				continue
			}
			if addr.IP.To4() != nil && addr.IPNet != nil && len(promote) > 0 {
				subnet := (&net.IPNet{IP: addr.IP.Mask(addr.IPNet.Mask), Mask: addr.IPNet.Mask}).String()
				if promoteSubnets[subnet] {
					del = append(del, addr)
					continue
				}
			}
			present[key] = true
			continue
		}
		del = append(del, addr)
	}
	del = append(del, promoteDel...)
	for _, key := range order {
		if addr, ok := want[key]; ok && !present[key] {
			add = append(add, addr)
		}
	}
	return del, add, dadfailedCount
}

// compileZones programs the zone/interface dataplane maps and derives the
// systemd-networkd interface model. The work is split into four cohesive
// concerns, each lifted into a helper so the ordering contract is explicit
// and behavior-preserving:
//
//   - programZoneMaps: per-zone dataplane config + per-interface map
//     programming and host setup inside mapZoneInterface (disabled non-VLAN
//     interfaces are brought down, then addresses are reconciled, in the
//     original per-interface loop order — interface renaming happens earlier
//     at daemon startup, not here);
//   - buildInterfaceNetworkdModels / buildFabricBondModels /
//     buildBridgeDomainModels: the networkd managed-interface model, threaded
//     through a shared `seen` set so each interface is emitted exactly once;
//   - stripUnmanagedInterfaces: bring down / address-strip unconfigured NICs.
//
// This is a decomposition of a former ~900-line function; the composed
// behavior is identical (#6426).
func compileZones(dp DataPlane, cfg *config.Config, result *CompileResult) error {
	// #17316: dangling zone->screen references do NOT abort compileZones (or
	// the #4960 pre-pass). Strict commits reject them in
	// pkg/config.validateScreenProfileReferencesStrict; on the tolerant/lenient
	// apply path, buildZoneConfig and mapZoneInterface resolve a missing profile
	// to ID/flags 0 (infallible, preserving #4960), and the userspace snapshot
	// builder (pkg/dataplane/userspace/screens.go:buildScreenMissingProfileRefs)
	// is the single apply-path owner that records ScreenMissingProfiles for the
	// #7168 conservative default.

	st, err := programZoneMaps(dp, cfg, result)
	if err != nil {
		// #14680: publish the deferred sets queued BEFORE the abort so the
		// partial CompileResult CompileConfig now returns describes the
		// surfaces this apply already queued/mutated. The #7289 live proof
		// in CompileUserspaceShim reads pendingXDP/genericXDPIfindexes;
		// without this the proof would run on an empty required set and
		// publish a vacuous complete verdict for a mutated host.
		if st != nil {
			result.pendingXDP = st.xdpIfindexes
			result.tunnelIfindexes = st.tunnelIfindexes
		}
		return err
	}

	// Auto-add HOST_INBOUND_GRE to zones carrying GRE tunnel transport.
	applyTunnelHostInbound(dp, cfg, result)

	// Store pending XDP ifindexes for deferred attachment after all compile phases.
	result.pendingXDP = st.xdpIfindexes
	result.tunnelIfindexes = st.tunnelIfindexes
	if len(st.writtenVlanIface) > 0 {
		if result.ensuredVLANIfindexes == nil {
			result.ensuredVLANIfindexes = make(map[int]bool, len(st.writtenVlanIface))
		}
		for idx := range st.writtenVlanIface {
			result.ensuredVLANIfindexes[int(idx)] = true
		}
	}

	// Collect managed interface info for networkd config generation. The `seen`
	// set is threaded through every model builder so an interface is emitted
	// once and the unmanaged strip skips already-managed names — preserving the
	// monolithic loop's shared-map semantics.
	seen := make(map[string]bool)
	buildInterfaceNetworkdModels(cfg, result, seen)
	buildFabricBondModels(cfg, result, seen)
	buildBridgeDomainModels(cfg, result, seen)
	fillRoutingInstanceVRFNames(cfg, result)
	fillDHCPv6PDTargetKeep19359(cfg, result)
	externalNetwork := networkd.FindExternallyManaged(networkd.DefaultNetworkDir)
	stripUnmanagedInterfaces(cfg, result, seen, externalNetwork)

	// Delete stale zone/VLAN map entries no longer in the config.
	dp.DeleteStaleIfaceZone(st.writtenIfaceZone)
	dp.DeleteStaleVlanIface(st.writtenVlanIface)

	return nil
}

// buildIfaceTableIDMap builds the interface -> routing-table-ID map from
// configured memberships and retained base-only primary claims. Forwarding
// instances use the default table (0), so they are skipped.
func buildIfaceTableIDMap(cfg *config.Config) map[string]uint32 {
	ifaceTableID := make(map[string]uint32)
	for _, ri := range cfg.RoutingInstances {
		if ri.InstanceType == "forwarding" {
			continue
		}
		for _, ifaceName := range ri.Interfaces {
			ifaceTableID[ifaceName] = uint32(ri.TableID)
		}
		for _, claim := range cfg.QuarantinedRIMemberPrimaryClaims {
			if claim.Instance == ri.Name && claim.InterfaceKey != "" && claim.LinuxName != "" {
				ifaceTableID[claim.InterfaceKey] = uint32(ri.TableID)
			}
		}
	}
	return ifaceTableID
}

// zoneMapState accumulates the dataplane map-programming side effects of the
// zone->interface loop (programZoneMaps / mapZoneInterface). Lifting these
// shared accumulators into an explicit struct is what lets the per-interface
// mapping move out of compileZones without changing behavior: every field is
// the same local the monolithic loop carried across zones and interfaces. In
// particular the attached / attachedXDP dedup maps MUST persist across the
// whole loop (a phys interface referenced by two zones is set up once),
// exactly as before. xdpIfindexes / tunnelIfindexes are handed back to the
// caller for result.pendingXDP / result.tunnelIfindexes.
type zoneMapState struct {
	// writtenIfaceZone / writtenVlanIface track written keys for
	// populate-before-clear: write new entries first, then delete stale ones
	// that are no longer in the config.
	writtenIfaceZone map[IfaceZoneKey]bool
	writtenVlanIface map[uint32]bool
	// attached tracks physical interfaces that already had one-time parent setup.
	attached map[int]bool
	// attachedXDP tracks interfaces that already have a deferred XDP attachment queued.
	attachedXDP map[int]bool
	// xdpIfindexes collects ifindexes for deferred XDP attachment.
	xdpIfindexes []int
	// tunnelIfindexes marks POINTOPOINT tunnel interfaces (GRE, ip6gre, XFRM)
	// that require generic-mode XDP ingress attachment rather than native XDP.
	tunnelIfindexes map[int]bool
	// #8119/#8120: the merged desired state per physical netdev, decided once
	// per apply, plus the netdevs already actuated from it. Together they are
	// what makes a second reference to one netdev a no-op instead of a second
	// writer with a different opinion.
	physDesired    map[string]*physDesired
	physReconciled map[string]bool
	// #19359: currently-installed ProtoDHCPv6PD-stamped LAN IPv6 addresses on
	// configured update-router-advertisement targets so reconcileInterfaceAddresses
	// does not strip and flap them on unrelated commits.
	pdKeepAddrs map[string][]string
}

func newZoneMapState() *zoneMapState {
	return &zoneMapState{
		writtenIfaceZone: make(map[IfaceZoneKey]bool),
		writtenVlanIface: make(map[uint32]bool),
		attached:         make(map[int]bool),
		attachedXDP:      make(map[int]bool),
		tunnelIfindexes:  make(map[int]bool),
		physDesired:      make(map[string]*physDesired),
		physReconciled:   make(map[string]bool),
	}
}

// buildZoneConfig compiles the per-zone dataplane ZoneConfig (screen-profile
// ID, host-inbound-traffic flags, TCP-RST) for a single security zone.
// Missing screen profiles resolve to ScreenProfileID 0 (#17316): strict
// commits reject dangling references in pkg/config, and the userspace snapshot
// builder owns ScreenMissingProfiles and the #7168 conservative default on the
// tolerant apply path.
func buildZoneConfig(zone *config.ZoneConfig, name string, zid uint32, result *CompileResult) ZoneConfig {
	// Write zone_config
	zc := ZoneConfig{
		ZoneID: zid,
	}

	// Look up screen profile ID for this zone (0 when absent/undefined).
	if zone.ScreenProfile != "" && !zone.DroppedEnforcementChild {
		if sid, ok := result.screenIDs[zone.ScreenProfile]; ok {
			zc.ScreenProfileID = sid
			slog.Info("zone screen profile assigned",
				"zone", name, "screen", zone.ScreenProfile, "id", sid)
		}
	}

	// Compile host-inbound-traffic flags
	if zone.HostInboundTraffic != nil {
		var flags uint32
		for _, svc := range zone.HostInboundTraffic.SystemServices {
			if f, ok := HostInboundServiceFlags[svc]; ok {
				flags |= f
			} else {
				slog.Warn("unknown host-inbound system-service",
					"service", svc, "zone", name)
			}
		}
		for _, proto := range zone.HostInboundTraffic.Protocols {
			if f, ok := HostInboundProtocolFlags[proto]; ok {
				flags |= f
			} else {
				slog.Warn("unknown host-inbound protocol",
					"protocol", proto, "zone", name)
			}
		}
		zc.HostInbound = flags
		slog.Info("host-inbound-traffic compiled",
			"zone", name, "flags", fmt.Sprintf("0x%x", flags))
	}

	if zone.TCPRst {
		zc.TCPRst = 1
	}

	return zc
}

// zoneInterfaceQuarantined13164 reports whether any logical key expanded by
// the config's declared-first interface resolver is quarantined.
func zoneInterfaceQuarantined13164(cfg *config.Config, raw string, quarantined map[string]struct{}) bool {
	for _, key := range config.InterfaceUnitRefKeys(cfg, raw) {
		if _, excluded := quarantined[key]; excluded {
			return true
		}
	}
	return false
}

// programZoneMaps walks the security zones and programs every zone/interface
// dataplane map, returning the accumulated map-programming state so the caller
// can publish the deferred XDP/tunnel ifindex sets and delete stale entries.
func programZoneMaps(dp DataPlane, cfg *config.Config, result *CompileResult) (*zoneMapState, error) {
	st := newZoneMapState()
	// Decide once, before the zone loop, so no ordering of that loop can change
	// what the host ends up looking like.
	st.physDesired = planPhysDesired(cfg)
	st.pdKeepAddrs = dhcpv6PDKeepAddrsByNetdev(configuredDHCPv6PDTargetNetdevs(cfg))

	// Interface -> routing table ID map from the routing instances.
	ifaceTableID := buildIfaceTableIDMap(cfg)

	excludedZones := config.ZoneQuarantineExclusionsForConfig(cfg)
	quarantinedInterfaces := config.QuarantinedZoneInterfaceKeys(cfg)
	for name, zone := range cfg.Security.Zones {
		// A nil zone value is reachable on the tolerant/programmatic and
		// HA-peer-sync config paths (the nil-slot invariant the dataplane
		// SSOT already defends, e.g. userspace/zones.go). Skip it — every
		// deref below (ScreenProfile, HostInboundTraffic, Interfaces)
		// would otherwise panic the apply-path interface reconcile.
		if zone == nil {
			// #5275: mapZoneInterface is the SOLE writer of st.xdpIfindexes,
			// which becomes result.pendingXDP, so skipping the zone drops
			// EVERY interface in it from the required set while the compile
			// succeeds — the same silent-absence hole as the three per-
			// interface soft skips, one frame up, and reachable on the HA
			// config-sync path.
			//
			// The record is ZONE-level and cannot be resolved to per-interface
			// coverage: zone.Interfaces is precisely the deref the guard above
			// exists to prevent, so the surfaces are unknowable here. It is
			// therefore reported as SKIPPED, not uncovered — an enumeration
			// gap the measurement can now see rather than a proven blackholed
			// member (pre-#10302: "a proven policy-free router"). The gating
			// PR has to decide whether an unenumerable zone fails closed;
			// this phase only has to stop hiding it.
			result.recordUnarmedSurface(UnarmedSurface{
				Name: "zone:" + name,
				Reason: "nil zone slot — every interface in this zone was dropped from the " +
					"required set and none can be enumerated",
			})
			continue
		}
		if zone.DroppedEnforcementChild {
			result.recordUnarmedSurface(UnarmedSurface{
				Name:   "zone:" + name,
				Reason: "unknown security-zone child was dropped; zone excluded from dataplane maps",
			})
			continue
		}
		if _, excluded := excludedZones[name]; excluded {
			result.recordUnarmedSurface(UnarmedSurface{
				Name:   "zone:" + name,
				Reason: "zone excluded by quarantine policy; no zone map or interface bindings were installed",
			})
			continue
		}
		zid := result.ZoneIDs[name]

		zc := buildZoneConfig(zone, name, zid, result)
		if err := dp.SetZoneConfig(zid, zc); err != nil {
			return st, fmt.Errorf("set zone config %s: %w", name, err)
		}

		for _, ifaceRef := range zone.Interfaces {
			if zoneInterfaceQuarantined13164(cfg, ifaceRef, quarantinedInterfaces) {
				physName, _, _, vlanID := resolveInterfaceRef(ifaceRef, cfg)
				if vlanID > 0 {
					physName = fmt.Sprintf("%s.%d", physName, vlanID)
				}
				if physName == "" {
					physName = ifaceRef
				}
				result.recordUnarmedSurface(UnarmedSurface{
					Name:   physName,
					Reason: fmt.Sprintf("zone interface %s in zone %s quarantined by duplicate membership", ifaceRef, name),
				})
				continue
			}
			if err := st.mapZoneInterface(dp, cfg, result, name, zone, zid, ifaceRef, ifaceTableID); err != nil {
				return st, err
			}
		}
	}

	// #16634: bridge-domain members that no zone names (the IRB layout:
	// members L2-only, only irb.N zoned) were never visited above, so
	// their VLAN children were never created and br-<bd> had no ports.
	// Create them here, after the zone loop. It does NOT zone-map them,
	// add them to pendingXDP, or reconcile addresses: they are L2 bridge
	// ports, not zoned surfaces; networkd enslaves the existing child
	// to br-<bd> via Bridge=.
	if err := st.ensureBridgeDomainMemberVLANs(dp, cfg, result); err != nil {
		return st, err
	}

	return st, nil
}

// bridgeMemberVLAN identifies one explicit bridge-domain member's VLAN
// child: the Linux parent name, its VLAN ID, the member's config identity
// (for disable resolution), authored reference (for MTU records), and bridge.
type bridgeMemberVLAN struct {
	physName  string
	cfgName   string
	unitNum   int
	vlanID    int
	subName   string
	memberRef string
	bridge    string
}

// bridgeDomainVIDOwners maps each configured bridge-domain VLAN ID to its
// owning bridge domain name, marking any VID claimed by multiple domains as
// ambiguous.
func bridgeDomainVIDOwners(bds []*config.BridgeDomainConfig) (map[int]string, map[int]bool) {
	vidDomain := make(map[int]string)
	ambiguousVID := make(map[int]bool)
	for _, bd := range bds {
		if bd == nil {
			continue
		}
		for _, vid := range bd.VlanIDs {
			if owner, ok := vidDomain[vid]; ok && owner != bd.Name {
				ambiguousVID[vid] = true
			} else {
				vidDomain[vid] = bd.Name
			}
		}
	}
	return vidDomain, ambiguousVID
}

// bridgeDomainMemberVLANs enumerates the explicit bridge-domain members
// that resolve to a configured tagged VLAN unit, using the same identity
// rules buildBridgeDomainModels uses for BridgeMaster (explicit member
// only, VID owned by exactly that domain, tagging enabled, unit present).
// The list is sorted by subName so creation order is deterministic
// despite Go map/range order over interfaces and domains.
func bridgeDomainMemberVLANs(cfg *config.Config) []bridgeMemberVLAN {
	if cfg == nil {
		return nil
	}
	vidDomain, ambiguousVID := bridgeDomainVIDOwners(cfg.BridgeDomains)
	rethToPhysical := cfg.RethToPhysical()
	bySub := make(map[string]bridgeMemberVLAN)
	for _, bd := range cfg.BridgeDomains {
		if bd == nil {
			continue
		}
		bridgeName := "br-" + bd.Name
		for _, raw := range bd.Members {
			ref := cfg.SplitInterfaceUnitRef(raw)
			if !ref.HasUnit {
				continue
			}
			unitNumber, _, err := config.CanonicalLogicalUnit(ref.UnitTok)
			if err != nil {
				continue
			}
			ifc := cfg.Interfaces.Interfaces[ref.Base]
			if ifc == nil {
				continue
			}
			effective := ifc
			effectiveName := ref.Base
			memberBase := ref.Base
			if ifc.RedundantParent != "" {
				if parent := cfg.Interfaces.Interfaces[ifc.RedundantParent]; parent != nil {
					effective = parent
					effectiveName = ifc.RedundantParent
				}
			} else if physical, ok := rethToPhysical[ref.Base]; ok {
				memberBase = physical
			}
			if !effective.TaggingEnabled() {
				continue
			}
			unit := effective.Units[unitNumber]
			if unit == nil {
				continue
			}
			vid := unit.VlanID
			if vid < 1 || vid > 4094 || ambiguousVID[vid] || vidDomain[vid] != bd.Name {
				continue
			}
			physName := config.LinuxIfName(memberBase)
			subName := fmt.Sprintf("%s.%d", physName, vid)
			if _, dup := bySub[subName]; dup {
				continue
			}
			bySub[subName] = bridgeMemberVLAN{
				physName:  physName,
				cfgName:   effectiveName,
				unitNum:   unitNumber,
				vlanID:    vid,
				subName:   subName,
				memberRef: raw,
				bridge:    bridgeName,
			}
		}
	}
	// #20005: also collect enabled `family bridge` VLAN-member units whose
	// BridgeVLANMembers map unambiguously to a bridge domain so br-<bd> has
	// real enslaved RETH/member ports for failover GARP/NA transmission.
	ifNames := make([]string, 0, len(cfg.Interfaces.Interfaces))
	for name := range cfg.Interfaces.Interfaces {
		ifNames = append(ifNames, name)
	}
	sort.Strings(ifNames)
	for _, ifName := range ifNames {
		ifc := cfg.Interfaces.Interfaces[ifName]
		if ifc == nil || ifc.Disable {
			continue
		}
		effective := ifc
		effectiveName := ifName
		memberBase := ifName
		if ifc.RedundantParent != "" {
			if localPhys, ok := rethToPhysical[ifc.RedundantParent]; ok && localPhys != ifName {
				continue // remote cluster node's RETH physical member
			}
			if parent := cfg.Interfaces.Interfaces[ifc.RedundantParent]; parent != nil {
				if parent.Disable {
					continue
				}
				effective = parent
				effectiveName = ifc.RedundantParent
			}
		} else if physical, ok := rethToPhysical[ifName]; ok {
			memberBase = physical
		}
		if !effective.TaggingEnabled() {
			continue
		}
		unitNums := make([]int, 0, len(effective.Units))
		for n := range effective.Units {
			unitNums = append(unitNums, n)
		}
		sort.Ints(unitNums)
		physName := config.LinuxIfName(memberBase)
		for _, uNum := range unitNums {
			u := effective.Units[uNum]
			if u == nil || u.Disable || !u.FamilyBridge || u.BridgeMode == "access" || len(u.BridgeVLANMembers) == 0 {
				continue
			}
			for _, vid := range u.BridgeVLANMembers {
				if vid < 1 || vid > 4094 || ambiguousVID[vid] {
					continue
				}
				bdName, ok := vidDomain[vid]
				if !ok {
					continue
				}
				subName := fmt.Sprintf("%s.%d", physName, vid)
				if _, dup := bySub[subName]; dup {
					continue
				}
				bySub[subName] = bridgeMemberVLAN{
					physName:  physName,
					cfgName:   effectiveName,
					unitNum:   uNum,
					vlanID:    vid,
					subName:   subName,
					memberRef: fmt.Sprintf("%s.%d", effectiveName, uNum),
					bridge:    "br-" + bdName,
				}
			}
		}
	}
	out := make([]bridgeMemberVLAN, 0, len(bySub))
	for _, m := range bySub {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].subName < out[j].subName })
	return out
}

// ensureBridgeDomainMemberVLANs creates the VLAN child for every explicit
// bridge-domain member the zone loop did not already program (#16634).
//
// Failure semantics mirror mapZoneInterface's VLAN branch:
//   - errVLANCreateFailed (LinkAdd refused) fails the apply: the config
//     asked for a device, it does not exist, and networkd would enslave
//     nothing while the commit reports success (#6893 rationale).
//   - any other error (absent parent, adoption refusal, bring-up) keeps
//     the soft skip but records an UnarmedSurface naming the member.
//   - a missing parent likewise records (via missingInterfaceRecord) and
//     skips, matching the zoned path's absent-parent policy.
//
// A zoned member whose creation succeeded already wrote its
// vlan_iface_map entry (tracked in st.writtenVlanIface by child ifindex);
// ensure is idempotent, so calling it again adopts the existing child,
// and the written-set check below suppresses the duplicate map write.
// A member whose zoned creation soft-failed has no written entry and is
// retried here; a second failure records once (recordUnarmedSurface
// dedups on name).
func (st *zoneMapState) ensureBridgeDomainMemberVLANs(dp DataPlane, cfg *config.Config, result *CompileResult) error {
	for _, m := range bridgeDomainMemberVLANs(cfg) {
		physIface, err := result.cachedInterfaceByName(m.physName)
		if err != nil {
			result.recordUnarmedSurface(missingInterfaceRecord(m.physName, m.vlanID, "bridge-domain "+m.bridge, err))
			continue
		}
		memberCfg, effectiveCfg := rethStanzaPair(cfg, m.cfgName)
		var unitCfg *config.InterfaceUnit
		if effectiveCfg != nil {
			unitCfg = effectiveCfg.Units[m.unitNum]
		}
		vlanDisabled := effectiveUnitDisabled(memberCfg, effectiveCfg, unitCfg)
		subIfindex, vlanCreated, err := ensureVLANSubInterfaceFn(m.physName, m.vlanID, vlanDisabled)
		if vlanCreated {
			result.markHostMutated("created VLAN sub-interface")
		}
		if err != nil && errors.Is(err, errVLANCreateFailed) {
			return fmt.Errorf("bridge-domain %s member %s.%d: %w", m.bridge, m.physName, m.vlanID, err)
		}
		if err != nil {
			slog.Warn("bridge-domain member VLAN sub-interface failed, skipping",
				"parent", m.physName, "vlan_id", m.vlanID, "bridge", m.bridge, "err", err)
			what := "create failed"
			switch {
			case errors.Is(err, errVLANAdoptRefused):
				what = "not adopted"
			case errors.Is(err, errVLANBringUpFailed):
				what = "created but could not be brought up"
			}
			result.recordUnarmedSurface(UnarmedSurface{
				Name:   m.subName,
				Reason: fmt.Sprintf("VLAN sub-interface %s for bridge-domain member in %s: %v", what, m.bridge, err),
			})
			continue
		}
		if st.writtenVlanIface[uint32(subIfindex)] {
			continue
		}
		if err := dp.SetVlanIfaceInfo(subIfindex, physIface.Index, uint16(m.vlanID)); err != nil {
			return fmt.Errorf("set vlan_iface_info %s: %w", m.subName, err)
		}
		st.writtenVlanIface[uint32(subIfindex)] = true
		// The zone loop does not visit unzoned bridge members. Apply the same
		// VLAN-unit MTU reconcile it uses, so a statement-less child follows
		// the parent's planned MTU (not merely its pre-apply cached value).
		// Zoned members already ran this helper in mapZoneInterface; the
		// written-set guard above keeps that path unchanged.
		parentWant := 0
		if pd := st.physDesired[m.physName]; pd != nil {
			parentWant = pd.mtu
		}
		applyVLANSubInterfaceMTU9757(cfg, result, m.memberRef, m.cfgName, m.unitNum, m.physName, m.subName, vlanMTUContext9841{
			parentWant: parentWant, parentIfindex: physIface.Index, subIfindex: subIfindex,
		})
		slog.Info("bridge-domain member VLAN sub-interface ensured",
			"parent", m.physName, "vlan_id", m.vlanID,
			"sub_ifindex", subIfindex, "bridge", m.bridge)
	}
	return nil
}

// mapZoneInterface maps one zone interface reference into the dataplane:
// resolves the physical/VLAN interface, programs the zone map, performs the
// one-time per-phys host setup (tx_port, rxvlan, MTU, ethtool, buffers,
// UP/DOWN, deferred XDP/TC), and reconciles addresses. It mutates st in place
// (the accumulators persist across the whole zone loop) and returns an error
// on a hard failure; a soft skip (interface not found, VLAN create failed)
// returns nil so the caller advances to the next interface.
func (st *zoneMapState) mapZoneInterface(dp DataPlane, cfg *config.Config, result *CompileResult, name string, zone *config.ZoneConfig, zid uint32, ifaceRef string, ifaceTableID map[string]uint32) error {
	physName, cfgName, unitNum, vlanID := resolveInterfaceRef(ifaceRef, cfg)

	// Get the physical interface (cached to avoid redundant syscalls)
	physIface, err := result.cachedInterfaceByName(physName)
	if err != nil {
		slog.Warn("interface not found, skipping",
			"interface", physName, "zone", name, "err", err)
		// #5275: the config demanded this surface and the compile still
		// succeeds without it. Record it so the arm-coverage proof can tell a
		// declined surface from one that armed. missingInterfaceRecord decides
		// whether the absence is PROVEN — a netdev-enumeration failure is not
		// the same as a netdev that does not exist — and vlanID is threaded so
		// the record names the CONFIGURED surface: physName is already the
		// resolved parent here, and every VLAN child of one absent parent
		// would otherwise dedup onto that single name.
		missing := missingInterfaceRecord(physName, vlanID, name, err)
		result.recordUnarmedSurface(missing)
		// #10216: an explicit interface/unit MTU is a configured promise.
		// When its resolved netdev is absent, the normal soft skip would leave
		// that promise with no writer. Keep the compile soft (the existing
		// absent-interface policy is intentional), but publish the MTU
		// divergence so commit/show surfaces a reconcile-or-reject diagnostic.
		recordAbsentInterfaceMTU10216(result, st.physDesired[physName], physName, cfgName, !missing.StillForwarding)
		return nil
	}

	// #19478: resolve the single (memberCfg, effectiveCfg) stanza pair once so
	// VLAN-child admin state, ethtool speed/duplex, and parent admin state all
	// agree with buildInterfaceNetworkdModels.
	memberCfg, effectiveCfg := rethStanzaPair(cfg, cfgName)

	// #9845: a refused child MTU write, retried once after the parent write below.
	var mtuRetry9845 *vlanMTUPending9845
	var qinQOuterMTU20107 *qinQOuterMTUTarget20107
	if vlanID > 0 {
		var unitCfg *config.InterfaceUnit
		if effectiveCfg != nil {
			unitCfg = effectiveCfg.Units[unitNum]
		}
		vlanDisabled := effectiveUnitDisabled(memberCfg, effectiveCfg, unitCfg)
		subName := fmt.Sprintf("%s.%d", physName, vlanID)
		mtuParentIfindex := physIface.Index
		var subIfindex int
		var vlanCreated bool
		var err error
		if unitCfg != nil && unitCfg.InnerVlanID > 0 {
			// #20107: create stacked 802.1ad outer carrier + 802.1Q inner child
			// so kernel ARP/NDP and host-bound double-tagged frames terminate
			// on a dedicated per-unit kernel netdev.
			outerDisabled := qinQOuterCarrierDisabled(memberCfg, effectiveCfg, vlanID)
			var outerIfindex int
			outerIfindex, subIfindex, subName, vlanCreated, err = ensureQinQSubInterfaceFn(
				physName, vlanID, unitCfg.InnerVlanID, unitCfg.OuterTPID, outerDisabled, vlanDisabled)
			if outerIfindex > 0 {
				if result.ensuredVLANIfindexes == nil {
					result.ensuredVLANIfindexes = make(map[int]bool)
				}
				result.ensuredVLANIfindexes[outerIfindex] = true
				mtuParentIfindex = outerIfindex
				qinQOuterMTU20107 = &qinQOuterMTUTarget20107{
					outerName:    config.QinQOuterCarrierName(physName, vlanID),
					outerIfindex: outerIfindex,
					physIfindex:  physIface.Index,
				}
			}
		} else {
			// Single-tag 802.1Q VLAN sub-interface: create it, populate vlan_iface_map
			subIfindex, vlanCreated, err = ensureVLANSubInterfaceFn(physName, vlanID, vlanDisabled)
		}
		if vlanCreated {
			// #4960: recorded BEFORE the error branch. LinkAdd succeeded even
			// on the paths that fail afterwards, so the host carries the new
			// link either way.
			result.markHostMutated("created VLAN sub-interface")
		}
		if err != nil && errors.Is(err, errVLANCreateFailed) {
			// #6893 part 2: FAIL THE APPLY. The config asked for a device, the
			// create refused, and the device does not exist — so
			// compileFirewallFilters will miss it and the filter bound to it is
			// silently not assigned. A filter that is absent permits what it was
			// configured to deny, and the commit used to report success.
			//
			// Scoped to the CREATE failure alone: the absent-parent and
			// created-but-unusable cases keep the soft skip. See
			// errVLANCreateFailed for why each.
			return fmt.Errorf("zone %s interface %s: %w", name, subName, err)
		}
		if err != nil {
			slog.Warn("VLAN sub-interface failed, skipping",
				"name", subName, "parent", physName, "vlan_id", vlanID, "zone", name, "err", err)
			// #5275: same as above — the child was never created, so nothing
			// forwards through it, but the config asked for it and the compile
			// succeeds regardless.
			//
			// #6916: an ADOPTION REFUSAL reaches here too, and it is a
			// different fact about the host — the name is occupied by
			// something xpf will not touch, which is the one case where a
			// device IS present and forwarding. Reporting it as "create
			// failed" would be a false statement in the operator's own
			// record, and it is the statement that would send them looking
			// for a creation error that never happened.
			// #8122: a link that WAS created and then failed to come up is
			// not a creation failure, and filing it as one is the #6916 harm
			// exactly — a false statement in the operator's own record, and
			// the one that sends them looking for an error that never
			// happened. errVLANBringUpFailed exists to make that sentence
			// true.
			what := "create failed"
			switch {
			case errors.Is(err, errVLANAdoptRefused):
				what = "not adopted"
			case errors.Is(err, errVLANBringUpFailed):
				what = "created but could not be brought up"
			}
			result.recordUnarmedSurface(UnarmedSurface{
				Name:   subName,
				Reason: fmt.Sprintf("VLAN sub-interface %s in zone %s: %v", what, name, err),
			})
			return nil
		}

		if err := dp.SetVlanIfaceInfo(subIfindex, physIface.Index, uint16(vlanID)); err != nil {
			return fmt.Errorf("set vlan_iface_info %s: %w",
				subName, err)
		}
		st.writtenVlanIface[uint32(subIfindex)] = true

		// Reconcile addresses on sub-interface (removes stale, adds missing).
		// Enabled DHCP-managed and RETH sub-interfaces are skipped — DHCP
		// client manages DHCP addresses, VRRP manages RETH VIP addresses.
		// Disabled DHCP/DHCPv6 sub-interfaces still reconcile to empty (#20353).
		addrs, keepAddrs, subPrimaryV4, subPrimaryV6, skipSubAddrs := planVLANUnitReconcile(
			effectiveCfg, unitNum, subName, vlanDisabled, st.pdKeepAddrs,
		)
		if !skipSubAddrs {
			if reconcileInterfaceAddresses(subName, addrs, keepAddrs, subPrimaryV4, subPrimaryV6) {
				result.markHostMutated("reconciled VLAN sub-interface addresses")
			}
		}

		// #9757: the unit's MTU, and its RESET when the statement is gone.
		// Extracted to compiler_iface_unit_mtu_9757.go -- adding it inline
		// pushed this file past the 2000 LOC modularity floor, and the rule
		// there is to split rather than to record an exception for a bugfix.
		// #9841: the parent's same-pass plan plus the two proved ifindexes
		// ride along for failure grading and retry identity, and the AUTHORED
		// zone reference rides along as the record's ConfigRef (never rebuilt
		// from unitNum — aliased spellings like "reth0.080" must match their
		// own show row).
		parentWant := 0
		if pd := st.physDesired[physName]; pd != nil {
			parentWant = pd.mtu
		}
		if qinQOuterMTU20107 != nil {
			reconcileQinQOuterCarrierBeforeChild20107(result, qinQOuterMTU20107, physName, parentWant)
		}
		mtuRetry9845 = applyVLANSubInterfaceMTU9757(cfg, result, ifaceRef, cfgName, unitNum, physName, subName, vlanMTUContext9841{
			parentWant: parentWant, parentIfindex: mtuParentIfindex, subIfindex: subIfindex,
		})

		slog.Info("VLAN sub-interface configured",
			"parent", physName, "vlan_id", vlanID,
			"sub_ifindex", subIfindex, "zone", name)

		// Native GRE on VLAN transport needs XDP on the child interface
		// itself; packets can ingress via ge-*.VID without ever running
		// the parent's driver XDP hook. VLAN children do not support the
		// fast path reliably here, so keep them on generic XDP only.
		//
		// #18740: a VLAN child of a control-plane parent (fxp0.N, em0.N)
		// stays out too. The parent is no longer shimmed, so the child has
		// nothing to delegate to, and the userspace dataplane never
		// adjudicates it either (its ingress exclusion keys on the base
		// name).
		if vlanDisabled {
			if !st.attachedXDP[subIfindex] {
				st.attachedXDP[subIfindex] = true
				slog.Info("skipping XDP attachment for disabled VLAN sub-interface",
					"name", subName, "ifindex", subIfindex)
			}
		} else if class, ok := ControlPlaneNetdevNameClass(physName); ok {
			if !st.attachedXDP[subIfindex] {
				st.attachedXDP[subIfindex] = true
				result.recordUnarmedSurface(
					controlPlaneSurfaceRecord(subName, subIfindex, class))
			}
		} else if !st.attachedXDP[subIfindex] {
			st.xdpIfindexes = append(st.xdpIfindexes, subIfindex)
			result.genericXDPIfindexes[subIfindex] = true
			st.attachedXDP[subIfindex] = true
		}
	}

	// Set zone mapping using composite key {physIfindex, vlanID}
	tableID := ifaceTableID[ifaceRef] // 0 if not in any routing instance
	var izFlags uint8
	var rgID uint8
	var screenFlags uint32
	if ifCfg, ok := cfg.Interfaces.Interfaces[cfgName]; ok && ifCfg != nil {
		if ifCfg.Tunnel != nil {
			izFlags |= IfaceFlagTunnel
		}
		// Check per-unit tunnel
		if unit, ok := ifCfg.Units[unitNum]; ok && unit.Tunnel != nil {
			izFlags |= IfaceFlagTunnel
		}
		if ifCfg.RedundancyGroup > 0 {
			rgID = uint8(ifCfg.RedundancyGroup)
		} else if ifCfg.RedundantParent != "" {
			// Physical RETH member: inherit RG from the RETH parent.
			// Without this, check_egress_rg_active() in BPF returns
			// rg_id=0 for RETH member VLAN sub-interfaces, bypassing
			// the HA active/inactive check and preventing fabric
			// redirect after RG failover.
			if reth, ok := cfg.Interfaces.Interfaces[ifCfg.RedundantParent]; ok && reth != nil && reth.RedundancyGroup > 0 {
				rgID = uint8(reth.RedundancyGroup)
			}
		}
	}
	if zone.ScreenProfile != "" && !zone.DroppedEnforcementChild {
		// #17316: missing screen profiles resolve to screenFlags=0 here;
		// strict commits reject in pkg/config and the userspace snapshot
		// builder owns ScreenMissingProfiles and the #7168 conservative
		// default on the tolerant apply path.
		if profile, ok := cfg.Security.Screen[zone.ScreenProfile]; ok {
			screenFlags = buildScreenConfig(
				profile,
				cfg.Security.Flow.SynFloodProtectionMode == "syn-cookie",
			).Flags
		}
	}
	if izFlags&IfaceFlagTunnel != 0 {
		st.tunnelIfindexes[physIface.Index] = true
	} else {
		// Optimistically set native XDP flag for non-tunnel
		// interfaces.  Cleared in needGeneric fallback below.
		izFlags |= IfaceFlagNativeXDP
	}
	if err := dp.SetZone(physIface.Index, uint16(vlanID), zid, tableID, izFlags, rgID, screenFlags); err != nil {
		return fmt.Errorf("set zone for %s vlan %d (ifindex %d): %w",
			physName, vlanID, physIface.Index, err)
	}
	st.writtenIfaceZone[IfaceZoneKey{Ifindex: uint32(physIface.Index), VlanID: uint16(vlanID)}] = true

	// Add physical interface to tx_ports and attach TC (once per phys iface).
	// XDP attachment is deferred to after the loop so we can ensure
	// all interfaces use the same XDP mode (native vs generic).
	if !st.attached[physIface.Index] {
		// Skip tx_ports for tunnel interfaces — bpf_redirect_map
		// sends Ethernet frames but tunnels expect raw IP.
		if st.tunnelIfindexes[physIface.Index] {
			slog.Info("skipping tx_port for tunnel interface",
				"name", physName, "ifindex", physIface.Index)
		} else if err := dp.AddTxPort(physIface.Index); err != nil {
			return fmt.Errorf("add tx port %s: %w", physName, err)
		}

		// Single cached netlink lookup for framing check, MTU, speed/duplex,
		// and UP/DOWN. Read-only (no host mutation), so running it ahead of
		// the RX-VLAN gates preserves #14680 ordering before MTU/LinkSetUp
		// while letting non-Ethernet netdevs (#8279) skip ethtool cleanly.
		nl, nlErr := result.cachedLinkByIndex(physIface.Index)
		// #9841: one uncached retry, shared by every consumer below.
		mtuLookupErr := nlErr
		if nlErr != nil {
			if retry, rerr := result.retryLinkByIndex9841(physIface.Index, physName); rerr == nil {
				slog.Info("interface link resolved on retry", "name", physName)
				nl, nlErr, mtuLookupErr = retry, nil, nil
			} else {
				mtuLookupErr = fmt.Errorf("link lookup failed after one retry (first: %v; retry: %v)", nlErr, rerr)
			}
		}

		// Disable both RX offloads that strip tags into skb->vlan_tci before
		// XDP (#5268/#19474 C-tag, #10915 S-tag). Both fail closed on every
		// XDP-adjudicated Ethernet parent ahead of host mutation (#14680);
		// non-XDP surfaces skip ethtool entirely (#18740, #8279, #19474).
		if !rxVlanCompileExempt(cfg, cfgName, ifaceRef, physName, st.tunnelIfindexes[physIface.Index], nl, nlErr) {
			rxvlanErr, stagErr := result.ensureRxVlanParsePreconditions(physName)
			if err := rxVlanOffloadActivationError(physName, rxvlanErr); err != nil {
				return err
			}
			if err := rxVlanStagHwParseActivationError(physName, stagErr); err != nil {
				return err
			}
		}

		// #8119/#8120: the ONE MTU write for this netdev, of the value
		// planPhysDesired already resolved from the interface-level leaf and
		// every unit's override.
		//
		// There used to be a second write further down for the unit-level MTU.
		// Both compared against this same cached link, and LinkSetMTU does not
		// write back to the caller's Link — so the second comparison read a
		// pre-write value and the two writes alternated on consecutive applies,
		// flapping the interface MTU between the two configured values forever.
		// One comparison against a cache that is still fresh cannot do that.
		// #9845: the child retry below runs only when this write moved the host.
		parentMTUWrote := false
		if pd := st.physDesired[physName]; pd != nil && pd.mtu > 0 {
			// #9841: the write attempt, recording an MTUUnconverged when a
			// fresh observation cannot confirm convergence. The lookup
			// outcome above (post-retry) rides along; lookup failure records
			// instead of skipping silently.
			parentMTUWrote = attemptPhysMTU9841(result, physMTUAttempt9841{
				physName: physName, configRef: cfgName,
				ifindex: physIface.Index, want: effectivePhysMTUWanted(pd, nl, nlErr),
				link: nl, lookupErr: mtuLookupErr,
			})
		}
		// #9845/#20107: if the parent write raised the physical MTU, raise any
		// stacked QinQ outer carrier first so the retried inner child write is
		// admitted by the kernel.
		outerMTUWrote20107 := false
		if qinQOuterMTU20107 != nil && parentMTUWrote {
			if pd := st.physDesired[physName]; pd != nil && pd.mtu > 0 {
				outerMTUWrote20107 = reconcileQinQOuterCarrierMTU20107(result, qinQOuterMTU20107, effectivePhysMTUWanted(pd, nl, nlErr))
			}
		}
		if mtuRetry9845 != nil && (parentMTUWrote || outerMTUWrote20107) {
			retryVLANSubInterfaceMTU9845(result, mtuRetry9845)
		}

		// Apply interface speed/duplex via ethtool using the unified RETH/member
		// stanza of record (#19478: member authoritative, RETH fallback).
		if memberCfg != nil || effectiveCfg != nil {
			speed, duplex, _ := effectivePhysicalLinkLeaves(memberCfg, effectiveCfg)
			result.applyEthtoolLeaves(physName, speed, duplex)
		}

		// Tune ring buffers and txqueuelen BEFORE XDP attachment
		// (ethtool -G can reset the NIC, disrupting attached programs).
		if nlErr == nil {
			result.tuneInterfaceBuffers(nl)
		}

		// Bring the interface UP so XDP can process traffic,
		// unless the interface is administratively disabled.
		// Note: For DPDK-bound ports, LinkSetDown has no effect because
		// DPDK takes over the NIC via VFIO/UIO, bypassing the kernel
		// driver. DPDK ports are disabled by not including them in the
		// worker's poll set (the zone map lookup will miss, causing drop).
		isDisabled := false
		// #5275: a disable whose LinkSetDown did NOT take leaves the netdev UP,
		// still address-reconciled, still in a zone, still forwarded through by
		// the kernel — with no XDP attached. Keep LinkSetDown's own error so
		// disabledSurfaceRecord can tell a proven-down netdev from one that
		// merely got a warning; a bool computed here would be a second place to
		// get that judgement wrong.
		var downErr error
		if effectiveInterfaceDisabled(memberCfg, effectiveCfg) {
			isDisabled = true
			if nlErr == nil {
				if downErr = zoneLinkSetDownSeam(nl); downErr != nil {
					slog.Warn("failed to bring disabled interface down",
						"name", physName, "err", downErr)
				} else {
					slog.Info("interface administratively disabled", "name", physName)
				}
			}
		} else if nlErr == nil && tunnelHeldDown(physName) {
			// #16582: a keepalive runner holds this tunnel down
			// (peer dead, failures past threshold). Bringing it up
			// here would restore its connected/static/IGP routes
			// and re-admit it to the userspace FIB ECMP set for
			// the rest of the outage, while `show interfaces`
			// keepalive status still reads down. Leave the admin
			// state exactly as keepalive left it; the runner
			// re-ups it on the first alive probe. The surface is
			// intentionally down, not unarmed — it stays out of
			// the XDP attach set below just like a disabled one.
			isDisabled = true
			slog.Info("zone interface held down by tunnel keepalive; leaving down",
				"name", physName, "zone", name)
		} else if nlErr == nil {
			if err := zoneLinkSetUpSeam(nl); err != nil {
				slog.Warn("failed to bring interface up",
					"name", physName, "err", err)
			}
		}

		// Skip XDP/TC attachment for disabled interfaces — they are
		// administratively down and should not process traffic.
		if isDisabled {
			slog.Info("skipping XDP/TC attachment for disabled interface",
				"name", physName, "ifindex", physIface.Index)
			// #5275: record the declined surface. Both errors are threaded
			// through so disabledSurfaceRecord can promote it from "skipped" to
			// "uncovered" when the netdev was not proven down — an UP, zoned,
			// XDP-less netdev is a blackholed zone member (pre-#10302: "the
			// policy-free-router state"; the fence drops its transit).
			result.recordUnarmedSurface(
				disabledSurfaceRecord(physName, physIface.Index, nlErr, downErr))
		} else if encap, known := netdevFramingKnown(nl, nlErr); known && !netdevCarriesEthernetFraming(encap) {
			// #8279: the shim parses a 14-byte Ethernet header unconditionally.
			// On a netdev that carries no such header its bytes [12..14] are
			// not an ethertype but the first two octets of the IP SOURCE
			// address, so an inner source in 8.0.0.0/16 makes it parse an IPv4
			// header 14 bytes into the real one. Refusing the ATTACH — rather
			// than only re-ordering inside the shim — also covers a raw-L3
			// netdev that is in the ingress set: the ctrl-DISABLED shim path
			// (#13632) rejects unadjudicated ifindexes before parsing, but an
			// admitted raw-L3 row still reaches the Ethernet parser and could feed
			// its misparsed destination into the local/control exemption.
			//
			// Recorded as an unarmed surface, not skipped silently: an UP,
			// zoned netdev with no XDP is exactly the state #5275's arm-
			// coverage proof exists to report, and this is a real adjudication
			// gap for a tunnel rather than a no-op — it is simply a better gap
			// than adjudicating on a misparsed header. Owners: the IPsec gap is
			// #9506. WireGuard's main path no longer enters through its TUN
			// (#8274 decapsulates on the underlay binding); what still does is
			// its kernel-path residual, #9594 for degraded windows.
			slog.Info("skipping XDP/TC attachment for non-Ethernet netdev",
				"name", physName, "ifindex", physIface.Index, "encap", encap)
			result.recordUnarmedSurface(
				nonEthernetSurfaceRecord(physName, physIface.Index, encap))
		} else if class, ok := ControlPlaneNetdevNameClass(physName); ok {
			// #18740: the userspace dataplane never adjudicates fxp*/em*, so
			// a shim attached here was only detached again at acceptance —
			// two XDP program changes per commit on the HA control link.
			// Keep them out of the attach set and record the skip; see
			// controlplane_netdev_18740.go.
			slog.Debug("keeping control-plane netdev out of the XDP attach set",
				"name", physName, "ifindex", physIface.Index, "class", class)
			result.recordUnarmedSurface(
				controlPlaneSurfaceRecord(physName, physIface.Index, class))
		} else {
			// #14680: the #10915 S-tag gate fires above, before
			// MTU/LinkSetUp; no second check here.
			// Defer actual XDP shim attachment to after all compile phases.
			if !st.attachedXDP[physIface.Index] {
				st.xdpIfindexes = append(st.xdpIfindexes, physIface.Index)
				st.attachedXDP[physIface.Index] = true
			}
		}
		st.attached[physIface.Index] = true
	}

	// Reconcile addresses for non-VLAN, non-DHCP, non-RETH, non-fabric-parent interfaces.
	// DHCP-managed interfaces are skipped — the DHCP client manages their addresses.
	// RETH interfaces are skipped — VRRP manages their VIP addresses.
	// Fabric parents are skipped — addresses go on the IPVLAN overlay (fab0/fab1).
	// #8120: reconcile the netdev's addresses ONCE per apply, to the union of
	// every untagged unit that resolves to it.
	//
	// This used to run per zone-interface reference, against that unit's own
	// exact desired set. Two units of one interface with no VLAN ID resolve to
	// the same netdev, so whichever the zone map yielded second deleted the
	// addresses the first had just added — and which one that was changed per
	// run, because Go randomises map iteration. The apply reported success
	// either way. Reconciling the union once removes the second writer rather
	// than making it lose consistently; a sort over the zone map would have
	// made the outcome stable and still arbitrary.
	//
	// DHCP / RETH / fabric-parent suppression is folded into the plan: those
	// addresses belong to the DHCP client, VRRP, or the IPVLAN overlay.
	if vlanID == 0 && !st.physReconciled[physName] {
		st.physReconciled[physName] = true
		if pd := st.physDesired[physName]; pd != nil && !pd.skipAddrs {
			keepAddrs := effectivePhysKeepAddrs(pd, st.pdKeepAddrs[physName])
			if reconcileInterfaceAddresses(physName, pd.addrs, keepAddrs, pd.primaryV4, pd.primaryV6) {
				result.markHostMutated("reconciled interface addresses")
			}
		}
	}

	slog.Info("zone interface configured",
		"zone", name, "interface", ifaceRef,
		"phys_ifindex", physIface.Index, "vlan_id", vlanID,
		"zone_id", zid)

	return nil
}

// rethRecoveryExcludedNames combines every configured interface name with
// previous RETH member identities that still carry a virtual MAC.
func rethRecoveryExcludedNames(cfg *config.Config, previous map[string]struct{}) map[string]struct{} {
	names := cfg.ConfiguredLinuxNames()
	for name := range previous {
		names[name] = struct{}{}
	}
	return names
}

// buildInterfaceNetworkdModels derives the networkd managed-interface model
// from the configured interfaces (RETH member merge, VLAN parents/children,
// fabric IPVLAN parents, VRRP link-local base addresses). Entries are appended
// to result.ManagedInterfaces and names recorded in seen for dedup / the
// unmanaged strip.
func buildInterfaceNetworkdModels(cfg *config.Config, result *CompileResult, seen map[string]bool) {
	// #19478: seed boot-applied forced .link modes before networkd.Apply can
	// rewrite or remove 10-xpf-*.link files, even on configs with no zoned
	// interfaces reaching applyEthtool.
	ensureEthtoolForcedLoaded()
	physPlans := planPhysDesired(cfg)
	protectedMgmt := resolveProtectedMgmtSet()

	// Collect managed interface info for networkd config generation.
	// Iterate over configured interfaces (not zones) to get a clean
	// per-interface view including VLAN parent and sub-interface entries.
	//
	// RETH interfaces (reth0, reth1) are config-only — no bond devices are
	// created. Physical member interfaces (with RedundantParent) inherit the
	// reth's addresses, VLANs, and redundancy group settings.
	//
	// The existing isVRRPReth condition uses a positive redundancy group plus a
	// configured cluster node; it does not classify election mode. Preserve
	// that gate and render the cluster-scoped placeholder
	// (169.254.<cluster-id>.<rg*2+node+1>/32) on the same devices as before.
	// In native VRRP mode this provides the non-VIP IPv4 advert source.
	clusterNodeID := -1
	clusterID := 0
	if cfg.Chassis.Cluster != nil {
		clusterNodeID = cfg.Chassis.Cluster.NodeID
		clusterID = cfg.Chassis.Cluster.ClusterID
	}
	rethToPhys := cfg.RethToPhysical()
	rethMACIndexes := cfg.RethMACIndexes()
	// #16860 excludes every configured name; retain the prior member set too
	// so an unconfigured former member whose restore is pending cannot be
	// recovered as a missing replacement.
	rethMemberNames := rethRecoveryExcludedNames(cfg, result.rethRecoveryExclusions)
	for ifName, ifCfg := range cfg.Interfaces.Interfaces {
		if ifCfg == nil {
			continue
		}
		// #6730: the SECURE-TUNNEL predicate, not a raw two-letter prefix.
		// This branch ends in an unconditional `continue`, so every name it
		// claims is skipped by the physical-interface handling below — and
		// `HasPrefix(ifName, "st")` claimed `start0`, `stx` and `st65536` too.
		// For those, XFRMIfNameAndID returns ("", 0) for every unit, so each
		// unit `continue`s and the trailing `continue` then drops the whole
		// interface: no addresses, no MTU, no DHCP, no networkd model at all.
		// Nothing downstream re-adds it — stripUnmanagedInterfaces runs
		// against this same `seen` set, so the NIC is brought DOWN.
		//
		// IsSecureTunnelIfName is the bounded predicate the xfrmi constructor
		// itself uses, so exactly the names that can become an xfrmi take this
		// branch and everything else reaches the ordinary handling.
		if config.IsSecureTunnelIfName(ifName) {
			mtu := ifCfg.MTU
			for unitNum, unit := range ifCfg.Units {
				// #6955: resolve the netdev through the AUTHORED
				// `bind-interface` string, not by reconstructing it from the
				// ref. pkg/routing/xfrm.go materialises the device under
				// exactly `LinuxIfName(bindInterface)`, so `bind-interface
				// st0` creates `st0` while the unit ref is `st0.0` — and the
				// reconstruction answered `st0.0`, a device that does not
				// exist. The lookup below then missed and `continue`d, so the
				// authored `family inet address` was never applied and the
				// tunnel came up with no IP and no connected prefix.
				//
				// `ok == false` means no configured VPN binds this ref (or its
				// if_id collides), in which case pkg/routing creates NO device
				// and there is nothing to address.
				unitName, ok := cfg.SecureTunnelUnitNetdev(fmt.Sprintf("%s.%d", ifName, unitNum))
				if !ok {
					continue
				}
				if _, err := result.cachedInterfaceByName(unitName); err != nil {
					continue
				}
				if seen[unitName] {
					continue
				}
				seen[unitName] = true
				unitMTU := mtu
				if unit.MTU > 0 && (unitMTU == 0 || unit.MTU < unitMTU) {
					unitMTU = unit.MTU
				}
				desc := ifCfg.Description
				if unit.Description != "" {
					desc = unit.Description
				}
				// #14575: a unit-disabled unit contributes no addresses/DHCP.
				var stAddrs []string
				var stPrimary, stPreferred, stPrimaryV6, stPreferredV6 string
				var stIATypes []string
				stDHCPv4, stDHCPv6, stDAD := false, false, false
				if unit != nil && !unit.Disable {
					stAddrs = unit.Addresses
					stPrimary = unit.PrimaryAddressForFamily(false)
					stPrimaryV6 = unit.PrimaryAddressForFamily(true)
					stPreferred = unit.PreferredAddressForFamily(false)
					stPreferredV6 = unit.PreferredAddressForFamily(true)
					stDHCPv4, stDHCPv6, stDAD = unit.DHCP, unitHasDHCPv6(unit), unit.DADDisable
					stIATypes = unitDHCPv6IATypes(unit)
				}
				result.ManagedInterfaces = append(result.ManagedInterfaces, networkd.InterfaceConfig{
					Name:               unitName,
					Addresses:          stAddrs,
					PrimaryAddress:     stPrimary,
					PrimaryAddressV6:   stPrimaryV6,
					PreferredAddress:   stPreferred,
					PreferredAddressV6: stPreferredV6,
					DHCPv4:             stDHCPv4,
					DHCPv6:             stDHCPv6,
					DHCPv6Stateless:    stDHCPv6 && unitDHCPv6Stateless(unit),
					DHCPv6IATypes:      stIATypes,
					DADDisable:         stDAD,
					MTU:                unitMTU,
					Description:        desc,
				})
			}
			continue
		}

		// Skip reth interfaces — no physical device exists; the physical
		// member interface inherits the reth's config below.
		if _, isReth := rethToPhys[ifName]; isReth {
			continue
		}

		// For physical members with a RedundantParent, merge the parent
		// reth's config (addresses, VLANs, redundancy group).
		effectiveCfg := ifCfg
		effectiveIfName := ifName
		isVRRPReth := false
		if ifCfg.RedundantParent != "" {
			// Zone refs to VLAN units use the redundant-parent name.
			effectiveIfName = ifCfg.RedundantParent
			if rethCfg, ok := cfg.Interfaces.Interfaces[ifCfg.RedundantParent]; ok && rethCfg != nil {
				effectiveCfg = rethCfg
				isVRRPReth = rethCfg.RedundancyGroup > 0 && clusterNodeID >= 0
			}
		} else {
			// #6781: an interface with no `redundant-parent` is a member of no
			// redundant pair, and an interface that OWNS one was already skipped
			// above (the skip keys on RethToPhysical, i.e. on some port naming
			// it as their redundant-parent). So reaching here with
			// RedundancyGroup > 0 is exactly the shape #6781 is about:
			// `redundant-ether-options redundancy-group` on an interface that is
			// neither a member nor an owner.
			//
			// Treating it as a VRRP-backed RETH REPLACED the operator's
			// configured address with a cluster-scoped RETH placeholder below
			// and handed the real address to VRRP as a VIP. In VRRP mode that
			// demoted a plain L3 interface's address to one that exists only
			// while MASTER; under `no-reth-vrrp` the direct collector skipped
			// the interface too, so the address was stripped here and installed
			// by NOBODY, on both nodes. It also armed the RETH virtual-MAC
			// recovery search below for a MAC this interface can never carry.
			//
			// Commit now rejects the shape (validateRethRedundancyGroupStrict);
			// this keeps a tolerantly-loaded config that still carries it from
			// losing the address.
			isVRRPReth = false
		}

		linuxName := config.LinuxIfName(ifName)
		mgmtVRFName := ""
		if config.IsManagementIfName(ifName) {
			mgmtVRFName = config.ManagementVRFDeviceName
		}
		originalName := "" // kernel name before .link rename (for RETH recovery)
		physIface, err := result.cachedInterfaceByName(linuxName)
		if err != nil && isVRRPReth && cfg.Chassis.Cluster != nil {
			// Interface not found under its config name — it may exist
			// under its kernel name if the .link rename was lost.
			rethIndex, ok := rethMACIndexes[ifCfg.RedundantParent]
			if ok {
				rgID := effectiveCfg.RedundancyGroup
				expectedMAC := config.RethVirtualMAC(
					cfg.Chassis.Cluster.ClusterID, rgID, rethIndex, clusterNodeID)
				legacyMAC := config.RethVirtualMAC(
					cfg.Chassis.Cluster.ClusterID, rgID, 0, clusterNodeID)
				if ifaces, listErr := net.Interfaces(); listErr == nil {
					physIface = findRethMemberByMAC(
						expectedMAC, legacyMAC, ifaces, rethMemberNames)
				}
			}
			if physIface != nil {
				slog.Info("found RETH member under kernel name",
					"config", linuxName, "actual", physIface.Name,
					"mac", physIface.HardwareAddr)
				// Mark kernel name as seen so unmanaged detection skips it.
				seen[physIface.Name] = true
				// Use OriginalName= in .link for stable matching across
				// reboots (PCI name is stable, MAC alternates between
				// physical and virtual).
				originalName = physIface.Name
			}
		}
		// vSRX fabric member resolution: when a fabric interface (fab0, fab1)
		// has a LocalFabricMember set (vSRX fabric-options mode), look up the
		// member's Linux name to find the physical interface and rename it.
		if physIface == nil && strings.HasPrefix(ifName, "fab") && ifCfg.LocalFabricMember != "" {
			memberLinux := config.LinuxIfName(ifCfg.LocalFabricMember)
			physIface, _ = result.cachedInterfaceByName(memberLinux)
			if physIface != nil {
				slog.Info("found vSRX fabric member interface",
					"fab", linuxName, "member", ifCfg.LocalFabricMember,
					"kernel", physIface.Name)
				seen[physIface.Name] = true
				originalName = physIface.Name
			}
		}
		// Fabric interface recovery: when a fabric interface (fab0, fab1)
		// isn't found by name, read the bootstrap .link file for its
		// OriginalName= (PCI kernel name) and look up the kernel interface
		// under that name. This handles the case where the .link rename
		// hasn't taken effect yet (e.g. no reboot since bootstrap).
		if physIface == nil && strings.HasPrefix(ifName, "fab") {
			origName := readOriginalNameFromLink(linuxName)
			if origName != "" {
				physIface, err = result.cachedInterfaceByName(origName)
				if physIface != nil {
					slog.Info("found fabric interface under kernel name",
						"config", linuxName, "actual", physIface.Name,
						"originalName", origName)
					seen[physIface.Name] = true
					originalName = origName
				}
			}
		}
		if physIface == nil {
			continue
		}
		// IPVLAN fabric: mark the parent interface as seen so unmanaged
		// detection doesn't bring it DOWN (IPVLAN needs parent UP for carrier).
		// Also add a ManagedInterfaces entry (no addresses, no .link) so the
		// parent gets a .network file that keeps it UP.
		if ifCfg.LocalFabricMember != "" {
			parentLinux := config.LinuxIfName(ifCfg.LocalFabricMember)
			if !seen[parentLinux] {
				seen[parentLinux] = true
				result.ManagedInterfaces = append(result.ManagedInterfaces, networkd.InterfaceConfig{
					Name:        parentLinux,
					Description: "fabric parent (IPVLAN host)",
				})
			}
		}
		mac := physIface.HardwareAddr.String()
		if mac == "" {
			continue
		}
		// If this is a RETH member with a virtual MAC already programmed
		// (02:bf:72:...), use the permanent (factory) MAC for the .link
		// file so it matches on reboot before the daemon sets the virtual MAC.
		if isVRRPReth && isVirtualRethMAC(physIface.HardwareAddr) {
			// Recover original kernel name for stable .link OriginalName=
			// matching. More reliable than MACAddress= because the MAC
			// alternates between physical (boot) and virtual (daemon sets it).
			if originalName == "" {
				originalName = originalKernelNameFn(physIface.Name, result)
				if originalName == "" {
					originalName = readOriginalNameFromLink(linuxName)
				}
				if originalName != "" {
					slog.Info("recovered RETH original kernel name",
						"iface", linuxName, "originalName", originalName)
				}
			}
			// Use permanent MAC when available to avoid writing the virtual
			// MAC to the .link MACAddress field. If OriginalName is set,
			// generateLink uses it instead of MACAddress anyway.
			if permMAC := getPermAddr(physIface.Name, result); permMAC != "" {
				mac = permMAC
			}
		}

		// vSRX fabric members (LocalFabricMember set): the parent physical
		// interface (ge-0-0-0) keeps its name; fab0 is an IPVLAN overlay.
		// Don't write a .link file for the fab* name — linksetup already
		// handles ge-X-0-Y naming. Clear addresses since they go on the IPVLAN.
		if ifCfg.LocalFabricMember != "" {
			mac = ""
			originalName = ""
		}

		ifaceDisabled := effectiveInterfaceDisabled(ifCfg, effectiveCfg)
		linkSpeed, linkDuplex, linkDescription := effectivePhysicalLinkLeaves(ifCfg, effectiveCfg)

		if effectiveCfg.TaggingEnabled() {
			// VLAN parent: none of its tagged units' addresses, just rename. The
			// exceptions are the addresses the parent carries itself:
			// the cluster-scoped placeholder selected by the existing isVRRPReth
			// predicate (in native VRRP mode, its advert source; #9721,
			// vlanParentVRRPSource) and, on a non-RETH parent, the real
			// addresses of untagged units (#16795, untaggedUnitAddresses), which
			// planPhysDesired installs on this device.
			var parentAddrs []string
			if !ifaceDisabled {
				parentAddrs = vlanParentVRRPSource(effectiveCfg, isVRRPReth, clusterID, clusterNodeID)
				if own := untaggedUnitAddressesFor(cfg, effectiveIfName, linuxName, effectiveCfg, isVRRPReth, physPlans, zonedUntaggedUnits(cfg, effectiveIfName, effectiveCfg)); len(own) > 0 {
					parentAddrs = append(parentAddrs, own...)
				}
			}
			if !seen[linuxName] {
				seen[linuxName] = true
				result.ManagedInterfaces = append(result.ManagedInterfaces, networkd.InterfaceConfig{
					Name:         linuxName,
					MACAddress:   mac,
					OriginalName: originalName,
					IsVLANParent: true,
					Disable:      ifaceDisabled,
					Speed:        linkSpeed,
					Duplex:       linkDuplex,
					MTU:          vlanParentMTU(effectiveCfg, linuxName, physPlans),
					Description:  linkDescription,
					VRFName:      mgmtVRFName,
					// #9721: the advert source, plus KeepAddresses so a
					// networkctl reload keeps the VIPs VRRP adds to this
					// device, as on every other RETH device. Both only when the
					// parent carries the source: a tagged-only parent renders
					// exactly as before. #16795: untaggedUnitAddresses occupy
					// the same field, so they render as Address= lines and
					// keepConfigurationValue reports the static class when
					// KeepAddresses is set — as it is whenever the field is
					// non-empty (the len(parentAddrs) arm below).
					VLANParentAddresses: parentAddrs,
					// #9721 KeepAddresses when the parent carries the RETH
					// advert source; #15061: also when an untagged unit
					// carries a standalone vrrp-group, whose instance binds
					// to this parent device and installs its VIPs here.
					// #16795: also when the parent carries an untagged unit's
					// real addresses, so the rendered addresses survive a
					// reconfigure instead of being stripped as foreign.
					// Tagged-only parents render exactly as before.
					KeepAddresses: !ifaceDisabled && (len(parentAddrs) > 0 || interfaceCarriesStandaloneVRRP(effectiveCfg)),
					// #15061: an untagged standalone VIP is foreign (never
					// rendered); a tagged-only parent keeps neither flag.
					KeepForeignStatic: !ifaceDisabled && interfaceCarriesStandaloneVRRP(effectiveCfg),
				})
			}
			// VLAN sub-interfaces get their own .network file in deterministic
			// unit-number order (#20120). Stacked QinQ units emit an IsVLANParent
			// carrier row for "<parent>.<outer>" plus a dedicated stacked inner
			// row per (outer, inner) so shared-outer units never clobber each other.
			for _, unitNum := range sortedUnitNumbers20120(effectiveCfg.Units) {
				unit := effectiveCfg.Units[unitNum]
				if unit != nil && unit.VlanID > 0 {
					subName := fmt.Sprintf("%s.%d", linuxName, unit.VlanID)
					if unit.InnerVlanID > 0 {
						outerMTU := vlanParentMTU(effectiveCfg, linuxName, physPlans)
						ensureQinQOuterCarrierNetworkdModel20120(cfg, result, seen, ifCfg, effectiveCfg, linuxName, unit.VlanID, outerMTU, mgmtVRFName, protectedMgmt)
						subName = config.QinQSubInterfaceName(linuxName, unit.VlanID, unit.InnerVlanID)
					}
					if !seen[subName] {
						seen[subName] = true
						addrs := unit.Addresses
						primaryAddr := unit.PrimaryAddressForFamily(false)
						primaryAddrV6 := unit.PrimaryAddressForFamily(true)
						preferredAddr := unit.PreferredAddressForFamily(false)
						preferredAddrV6 := unit.PreferredAddressForFamily(true)
						dhcpv4, dhcpv6, dad := unit.DHCP, unitHasDHCPv6(unit), unit.DADDisable
						var iaTypes []string
						if dhcpv6 {
							iaTypes = unitDHCPv6IATypes(unit)
						}
						unitDisabled := effectiveUnitDisabled(ifCfg, effectiveCfg, unit)
						if unitDisabled {
							addrs, primaryAddr, primaryAddrV6, preferredAddr, preferredAddrV6 = nil, "", "", "", ""
							dhcpv4, dhcpv6, iaTypes = false, false, nil
						}
						if isVRRPReth && !unitDisabled {
							addrs = []string{config.RethPlaceholderAddress(clusterID, effectiveCfg.RedundancyGroup, clusterNodeID)}
							primaryAddr, primaryAddrV6, preferredAddr, preferredAddrV6 = "", "", "", ""
						}
						result.ManagedInterfaces = append(result.ManagedInterfaces, networkd.InterfaceConfig{
							Name:               subName,
							Addresses:          addrs,
							PrimaryAddress:     primaryAddr,
							PrimaryAddressV6:   primaryAddrV6,
							PreferredAddress:   preferredAddr,
							PreferredAddressV6: preferredAddrV6,
							DHCPv4:             dhcpv4,
							DHCPv6:             dhcpv6,
							DHCPv6Stateless:    dhcpv6 && unitDHCPv6Stateless(unit),
							DHCPv6IATypes:      iaTypes,
							DADDisable:         dad,
							Disable:            unitDisabled,
							MTU:                unit.MTU,
							Description:        unit.Description,
							KeepAddresses:      (isVRRPReth || unitCarriesStandaloneVRRP(unit)) && !unitDisabled,
							KeepForeignStatic:  unitCarriesStandaloneVRRP(unit) && !unitDisabled,
							VRFName:            mgmtVRFName,
							RequiredForOnline:  isProtectedMgmtOnline(protectedMgmt, subName),
						})
					}
				}
			}
		} else {
			// Regular interface (non-VLAN)
			if !seen[linuxName] {
				seen[linuxName] = true
				// Collect addresses from all units (using effective config for RETH members)
				var addrs []string
				var dhcpv4, dhcpv6, dadDisable bool
				var dhcpv6Stateless bool
				var dhcpv6IATypes []string
				dhcpv6Seen := false
				var primaryAddr, preferredAddr, primaryAddrV6, preferredAddrV6 string
				unitMTU := 0
				allUnitsDisabled := len(effectiveCfg.Units) > 0
				// This row folds units onto one netdev. Stable numeric order
				// makes address order and first-per-family selectors repeatable.
				unitNumbers := make([]int, 0, len(effectiveCfg.Units))
				for unitNumber := range effectiveCfg.Units {
					unitNumbers = append(unitNumbers, unitNumber)
				}
				sort.Ints(unitNumbers)
				for _, unitNumber := range unitNumbers {
					unit := effectiveCfg.Units[unitNumber]
					if unit == nil {
						allUnitsDisabled = false
						continue
					}
					if unit.Disable {
						// #14575: skip this unit's addresses/DHCP/MTU entirely.
						continue
					}
					allUnitsDisabled = false
					addrs = append(addrs, unit.Addresses...)
					if unit.DHCP {
						dhcpv4 = true
					}
					if unitHasDHCPv6(unit) {
						dhcpv6 = true
						// The .network model is per-interface while DHCP
						// is per-unit, so merge conservatively (#14594):
						// any address-owning unit keeps the dynamic class,
						// and IATypes is the union across units. Stateless
						// survives only when every DHCPv6 unit is stateless.
						if !dhcpv6Seen {
							dhcpv6Stateless = unitDHCPv6Stateless(unit)
							dhcpv6Seen = true
						} else if !unitDHCPv6Stateless(unit) {
							dhcpv6Stateless = false
						}
						for _, t := range unitDHCPv6IATypes(unit) {
							found := false
							for _, have := range dhcpv6IATypes {
								if have == t {
									found = true
									break
								}
							}
							if !found {
								dhcpv6IATypes = append(dhcpv6IATypes, t)
							}
						}
					}
					if unit.DADDisable {
						dadDisable = true
					}
					if unit.MTU > 0 && unitMTU == 0 {
						unitMTU = unit.MTU
					}
					if v := unit.PrimaryAddressForFamily(false); v != "" && primaryAddr == "" {
						primaryAddr = v
					}
					if v := unit.PrimaryAddressForFamily(true); v != "" && primaryAddrV6 == "" {
						primaryAddrV6 = v
					}
					if v := unit.PreferredAddressForFamily(false); v != "" && preferredAddr == "" {
						preferredAddr = v
					}
					if v := unit.PreferredAddressForFamily(true); v != "" && preferredAddrV6 == "" {
						preferredAddrV6 = v
					}
				}
				// Unit-level MTU (family inet/inet6) overrides interface-level
				// MTU unconditionally at the lowest enabled unit number,
				// matching planPhysDesired (#19477).
				mtu := effectiveCfg.MTU
				if unitMTU > 0 {
					mtu = unitMTU
				}
				rowDisabled := ifaceDisabled || allUnitsDisabled
				if rowDisabled {
					addrs, primaryAddr, primaryAddrV6, preferredAddr, preferredAddrV6 = nil, "", "", "", ""
					dhcpv4, dhcpv6, dhcpv6Stateless, dhcpv6IATypes = false, false, false, nil
				}
				// Existing isVRRPReth path: replace configured addresses with the
				// cluster-scoped placeholder without changing its election-mode-
				// agnostic predicate. In native VRRP mode, VRRP manages the VIPs.
				if isVRRPReth && !rowDisabled {
					addrs = []string{config.RethPlaceholderAddress(clusterID, effectiveCfg.RedundancyGroup, clusterNodeID)}
					primaryAddr, primaryAddrV6, preferredAddr, preferredAddrV6 = "", "", "", ""
				}
				result.ManagedInterfaces = append(result.ManagedInterfaces, networkd.InterfaceConfig{
					Name:               linuxName,
					MACAddress:         mac,
					OriginalName:       originalName,
					Addresses:          addrs,
					PrimaryAddress:     primaryAddr,
					PrimaryAddressV6:   primaryAddrV6,
					PreferredAddress:   preferredAddr,
					PreferredAddressV6: preferredAddrV6,
					DHCPv4:             dhcpv4,
					DHCPv6:             dhcpv6,
					DHCPv6Stateless:    dhcpv6Stateless,
					DHCPv6IATypes:      dhcpv6IATypes,
					Disable:            rowDisabled,
					DADDisable:         dadDisable,
					Speed:              linkSpeed,
					Duplex:             linkDuplex,
					MTU:                mtu,
					VRFName:            mgmtVRFName,
					Description:        linkDescription,
					// #15061: compose with the RETH keep — a standalone
					// vrrp-group's VIPs are foreign to networkd on any row.
					KeepAddresses: (isVRRPReth || interfaceCarriesStandaloneVRRP(effectiveCfg)) && !rowDisabled,
					// #15061: standalone VIPs are foreign to networkd.
					KeepForeignStatic: interfaceCarriesStandaloneVRRP(effectiveCfg) && !rowDisabled,
					RequiredForOnline: isProtectedMgmtOnline(protectedMgmt, linuxName),
				})
			}
		}
	}
	fillDHCPv6PDTargetKeep19359(cfg, result)
}

// resolveProtectedMgmtSet snapshots the #1922 protected management lifeline set
// registered by the daemon via SetProtectedInterfaceResolver, normalized to
// Linux interface names (#20354).
func resolveProtectedMgmtSet() map[string]bool {
	if protectedInterfaceResolver == nil {
		return nil
	}
	raw := protectedInterfaceResolver()
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]bool, len(raw))
	for name, ok := range raw {
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name != "" {
			out[config.LinuxIfName(name)] = true
		}
	}
	return out
}

// isProtectedMgmtOnline reports whether linuxName matches an active protected
// management lifeline interface (or a VLAN child of it) from the daemon's
// #1922 protected-set resolver so pkg/networkd preserves systemd's default
// RequiredForOnline=yes (#19356/#20354).
func isProtectedMgmtOnline(protectedMgmt map[string]bool, linuxName string) bool {
	if len(protectedMgmt) == 0 || linuxName == "" {
		return false
	}
	if protectedMgmt[linuxName] {
		return true
	}
	for mgmt := range protectedMgmt {
		if strings.HasPrefix(linuxName, mgmt+".") {
			return true
		}
	}
	return false
}

// buildFabricBondModels emits networkd bond + member entries for multi-member
// fabric interfaces (vSRX single-member IPVLAN fabric is handled elsewhere).
func buildFabricBondModels(cfg *config.Config, result *CompileResult, seen map[string]bool) {
	// Generate networkd .netdev + .network files for fabric bonds with multiple
	// members. This makes the bond persistent across reboots via systemd-networkd
	// (the routing package also creates the bond via netlink at runtime).
	// Skip vSRX-style fabric (LocalFabricMember set) — the daemon creates an
	// IPVLAN on the single local member; no bond needed.
	for ifName, ifCfg := range cfg.Interfaces.Interfaces {
		if ifCfg == nil {
			continue
		}
		if len(ifCfg.FabricMembers) <= 1 || ifCfg.LocalFabricMember != "" {
			continue
		}
		// #9494: the bond name becomes a networkd FILE name, so it must be the
		// Linux interface name like its own member names below. A raw ifName
		// carrying "/" let filepath.Join escape the managed directory.
		bondName := config.LinuxIfName(ifName)
		if !seen[bondName] {
			seen[bondName] = true
			// Collect addresses from fabric interface units
			var addrs []string
			var primaryAddr, primaryAddrV6, preferredAddr, preferredAddrV6 string
			unitMTU := 0
			for _, unit := range ifCfg.Units {
				if unit == nil || unit.Disable {
					continue
				}
				addrs = append(addrs, unit.Addresses...)
				// #15944 H4-04: carry the units' MTU (minimum, the
				// compile-time fold) and per-family primary/preferred
				// onto the bond model. The previous shape emitted only
				// the interface-level MTU, so a unit `mtu` and the
				// primary/preferred source-selection order never
				// reached networkd for a fabric bond.
				if unit.MTU > 0 && (unitMTU == 0 || unit.MTU < unitMTU) {
					unitMTU = unit.MTU
				}
				if v := unit.PrimaryAddressForFamily(false); v != "" && primaryAddr == "" {
					primaryAddr = v
				}
				if v := unit.PrimaryAddressForFamily(true); v != "" && primaryAddrV6 == "" {
					primaryAddrV6 = v
				}
				if v := unit.PreferredAddressForFamily(false); v != "" && preferredAddr == "" {
					preferredAddr = v
				}
				if v := unit.PreferredAddressForFamily(true); v != "" && preferredAddrV6 == "" {
					preferredAddrV6 = v
				}
			}
			bondMTU := ifCfg.MTU
			if unitMTU > 0 && (bondMTU == 0 || unitMTU < bondMTU) {
				bondMTU = unitMTU
			}
			result.ManagedInterfaces = append(result.ManagedInterfaces, networkd.InterfaceConfig{
				Name:               bondName,
				IsBond:             true,
				BondMode:           "active-backup",
				Addresses:          addrs,
				PrimaryAddress:     primaryAddr,
				PrimaryAddressV6:   primaryAddrV6,
				PreferredAddress:   preferredAddr,
				PreferredAddressV6: preferredAddrV6,
				Description:        ifCfg.Description,
				MTU:                bondMTU,
				VRFName:            config.ManagementVRFDeviceName,
			})
		}
		// Member interfaces: .network with Bond= referencing the bond
		for _, member := range ifCfg.FabricMembers {
			memberName := config.LinuxIfName(member)
			if seen[memberName] {
				continue
			}
			seen[memberName] = true
			var mac string
			if iface, err := result.cachedInterfaceByName(memberName); err == nil {
				mac = iface.HardwareAddr.String()
			}
			result.ManagedInterfaces = append(result.ManagedInterfaces, networkd.InterfaceConfig{
				Name:       memberName,
				MACAddress: mac,
				BondMaster: bondName,
			})
		}
	}
}

// buildBridgeDomainModels emits bridge .netdev/.network entries for each bridge
// domain and sets BridgeMaster on its configured bridge-domain members (both
// explicit bd.Members and `family bridge` VLAN/access members, #11387/#20005).
func buildBridgeDomainModels(cfg *config.Config, result *CompileResult, seen map[string]bool) {
	memberToBridge := make(map[string]string)
	for _, m := range bridgeDomainMemberVLANs(cfg) {
		memberToBridge[m.subName] = m.bridge
	}
	accessMemberToBridge := bridgeDomainAccessMembers(cfg)

	for bdIdx, bd := range cfg.BridgeDomains {
		if bd == nil {
			continue
		}
		bridgeName := "br-" + bd.Name
		if seen[bridgeName] {
			continue
		}
		seen[bridgeName] = true

		// Collect IRB addresses from the referenced interface unit
		var addrs []string
		var primaryAddr, primaryAddrV6, preferredAddr, preferredAddrV6 string
		mtu := 0
		dhcpv4, dhcpv6, dadDisable := false, false, false
		if bd.RoutingInterface != "" {
			// Parse "irb.N" to get unit number
			parts := strings.SplitN(bd.RoutingInterface, ".", 2)
			if len(parts) == 2 {
				irbName := parts[0] // "irb"
				unitNum, _ := strconv.Atoi(parts[1])
				if irbCfg, ok := cfg.Interfaces.Interfaces[irbName]; ok && irbCfg != nil {
					if unit, ok := irbCfg.Units[unitNum]; ok && unit != nil && !unit.Disable {
						addrs = unit.Addresses
						// #15944 H4-04: carry the IRB unit's MTU,
						// per-family primary/preferred, DHCP and
						// DAD-disable onto the bridge model. The
						// previous shape emitted only addresses, so
						// those settings silently never reached
						// networkd for `br-<bd>`.
						mtu = unit.MTU
						if mtu == 0 {
							mtu = irbCfg.MTU
						}
						primaryAddr = unit.PrimaryAddressForFamily(false)
						primaryAddrV6 = unit.PrimaryAddressForFamily(true)
						preferredAddr = unit.PreferredAddressForFamily(false)
						preferredAddrV6 = unit.PreferredAddressForFamily(true)
						dhcpv4 = unit.DHCP
						dhcpv6 = unit.DHCPv6
						dadDisable = unit.DADDisable
					}
				}
			}
		}

		// #20005: stamp the shared deterministic BVI MAC (matching userspace-dp's
		// BridgeDomainSnapshot.BviMAC) onto br-<bd> so failover GARP/NA frames
		// never advertise a random per-node kernel bridge MAC.
		var bridgeMAC string
		if bd.RoutingInterface != "" || bd.BviMAC != "" {
			bridgeMAC = config.BridgeDomainEffectiveBVIMAC(bd, bdIdx)
		}

		result.ManagedInterfaces = append(result.ManagedInterfaces, networkd.InterfaceConfig{
			Name:               bridgeName,
			MACAddress:         bridgeMAC,
			IsBridge:           true,
			Addresses:          addrs,
			PrimaryAddress:     primaryAddr,
			PrimaryAddressV6:   primaryAddrV6,
			PreferredAddress:   preferredAddr,
			PreferredAddressV6: preferredAddrV6,
			MTU:                mtu,
			DHCPv4:             dhcpv4,
			DHCPv6:             dhcpv6,
			Disable:            false,
			DADDisable:         dadDisable,
		})
	}

	// Attach configured bridge-domain VLAN/access member netdevs. Passing non-IP
	// frames to the kernel remains necessary for ARP/LLDP; this allowlist is
	// what bounds the kernel bridge's L2 flood domain (#11387/#20005).
	for i, mi := range result.ManagedInterfaces {
		if bridge, ok := accessMemberToBridge[mi.Name]; ok {
			result.ManagedInterfaces[i].BridgeMaster = bridge
			continue
		}
		if !isConfiguredVLANSubInterface(mi.Name, cfg) {
			continue
		}
		if bridge, ok := memberToBridge[mi.Name]; ok {
			result.ManagedInterfaces[i].BridgeMaster = bridge
		}
	}
}

// bridgeDomainAccessMembers maps untagged `family bridge` access-mode member
// Linux netdevs to their unambiguous owning "br-<bd>" bridge (#20005).
func bridgeDomainAccessMembers(cfg *config.Config) map[string]string {
	if cfg == nil || len(cfg.BridgeDomains) == 0 || cfg.Interfaces.Interfaces == nil {
		return nil
	}
	vidDomain, ambiguousVID := bridgeDomainVIDOwners(cfg.BridgeDomains)
	rethToPhysical := cfg.RethToPhysical()
	out := make(map[string]string)
	for ifName, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil || ifc.Disable {
			continue
		}
		effective := ifc
		memberBase := ifName
		if ifc.RedundantParent != "" {
			if localPhys, ok := rethToPhysical[ifc.RedundantParent]; ok && localPhys != ifName {
				continue
			}
			if parent := cfg.Interfaces.Interfaces[ifc.RedundantParent]; parent != nil {
				if parent.Disable {
					continue
				}
				effective = parent
			}
		} else if physical, ok := rethToPhysical[ifName]; ok {
			memberBase = physical
		}
		if effective.TaggingEnabled() {
			continue
		}
		for _, u := range effective.Units {
			if u == nil || u.Disable || !u.FamilyBridge || u.BridgeMode != "access" {
				continue
			}
			for _, vid := range u.BridgeVLANMembers {
				if vid < 1 || vid > 4094 || ambiguousVID[vid] {
					continue
				}
				if bdName, ok := vidDomain[vid]; ok {
					out[config.LinuxIfName(memberBase)] = "br-" + bdName
					break
				}
			}
		}
	}
	return out
}

// fillRoutingInstanceVRFNames fills an empty networkd VRFName for every
// managed row the daemon binds to a non-forwarding, non-reserved
// routing-instance VRF. List members and explicit tunnel stanza owners share
// this post-build pass so their rows render KeepMaster=yes and networkd no
// longer releases them from vrf-<ri> when their own files change (#18605).
// Existing names always win; dual claims and retained quarantined conflicts
// remain excluded.
func fillRoutingInstanceVRFNames(cfg *config.Config, result *CompileResult) {
	if cfg == nil || result == nil || len(result.ManagedInterfaces) == 0 {
		return
	}
	tunnelNames := cfg.TunnelNameMap()
	excluded := config.RoutingInstanceDualClaimedLinuxNames(cfg, tunnelNames)
	if excluded == nil {
		excluded = make(map[string]bool)
	}
	for _, conflict := range cfg.QuarantinedRIMemberDeviceConflicts {
		if conflict.LinuxName != "" {
			excluded[conflict.LinuxName] = true
		}
	}
	// The conflict helper includes both list and explicit tunnel stanza claims;
	// repeated claims by the same instance stay eligible.

	vrfByLinuxName := make(map[string]string)
	vrfByInstance := make(map[string]string)
	for _, ri := range cfg.RoutingInstances {
		if ri == nil || ri.Name == "" || ri.InstanceType == "forwarding" ||
			config.IsReservedRoutingInstanceName(ri.Name) {
			continue
		}
		vrfName := routing.VRFDeviceName(ri.Name)
		if vrfName == "" {
			continue
		}
		vrfByInstance[ri.Name] = vrfName
		for _, linuxName := range config.RoutingInstanceMemberLinuxNamesForInstance(cfg, tunnelNames, ri) {
			if linuxName == "" || excluded[linuxName] {
				continue
			}
			if _, exists := vrfByLinuxName[linuxName]; !exists {
				vrfByLinuxName[linuxName] = vrfName
			}
		}
	}
	// Explicit tunnel routing-instance stanzas are independent bind owners,
	// even when no RI interface list names them. Same-RI list+stanza claims are
	// harmless; conflicting owners were removed by excluded above.
	addTunnelClaim := func(tc *config.TunnelConfig) {
		if tc == nil || tc.Name == "" || tc.RoutingInstance == "" || excluded[tc.Name] {
			return
		}
		vrfName := vrfByInstance[tc.RoutingInstance]
		if vrfName == "" {
			return
		}
		if _, exists := vrfByLinuxName[tc.Name]; !exists {
			vrfByLinuxName[tc.Name] = vrfName
		}
	}
	for _, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil {
			continue
		}
		// Unit tunnel stanzas take precedence over the interface stanza on
		// the same Linux device. Process units first and suppress only that
		// device's parent claim. Conflicting unit claims are already filtered.
		parentTunnelOverridden := false
		for _, unit := range ifc.Units {
			if unit == nil || unit.Tunnel == nil {
				continue
			}
			if ifc.Tunnel != nil && unit.Tunnel.Name == ifc.Tunnel.Name {
				parentTunnelOverridden = true
			}
			addTunnelClaim(unit.Tunnel)
		}
		if ifc.Tunnel != nil && !parentTunnelOverridden {
			addTunnelClaim(ifc.Tunnel)
		}
	}
	for i := range result.ManagedInterfaces {
		row := &result.ManagedInterfaces[i]
		if row.VRFName != "" || row.Name == "" || excluded[row.Name] {
			continue
		}
		if vrfName := vrfByLinuxName[row.Name]; vrfName != "" {
			row.VRFName = vrfName
		}
	}
}

// stripUnmanagedInterfaces discovers all system interfaces and marks unconfigured
// ones unmanaged: bring them down and remove non-link-local addresses so traffic
// cannot leak through an unconfigured path. Daemon-owned devices, the #1922
// protected set, (#1956) leave-alone unmapped NICs, and interfaces owned by a
// matching external networkd file are skipped; stale bonds are deleted first
// (#12135).
func stripUnmanagedInterfaces(
	cfg *config.Config,
	result *CompileResult,
	seen map[string]bool,
	externalNetwork networkd.ExternalMatchSet,
) {
	// Discover all system interfaces and mark unconfigured ones as unmanaged.
	// Unmanaged interfaces are brought down and have addresses removed to
	// prevent traffic leaking through unconfigured paths.
	//
	// Skip interfaces created by the daemon itself (VRFs, tunnels, bridges).
	daemonOwned := make(map[string]bool)
	daemonOwned[config.ManagementVRFDeviceName] = true // implicit management VRF for fxp*/fab*
	for _, ri := range cfg.RoutingInstances {
		if ri.InstanceType != "forwarding" {
			daemonOwned["vrf-"+ri.Name] = true
		}
	}
	for name, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil {
			continue
		}
		if ifc.Tunnel != nil {
			daemonOwned[ifc.Tunnel.Name] = true
		}
		// Per-unit tunnel interfaces
		for _, unit := range ifc.Units {
			if unit.Tunnel != nil {
				daemonOwned[unit.Tunnel.Name] = true
			}
		}
		if len(ifc.FabricMembers) > 0 {
			daemonOwned[name] = true
		}
		// IPVLAN fabric overlays (fab0, fab1) are daemon-created.
		if ifc.LocalFabricMember != "" {
			daemonOwned[config.LinuxIfName(name)] = true
		}
	}
	for _, bd := range cfg.BridgeDomains {
		daemonOwned["br-"+bd.Name] = true
	}

	// #1922 Item 4 protected set: the management lifeline / fxp0 / explicit
	// management-interface leaf are NEVER brought down or address-stripped by
	// the unmanaged strip, EVEN on an empty/absent/rolled-back config. The
	// set is resolved by the daemon (config-independent, lives in the
	// reconcile path) and merged into the skip map here. OQ-D resolution:
	// the interface is auto-EXEMPTED from the dataplane claim (skipped from
	// the unmanaged strip), while normal mgmt-zone policy still applies when
	// the operator assigns it to a zone in the config. nil resolver (unit
	// tests / non-daemon) leaves pre-#1922 behavior unchanged.
	if protectedInterfaceResolver != nil {
		for name := range protectedInterfaceResolver() {
			if name != "" {
				daemonOwned[name] = true
			}
		}
	}

	// #1956: in device-map mode with unmapped-interface-policy leave-alone
	// (the bare-metal default), NICs that are neither mapped nor protected
	// are INVISIBLE to xpf — never marked Unmanaged, never address-stripped,
	// never brought down. This is the F2 fix: a real host has NICs xpf must
	// not touch (BMC/IPMI shared NIC, storage fabric, the admin's own mgmt
	// path). manage-down reproduces today's claim-all for operators who DO
	// want xpf to own the whole box.
	leaveAloneUnmapped := false
	mappedLinuxNames := make(map[string]bool)
	if dm := cfg.Chassis.DeviceMap; dm.Active() {
		if dm.EffectiveUnmappedPolicy() == config.DeviceMapPolicyLeaveAlone {
			leaveAloneUnmapped = true
		}
		for _, e := range dm.Entries {
			mappedLinuxNames[config.LinuxIfName(e.LogicalName)] = true
		}
	}
	configured := make(map[string]bool, len(seen))
	for name, ok := range seen {
		if ok {
			configured[name] = true
		}
	}
	protectedParents := buildProtectedVLANParents(cfg, daemonOwned)
	flexibleParents := buildFlexibleTaggingParents20107(cfg)
	allIfaces, _ := interfaceLister()
	staleDeletedQinQ, emptiedQinQOuters := sweepStaleStackedQinQInnerChildren20107(
		allIfaces, result, configured, seen, daemonOwned, protectedParents,
		flexibleParents, leaveAloneUnmapped, mappedLinuxNames, externalNetwork,
	)
	liveIfaces := filterRemainingIfaces20107(allIfaces, staleDeletedQinQ)
	for _, iface := range liveIfaces {
		name := iface.Name
		// Skip loopback, already-managed, and daemon-created interfaces
		if name == "lo" || seen[name] || daemonOwned[name] {
			continue
		}
		// Delete stale xpf-created VLAN and childless QinQ carrier links of
		// managed parents (#19454, #20107) while leaving protected, externally
		// matched, and non-xpf dotted children untouched.
		if handleDottedUnmanagedCandidate(
			iface, liveIfaces, result, configured, seen, protectedParents,
			flexibleParents, emptiedQinQOuters, leaveAloneUnmapped, mappedLinuxNames, externalNetwork,
		) {
			continue
		}
		// #1956 leave-alone: skip any NIC that is not a mapped logical name
		// (mapped-but-unconfigured NICs still fall through to the normal
		// unmanaged handling so a mapped-but-not-in-a-zone NIC is brought
		// down as before; only genuinely UNMAPPED NICs are left alone).
		if leaveAloneUnmapped && !mappedLinuxNames[name] {
			continue
		}
		mac := iface.HardwareAddr.String()
		if mac == "" {
			continue
		}

		// If this is a daemon-created bond/RETH that's no longer in config,
		// delete the device entirely rather than marking it unmanaged.
		nl, err := result.cachedLinkByIndex(iface.Index)
		if err != nil {
			continue
		}
		if _, isBond := nl.(*netlink.Bond); isBond {
			if err := linkDelete(nl); err == nil {
				slog.Info("deleted stale bond device", "name", name)
			} else {
				slog.Warn("failed to delete stale bond", "name", name, "err", err)
			}
			continue
		}
		permMAC := linkPermMAC(nl)
		if externalNetwork.MatchesWithPermMAC(name, mac, permMAC) {
			slog.Debug("leaving externally managed interface untouched", "name", name)
			continue
		}

		seen[name] = true
		result.ManagedInterfaces = append(result.ManagedInterfaces, networkd.InterfaceConfig{
			Name:                name,
			MACAddress:          mac,
			PermanentMACAddress: permMAC,
			Unmanaged:           true,
		})

		// Bring down and remove all non-link-local addresses immediately.
		// The networkd .network file with ActivationPolicy=always-down
		// ensures it stays down across reboots.
		addrs, _ := netlink.AddrList(nl, netlink.FAMILY_ALL)
		for i := range addrs {
			if addrs[i].IP.IsLinkLocalUnicast() || addrs[i].IP.IsLinkLocalMulticast() {
				continue
			}
			if err := netlink.AddrDel(nl, &addrs[i]); err == nil {
				slog.Info("removed address from unmanaged interface",
					"addr", addrs[i].IPNet, "name", name)
			}
		}
		if err := netlink.LinkSetDown(nl); err == nil {
			slog.Info("brought down unmanaged interface", "name", name)
		}
	}
}

// linkPermMAC returns the netlink-reported permanent (factory) MAC address for
// nl, or "" when unavailable (virtual devices or older kernels, #20693).
func linkPermMAC(nl netlink.Link) string {
	if nl == nil || nl.Attrs() == nil || len(nl.Attrs().PermHWAddr) == 0 {
		return ""
	}
	return nl.Attrs().PermHWAddr.String()
}

// applyTunnelHostInbound auto-adds HOST_INBOUND_GRE to any security zone
// whose interface carries a configured GRE tunnel's source IP. When a GRE
// tunnel is configured the outer encapsulated packets must reach the
// kernel for decapsulation; without this flag the zone's host-inbound
// policy blocks outer GRE (protocol 47) because it is not explicitly
// listed as a system-service.
//
// Extracted from compileZones as a pure, netlink-free seam (the rest of
// compileZones reconciles host interfaces via netlink and is not
// unit-testable). nil zone / interface map values are skipped: a nil
// *config.ZoneConfig or *config.InterfaceConfig slot is reachable on the
// tolerant/programmatic and HA-peer-sync config paths (#3499, sibling of
// #3492/#3496 — the nil-slot invariant the dataplane SSOT already
// defends, e.g. userspace/zones.go). Without the guards the zone.Interfaces
// and zone.HostInboundTraffic derefs panic the apply-path reconcile.
func applyTunnelHostInbound(dp DataPlane, cfg *config.Config, result *CompileResult) {
	autoFlags := make(map[string]uint32) // zone name → extra flags
	excludedZones := config.ZoneQuarantineExclusionsForConfig(cfg)
	quarantinedInterfaces := config.QuarantinedZoneInterfaceKeys(cfg)
	for _, ifCfg := range cfg.Interfaces.Interfaces {
		if ifCfg == nil {
			continue
		}
		tunnels := []*config.TunnelConfig{}
		if ifCfg.Tunnel != nil {
			tunnels = append(tunnels, ifCfg.Tunnel)
		}
		for _, unit := range ifCfg.Units {
			if unit.Tunnel != nil {
				tunnels = append(tunnels, unit.Tunnel)
			}
		}
		for _, tun := range tunnels {
			if tun.Source == "" {
				continue
			}
			srcIP := net.ParseIP(tun.Source)
			if srcIP == nil {
				continue
			}
			var flag uint32
			if tun.Mode == config.TunnelModeGRE || tun.Mode == config.TunnelModeIP6GRE || tun.Mode == config.TunnelModeUnset {
				flag = HostInboundGRE
			}
			if flag == 0 {
				continue
			}
			// Find which zone's interface carries this tunnel source IP.
			for zoneName, zone := range cfg.Security.Zones {
				if _, excluded := excludedZones[zoneName]; excluded {
					continue
				}
				if zone == nil {
					continue
				}
				for _, ifRef := range zone.Interfaces {
					if zoneInterfaceQuarantined13164(cfg, ifRef, quarantinedInterfaces) {
						continue
					}
					_, cn, un, _ := resolveInterfaceRef(ifRef, cfg)
					ic, ok := cfg.Interfaces.Interfaces[cn]
					if !ok || ic == nil {
						continue
					}
					u, ok := ic.Units[un]
					if !ok {
						continue
					}
					for _, addr := range u.Addresses {
						ip, _, err := net.ParseCIDR(addr)
						if err != nil {
							continue
						}
						if ip.Equal(srcIP) {
							autoFlags[zoneName] |= flag
						}
					}
				}
			}
		}
	}
	for zoneName, flags := range autoFlags {
		zid, ok := result.ZoneIDs[zoneName]
		if !ok {
			continue
		}
		zone := cfg.Security.Zones[zoneName]
		if zone == nil {
			continue
		}
		// Rebuild the full ZoneConfig exactly as programZoneMaps did
		// (ZoneID, ScreenProfileID, host-inbound, TCPRst) so the full-entry
		// SetZoneConfig overwrite does not zero ZoneID/ScreenProfileID
		// (#15765). buildZoneConfig already skips the screen lookup for
		// DroppedEnforcementChild zones and resolves missing profiles to 0
		// (#17316); quarantined/poisoned zones are excluded above via
		// excludedZones, so this never resurrects one.
		zc := buildZoneConfig(zone, zoneName, zid, result)
		if zc.HostInbound&flags != flags {
			zc.HostInbound |= flags
			dp.SetZoneConfig(zid, zc)
			slog.Info("auto-added host-inbound for tunnel transport",
				"zone", zoneName, "flags", fmt.Sprintf("0x%x", flags))
		}
	}
}

func compileScreenProfiles(dp DataPlane, cfg *config.Config, result *CompileResult) error {
	var maxScreenID uint32
	for name, profile := range cfg.Security.Screen {
		sid, ok := result.screenIDs[name]
		if !ok {
			continue
		}

		sc := buildScreenConfig(
			profile,
			cfg.Security.Flow.SynFloodProtectionMode == "syn-cookie",
		)

		if err := dp.SetScreenConfig(uint32(sid), sc); err != nil {
			return fmt.Errorf("set screen config %s (id=%d): %w", name, sid, err)
		}
		if uint32(sid) > maxScreenID {
			maxScreenID = uint32(sid)
		}

		slog.Info("screen profile compiled",
			"name", name, "id", sid,
			"flags", fmt.Sprintf("0x%x", sc.Flags),
			"syn_thresh", sc.SynFloodThresh,
			"icmp_thresh", sc.ICMPFloodThresh,
			"udp_thresh", sc.UDPFloodThresh)
	}

	// Zero screen config entries above the highest used ID.
	dp.ZeroStaleScreenConfigs(maxScreenID)

	return nil
}

func buildScreenConfig(profile *config.ScreenProfile, synCookie bool) ScreenConfig {
	var sc ScreenConfig

	if profile == nil {
		return sc
	}

	if profile.TCP.Land {
		sc.Flags |= ScreenLandAttack
	}
	if profile.TCP.SynFin {
		sc.Flags |= ScreenTCPSynFin
	}
	if profile.TCP.NoFlag {
		sc.Flags |= ScreenTCPNoFlag
	}
	if profile.TCP.FinNoAck {
		sc.Flags |= ScreenTCPFinNoAck
	}
	if profile.TCP.WinNuke {
		sc.Flags |= ScreenWinNuke
	}
	if profile.TCP.SynFrag {
		sc.Flags |= ScreenSynFrag
	}
	if profile.IP.TearDrop {
		sc.Flags |= ScreenTearDrop
	}
	if profile.TCP.SynFlood != nil {
		// SYN-flood screening is armed whenever the operator configures
		// `tcp syn-flood`, even without an explicit attack-threshold. The
		// config compiler seeds the Junos default (200 SYN seg/s) at parse
		// time (defaultSynFloodAttackThreshold in pkg/config); this gate is
		// defensive so a SynFloodConfig that reaches the dataplane with a
		// zero/unset attack-threshold still arms the screen (and syn-cookie)
		// at the default rather than silently disabling protection (#3024).
		sc.Flags |= ScreenSynFlood
		thresh := profile.TCP.SynFlood.AttackThreshold
		if thresh <= 0 {
			thresh = defaultSynFloodAttackThreshold
		}
		sc.SynFloodThresh = uint32(thresh)
		if profile.TCP.SynFlood.SourceThreshold > 0 {
			sc.SynFloodSrcThresh = uint32(profile.TCP.SynFlood.SourceThreshold)
		}
		if profile.TCP.SynFlood.DestinationThreshold > 0 {
			sc.SynFloodDstThresh = uint32(profile.TCP.SynFlood.DestinationThreshold)
		}
		if profile.TCP.SynFlood.Timeout > 0 {
			sc.SynFloodTimeout = uint32(profile.TCP.SynFlood.Timeout)
		}
		if synCookie {
			sc.Flags |= ScreenSynCookie
		}
	}
	if profile.ICMP.PingDeath {
		sc.Flags |= ScreenPingOfDeath
	}
	if profile.ICMP.FloodThreshold > 0 {
		sc.Flags |= ScreenICMPFlood
		sc.ICMPFloodThresh = uint32(profile.ICMP.FloodThreshold)
	}
	if profile.IP.SourceRouteOption {
		sc.Flags |= ScreenIPSourceRoute
	}
	if profile.UDP.FloodThreshold > 0 {
		sc.Flags |= ScreenUDPFlood
		sc.UDPFloodThresh = uint32(profile.UDP.FloodThreshold)
	}
	if profile.TCP.PortScanThreshold > 0 {
		sc.Flags |= ScreenPortScan
		sc.PortScanThresh = uint32(profile.TCP.PortScanThreshold)
	}
	if profile.IP.IPSweepThreshold > 0 {
		sc.Flags |= ScreenIPSweep
		sc.IPSweepThresh = uint32(profile.IP.IPSweepThreshold)
	}
	if profile.LimitSession.SourceIPBased > 0 {
		sc.Flags |= ScreenSessionLimitSrc
		sc.SessionLimitSrc = uint32(profile.LimitSession.SourceIPBased)
	}
	if profile.LimitSession.DestinationIPBased > 0 {
		sc.Flags |= ScreenSessionLimitDst
		sc.SessionLimitDst = uint32(profile.LimitSession.DestinationIPBased)
	}

	return sc
}
