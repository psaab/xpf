package userspace

import (
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

// Keep logical-only synthetic ifindexes in a high private range so they do
// not collide with kernel-assigned ifindexes in practical deployments, while
// remaining positive int32 values for protocol compatibility.
//
// These bounds are package vars (not consts) ONLY so a test can temporarily
// shrink the window to drive the range-exhaustion path through the real
// buildInterfaceSnapshots caller (#5557); production never mutates them and the
// initial values are identical to the pre-#5557 constants.
var (
	syntheticInterfaceIfindexMin = 1 << 30
	syntheticInterfaceIfindexMax = (1 << 30) + (1 << 20) - 1
)

// syntheticIfindexExhausted is the sentinel syntheticLogicalIfindex returns
// when the whole synthetic range is already claimed. It is a negative value so
// it can never be mistaken for a real (positive) ifindex; the caller skips the
// affected unit and logs rather than crashing the daemon (#5557).
const syntheticIfindexExhausted = -1

// SyntheticLogicalIfindexForUnit returns the synthetic logical-only ifindex
// for unitName/vlanID allocated from the caller's shared used-set (#17876).
// The snapshot builder mints every unit of a build from ONE shared set
// (sorted interface/unit order), so a unit whose FNV-1a initial slot collides
// with an earlier unit is displaced to the next free slot. A caller deriving
// folds must allocate from a shared set in the same order; a fresh-set probe
// returns the initial (undisplaced) index for every unit, so two colliding
// units fold onto each other's index — a confidently wrong NAT scope, not the
// unknown sentinel. Production minting still goes through
// buildInterfaceSnapshots; this variant exists for the daemon's NAT-scope
// folder, which must key the builder-assigned values.
func SyntheticLogicalIfindexForUnit(unitName string, vlanID int, used map[int]struct{}) int {
	return syntheticLogicalIfindex(unitName, vlanID, used)
}

// syntheticLogicalIfindex assigns a unique logical-only ifindex from the
// private synthetic range. It returns syntheticIfindexExhausted (a
// negative sentinel) when every slot in the range is already used — an
// exhaustion that is unreachable in practice (it needs >1<<20 logical-only
// VLAN units on one box) but must degrade gracefully instead of panicking
// and crash-looping the daemon (#5557).
func syntheticLogicalIfindex(name string, vlanID int, used map[int]struct{}) int {
	if used == nil {
		used = make(map[int]struct{})
	}
	const fnvOffset = uint32(2166136261)
	const fnvPrime = uint32(16777619)
	hash := fnvOffset
	for _, b := range []byte(fmt.Sprintf("%s/%d", name, vlanID)) {
		hash ^= uint32(b)
		hash *= fnvPrime
	}
	span := syntheticInterfaceIfindexMax - syntheticInterfaceIfindexMin + 1
	start := syntheticInterfaceIfindexMin + int(hash%uint32(span))
	for offset := 0; offset < span; offset++ {
		candidate := syntheticInterfaceIfindexMin + ((start - syntheticInterfaceIfindexMin + offset) % span)
		if _, exists := used[candidate]; exists {
			continue
		}
		used[candidate] = struct{}{}
		return candidate
	}
	slog.Error("userspace snapshot: exhausted synthetic ifindex range; skipping logical-only unit",
		"name", name,
		"vlan", vlanID,
		"hash", hash,
		"tried", span,
		"range_min", syntheticInterfaceIfindexMin,
		"range_max", syntheticInterfaceIfindexMax,
	)
	return syntheticIfindexExhausted
}

func shouldUseLogicalOnlyParentBoundRethVLAN(cfg *config.Config, ifName string, unit *config.InterfaceUnit, childIfindex int, parentIfindex int) bool {
	if cfg == nil || unit == nil || childIfindex > 0 || parentIfindex <= 0 || unit.VlanID <= 0 {
		return false
	}
	phys, ok := cfg.ResolveRethBase(ifName)
	return ok && config.LinuxIfName(phys) != config.LinuxIfName(ifName)
}

// userspaceBindTargetNetdev returns the Linux netdev that the userspace
// dataplane's AF_XDP socket actually binds to for a snapshot interface.
// This is the SINGLE SOURCE OF TRUTH on the Go control plane for the
// VLAN-unit binding contract (#2917).
//
// A VLAN sub-interface (e.g. reth0.80 → Linux netdev `ge-0-0-2.80`) is a
// SOFTWARE netdev with no hardware RX queues of its own: its VLAN-tagged
// frames are delivered on the PHYSICAL PARENT's hardware queues
// (`ge-0-0-2`) and the kernel demuxes the tag. Zero-copy AF_XDP therefore
// MUST bind the parent physical netdev, never the `.80` unit netdev (which
// would fail or fall back to copy/generic and, in the queue planner,
// collapse the per-interface queue_count to its lone software queue — the
// #3091 single-worker regression).
//
// This rule mirrors the Rust planner's `vlan_child_parent_netdev`
// (`userspace-dp/src/server/helpers.rs`) EXACTLY: redirect to the parent
// only when the row is a distinct VLAN child (VLANID != 0, a non-empty
// ParentLinuxName, and a parent netdev that differs from the row's own
// netdev). For a physical interface or a non-VLAN unit the parent and own
// netdev are the same netdev, so the bind target is the row's own
// LinuxName — identical to what `replan_queues` pushes as a candidate. The
// two planes MUST stay in lock-step; the cross-plane parity test in
// snapshot_allowlist_test.go and the Rust SSOT test in main_tests.rs guard
// against re-divergence.
func userspaceBindTargetNetdev(iface InterfaceSnapshot) string {
	if iface.VLANID != 0 && iface.ParentLinuxName != "" && iface.ParentLinuxName != iface.LinuxName {
		return iface.ParentLinuxName
	}
	return iface.LinuxName
}

// UserspaceBoundLinuxInterfaces returns the deduplicated, sorted set of
// Linux interface names that the userspace dataplane will bind AF_XDP
// sockets to for the given compiled config. This is the authoritative
// allowlist used by the D3 RSS indirection path (#797) so that we only
// reshape RSS on interfaces we actually steer into AF_XDP workers —
// siblings like a spare mlx5 PF or a management netdev must not be
// touched.
//
// Scope mirrors buildUserspaceIngressIfindexes() and
// userspaceSkipsIngressInterface(): include zoned non-tunnel interfaces
// excluding fxp*, em*, fab* and lo0 by interface identity, and RETH member
// children — and, since #6691 round 8, excluding a row whose AF_XDP bind
// TARGET is a netdev EVERY owning row was refused for (a VLAN child
// redirecting onto an excluded parent); zone names (`mgmt`/`control`) do not
// filter data NICs (#10308). Plus every fabric's parent member (fab0/fab1
// themselves are IPVLAN overlays and are excluded above, but their physical
// parent is where AF_XDP binds). For zoned VLAN units whose parent is the
// physical interface, we emit the parent Linux name — that is the netdev the
// AF_XDP socket actually binds to.
//
// Returns nil on nil config, on a snapshot-build error (#2514), and on any
// xfrm-device dump error: a hard failure (#12580) or an interrupted dump
// (#12710) is incomplete evidence, so this permission list cannot establish
// that an omitted live xfrmi is an ordinary NIC. Known partial links remain
// available to snapshot classification, but the allowlist degrades to nil.
// Never returns an error.
func UserspaceBoundLinuxInterfaces(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	ucfg := deriveUserspaceConfig(cfg)
	// Reuse the REAL builder so this stays in lock-step with binding logic.
	//
	// It does NOT skip ifindex resolution — an earlier revision said "build a
	// snapshot without depending on ifindex resolution", and that is false of
	// the code: buildSnapshot runs buildLinkSnapshot for every row and unit
	// exactly as the apply path does. What is true is weaker and is the only
	// thing the allowlist relies on: the RESULT is keyed by Linux NAME (what
	// `ethtool` consumes), so an unresolvable ifindex does not by itself drop
	// an entry here the way it would from the ingress map.
	// #2514: buildSnapshot can return an error (e.g. an unresolvable
	// address-book content-ID collision). This is a best-effort allowlist
	// derivation, so on error we degrade to nil rather than propagating —
	// the real apply path (ApplyConfig) surfaces the same error to the
	// operator and rejects the commit.
	snap, err := buildSnapshot(cfg, ucfg, 0, 0)
	if err != nil || snap == nil {
		return nil
	}
	// #12580: a hard xfrm dump failure degrades the same way, but unlike the
	// build error above it does NOT fail the apply — the apply snapshot keeps
	// its configuration-ownership fallback (sampleLiveXfrmNetdevs) — so the
	// commit SUCCEEDS while every consumer of this list does nothing: RSS
	// reshape and the kill-switch restore, coalescence, and the released-NIC
	// hand-back. Nothing retries them before the next apply. The sampler's
	// ERROR names only the ingress fallback, so this WARN is the operator's
	// only record that NIC tuning was skipped.
	if snap.xfrmDumpFailed {
		slog.Warn("userspace: xfrm netdev dump failed; NIC tuning allowlist withheld "+
			"for this apply: RSS indirection (reshape and kill-switch restore), "+
			"interrupt coalescence and released-NIC hand-back are skipped until the "+
			"next config apply",
			"issue", "#12580")
		return nil
	}
	seen := make(map[string]struct{})
	out := make([]string, 0)
	add := func(name string) {
		if name == "" {
			return
		}
		if _, ok := seen[name]; ok {
			return
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	// #6691 round 9: this builder takes its OWN sample of the kernel's xfrm
	// devices (buildSnapshot -> buildInterfaceSnapshots -> liveXfrmNetdevs), a
	// DIFFERENT instant from the applied snapshot's. Its daemon call sites
	// (daemon_apply_tail.go, daemon_run_naming.go) hold only a *config.Config,
	// so the sample cannot be inherited without changing the exported contract
	// — and the honest thing is to say so and make the disagreement safe rather
	// than claim it is impossible. Measured before this round: with an xfrm
	// device visible to the applied build and gone by this one, the allowlist
	// re-admitted the xfrmi that the ingress map had correctly excluded.
	//
	// Safe here means: an entry in this list is permission to RESHAPE a NIC's
	// RSS table and pin its coalescing, so the conservative answer to any doubt
	// is to name FEWER netdevs, never more. That is what the degrade-to-nil above
	// does for a build error and any xfrm dump error. Known devices from an
	// interrupted dump remain excluded in the snapshot, but its absence cannot
	// safely admit an unlisted device: this list grants permission to reshape
	// RSS, and an omitted stale xfrmi was measured re-entering it. #12710
	// therefore withholds the whole list until a complete dump.
	refused := buildUserspaceRefusedNetdevs(snap)
	for _, iface := range snap.Interfaces {
		if iface.Zone == "" || userspaceSkipsIngressInterface(iface) {
			continue
		}
		// #2917: resolve the AF_XDP bind target through the single
		// VLAN-unit binding contract (userspaceBindTargetNetdev), which
		// mirrors the Rust planner's vlan_child_parent_netdev rule
		// exactly. A VLAN sub-interface binds its physical PARENT netdev;
		// everything else binds its own netdev.
		//
		// #6691 round 8: that redirect is the second way an excluded netdev
		// re-enters an adjudicated set. This allowlist is NAME-keyed, so it is
		// asked by name — under `bind-interface st10` plus a zoned
		// `st10 unit 5 vlan-id 100`, the child's bind target is the string
		// "st10" and the allowlist measured at head contained it. The refusal
		// is only reachable through the redirect: for a non-VLAN row the bind
		// target is the row's OWN netdev, which its own row already passed the
		// predicate for.
		bindTarget := userspaceBindTargetNetdev(iface)
		if refused.refusesName(bindTarget) {
			continue
		}
		add(bindTarget)
	}
	for _, fab := range snap.Fabrics {
		// #6691 round 9: the fabric loop asks the refused index too. Round 8
		// left it unconditional and recorded "not reachable for a secure
		// tunnel", on the ground that compiler_derivations.go resolves
		// LocalFabricMember only for a member with an FPC slot, so an `st*`
		// member yields no fabric row. That reasoning asked the PRE-round-8
		// question — when the exclusion was keyed on the ref's NAME.
		//
		// Round 8's kernel-kind half classifies by DEVICE KIND, so it refuses
		// an xfrm device WHATEVER it is called, including a slot-shaped
		// `ge-0/0/0` created or renamed out of band. That name IS a legal
		// fabric member. Measured: with `fab0 fabric-options member-interfaces
		// ge-0/0/0` and `ge-0-0-0` reporting kernel kind `xfrm`, the refused
		// index held name{ge-0-0-0} and ifx{20} while this loop put ge-0-0-0
		// straight back into the allowlist and the sibling loop in
		// maps_sync.go put 20 back into the ingress set. The reachability was
		// created by this PR's own change, so it is this PR's to close.
		//
		// This does NOT filter the ORDINARY fabric: fab0/fab1 are IPVLAN
		// overlays excluded on their own row, and their physical parent is a
		// data NIC that no exclusion class names, so it is not in the index and
		// this guard is transparent. It fires only when the member netdev is
		// one the dataplane may never bind — where the honest outcome is that
		// the fabric gets no AF_XDP binding, not that it gets one onto an
		// unbindable device.
		// BOTH KEYS (#6691 round 16): this reader has the fabric row's ifindex
		// too, and refusesNetdev is the one predicate every two-identity caller
		// asks, so this list and the ingress map cannot land on opposite sides
		// of one netdev again. It was already name-keyed, so this only ever
		// refuses MORE — which is this list's standing bias (an entry here is
		// permission to reshape a NIC's RSS table).
		if refused.refusesNetdev(fab.ParentLinuxName, fab.ParentIfindex) {
			continue
		}
		add(fab.ParentLinuxName)
	}
	appendBridgeDomainBoundNetdevs19575(snap, refused, add)
	sort.Strings(out)
	return out
}

// sampleLiveXfrmNetdevs takes the ONE kernel xfrm-device sample a snapshot
// build is entitled to and reports whether the dump failed.
//
// #6691 round 8 resolved this ONCE per snapshot rather than per row — it is a
// single RTM_GETLINK dump, against the two netlink lookups buildLinkSnapshot
// already issues for every row. Round 10 made it a NAMED function because the
// sample now has two consumers in one build (the interface rows AND the fabric
// parents, buildSnapshot), and re-sampling for the second would let the two
// disagree about the same device within one snapshot.
//
// The diagnostic is the whole error handling, so it is part of the contract and
// TestXfrmDumpFailureIsLoggedNotSwallowed binds it. Round 9 left it as a bare
// slog.Error inside a 200-line builder, where no test could reach it and a
// silent deletion would have looked like a cleanup.
func sampleLiveXfrmNetdevs() (map[string]bool, bool) {
	liveXfrm, err := liveXfrmNetdevs()
	if err != nil {
		// The dump is incomplete, but classified links it returned remain
		// useful alongside the config half. Log LOUDLY; return the failure
		// status so the reshape allowlist can fail closed without changing
		// this snapshot's established config-ownership fallback.
		slog.Error("userspace: xfrm netdev dump incomplete; secure-tunnel exclusion "+
			"uses configuration ownership plus any known partial links",
			"err", err)
	}
	return liveXfrm, err != nil
}

// buildInterfaceSnapshots builds the interface rows against a FRESH kernel xfrm
// sample. buildSnapshot does NOT use it: a build that also produces fabric
// parents must share one sample across both, via buildInterfaceSnapshotsFrom.
func buildInterfaceSnapshots(cfg *config.Config) []InterfaceSnapshot {
	if !snapshotHasInterfaceRows(cfg) {
		return nil
	}
	liveXfrm, _ := sampleLiveXfrmNetdevs()
	return buildInterfaceSnapshotsFrom(cfg, liveXfrm)
}

// BuildInterfaceSnapshots builds the interface rows against a FRESH kernel
// sample: the exported entry point for cross-package single-snapshot flows.
// Callers that must derive several inputs from ONE address sample (the
// daemon's host-inbound apply: installed ruleset plus handoff decision,
// #10751 R4-2) sample once here and thread the rows through the
// ...FromSnapshots builders instead of calling the fresh builders piecemeal.
func BuildInterfaceSnapshots(cfg *config.Config) []InterfaceSnapshot {
	return buildInterfaceSnapshots(cfg)
}

func buildInterfaceSnapshotsFrom(cfg *config.Config, liveXfrm map[string]bool) []InterfaceSnapshot {
	if !snapshotHasInterfaceRows(cfg) {
		return nil
	}
	zoneByInterface := buildInterfaceZoneMap(cfg)
	ifaceRoutingInstance := buildInterfaceRoutingInstances(cfg)
	// #9956 F-032: quarantined-instance members and #11060 contested device
	// rows take the sentinel session domain (never default 0).
	quarantinedKeys := quarantinedInterfaceKeys(cfg)
	usedSyntheticIfindexes := make(map[int]struct{})
	// #18573: one ownership dump per build; leftovers never reach a row.
	leftovers := sampleDirectVIPLeftovers(cfg)
	// Build RETH RG lookup: physical member → RETH's RedundancyGroup.
	// Physical members have RedundantParent set but RedundancyGroup=0;
	// the RG is on the RETH. Without this, flow cache HA checks on
	// RETH member egress interfaces return owner_rg=0 and bypass
	// HA active/inactive validation, causing stale forwarding after failover.
	rethRG := make(map[string]int)
	for _, ifc := range cfg.Interfaces.Interfaces {
		if ifc != nil && ifc.RedundantParent != "" {
			if reth := cfg.Interfaces.Interfaces[ifc.RedundantParent]; reth != nil && reth.RedundancyGroup > 0 {
				rethRG[ifc.Name] = reth.RedundancyGroup
			}
		}
	}
	// #6722: the operator's LITERAL zone bindings — fanned DOWN onto a bare
	// reference's units, which is what that reference means, but never fanned UP
	// from a unit to its base, which is the derivation that manufactures a claim
	// about a sibling identity. stampEgressZones (run after this loop) needs the
	// provenance; see authoredZoneRefs in zones.go.
	//
	// Bindings to a zone the StableZoneID quarantine will DROP are removed here
	// rather than scrubbed afterwards. quarantineCollidingZones runs after this
	// builder and unzones the colliding zone's interfaces so they fail closed;
	// scrubbing the egress answer at that point would be wrong, because losing
	// one of two colliding bindings on an ifindex turns it from CONTESTED into
	// unanimous and the survivor's zone is then the right answer. The zone-name
	// set is the same one the quarantine uses — buildZoneSnapshots publishes
	// exactly cfg.Security.Zones — so the two cannot disagree.
	authored := authoredZoneRefs(cfg)
	if dropped := quarantinedZoneNames(cfg); len(dropped) > 0 {
		for ref, zone := range authored {
			if _, drop := dropped[zone]; drop {
				delete(authored, ref)
			}
		}
	}
	// Parallel to `out`: the egress-zone identity of each emitted row. Collected
	// here rather than re-derived afterwards because the loop is where the
	// aliasing is actually performed — `linuxUnit` vs `parentLinux` is the fact
	// that decides whether a unit collapses onto its base netdev.
	idents := make([]egressRowIdentity, 0, len(cfg.Interfaces.Interfaces))
	names := make([]string, 0, len(cfg.Interfaces.Interfaces))
	for name := range cfg.Interfaces.Interfaces {
		names = append(names, name)
	}
	sort.Strings(names)
	// #15121 (A86-03): routing-domain claims of unit rows keyed by the
	// netdev they collapse onto. snapshotLinuxName can map a DIFFERENT
	// interface's unit onto this interface's base netdev — reth0.0
	// resolves through RethToPhysical to its member ge-0/0/1, whose own
	// interface has no units at all — so the #14331 own-unit-0 lookup
	// cannot see that claim. A unit only claims the netdev it actually
	// lands on (snapshotLinuxName equality): a VLAN/tunnel unit on its
	// own device claims that device, never the base. Disabled units own
	// nothing, mirroring buildUserspaceIngressDomainEntries. Two
	// different domains claiming one netdev is ambiguous: no claim is
	// published and the base row keeps its own resolution, leaving the
	// fail-closed ambiguity guards in maps_sync to adjudicate.
	type sharedNetdevClaim struct {
		instance  string
		domain    uint32
		ambiguous bool
	}
	rethToPhys := cfg.RethToPhysical()
	sharedNetdevClaims := make(map[string]sharedNetdevClaim)
	for _, ownerName := range names {
		ownerIface := cfg.Interfaces.Interfaces[ownerName]
		if ownerIface == nil || rethEffectiveDisabled(cfg, ownerName, ownerIface, rethToPhys) {
			continue
		}
		unitNums := make([]int, 0, len(ownerIface.Units))
		for unitNum := range ownerIface.Units {
			unitNums = append(unitNums, unitNum)
		}
		sort.Ints(unitNums)
		for _, unitNum := range unitNums {
			unit := ownerIface.Units[unitNum]
			if unit == nil || unit.Disable {
				continue
			}
			unitKey := fmt.Sprintf("%s.%d", ownerName, unitNum)
			instance, claimed := ifaceRoutingInstance[unitKey]
			_, quarantined := quarantinedKeys[unitKey]
			if !claimed && !quarantined {
				continue
			}
			linuxUnit := snapshotLinuxName(cfg, ownerName, ownerIface, unit)
			domain := routingDomainForInterfaceKey(unitKey, ifaceRoutingInstance, quarantinedKeys)
			if prior, exists := sharedNetdevClaims[linuxUnit]; exists {
				if prior.domain != domain {
					prior.ambiguous = true
					sharedNetdevClaims[linuxUnit] = prior
				}
				continue
			}
			sharedNetdevClaims[linuxUnit] = sharedNetdevClaim{instance: instance, domain: domain}
		}
	}
	out := make([]InterfaceSnapshot, 0, len(names))
	for _, name := range names {
		iface := cfg.Interfaces.Interfaces[name]
		if iface == nil {
			continue
		}
		linuxName := snapshotLinuxName(cfg, name, iface, nil)
		ifindex, mtu, hardwareAddr, addresses := buildLinkSnapshot(linuxName)
		addresses = leftovers.filterLive(ifindex, linuxName, addresses)
		ifaceDisabled := rethEffectiveDisabled(cfg, name, iface, rethToPhys)
		// #14575/#19424: a unit-disabled unit 0 collapses onto this base
		// netdev only when it resolves to the same Linux netdev (matching
		// baseRowAdminDisabledWithReth). A VLAN or dedicated-device tunnel
		// unit 0 (e.g. wg0u0) owns its own netdev and must not wipe live
		// addresses off the base netdev.
		unit0Disabled := false
		if u0, ok := iface.Units[0]; ok && u0 != nil && u0.Disable &&
			snapshotLinuxName(cfg, name, iface, u0) == linuxName {
			unit0Disabled = true
		}
		if ifaceDisabled || unit0Disabled {
			addresses = nil
		}
		// Use the interface's own RG, or inherit from RETH parent.
		rg := iface.RedundancyGroup
		if rg <= 0 {
			rg = rethRG[name]
		}
		// #14331: an untagged unit .0 collapses onto the base netdev
		// (snapshotLinuxName(unit.0) == linuxName), so the base row and the
		// unit row share an ifindex and the same live kernel addresses.
		// Routing-instance membership is authored per-unit, so the bare
		// key is absent from ifaceRoutingInstance for
		// `routing-instances vrf1 interface ge-0/0/1.0` and the base row
		// would carry RoutingDomain 0 while republishing the VRF unit's
		// addresses — leaking them into Domain:0 local entries and making
		// localAddressRoutingDomain reject the shared ifindex as
		// ambiguous. When unit .0 collapses onto the base, the base IS
		// that unit for routing-domain purposes: inherit its instance
		// and domain (quarantine sentinel included, via the same
		// routingDomainForInterfaceKey resolution). A VLAN/tunnel unit .0
		// on its own netdev does not collapse and leaves the base row
		// untouched. An explicit bare-key membership keeps precedence.
		//
		// #15121 (A86-03): the collapsing unit may belong to a DIFFERENT
		// interface. reth0's base and unit-0 rows resolve through
		// RethToPhysical onto the member ge-0/0/1, whose own interface
		// typically has no units, so the own-unit-0 lookup above finds
		// nothing and the member base row would keep domain 0 on the
		// very netdev reth0.0 places in a VRF. When this row's own
		// resolution left it in the default domain, inherit the single
		// unambiguous routing-domain claim any unit row makes on this
		// same netdev (quarantine sentinel included, resolved above).
		// A base row with a nonzero domain of its own — including the
		// quarantine sentinel — is never overridden, and a disabled
		// interface owns no addresses to misclassify, so it is left
		// untouched. Ambiguous (multi-domain) netdevs publish no claim
		// and keep today's fail-closed behaviour.
		baseRoutingInstance := ifaceRoutingInstance[name]
		baseRoutingDomain := routingDomainForInterfaceKey(name, ifaceRoutingInstance, quarantinedKeys)
		if _, bareClaimed := ifaceRoutingInstance[name]; !bareClaimed {
			if _, quarantined := quarantinedKeys[name]; !quarantined {
				if u0, ok := iface.Units[0]; ok && u0 != nil &&
					snapshotLinuxName(cfg, name, iface, u0) == linuxName {
					unitKey := fmt.Sprintf("%s.0", name)
					baseRoutingInstance = ifaceRoutingInstance[unitKey]
					baseRoutingDomain = routingDomainForInterfaceKey(unitKey, ifaceRoutingInstance, quarantinedKeys)
				}
			}
		}
		if baseRoutingDomain == 0 && !ifaceDisabled {
			if claim, ok := sharedNetdevClaims[linuxName]; ok && !claim.ambiguous {
				baseRoutingInstance = claim.instance
				baseRoutingDomain = claim.domain
			}
		}
		// #19308: management-class interfaces (fxp*/em*/fab*) not claimed by
		// any routing-instance are enslaved to vrf-mgmt (table 999) by the
		// daemon and never belong to default inet.0/inet6.0 or Domain 0.
		if baseRoutingInstance == "" && baseRoutingDomain == 0 {
			if mgmtRI, mgmtDomain, isMgmt := managementVRFRoutingForName(name, linuxName); isMgmt {
				baseRoutingInstance = mgmtRI
				baseRoutingDomain = mgmtDomain
			}
		}
		// #16513: a collapsing unit 0 IS this base row for primary
		// purposes too. The unit row below merges the configured
		// `primary` marker over the kernel listing, but the base row
		// is built from the kernel listing alone and never carried
		// it, so the helper's shared-ifindex merge compared the base
		// row's order-based pick against the unit's designated pick
		// and refused the snapshot (or, off the consistently-zoned
		// path, kept the order-based pick and silently ignored the
		// designation). Carry ONLY the marker onto the base row's
		// existing addresses, using the same collapse predicate as
		// the routing-domain inheritance above: the base row must
		// not gain configured addresses the kernel does not report
		// (its connected prefixes are the kernel's — see
		// TestAUnitRefMustNotDragTheBaseIntoTheVRF9132), so this is a
		// flag overlay, not an address merge. A cross-interface claim
		// on this netdev (a RETH unit collapsing onto a member) is
		// NOT overlaid here: that unit's own row carries the marker
		// and the helper's designated-wins merge honours it without
		// rewriting a foreign interface's row.
		var baseVRRPUnit *config.InterfaceUnit
		if u0, ok := iface.Units[0]; ok && u0 != nil && !ifaceDisabled && !u0.Disable &&
			snapshotLinuxName(cfg, name, iface, u0) == linuxName {
			baseVRRPUnit = u0
			for _, primary := range []string{u0.PrimaryAddressForFamily(false), u0.PrimaryAddressForFamily(true)} {
				if primary == "" {
					continue
				}
				if ip, netw, err := net.ParseCIDR(primary); err == nil && netw != nil {
					netw.IP = ip
					want := netw.String()
					for i := range addresses {
						if addresses[i].Address == want {
							addresses[i].Primary = true
						}
					}
				}
			}
		}
		out = append(out, InterfaceSnapshot{
			Name: name,
			// #9821 #22: structural row identity, stated explicitly — a
			// dotted base name (`ge-0/0/5.0`) must not parse as a unit.
			IsUnit:          false,
			Zone:            baseRowSnapshotZone(cfg, name, iface, zoneByInterface, authored),
			RoutingInstance: baseRoutingInstance,
			RoutingDomain:   baseRoutingDomain,
			LinuxName:       linuxName,
			ParentLinuxName: "",
			NativeVLANID:    iface.NativeVlanID,
			Ifindex:         ifindex,
			AdminDisabled:   baseRowAdminDisabledWithReth(cfg, name, iface, linuxName, rethToPhys),
			ParentIfindex:   0,
			RXQueues:        userspaceRXQueueCountFn(linuxName),
			VLANID:          0,
			LocalFabric:     iface.LocalFabricMember,
			RedundancyGroup: rg,
			UnitCount:       len(iface.Units),
			Tunnel:          iface.Tunnel != nil,
			TunnelMode:      tunnelModeOf(iface.Tunnel, nil),
			SecureTunnel:    snapshotSecureTunnel(cfg, name, linuxName, liveXfrm),
			MTU:             mtu,
			HardwareAddr:    hardwareAddr,
			Addresses:       addresses,
		})
		applyUnitVRRPSnapshot20933(&out[len(out)-1], baseVRRPUnit)
		idents = append(idents, egressRowIdentity{owner: name, identity: name})
		if len(iface.Units) == 0 {
			continue
		}
		unitNums := make([]int, 0, len(iface.Units))
		for unitNum := range iface.Units {
			unitNums = append(unitNums, unitNum)
		}
		sort.Ints(unitNums)
		for _, unitNum := range unitNums {
			unit := iface.Units[unitNum]
			if unit == nil {
				continue
			}
			var cosUnit *config.CoSInterfaceUnit
			if cfg.ClassOfService != nil {
				if cosIface := cfg.ClassOfService.Interfaces[name]; cosIface != nil {
					cosUnit = cosIface.Units[unitNum]
				}
			}
			unitName := fmt.Sprintf("%s.%d", name, unitNum)
			parentLinux := snapshotLinuxName(cfg, name, iface, nil)
			parentIfindex, parentMTU, parentHardwareAddr, _ := buildLinkSnapshot(parentLinux)
			parentRXQueues := userspaceRXQueueCountFn(parentLinux)
			linuxUnit := snapshotLinuxName(cfg, name, iface, unit)
			ifindex, mtu, hardwareAddr, addresses := buildLinkSnapshot(linuxUnit)
			addresses = leftovers.filterLive(ifindex, linuxUnit, addresses)
			rxQueues := userspaceRXQueueCountFn(linuxUnit)
			logicalOnly := false
			// Bondless RETH VLAN units can transmit through the parent
			// AF_XDP netdev without a Linux VLAN child. Keep a unique
			// logical ifindex for Rust FIB/filter/CoS state, while the
			// existing ParentIfindex path remains the socket bind target.
			if shouldUseLogicalOnlyParentBoundRethVLAN(cfg, name, unit, ifindex, parentIfindex) ||
				shouldUseLogicalOnlyQinQUnit(unit, ifindex, parentIfindex) {
				vlanSeed := unit.VlanID
				if unit.InnerVlanID > 0 {
					vlanSeed = unit.VlanID*4096 + unit.InnerVlanID
				}
				ifindex = syntheticLogicalIfindex(unitName, vlanSeed, usedSyntheticIfindexes)
				if ifindex == syntheticIfindexExhausted {
					// Range exhausted (unreachable in practice; already
					// logged in syntheticLogicalIfindex). Skip this unit
					// rather than emit a snapshot with a bogus/negative
					// ifindex — degrade gracefully instead of crashing the
					// daemon (#5557).
					continue
				}
				logicalOnly = true
				// #15944 H4-04: a configured unit MTU (family-level,
				// folded into unit.MTU at compile) or interface MTU
				// wins over the parent's kernel MTU. The parent MTU is
				// only the fallback when neither is authored — the
				// previous parent-only substitution silently dropped a
				// per-unit `mtu` from the snapshot MTU the Rust
				// validator consumes.
				switch {
				case unit.MTU > 0:
					mtu = unit.MTU
				case iface.MTU > 0:
					mtu = iface.MTU
				case mtu == 0:
					mtu = parentMTU
				}
				if hardwareAddr == "" {
					hardwareAddr = parentHardwareAddr
				}
				if rxQueues == 0 {
					rxQueues = parentRXQueues
				}
			}
			addresses = mergeInterfaceAddressSnapshots(addresses, buildConfiguredAddressSnapshots(unit.Addresses, unit.PrimaryAddressForFamily(false), unit.PrimaryAddressForFamily(true)))
			// #19998: clear addresses only when the unit or its owning RETH is
			// disabled cluster-wide. A node-local RETH member disable fails the
			// RG to the healthy peer, so the peer-owned RETH unit must retain
			// its configured addresses for bare-gateway and peer-owned connected
			// prefix coverage while AdminDisabled keeps local RX fenced.
			unitClusterDisabled := iface.Disable || unit.Disable ||
				(iface.RedundantParent != "" && cfg.Interfaces.Interfaces[iface.RedundantParent] != nil && cfg.Interfaces.Interfaces[iface.RedundantParent].Disable)
			if unitClusterDisabled {
				addresses = nil
			}
			// #19424: a unit owning a dedicated tunnel netdev distinct from
			// the base netdev (e.g. wg0u3 / wg0u0 under interface-level WG) is
			// an independent L3 tunnel, not a VLAN child parented to the base.
			rowParentLinux := parentLinux
			rowParentIfindex := parentIfindex
			if unit.Tunnel != nil && unit.Tunnel.Name != "" && linuxUnit != parentLinux {
				rowParentLinux = ""
				rowParentIfindex = 0
			}
			unitRoutingInstance := ifaceRoutingInstance[unitName]
			unitRoutingDomain := routingDomainForInterfaceKey(unitName, ifaceRoutingInstance, quarantinedKeys)
			if unitRoutingInstance == "" && unitRoutingDomain == 0 {
				if mgmtRI, mgmtDomain, isMgmt := managementVRFRoutingForName(unitName, linuxUnit); isMgmt {
					unitRoutingInstance = mgmtRI
					unitRoutingDomain = mgmtDomain
				}
			}
			out = append(out, InterfaceSnapshot{
				Name:                      unitName,
				IsUnit:                    true,
				Zone:                      zoneByInterface[unitName],
				RoutingInstance:           unitRoutingInstance,
				RoutingDomain:             unitRoutingDomain,
				LinuxName:                 linuxUnit,
				ParentLinuxName:           rowParentLinux,
				Ifindex:                   ifindex,
				AdminDisabled:             ifaceDisabled || unit.Disable,
				ParentIfindex:             rowParentIfindex,
				LogicalOnly:               logicalOnly,
				RXQueues:                  rxQueues,
				VLANID:                    unit.VlanID,
				InnerVLANID:               unit.InnerVlanID,
				OuterTPID:                 unit.OuterTPID,
				LocalFabric:               iface.LocalFabricMember,
				RedundancyGroup:           rg, // inherit resolved RG (RETH parent or own)
				UnitCount:                 0,
				Tunnel:                    iface.Tunnel != nil || unit.Tunnel != nil,
				TunnelMode:                tunnelModeOf(iface.Tunnel, unit.Tunnel),
				SecureTunnel:              snapshotSecureTunnel(cfg, unitName, linuxUnit, liveXfrm),
				MTU:                       mtu,
				HardwareAddr:              hardwareAddr,
				Addresses:                 addresses,
				FilterInputV4:             unit.FilterInputV4,
				FilterOutputV4:            unit.FilterOutputV4,
				FilterInputV6:             unit.FilterInputV6,
				FilterOutputV6:            unit.FilterOutputV6,
				FamilyMPLS:                unit.FamilyMPLS,
				CoSShapingRateBytesPerSec: coSUnitShapingRate(cosUnit),
				CoSBurstSize:              coSUnitBurstSize(cosUnit),
				CoSSchedulerMap:           coSUnitSchedulerMap(cosUnit),
				CoSDSCPClassifier:         coSUnitDSCPClassifier(cosUnit),
				CoSIEEE8021Classifier:     coSUnitIEEE8021Classifier(cosUnit),
				// #6847: without this the unit-level inet-precedence binding
				// compiles and is never published, so the dataplane sees no
				// classifier and every packet falls through to the default
				// queue — a bound-but-inert knob.
				CoSINetPrecedenceClassifier: coSUnitINetPrecedenceClassifier(cosUnit),
				CoSDSCPRewriteRule:          coSUnitDSCPRewriteRule(cosUnit),
				// #1614 A1/A2: per-interface oversubscription policy
				// + priority-low min-share. All default-zero/empty
				// preserves current scheduler bit-for-bit.
				CoSOversubscriptionPolicy:            coSUnitOversubscriptionPolicy(cosUnit),
				CoSOversubscriptionGuaranteeFraction: coSUnitOversubscriptionFraction(cosUnit),
				CoSPriorityLowMinShareBytes:          coSUnitPriorityLowMinShare(cosUnit),
			})
			applyUnitVRRPSnapshot20933(&out[len(out)-1], unit)
			// UNIT 0 that lands on its base's netdev is not a separate egress
			// identity: it IS the interface. Junos treats unit 0 of an untagged
			// interface as the interface, and `snapshotLinuxName` collapses it
			// onto the base device to match.
			//
			// The two halves are NOT equally load-bearing, and the difference is
			// measured rather than asserted:
			//
			//	drop `unitNum == 0`         -> RED. TestContestedNetdevOwnership-
			//	  FailsClosed_6722/two-tunnel-units-on-one-device. `TunnelNameMap`
			//	  maps EVERY unit of an interface-level WireGuard tunnel onto the
			//	  tunnel netdev, so `wg0.0` and `wg0.1` are one device but two
			//	  logical interfaces; folding `wg0.1` onto `wg0` collapses the two
			//	  identities into one, the ifindex coheres, and the zone authored
			//	  on `wg0.1` decides for the deliberately unzoned `wg0.0`.
			//	drop `linuxUnit == parentLinux` -> SURVIVOR, and inert for a
			//	  reason that does not depend on enumerating shapes. The clause
			//	  can only CHANGE an identity string for a unit whose netdev is
			//	  not its base's; such a unit is on a different IFINDEX from the
			//	  base row, so it lands in a different bucket in stampEgressZones
			//	  and its identity never meets the base row's. And the only reader
			//	  of the identity strings, egressIdentitiesCohere, decides from
			//	  the OWNERS in a bucket, which this clause never alters. So the
			//	  fold can matter only by merging two identity KEYS inside ONE
			//	  bucket, and a differing netdev name is precisely what puts them
			//	  in two. More than one config produces such a unit — a VLAN
			//	  unit 0 on `<dev>.<vlan>`, and a RETH whose unit 0 carries a
			//	  per-unit tunnel — which is why the argument is stated as the
			//	  bucket property rather than as a list: a list is what #6722's
			//	  four earlier spellings were, and each was holed by the next
			//	  shape. Measured rather than argued: a differential dump of
			//	  per-ifindex EgressZone over 18 config shapes — every shape this
			//	  file's cells use, plus a VLAN unit 0 on its own netdev, which is
			//	  the only kind of unit the clause can reach — is byte-identical
			//	  with and without it, 36 ifindex rows unchanged, and the whole Go
			//	  suite stays green.
			//
			// It is kept as an explicit statement of the rule ("unit 0 that lands
			// on its base's netdev IS the interface"), not as a guard that
			// currently discriminates. If `snapshotLinuxName` ever puts a VLAN
			// unit back on the base ifindex, this is the clause that keeps the
			// fold correct; until then, removing it would be behaviour-preserving
			// and the comment must not claim otherwise.
			unitIdentity := unitName
			if unitNum == 0 && linuxUnit == parentLinux {
				unitIdentity = name
			}
			idents = append(idents, egressRowIdentity{owner: name, identity: unitIdentity, isUnit: true})
		}
	}
	// #7949: append a row for every secure tunnel the operator named ONLY
	// through `bind-interface` and then zoned. Placed BEFORE stampEgressZones
	// so the synthesized rows take part in the #6722 egress decision like any
	// other row — a row stamped with no EgressZone could not claim an egress
	// zone in the helper (forwarding_build/interfaces.rs:172 requires
	// corroboration) and would be adjudication-inert, which is the whole point
	// of adding it. It appends to `out` and `idents` TOGETHER: stampEgressZones
	// returns early unless the two slices are the same length, so growing one
	// alone would silently disable the egress decision for the entire snapshot.
	out, idents = appendBindInterfaceOnlySecureTunnelRows(
		cfg, out, idents, authored, zoneByInterface, ifaceRoutingInstance, quarantinedKeys, liveXfrm)
	populateLoopbackPairSnapshotFields(cfg, out)
	// Link state is carried for every generated row, including the
	// bind-interface-only tunnel rows just appended above. A logical-only
	// RETH VLAN has no kernel child and egresses on its parent netdev.
	for i := range out {
		if isPureVirtualLoopbackRow(out[i]) {
			up := !out[i].AdminDisabled
			out[i].LinkUp = &up
			continue
		}
		linuxName := out[i].LinuxName
		if out[i].LogicalOnly && out[i].ParentLinuxName != "" {
			linuxName = out[i].ParentLinuxName
		}
		out[i].LinkUp = snapshotLinkUp(linuxName)
	}
	// #19575: stamp virtual ifindex, BVI MAC, MTU, and LinkUp=true on pure-userspace
	// `irb.<unit>` rows BEFORE stampEgressZones so IRB routes and egress zones resolve.
	out = ensureIRBInterfaceSnapshots19575(cfg, out)
	// #6722: decide each ifindex's EGRESS zone here, from the operator's authored
	// bindings and this loop's own aliasing, and stamp the answer on every row.
	stampEgressZones(cfg, out, idents, authored)
	// #3362: stamp the per-interface host-inbound OVERRIDE onto each snapshot so
	// the Rust dataplane can key the host-inbound admission check by ingress
	// interface. Carried only for an interface that declared an interface-level
	// stanza and is NOT a management/cluster-control lifeline (matching the nft
	// primary path, which excludes lifeline addresses from host-inbound deny
	// scoping). The carried set is the EFFECTIVE set — the override, which
	// REPLACES the zone-level set (#6515) — so the Rust side enforces it as-is
	// without re-deriving it.
	// HostInboundConfigured marks a present override (even an empty one →
	// fail-closed) so an old Go binary that omits the field is distinguishable.
	//
	// #7490 added the SECOND reason to carry a per-interface set: an interface
	// the zone-level `dhcp` / `bootp` authorization is WITHHELD from. Without
	// it the flip would be silently half-done on this plane and only on this
	// plane. The Rust picker (host_inbound_admits_iface) consults the
	// per-interface table first and FALLS BACK to the zone-keyed table when the
	// interface has no entry — so an interface that is withheld but declares no
	// override would carry no entry, fall back, and be admitted by the very
	// zone-level token that was withheld from it. The nft plane has no such
	// hole, because it groups by resolved token signature rather than falling
	// back, which is exactly why this needed finding rather than assuming.
	{
		overrideByIface := buildInterfaceHostInboundMap(cfg)
		lifelines := hostInboundLifelineSet(cfg)
		for i := range out {
			zone := cfg.Security.Zones[out[i].Zone]
			if zone == nil || hostInboundLifelineInterface(out[i].Name, lifelines) {
				continue
			}
			ovr := overrideByIface[out[i].Name]
			if ovr == nil && !zone.WithholdsZoneLevelDHCPFor(out[i].Name) {
				continue
			}
			svc, proto := effectiveHostInboundTokens(zone, out[i].Name, ovr)
			out[i].HostInboundConfigured = true
			out[i].HostInboundSystemServices = svc
			out[i].HostInboundProtocols = proto
			out[i].HostInboundProtocolsExcept = effectiveHostInboundExcept(zone, ovr)
		}
	}
	return out
}

func coSUnitShapingRate(unit *config.CoSInterfaceUnit) uint64 {
	if unit == nil {
		return 0
	}
	return unit.ShapingRateBytes
}

func coSUnitBurstSize(unit *config.CoSInterfaceUnit) uint64 {
	if unit == nil {
		return 0
	}
	return unit.BurstSizeBytes
}

func coSUnitSchedulerMap(unit *config.CoSInterfaceUnit) string {
	if unit == nil {
		return ""
	}
	return unit.SchedulerMap
}

// #1614 A1: oversubscription-policy snapshot helpers. Empty string
// maps to Proportional (default) on the Rust side.
func coSUnitOversubscriptionPolicy(unit *config.CoSInterfaceUnit) string {
	if unit == nil {
		return ""
	}
	return unit.OversubscriptionPolicy
}

func coSUnitOversubscriptionFraction(unit *config.CoSInterfaceUnit) float64 {
	if unit == nil {
		return 0
	}
	return unit.OversubscriptionGuaranteeFraction
}

// #1614 A2: priority-low min-share snapshot helper.
func coSUnitPriorityLowMinShare(unit *config.CoSInterfaceUnit) uint64 {
	if unit == nil {
		return 0
	}
	return unit.PriorityLowMinShareBytes
}

func coSUnitDSCPClassifier(unit *config.CoSInterfaceUnit) string {
	if unit == nil {
		return ""
	}
	return unit.DSCPClassifier
}

func coSUnitIEEE8021Classifier(unit *config.CoSInterfaceUnit) string {
	if unit == nil {
		return ""
	}
	return unit.IEEE8021Classifier
}

func coSUnitINetPrecedenceClassifier(unit *config.CoSInterfaceUnit) string {
	if unit == nil {
		return ""
	}
	return unit.INetPrecedenceClassifier
}

func coSUnitDSCPRewriteRule(unit *config.CoSInterfaceUnit) string {
	if unit == nil {
		return ""
	}
	return unit.DSCPRewriteRule
}

// secureTunnelOwned reports whether an IPsec configuration BINDS ifName —
// i.e. some `security ipsec vpn <name> bind-interface` derives the same if_id.
//
// #6691 round 5: this replaces a NAME-SHAPE test as the input to the
// secure-tunnel exclusion. An `st` name is a secure tunnel because a VPN binds
// it, not because it is spelled that way, and nothing reserves the prefix —
// pkg/config/schema_interfaces.go accepts a wildcard interface name, so
// `set interfaces st5 unit 0 family inet address ...` with no VPN anywhere is
// a valid config naming an ordinary physical NIC. Classifying it by shape
// stripped it of ingress adjudication, of its AF_XDP binding and of its RSS
// entry — the traffic outage the excluding arm's own comment named.
//
// This is the CONFIG half of the row flag only; snapshotSecureTunnel unions it
// with the kernel half (liveXfrmNetdevs) and is what buildInterfaceSnapshots
// actually stamps on a row. Read that first if you are asking what
// InterfaceSnapshot.SecureTunnel means.
//
// The oracle is Config.SecureTunnelNetdevForRef. pkg/routing/xfrm.go — which
// actually creates the devices — does NOT call it; the two agree because both
// derive names and if_ids through config.XFRMIfNameAndID and both treat an
// if_id claimed by two distinct names as unresolvable. That is a shared
// derivation, not a shared function, so it is a drift risk to re-check when
// either side changes rather than a guarantee.
//
// Fails OPEN toward adjudication on an if_id collision, deliberately:
// SecureTunnelNetdevForRef returns false when two DISTINCT bind-interface
// strings derive one if_id, because routing then creates NEITHER device. The
// row keeps its dataplane role, which for a device that does not exist means
// its ifindex stays 0 and every ifindex-keyed set skips it anyway. That is the
// direction both planes' comments already rank safer: the gap costs a binding
// an xfrmi could not have used, over-matching costs a live interface its
// traffic.
//
// PASS THE REF THAT NAMES THE ROW, not the base name. The if_id is
// `stIndex<<16 | unit+1`, so the unit is part of it: `st10.5` and `st10` derive
// DIFFERENT if_ids and a VPN binding `st10.5` does not own `st10`. Only for
// unit 0 do the two coincide — a bare `st5` IS unit 0, which is the same
// property that makes `st0` and `st0.0` a collision rather than two tunnels.
//
// An earlier revision of this fix passed the base name for the unit row too,
// and TestSecureTunnelAddsNothingToTheAdjudicatedSets caught it on the
// multi-digit `st10.5` spelling: the tunnel resolved as unowned and re-entered
// the ingress-adjudication set.
//
// The BASE row is not an alias for its unit row, and passing the base name for
// the base row is not a lesser version of passing the unit ref (#6691 round
// 7). The two rows carry DIFFERENT netdevs — `st5` and, under
// `bind-interface st5.0`, `st5.0` — so they get different answers, and the
// resolver is directional for exactly that reason: `bind-interface st5.0`
// owns the `st5.0` row and not the `st5` row. Round 6 answered both the same
// and a live NIC named `st5` lost its ingress adjudication and its RSS entry
// to a VPN whose device is `st5.0`. Consequence to know: under the canonical
// `bind-interface st0.0` the BASE row `st0` now reports false, and being zoned
// it contributes its name to the name-keyed AF_XDP/RSS allowlist even though
// no `st0` netdev exists — which is what origin/master does for it, and what
// this allowlist already does for any zoned interface whose netdev is absent
// (a `ge-0/0/9` with no card behaves identically). Both measured.
func secureTunnelOwned(cfg *config.Config, ifName string) bool {
	if cfg == nil {
		return false
	}
	_, ok := cfg.SecureTunnelNetdevForRef(ifName)
	return ok
}

// liveXfrmNetdevs returns the LIVE kernel netdevs whose link KIND is `xfrm`.
//
// #6691 round 8. Every other predicate in this change is keyed on the CONFIG,
// and a live xfrmi the config no longer describes is invisible to all of them.
// Two routes reach that state, and neither needs an operator mistake:
//
//   - LinkDel FAILS. pkg/routing/xfrm.go deleteLocked deliberately RETAINS
//     tracking on a failed LinkDel (#4901) and returns the error; ApplyXfrmi
//     joins it, and applyInterfaceReconcile's result is a DEFERRED error
//     (daemon_apply.go — "All steps still run (no early return)"), so the apply
//     proceeds through applyDataplaneAndHACore with the xfrmi still in the
//     kernel. The new config has no bind-interface, so secureTunnelOwned says
//     false, and buildLinkSnapshot finds the retained device: the row ships
//     Ifindex > 0 with SecureTunnel false.
//   - DAEMON RESTART. xfrmManager.xfrmis starts EMPTY and both Apply's delete
//     pass and clearLocked iterate only TRACKED names, so an xfrmi left in the
//     kernel across a restart is never enumerated and never swept. Same end
//     state, and it persists.
//
// Measured at head on the second shape (`set interfaces st10 unit 0` + a zone,
// no VPN, `st10` live at ifindex 11): ingress [10 11], RSS [ge-0-0-0 st10] —
// the stale xfrmi in both adjudicated sets, and a candidate whose single RX
// queue becomes the planner's global minimum.
//
// The kernel is the only thing that knows, so the kernel is asked. This is a
// BELT, not a replacement for the ownership test: the xfrmi reconciler runs at
// apply time, so on the commit that CREATES a tunnel the device may not exist
// yet and only the config knows — the two halves cover different instants and
// snapshotSecureTunnel takes the union.
//
// It cannot over-match: `xfrm` is the kernel link kind (netlink IFLA_INFO_KIND,
// vishvananda/netlink *Xfrmi.Type()), so a wildcard-authored NIC named `st5` —
// the interface four earlier rounds of this PR fought to keep adjudicated — is
// not in this set, and no ordinary NIC ever can be.
//
// IT RETAINS PARTIAL LINKS, BUT REPORTS AN INTERRUPTED DUMP (#12710). Round 8
// wrote `if err != nil { return nil }` and discarded the evidence. Netlink
// v1.3.1 instead returns links it did deserialize with ErrDumpInterrupted
// (link_linux.go returns early only for a non-interrupt error, then `return
// res, executeErr`). Those known xfrmi names remain useful to the snapshot's
// secure-tunnel exclusion; discarding them can readmit a known live tunnel
// whose per-row buildLinkSnapshot lookup still resolves it.
//
// The incomplete status must also reach consumers. The reshape allowlist grants
// permission from absence, and absence from a partial list proves nothing: an
// interrupted dump that omits a stale xfrmi can grant that tunnel permission to
// have its RSS table reshaped. UserspaceBoundLinuxInterfaces therefore degrades
// to no NIC permission, while the snapshot builder preserves the partial
// classification and config-ownership fallback. A dump error is reported, not
// swallowed; the interrupted result is not a complete classification.
//
// A package var so a test can present a kernel state without one; production
// never assigns it.
var liveXfrmNetdevs = func() (map[string]bool, error) {
	return xfrmDumpNames(netlink.LinkList())
}

// xfrmDumpNames is the ERROR POLICY half of liveXfrmNetdevs, split out so tests
// can drive the policy directly rather than replacing the whole closure. It
// preserves any link evidence netlink returned, while reporting every error —
// including ErrDumpInterrupted — so consumers can distinguish incomplete
// classification from a complete dump with no xfrm devices.
func xfrmDumpNames(links []netlink.Link, err error) (map[string]bool, error) {
	return xfrmNetdevNames(links), err
}

// xfrmNetdevNames is the CLASSIFIER half of liveXfrmNetdevs, split out so the
// `Type() == "xfrm"` discriminator can be driven directly (#6691 round 9).
//
// It could not be before: every test presented a kernel by replacing the whole
// liveXfrmNetdevs closure, so deleting the kind filter — a mutation that
// classifies EVERY enumerated link as an xfrm interface, and would strip an
// ordinary NIC of its AF_XDP binding — left the entire suite green. The
// discriminator is the single thing standing between "this netdev is a
// route-based IPsec tunnel" and "this netdev is a data NIC", so it is the one
// line in this file that most needs a test that does not itself supply the
// answer. TestXfrmNetdevNamesClassifiesByKernelKind feeds it a mixed link list
// and is the fail-on-revert guard.
func xfrmNetdevNames(links []netlink.Link) map[string]bool {
	var out map[string]bool
	for _, link := range links {
		if link == nil || link.Type() != "xfrm" {
			continue
		}
		name := link.Attrs().Name
		if name == "" {
			continue
		}
		if out == nil {
			out = make(map[string]bool)
		}
		out[name] = true
	}
	return out
}

// snapshotSecureTunnel is the value a row's SecureTunnel flag carries: the
// CONFIG-ownership fact (an IPsec bind-interface derives this ref's if_id) OR
// the KERNEL fact (the netdev this row resolves to is an xfrm interface).
//
// The flag's WIRE meaning is unchanged by the kernel half: it has always meant
// "the dataplane must not adjudicate or bind this row's netdev, because it is a
// route-based IPsec tunnel device", and both halves are that same claim reached
// by different evidence. (The version DID move to 6 in round 9 — for the
// refusal-rule change, not for this.) Rust reads the same `secure_tunnel` field,
// in more than one place since round 8; the first of them is
// include_userspace_binding_interface.
func snapshotSecureTunnel(cfg *config.Config, ref, netdev string, liveXfrm map[string]bool) bool {
	if secureTunnelOwned(cfg, ref) {
		return true
	}
	return netdev != "" && liveXfrm[netdev]
}

// NOTE: Keep in sync with (*Config).ResolveKernelIfName in
// pkg/config/types.go. The two implementations have intentional
// scope deltas (snapshotLinuxName does not implement IRB), but the
// shared cases must match. See drift-guard test in this package.
func snapshotLinuxName(cfg *config.Config, ifName string, iface *config.InterfaceConfig, unit *config.InterfaceUnit) string {
	if iface == nil {
		return config.LinuxIfName(ifName)
	}
	if unit != nil {
		// #5619: a secure-tunnel unit's kernel device is the one the xfrmi
		// reconciler creates for the AUTHORED bind-interface, which is NOT
		// derivable from the unit ref. The unit-0 collapse below yielded
		// `st0` for `bind-interface st0.0`, a name that exists on no box, so
		// buildLinkSnapshot missed and the unit reported ifindex 0 / MTU 0 /
		// no addresses.
		//
		// The rule itself lives in config.SecureTunnelUnitNetdev and is SHARED
		// with config.ResolveKernelIfName and config.junosHostLinuxName — not
		// re-derived here (#6691). Placed FIRST, matching ResolveKernelIfName's
		// ordering (the st rule precedes the tunnel-name map there too): an
		// explicit `bind-interface` outranks the tunnel-name map, which is
		// observable only on the config that names one ref as both, and is
		// pinned there by TestSecureTunnelOwnershipPrecedesTheTunnelNameMap.
		//
		// It declines (ok=false) for a ref NO VPN binds, and the arms below
		// then name the real device — the NIC, the VLAN device, the GRE
		// device. Round 5 returned the verbatim ref instead, which shadowed
		// every arm below for any `st`-spelled interface;
		// TestUnownedSecureTunnelUnitResolvesToItsRealDevice pins all three.
		//
		// Why it cannot be reconstructed: a bare `bind-interface st0` and an
		// explicit `bind-interface st0.0` derive ONE if_id under two DIFFERENT
		// device names ("st0" vs "st0.0", pkg/routing/xfrm.go), while the unit
		// ref is `st0.0` in both. Synthesizing "<ifName>.<unit>" here would be
		// right for the dotted spelling and WRONG for the bare one — the same
		// class of defect this function is being fixed for, one level down.
		//
		// Only the UNIT path resolves this way. A base `st0` row keeps
		// LinuxIfName(ifName): under `bind-interface st0` that IS the device,
		// and under `bind-interface st0.0` there is no `st0` device at all, so
		// resolving to nothing is the honest answer rather than aliasing the
		// base row onto the unit's device.
		//
		// THIS MOVES A FORWARDING DISPOSITION — read before "simplifying" it.
		// The unit row's ifindex is the gate on Rust `populate_interfaces`
		// (`if iface.ifindex <= 0 { continue }`), so resolving the name also
		// admits the tunnel's connected prefix to the FIB. Measured end to
		// end (real Go wire snapshot -> real Rust FIB) for a LAN->tunnel
		// transit flow, `next-hop <gw-in-tunnel-subnet>`:
		//
		//	bind-interface st0    : MissingNeighbor before AND after
		//	bind-interface st0.0  : NoRoute before -> MissingNeighbor after
		//
		// The two spellings describe ONE tunnel — same if_id, same unit ref
		// `st0.0` — and the divergence was purely this name bug. So the
		// change is a CONVERGENCE onto what the canonical bare spelling
		// already did, not a new state. It is still operator-visible: the
		// `NoRoute` arm reinjects unconditionally, whereas the
		// `MissingNeighbor` arm resolves zone ids and evaluates policy first
		// (poll_descriptor/mod.rs), so a LAN->tunnel flow is now adjudicated
		// where the dotted spelling used to be kernel-reinjected unread.
		//
		// WHAT THAT ADJUDICATION CURRENTLY DECIDES, stated exactly: an xfrmi
		// is ARPHRD_NONE, so `populate_egress` cannot build an EgressInterface
		// for it (its src_mac gate needs a MAC, a parent's MAC, or the tunnel
		// flag, and a secure-tunnel unit carries none of the three), the
		// to-zone therefore reads 0, and `evaluate_policy_result_l3_aware`
		// refuses to match ANY rule — exact, wildcard or junos-global — when
		// either zone id is 0. So today the flow lands on the default action
		// and a matching `permit` does NOT preserve delivery. That is a
		// PRE-EXISTING MAC-less-egress defect (#6713), not one this change
		// introduces, and it is fixed by #6722; the permit-preserves-delivery
		// behaviour this arm is meant to have DEPENDS ON #6722 landing.
		// TestSecureTunnelSpellingsAgreeOnForwardingInputs pins the
		// convergence; `secure_tunnel_unit_ifindex_decides_route_disposition`
		// (userspace-dp) pins the FIB consequence the claim rests on.
		if dev, ok := cfg.SecureTunnelUnitNetdev(
			fmt.Sprintf("%s.%d", ifName, unit.Number)); ok {
			return dev
		}
		if tunnelNames := cfg.TunnelNameMap(); len(tunnelNames) > 0 {
			ref := fmt.Sprintf("%s.%d", ifName, unit.Number)
			if linuxName, ok := tunnelNames[ref]; ok && linuxName != "" {
				return linuxName
			}
		}
		if unit.VlanID > 0 {
			resolvedBase, _ := cfg.ResolveRethBase(ifName)
			return snapshotVLANLinuxName(config.LinuxIfName(resolvedBase), unit)
		}
		resolvedBase, _ := cfg.ResolveRethBase(ifName)
		if unit.Number == 0 {
			return config.LinuxIfName(resolvedBase)
		}
		return config.LinuxIfName(fmt.Sprintf("%s.%d", resolvedBase, unit.Number))
	}
	resolvedBase, _ := cfg.ResolveRethBase(ifName)
	return config.LinuxIfName(resolvedBase)
}

// rethEffectiveDisabled reports whether iface or its paired RETH/local-member
// stanza is administratively disabled (#19478), matching the dataplane compiler's
// logical-OR rule across both live actuators and systemd-networkd.
func rethEffectiveDisabled(cfg *config.Config, name string, iface *config.InterfaceConfig, rethToPhys map[string]string) bool {
	if iface == nil {
		return false
	}
	if iface.Disable {
		return true
	}
	if cfg == nil || cfg.Interfaces.Interfaces == nil {
		return false
	}
	if iface.RedundantParent != "" {
		if reth := cfg.Interfaces.Interfaces[iface.RedundantParent]; reth != nil && reth.Disable {
			return true
		}
	}
	if rethToPhys == nil {
		rethToPhys = cfg.RethToPhysical()
	}
	if physName, ok := rethToPhys[name]; ok {
		if member := cfg.Interfaces.Interfaces[physName]; member != nil && member.Disable {
			return true
		}
	}
	return false
}

// baseRowAdminDisabled is a base row's AdminDisabled: the interface's own
// `disable`, its paired RETH/local-member `disable` (#19478), or a disabled
// unit 0 that collapses onto the same netdev (#14575; a VLAN-tagged unit 0 has
// its own netdev and does not). Structural attach admission refuses such an
// owner (refreshStructuralAttachAdmission). The #19110 missing-data-member
// readiness uses this same rule, so a member the attach paths refuse is never
// a readiness blocker.
func baseRowAdminDisabled(cfg *config.Config, name string, iface *config.InterfaceConfig, linuxName string) bool {
	return baseRowAdminDisabledWithReth(cfg, name, iface, linuxName, nil)
}

func baseRowAdminDisabledWithReth(cfg *config.Config, name string, iface *config.InterfaceConfig, linuxName string, rethToPhys map[string]string) bool {
	if iface == nil {
		return false
	}
	if rethEffectiveDisabled(cfg, name, iface, rethToPhys) {
		return true
	}
	u0, ok := iface.Units[0]
	return ok && u0 != nil && u0.Disable && snapshotLinuxName(cfg, name, iface, u0) == linuxName
}

// egressRowIdentity is the egress-zone identity of one emitted snapshot row,
// recorded by buildInterfaceSnapshots as it emits (#6722).
//
//   - owner    — the CONFIGURED interface this row belongs to. For a unit row
//     that is the base interface name, not a string split of the row name: an
//     interface may legally be NAMED with a dot (`ge-0/0/1.100`), and splitting
//     would silently reattribute it to a different owner.
//   - identity — the EGRESS identity this row speaks for. A unit whose netdev is
//     its base's netdev speaks for the base; one on its own netdev speaks for
//     itself. This is taken from the aliasing the builder just performed
//     (`linuxUnit == parentLinux`), never re-derived from names.
//   - isUnit   — whether the row is a logical unit row.
type egressRowIdentity struct {
	owner    string
	identity string
	isUnit   bool
}

// stampEgressZones decides the EGRESS security zone of every ifindex in the
// snapshot and writes it onto each row's EgressZone (#6722).
//
// WHY THIS IS DECIDED HERE. `ForwardingState::egress_zone_id`
// (userspace-dp/src/afxdp/types/forwarding.rs) must answer "which single zone
// does this ifindex identify" — a nonzero to-zone is what makes an operator
// `permit` match, so guessing one adjudicates transit under a policy that was
// never written for that device. Answering it from the snapshot ROWS is not
// possible, because a row's Zone is the OUTCOME of two derivations whose inputs
// the rows no longer carry:
//
//   - buildInterfaceZoneMap (zones.go) fans one authored reference UP to a base
//     as well as down onto units, so a row's Zone may be a restatement of a
//     sentence the operator wrote about a DIFFERENT identity. Measured: for
//     `ge-0/0/1` with unit 0 in `lan` and unit 1 in `dmz`, the BASE row carries
//     "dmz" — a zone nothing on that netdev was ever put in, chosen because
//     "dmz" sorts before "lan". (The fan-DOWN is not such a restatement, and
//     authoredZoneRefs keeps it: a bare interface reference is a sentence about
//     every unit of that interface.)
//   - snapshotLinuxName collapses several configured identities onto one netdev
//     (a non-VLAN unit 0 onto its base; a RETH and its member, via ResolveReth;
//     every unit of an interface-level tunnel onto the tunnel device).
//
// #6722 tried FOUR times to reconstruct that provenance downstream by
// classifying rows — from the raw `redundant-parent` string, from co-resident
// row names, from the set of netdevs a parent's rows occupy, and finally by
// asking snapshotLinuxName about the parent's BASE row. Each spelling was holed
// by a config shape it had not enumerated, because provenance is not recoverable
// from the outcome: by the time a row exists, "the operator zoned this device"
// and "something else was zoned and this row inherited the words" look identical.
// The enumeration was the defect, not any particular missing case. So the answer
// is computed once, here, where both inputs are in hand, and shipped.
//
// THE RULES, in order. For each ifindex > 0:
//
//  1. CONTESTED OWNERSHIP → no zone. An ifindex carrying two or more distinct
//     egress identities describes one kernel device that the config claims
//     twice. That is legitimate for exactly one relation — a redundant-ethernet
//     interface and the member port it resolves onto — and a fiction otherwise.
//     See egressIdentitiesCohere.
//  2. AUTHORED → that zone. Every `security-zone <z> interfaces <ref>` the
//     operator literally wrote, resolved to an ifindex by the row that ref
//     names. Exactly one distinct zone on the ifindex wins; two or more is a
//     real conflict about a real device and resolves to no zone.
//  3. TRUNK CARRIER → the units' unanimous zone. An ifindex with no authored
//     reference and NO logical unit row on it is a bare tagged-parent netdev:
//     its children all live on `<dev>.<vlan>` devices of their own. Attributing
//     the zone its units unanimously carry matches both origin/master and the
//     #921/#3618 ingress rule, and it is what keeps a `vlan-tagging` RETH's base
//     ifindex zoned (the reference cluster's `reth0`/ifindex 25). If ANY unit
//     row is on the ifindex, this rule does not fire: that unit is an identity
//     on the device in its own right and rule 2 already had its say.
//  4. Otherwise no zone. Rendered as "" and read by the helper as the 0
//     sentinel, against which evaluate_policy_result_l3_aware matches no rule
//     and the default policy decides.
//
// WHAT THIS MAKES UNREPRESENTABLE. There is no longer any per-row
// classification predicate on the dataplane side — no "is this row a
// projection", no exemption list, nothing for a new config shape to disagree
// with. A row's Zone is never consulted to adjudicate; it is used only as
// corroboration at the helper boundary (see populate_interfaces).
//
// WHAT IT DOES NOT. "A reth member is a bare L2 port" (egressMemberIsBarePort)
// is a MODEL rule imported from Junos, not something derivable from the config,
// and it stays a definition. It is now stated positively in one place and read
// by both the commit gate (validateRethMemberStrict) and this builder, rather
// than existing as a growing list of rejected shapes.
func stampEgressZones(cfg *config.Config, out []InterfaceSnapshot, idents []egressRowIdentity, authored map[string]string) {
	if cfg == nil || len(out) == 0 || len(out) != len(idents) {
		return
	}
	type ifxState struct {
		identities  map[string]string // identity -> owner
		authored    map[string]bool
		unitRefs    map[string]bool // authored zone of each UNIT row ("" = none)
		hasUnitRow  bool
		rowsByIndex []int
	}
	states := make(map[int]*ifxState)
	order := make([]int, 0, len(out))
	for i := range out {
		ifx := out[i].Ifindex
		if ifx <= 0 || interfaceRowClusterDisabled(cfg, out[i]) {
			continue
		}
		st := states[ifx]
		if st == nil {
			st = &ifxState{
				identities: map[string]string{},
				authored:   map[string]bool{},
				unitRefs:   map[string]bool{},
			}
			states[ifx] = st
			order = append(order, ifx)
		}
		st.identities[idents[i].identity] = idents[i].owner
		if idents[i].isUnit {
			st.hasUnitRow = true
			// Rule 1's escape hatch (see egressOneOwnerUnitsAgree): the
			// authored zone of THIS unit row, "" when the operator authored
			// none. "" is recorded on purpose — a unit left out of every zone
			// is a statement, and it must break unanimity.
			st.unitRefs[authored[out[i].Name]] = true
		}
		st.rowsByIndex = append(st.rowsByIndex, i)
		// Rule 2's input: an authored reference NAMING THIS ROW. Keyed by the
		// row's own name, so the ref lands on whatever ifindex the builder
		// resolved that name to — the same aliasing, not a second opinion.
		if z := authored[out[i].Name]; z != "" {
			st.authored[z] = true
		}
	}
	sort.Ints(order)
	for _, ifx := range order {
		st := states[ifx]
		zone := ""
		switch {
		case !egressIdentitiesCohere(cfg, st.identities) &&
			!egressOneOwnerUnitsAgree(st.identities, st.unitRefs):
			zone = ""
		case len(st.authored) == 1:
			for z := range st.authored {
				zone = z
			}
		case len(st.authored) > 1:
			zone = ""
		case !st.hasUnitRow:
			zone = unanimousUnitZone(cfg, st.identities, authored)
		}
		for _, i := range st.rowsByIndex {
			out[i].EgressZone = zone
		}
	}
}

// egressOneOwnerUnitsAgree is the one narrow case in which several egress
// identities on ONE ifindex still identify a single zone (#6722).
//
// egressIdentitiesCohere refuses every multi-identity ifindex whose identities
// belong to a single configured interface, on the ground that the operator
// described two logical interfaces and the kernel gave them one device. That is
// the right answer when the two disagree — a MEASURED fail-open otherwise, see
// TestContestedNetdevOwnershipFailsClosed_6722/two-tunnel-units-on-one-device,
// where `wg0.1` is zoned and `wg0.0` deliberately is not. It is the WRONG answer
// when they agree: an interface-level tunnel maps EVERY unit onto the tunnel
// netdev (`TunnelNameMap`), so `gr-0/0/0.0` and `gr-0/0/0.1` both in `sfmix` is
// one device on which every claimant names the same zone. origin/master
// resolved `sfmix` there; refusing it drops every transit flow out of the tunnel
// to the default policy for no safety gained.
//
// So the refusal is narrowed to what it is actually about — DISAGREEMENT — and
// only for a device no foreign interface claims:
//
//   - every identity on the ifindex must belong to the SAME configured
//     interface. One owner means there is no independent claimant to defer to
//     or to be misattributed; the reth/member relation and every cross-interface
//     collision keep going through egressIdentitiesCohere unchanged.
//   - every LOGICAL UNIT row on the ifindex must carry the SAME authored zone.
//     An unauthored unit contributes "" and breaks unanimity, which is what
//     preserves the fail-closed above.
//
// Base rows are not required to be authored: a bare `security-zone <z>
// interfaces <ifc>` reference does author them (authoredZoneRefs fans it down),
// but a per-unit reference legitimately leaves the base row unauthored, and rule
// 2 then reads the units' agreed zone off their own rows.
//
// MEASURED SURVIVOR: the `z != ""` test on the single agreed value. Removing it
// leaves the whole Go suite green, and the reason is structural rather than a
// missing fixture. It fires only when EVERY unit row on the ifindex is
// unauthored, i.e. `unitRefs == {""}`; the caller then reaches rule 2 with an
// `authored` set that can only have been filled by a BASE row, and a bare
// reference — the only spelling that authors a base row — is fanned down onto
// every configured unit, so it would have authored those unit rows too. The set
// is therefore empty, rule 2 does not fire, rule 3 is skipped because a unit row
// IS on the ifindex, and the answer is "" either way. It is kept because it
// states the rule the function is about ("the units agree on a ZONE", not "the
// units agree"), and because the fan-down is what makes it unreachable — a
// future change that narrows the fan-down would make this the difference between
// honouring a base-only zone on units the operator declined to zone and refusing
// it.
func egressOneOwnerUnitsAgree(identities map[string]string, unitRefs map[string]bool) bool {
	if len(identities) < 2 || len(unitRefs) != 1 {
		return false
	}
	owner := ""
	for _, o := range identities {
		if owner == "" {
			owner = o
			continue
		}
		if o != owner {
			return false
		}
	}
	for z := range unitRefs {
		return z != ""
	}
	return false
}

// egressIdentitiesCohere reports whether the egress identities sharing one
// ifindex describe a device the config claims coherently (#6722).
//
// One identity always coheres. Exactly two cohere only when one is a
// redundant-ethernet interface and the other is a bare member port that names it
// — the single relation under which two configured identities are DESIGNED to be
// one netdev (`ResolveReth`, pkg/config/types.go). Three or more never cohere:
// a reth resolves onto exactly one member, so a third claimant is always a
// second, unrelated claim on the same device.
//
// Everything the ledger used to enumerate falls out of this:
//
//   - The reference bondless cluster — `{ge-0/0/1, reth1}` on ifindex 24 —
//     coheres, which is the whole point of #6722: the member's rows must not
//     make the RETH's own zone ambiguous.
//   - An `interfaces ge-0-0-1` / `interfaces ge-0/0/1` canonicalization
//     collision (#5832) does NOT cohere — neither side is a reth, so the
//     deference premise ("the member is a port, the reth owns the L3") is
//     absent. It fails closed, retiring the fail-OPEN delta the previous
//     spelling admitted for that shape on the tolerant path.
//   - A reth that names a redundant parent of its own does NOT cohere: a reth is
//     never a member port. validateRethMemberStrict rejects it at commit; on the
//     tolerant load / peer-sync path, where that gate is a warning (#1960
//     no-brick), this is what holds the line.
//   - A WireGuard or other tunnel interface named as a member does NOT cohere.
//     A tunnel is an independently routed L3 endpoint, not a port, and the one
//     that reaches the builder anyway carries its own routes onto the shared
//     ifindex.
//   - A member carrying its OWN logical units does NOT cohere. Its units are
//     independently addressed L3 interfaces on the shared device, and their lack
//     of a zone is a real operator statement.
func egressIdentitiesCohere(cfg *config.Config, identities map[string]string) bool {
	if len(identities) <= 1 {
		return true
	}
	if len(identities) > 2 {
		return false
	}
	owners := make([]string, 0, 2)
	for _, owner := range identities {
		owners = append(owners, owner)
	}
	if owners[0] == owners[1] {
		// Two identities of ONE interface on one netdev — two units of an
		// interface-level tunnel, say. The operator described two logical
		// interfaces; the kernel gives them one device. Nothing designates
		// either as the other's port, so the device identifies no single zone.
		//
		// MEASURED SURVIVOR (#6722 round 11, updated #19437), and dead for a
		// stronger reason than that round recorded. A same-owner pair puts the
		// SAME name in both argument positions, and `egressRethMemberOf(X, X)`
		// is unconditionally false because `config.LinuxIfName(X) ==
		// config.LinuxIfName(X)` fails the canonicalization-equality guard
		// before `egressMemberIsBarePort` is ever reached. No config satisfies
		// it whatever the `redundant-parent` says.
		//
		// Kept because it states the rule at the level the rule is about
		// (identity vs. interface) rather than relying on the downstream guard.
		// Recorded as a survivor rather than deleted or claimed to be
		// load-bearing.
		return false
	}
	return egressRethMemberOf(cfg, owners[0], owners[1]) ||
		egressRethMemberOf(cfg, owners[1], owners[0])
}

// egressRethMemberOf reports whether `member` is a valid redundant-ethernet
// member port of `reth` (#6722, #19437): `reth` is a configured RETH owner
// (either nominal `reth*` or structural non-`reth*`), `member` names it as its
// `gigether-options redundant-parent`, the two do not canonicalize to the same
// Linux device (#5832 canonicalization collision / self-parent), and `member`
// is a bare L2 port.
func egressRethMemberOf(cfg *config.Config, member, reth string) bool {
	if cfg == nil || cfg.Interfaces.Interfaces == nil {
		return false
	}
	if config.LinuxIfName(member) == config.LinuxIfName(reth) {
		return false
	}
	if cfg.Interfaces.Interfaces[reth] == nil {
		return false
	}
	ifc := cfg.Interfaces.Interfaces[member]
	if ifc == nil || ifc.RedundantParent != reth {
		return false
	}
	return egressMemberIsBarePort(cfg, member, ifc)
}

// egressMemberIsBarePort states POSITIVELY what a redundant-ethernet member is
// allowed to be: a port that contributes a netdev and nothing else (#6722).
//
// Junos models a reth as ONE interface described by several nodes — the RETH
// owner node owns the logical units, addresses, security zone and CoS, and each
// member node contributes only a physical port. That model is why a member's
// row may share the reth's ifindex without making it ambiguous, so the model's
// conditions are exactly the conditions of the deference. An interface that
// carries its own logical units, its own tunnel, or that is itself a RETH
// (nominally `reth*`, carrying a redundancy-group, or structurally owning
// members of its own) has an L3 identity of its own and is not a port.
//
// validateRethMemberStrict (pkg/config/compiler_validate_strict_reth_member.go)
// rejects each of these at commit and quotes this rule; this is the runtime half
// that must hold on the tolerant load / peer-sync path, where those rejections
// are downgraded to warnings (#1960 no-brick).
func egressMemberIsBarePort(cfg *config.Config, name string, ifc *config.InterfaceConfig) bool {
	if ifc == nil || strings.HasPrefix(name, "reth") || ifc.RedundancyGroup > 0 {
		return false
	}
	if cfg.HasRedundantMembers(name) {
		return false
	}
	if ifc.Tunnel != nil {
		return false
	}
	return !hasConfiguredUnit(ifc)
}

// hasConfiguredUnit reports whether ifc carries any configured (non-nil)
// logical unit. A present-but-nil unit slot (tolerant load / HA config-sync,
// #3494/#5068) is not a configured unit.
//
// This was firstConfiguredUnit, returning (int, bool). The int had no consumer
// -- the sole production call site and both test call sites read only the bool
// -- so the lowest-unit selection it performed was dead code, not merely
// unbound: reversing `num < lowest` to `num > lowest` left the whole Go suite
// green. The #6722 round-12 mutation table recorded that and deliberately left
// it alone, being a claims-only round; #7026 carried it forward. Collapsed here.
//
// The sibling firstUnitNumber (pkg/config/compiler_validate_strict_reth_member.go)
// keeps its int and its determinism requirement: it names the offending unit in
// the commit-check message, so its selection is load-bearing. Only this copy
// was dead.
func hasConfiguredUnit(ifc *config.InterfaceConfig) bool {
	for _, unit := range ifc.Units {
		if unit != nil {
			return true
		}
	}
	return false
}

// unanimousUnitZone implements rule 3 of stampEgressZones: the zone that every
// AUTHORED unit reference of the interfaces claiming this ifindex agrees on, or
// "" if they disagree or none exists (#6722).
//
// Only reached for an ifindex with no authored reference of its own AND no unit
// row on it — a bare tagged-parent netdev whose children all live on their own
// `<dev>.<vlan>` devices. Unzoned units are skipped rather than counted as
// dissent: they are not on this netdev and say nothing about it.
func unanimousUnitZone(cfg *config.Config, identities map[string]string, authored map[string]string) string {
	seen := ""
	for _, owner := range identities {
		ifc := cfg.Interfaces.Interfaces[owner]
		if ifc == nil {
			continue
		}
		if ifc.RedundantParent != "" {
			if reth := cfg.Interfaces.Interfaces[ifc.RedundantParent]; reth != nil && reth.Disable {
				continue
			}
		} else if ifc.Disable {
			continue
		}
		baseLinux := snapshotLinuxName(cfg, owner, ifc, nil)
		for num, unit := range ifc.Units {
			if unit == nil || unit.Disable {
				continue
			}
			// #19424: an independent L3 tunnel unit on its own dedicated
			// netdev (e.g. wg0u3 / wg0u0) is not a VLAN child of the base
			// netdev; its authored zone must not stamp the unzoned base.
			if unit.Tunnel != nil && unit.Tunnel.Name != "" &&
				snapshotLinuxName(cfg, owner, ifc, unit) != baseLinux {
				continue
			}
			z := authored[fmt.Sprintf("%s.%d", owner, num)]
			if z == "" {
				continue
			}
			if seen != "" && seen != z {
				return ""
			}
			seen = z
		}
	}
	return seen
}

// buildLinkSnapshot resolves a kernel interface's live ifindex/MTU/MAC/addresses.
// It is a package var so the host-inbound view builder (which resolves the base
// netdev's LIVE addresses through it) is unit-testable without a real kernel
// interface — the #5699 base-vs-unit-0 double-emission only manifests when the
// base netdev actually carries the (unit-0-collapsed) live address.
// Its ifindex is a node-local data-plane handle, not ECMP identity: HA peers
// may enumerate the same logical interfaces differently, and this value is
// refreshed at publish. The snapshot row's Name remains the shared identity
// from which userspace derives stable ECMP candidate IDs.
var buildLinkSnapshot = func(linuxName string) (ifindex int, mtu int, hardwareAddr string, addresses []InterfaceAddressSnapshot) {
	if linuxName == "" {
		return 0, 0, "", nil
	}
	if link, err := net.InterfaceByName(linuxName); err == nil {
		ifindex = link.Index
	}
	if link, err := netlink.LinkByName(linuxName); err == nil && link != nil {
		mtu = link.Attrs().MTU
		if hw := link.Attrs().HardwareAddr; len(hw) > 0 {
			hardwareAddr = hw.String()
		}
		addresses = buildInterfaceAddressSnapshots(link)
	}
	return ifindex, mtu, hardwareAddr, addresses
}

// snapshotLinkUp carries the named egress netdev's kernel admin/oper state
// across the snapshot wire. A non-nil pointer preserves definite down as
// distinct from the legacy/unknown nil value (#11404).
func snapshotLinkUp(linuxName string) *bool {
	up := linuxLinkUp(linuxName)
	return &up
}

// revalidateSnapshotIfindexes re-resolves every interface row's ifindex
// (and parent ifindex) against the kernel just before publish (#11086), and
// refreshes its link state (#11404). Link churn between snapshot build and
// apply otherwise ships a row whose stale ifindex stamps the WRONG netdev's
// zone on the helper (which keys rows purely by ifindex). Revalidation
// compacts a detached interface slice, refreshing a row whose name resolves
// to a different ifindex or dropping one whose name is gone (a vanished link
// carries no traffic, so dropping cannot fail open — and the warn names it).
// Returns refreshed/dropped counts for the apply log.
// Kernel observations use the buildLinkSnapshot and linkByNameFn package-var
// seams, so tests drive it without real kernel interfaces.
func revalidateSnapshotIfindexes(snap *ConfigSnapshot) (refreshed, dropped int) {
	if snap == nil {
		return 0, 0
	}
	snap.Interfaces = cloneInterfaceSnapshots(snap.Interfaces)
	return revalidateSnapshotIfindexesInPlace(snap)
}

func cloneInterfaceSnapshots(rows []InterfaceSnapshot) []InterfaceSnapshot {
	if rows == nil {
		return nil
	}
	out := make([]InterfaceSnapshot, len(rows))
	copy(out, rows)
	for i := range out {
		if rows[i].LinkUp != nil {
			linkUp := *rows[i].LinkUp
			out[i].LinkUp = &linkUp
		}
	}
	return out
}

// tunnelModeOf decides a snapshot row's tunnel mode (#16059 fold 2): the
// unit's own tunnel stanza mode wins, else the interface-level mode the
// unit inherits, else "". Mirrors how TunnelNameMap treats inheritance
// (a unit with its own stanza is its own definition).
func tunnelModeOf(ifaceTunnel, unitTunnel *config.TunnelConfig) string {
	if unitTunnel != nil && unitTunnel.Mode != "" {
		return string(unitTunnel.Mode)
	}
	if ifaceTunnel != nil {
		return string(ifaceTunnel.Mode)
	}
	return ""
}

// revalidateSnapshotIfindexesInPlace is reserved for snapshots whose interface
// rows were freshly built and are not shared with retained state.
func revalidateSnapshotIfindexesInPlace(snap *ConfigSnapshot) (refreshed, dropped int) {
	if snap == nil {
		return 0, 0
	}
	kept := snap.Interfaces[:0]
	for _, row := range snap.Interfaces {
		if isPureVirtualLoopbackRow(row) {
			up := !row.AdminDisabled
			row.LinkUp = &up
			kept = append(kept, row)
			continue
		}
		if row.LinuxName == "" {
			kept = append(kept, row)
			continue
		}
		resolveLinuxName := row.LinuxName
		if row.LogicalOnly && row.ParentLinuxName != "" {
			// The logical-only VLAN child intentionally does not exist. Its
			// synthetic Ifindex describes an interface row; liveness and the
			// ParentIfindex both belong to the actual parent egress netdev.
			resolveLinuxName = row.ParentLinuxName
		}
		live, _, _, _ := buildLinkSnapshot(resolveLinuxName)
		if live == 0 {
			if isVirtualIRBInterfaceRow19575(row) {
				kept = append(kept, row)
				continue
			}
			// #15946 H44-02 scope: only rows whose netdev is expected
			// to be created on demand (secure-tunnel / GRE-style
			// tunnel rows) retain a build-time-zero row — their
			// absence at apply is config-intentional, not a vanished
			// link. A plain addressed unit whose netdev vanished,
			// any bare base zero, and any previously-live
			// (Ifindex>0) row that vanished still drop.
			if row.Ifindex == 0 && !row.LogicalOnly && (row.SecureTunnel || row.Tunnel) {
				linkUp := linuxLinkUp(resolveLinuxName)
				row.LinkUp = &linkUp
				kept = append(kept, row)
				continue
			}
			if row.LogicalOnly && row.ParentIfindex == 0 {
				kept = append(kept, row)
				continue
			}
			slog.Warn("snapshot row dropped: interface vanished after build",
				"name", row.Name, "linux_name", resolveLinuxName)
			dropped++
			continue
		}
		if row.LogicalOnly {
			if live != row.ParentIfindex {
				slog.Warn("snapshot row parent ifindex refreshed after link churn",
					"name", row.Name, "stale_ifindex", row.ParentIfindex, "live_ifindex", live)
				row.ParentIfindex = live
				refreshed++
			}
		} else if live != row.Ifindex {
			slog.Warn("snapshot row ifindex refreshed after link churn",
				"name", row.Name, "linux_name", row.LinuxName,
				"stale_ifindex", row.Ifindex, "live_ifindex", live)
			row.Ifindex = live
			refreshed++
		}
		if row.ParentLinuxName != "" && !row.LogicalOnly {
			plive, _, _, _ := buildLinkSnapshot(row.ParentLinuxName)
			if plive != 0 && plive != row.ParentIfindex {
				slog.Warn("snapshot row parent ifindex refreshed after link churn",
					"name", row.Name, "stale_ifindex", row.ParentIfindex, "live_ifindex", plive)
				row.ParentIfindex = plive
				refreshed++
			}
		}
		// Re-sample state at the publish boundary so the status used for
		// interface-only ECMP liveness cannot go stale after snapshot build.
		linkUp := linuxLinkUp(resolveLinuxName)
		row.LinkUp = &linkUp
		kept = append(kept, row)
	}
	// Zero the tail so dropped rows do not linger past len.
	for i := len(kept); i < len(snap.Interfaces); i++ {
		snap.Interfaces[i] = InterfaceSnapshot{}
	}
	snap.Interfaces = kept
	return refreshed, dropped
}

// buildConfiguredAddressSnapshots renders the unit's configured CIDRs
// as snapshot rows. primaryCIDRs are the per-family primaries (#15653,
// #15155): each row whose canonical form matches its family's primary
// carries Primary, so both families' designated addresses survive the
// deterministic string sort. A primary that parses to no configured row
// marks nothing, and empty primaries leave every row unmarked.
func buildConfiguredAddressSnapshots(addrs []string, primaryCIDRs ...string) []InterfaceAddressSnapshot {
	if len(addrs) == 0 {
		return nil
	}
	out := make([]InterfaceAddressSnapshot, 0, len(addrs))
	for _, cidr := range addrs {
		ip, netw, err := net.ParseCIDR(cidr)
		if err != nil || netw == nil {
			continue
		}
		netw.IP = ip
		family := "inet"
		if ip.To4() == nil {
			family = "inet6"
		}
		out = append(out, InterfaceAddressSnapshot{
			Family:  family,
			Address: netw.String(),
			Scope:   int(netlink.SCOPE_UNIVERSE),
		})
	}
	for _, primaryCIDR := range primaryCIDRs {
		if primaryCIDR == "" {
			continue
		}
		if ip, netw, err := net.ParseCIDR(primaryCIDR); err == nil && netw != nil {
			netw.IP = ip
			want := netw.String()
			for i := range out {
				if out[i].Address == want {
					out[i].Primary = true
					break
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Family != out[j].Family {
			return out[i].Family < out[j].Family
		}
		return out[i].Address < out[j].Address
	})
	return out
}

func mergeInterfaceAddressSnapshots(live []InterfaceAddressSnapshot, configured []InterfaceAddressSnapshot) []InterfaceAddressSnapshot {
	if len(live) == 0 {
		return configured
	}
	if len(configured) == 0 {
		return live
	}
	indices := make(map[string]int, len(live)+len(configured))
	out := make([]InterfaceAddressSnapshot, 0, len(live)+len(configured))
	for _, addr := range live {
		key := addr.Family + "/" + addr.Address
		if _, exists := indices[key]; exists {
			continue
		}
		indices[key] = len(out)
		out = append(out, addr)
	}
	for _, addr := range configured {
		key := addr.Family + "/" + addr.Address
		if index, exists := indices[key]; exists {
			// A configured address is the authoritative source for its scope.
			// In particular, explicitly configured fe80:: addresses carry
			// Universe scope here so the dataplane can distinguish them from
			// incidental kernel link-local addresses.
			out[index].Scope = addr.Scope
			// #15155: the designation lives in config, not the kernel
			// listing, so overlay it the same way.
			out[index].Primary = out[index].Primary || addr.Primary
			continue
		}
		indices[key] = len(out)
		out = append(out, addr)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Family != out[j].Family {
			return out[i].Family < out[j].Family
		}
		return out[i].Address < out[j].Address
	})
	return out
}

func buildInterfaceAddressSnapshots(link netlink.Link) []InterfaceAddressSnapshot {
	if link == nil {
		return nil
	}
	addrs, err := netlink.AddrList(link, netlink.FAMILY_ALL)
	if err != nil || len(addrs) == 0 {
		return nil
	}
	out := make([]InterfaceAddressSnapshot, 0, len(addrs))
	for _, addr := range addrs {
		if addr.IPNet == nil {
			continue
		}
		family := "inet"
		if addr.IPNet.IP.To4() == nil {
			family = "inet6"
		}
		out = append(out, InterfaceAddressSnapshot{
			Family:  family,
			Address: addr.IPNet.String(),
			Scope:   addr.Scope,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Family != out[j].Family {
			return out[i].Family < out[j].Family
		}
		return out[i].Address < out[j].Address
	})
	return out
}

// userspaceRXQueueCountFn is the sysfs queue-count seam; snapshot tests
// fixture it so no host /sys state leaks into a hermetic build.
var userspaceRXQueueCountFn = userspaceRXQueueCount

func userspaceRXQueueCount(linuxName string) int {
	if linuxName == "" {
		return 0
	}
	entries, err := os.ReadDir(filepath.Join("/sys/class/net", linuxName, "queues"))
	if err != nil {
		return 0
	}
	count := 0
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if name := entry.Name(); len(name) > 3 && name[:3] == "rx-" {
			count++
		}
	}
	return count
}
