// daemon_ipmon.go — services ip-monitoring wiring (#1827 PR-1b).
//
// The single decision point is the ipmon engine's effective-route
// overlay; this file owns the two consumers' plumbing:
//
//  1. assembleFRRConfig — the SOLE frr.FullConfig constructor, shared
//     by the full apply path (applyConfigLocked step 3) and the
//     routes-only actuator, so the two paths cannot drift and an
//     unrelated operator commit can never wipe an active failover
//     route (AGY r2-2).
//
//  2. actuateRouteOverlay — the routes-only actuator: under the SAME
//     apply semaphore as operator commits it re-renders FRR, publishes
//     the dataplane snapshot via PublishRouteOverlaySnapshot, and ONLY
//     after a successful publish bumps the FIB generation (ordering is
//     load-bearing, AGY r2-1: bumping first would re-resolve flows
//     against the OLD routes and the later snapshot would not
//     re-invalidate them — traffic would stay pinned to the dead
//     uplink). It touches NOTHING else: no networkd, no ipsec, no RPM
//     re-apply, no cluster/heartbeat paths.
//
//     Consistency + self-heal (#3757): the actuator returns a bool that
//     the ipmon engine uses to decide whether to clear its dirty bit. A
//     HARD FRR reload error means nothing converged (frr manager
//     contract) — the kernel FIB still holds the previous routes — so
//     the actuator ABORTS BEFORE publishing the userspace snapshot
//     (never a split FIB, H1) and returns false. A snapshot-publish
//     error (H2) or an unconfirmed FIB-generation bump (H3) likewise
//     returns false. On any false return the engine keeps the state
//     dirty and retries autonomously on the next throttle-paced sweep
//     (M1); the dirty bit clears only after a fully consistent
//     actuation. A DEGRADED FRR reload (#1880, additive vtysh -f
//     applied) is deliberately treated as success: the new routes ARE
//     live in the kernel, so publishing the matching snapshot keeps the
//     two FIBs in agreement while the frr manager's own retry converges
//     stale-config removal.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/frr"
	"github.com/psaab/xpf/pkg/fsatomic"
	"github.com/psaab/xpf/pkg/ipmon"
	"github.com/psaab/xpf/pkg/rpm"
	"github.com/vishvananda/netlink"
	"log/slog"
	"strings"
	"time"
)

// frrTunnelNameMapFn is the FRR assembler's tunnel-map build seam. The
// interface-hint walk resolves multiple interfaces and units, so tests count
// the shared map build rather than inferring the cost from rendered names.
var frrTunnelNameMapFn = (*config.Config).TunnelNameMap

// routeOverlaySetter caches the overlay for full snapshot builds.
type routeOverlaySetter interface {
	SetRouteOverlay([]config.RouteOverlayEntry)
}

// routeOverlayPublisher is the routes-only partial republish surface
// of the userspace dataplane manager (#1827 Codex r2-2).
type routeOverlayPublisher interface {
	// PublishRouteOverlaySnapshotWithLatch returns whether a snapshot was
	// actually published; duplicate-skips return false so the caller does not
	// bump the FIB generation for a no-op. The latch bit preserves action-aware
	// scheduled-rule eligibility when ActiveState is forced inactive.
	PublishRouteOverlaySnapshotWithLatch(cfg *config.Config, overlay []config.RouteOverlayEntry, schedulerState map[string]bool, failClosed bool) (bool, error)
	// BumpFIBGeneration reports whether the helper-side invalidation
	// was confirmed (#1844 plan §4.3, Codex r2-1): a non-nil error
	// feeds the actuator's pendingFIBBump retry — without it, a
	// publish-success/bump-failure ordering followed by a duplicate
	// (hash-skipped) actuation would strand cached flow routes on the
	// pre-failover paths forever.
	BumpFIBGeneration() (uint32, error)
}

// ipmonActiveOverlay returns the engine's current effective-route
// overlay (nil when the engine is absent or publication is gated off).
func (d *Daemon) ipmonActiveOverlay() []config.RouteOverlayEntry {
	if d.ipmon == nil {
		return nil
	}
	return d.ipmon.ActiveOverlay()
}

// commitOverlayForConfig returns the overlay that may ride an
// operator commit's OWN publish: the engine's active overlay filtered
// against the INCOMING config (Codex PR #1843 HIGH-1). The full apply
// caches the overlay before reconcileIPMon installs the new policy
// set, so entries whose policy was removed or whose preferred-route
// spec was edited must be dropped here — otherwise the commit would
// republish the stale overlay to FRR and the snapshot until the
// delayed actuator caught up. Unrelated commits (policy spec
// unchanged) keep the active overlay intact (AGY r2-2).
func (d *Daemon) commitOverlayForConfig(cfg *config.Config) []config.RouteOverlayEntry {
	if cfg == nil {
		return nil
	}
	return ipmon.FilterOverlayForConfig(d.ipmonActiveOverlay(), cfg.Services.IPMonitoring)
}

// assembleFRRConfig builds the complete frr.FullConfig for the given
// compiled config plus the ip-monitoring overlay. It is the sole
// constructor for BOTH the full apply path and the routes-only
// actuator (the complete contract: static routes, generate-routes,
// DHCP routes, policy export, management-route exclusion, interface hints,
// RethMap, IPv6 next-hop interfaces, ClusterMode, per-VRF instances, and
// the overlay's PreferredRoutes).
func (d *Daemon) assembleFRRConfig(cfg *config.Config, overlay []config.RouteOverlayEntry) *frr.FullConfig {
	current := mgmtStaticRouteConnectedInventory(managementVRFIfaceSet(cfg))
	return d.assembleFRRConfigWithMgmtRouteInventory(cfg, overlay, current)
}

// assembleFRRConfigForActiveConfig includes the peer identity view only for
// render configs derived from the store's currently active tree (including
// DNS-resolved clones). Generic renders deliberately omit that view so an
// unrelated compiled config cannot inherit a stale peer exemption.
func (d *Daemon) assembleFRRConfigForActiveConfig(cfg *config.Config, overlay []config.RouteOverlayEntry) *frr.FullConfig {
	var peerCfg *config.Config
	if d != nil {
		peerCfg, _ = d.peerRAConfig(cfg)
	}
	current := mgmtStaticRouteConnectedInventory(managementVRFIfaceSet(cfg))
	return d.assembleFRRConfigWithPeerIGPAndMgmtRouteInventory(cfg, overlay, current, peerCfg)
}

func (d *Daemon) assembleFRRConfigWithMgmtRouteInventory(
	cfg *config.Config,
	overlay []config.RouteOverlayEntry,
	mgmtRouteInventory [2][]netlink.Route,
) *frr.FullConfig {
	return d.assembleFRRConfigWithPeerIGPAndMgmtRouteInventory(cfg, overlay, mgmtRouteInventory, nil)
}

func (d *Daemon) assembleFRRConfigWithPeerIGPAndMgmtRouteInventory(
	cfg *config.Config,
	overlay []config.RouteOverlayEntry,
	mgmtRouteInventory [2][]netlink.Route,
	peerIGPConfig *config.Config,
) *frr.FullConfig {
	return d.assembleFRRConfigOwned(cfg, overlay, mgmtRouteInventory, peerIGPConfig, nil)
}

// assembleFRRConfigForActiveConfigOwned is assembleFRRConfigForActiveConfig
// with the render's cluster-ownership reads served by own (#19050: the fast
// install passes a recorder, so its fence is the render's own read set).
func (d *Daemon) assembleFRRConfigForActiveConfigOwned(cfg *config.Config, overlay []config.RouteOverlayEntry, own frrHAOwnership) *frr.FullConfig {
	peerCfg, _ := d.peerRAConfig(cfg)
	current := mgmtStaticRouteConnectedInventory(managementVRFIfaceSet(cfg))
	return d.assembleFRRConfigOwned(cfg, overlay, current, peerCfg, own)
}

// assembleFRRConfigOwned is the single FRR render body. own serves its
// cluster-ownership reads; nil means the live cluster manager (every
// production render but the #19050 fast install). Picking that default is the
// render's only touch of d.cluster besides the ClusterMode nil check.
func (d *Daemon) assembleFRRConfigOwned(
	cfg *config.Config,
	overlay []config.RouteOverlayEntry,
	mgmtRouteInventory [2][]netlink.Route,
	peerIGPConfig *config.Config,
	own frrHAOwnership,
) *frr.FullConfig {

	// #11310: the config gate rejects cross-instance IGP interface references,
	// and this render belt makes tolerant loads inert rather than activating an
	// interface in the wrong FRR routing instance. Resolve all operands in one
	// ownership pass so aliases and tunnel names use the same membership rules.
	var protocolRefs []string
	var seenProtocolRefs map[string]struct{}
	appendProtocolRefs := func(protocols config.ProtocolsConfig) {
		for _, ref := range frrProtocolInterfaceRefs11310(protocols) {
			if seenProtocolRefs == nil {
				seenProtocolRefs = make(map[string]struct{})
			}
			if _, ok := seenProtocolRefs[ref]; ok {
				continue
			}
			seenProtocolRefs[ref] = struct{}{}
			protocolRefs = append(protocolRefs, ref)
		}
	}
	appendProtocolRefs(cfg.Protocols)
	for _, ri := range cfg.RoutingInstances {
		if ri.InstanceType == "forwarding" {
			continue
		}
		appendProtocolRefs(config.ProtocolsConfig{
			OSPF: ri.OSPF, OSPFv3: ri.OSPFv3, RIP: ri.RIP, ISIS: ri.ISIS,
		})
	}
	protocolOwners := config.RoutingInstanceMemberDeviceOwnersForRefs(cfg, protocolRefs)
	globalProtocols := filterFRRProtocolInterfaces11310(cfg.Protocols, "", protocolOwners)
	// FRR protocols follow the cluster ownership of their configured RETHs.
	// The helper clones protocol objects so this runtime filter cannot mutate
	// the committed config used by other reconcilers.
	if own == nil && d != nil && d.cluster != nil {
		own = d.cluster // every production render but the #19050 fast install
	}
	haState := newFRRHADemotionStateFrom(own, cfg)
	if haState != nil {
		haState.peerIGPConfig = peerIGPConfig
	}
	globalProtocols = haState.filterProtocols(cfg, globalProtocols, nil)

	// Collect interface bandwidths and point-to-point flags for FRR.
	// #14138: bandwidth is an interface-level property and keys on the
	// interface's own kernel device (a RETH resolves to its local physical
	// member); PointToPoint is a UNIT property and keys on the unit's own
	// kernel device via the canonical resolver — so a p2p tagged unit
	// (name.50 with vlan-id 50) marks `ge-0-0-1.50`, never its untagged
	// parent where the broadcast unit 0 lives.
	ifaceBandwidths := make(map[string]uint64)
	ifaceP2P := make(map[string]bool)
	// #9821: collect interface bandwidths and point-to-point flags while the
	// shared FRR map constructor covers every interface spelling. #9942's
	// secure-tunnel route refs are resolved there before rendering.
	ipv6NextHopInterfaces := inferIPv6StaticNextHopInterfaces(cfg, overlay)
	declaredNetdevs := frr.DeclaredNetdevsForConfig(cfg, ipv6NextHopInterfaces)
	var tunnelNames map[string]string
	tunnelNamesReady := false
	tunnelNameMap := func() map[string]string {
		if !tunnelNamesReady {
			tunnelNames = frrTunnelNameMapFn(cfg)
			tunnelNamesReady = true
		}
		return tunnelNames
	}
	for name, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil {
			continue
		}
		if ifc.Bandwidth > 0 {
			ifaceBandwidths[cfg.ResolveKernelIfNameWith(name, tunnelNameMap())] = ifc.Bandwidth
		}
		for unitNum, unit := range ifc.Units {
			if unit == nil || !unit.PointToPoint {
				continue
			}
			ifaceP2P[cfg.ResolveKernelIfNameWith(fmt.Sprintf("%s.%d", name, unitNum), tunnelNameMap())] = true
		}
	}

	dhcpRoutes := d.collectDHCPRoutes()
	ribRoutes, ribRouteInventoryFailed := d.collectFRRClasslessRIBRoutes(cfg, dhcpRoutes)

	// Management-owned global statics have their separate table-999 netlink
	// owner; do not also emit them as unscoped FRR routes in the data table.
	mgmtSet := managementVRFIfaceSet(cfg)
	staticRoutes, inet6StaticRoutes := mgmtStaticRoutesForFRR(
		cfg, mgmtSet, ipv6NextHopInterfaces[""], mgmtRouteInventory)
	fc := &frr.FullConfig{
		OSPF:                    globalProtocols.OSPF,
		OSPFv3:                  globalProtocols.OSPFv3,
		BGP:                     globalProtocols.BGP,
		EVPN:                    cfg.Protocols.EVPN,
		RIP:                     globalProtocols.RIP,
		ISIS:                    globalProtocols.ISIS,
		StaticRoutes:            haState.filterStaticRoutes(cfg, staticRoutes, ipv6NextHopInterfaces[""], nil),
		Inet6StaticRoutes:       haState.filterStaticRoutes(cfg, inet6StaticRoutes, ipv6NextHopInterfaces[""], nil),
		GenerateRoutes:          cfg.RoutingOptions.GenerateRoutes,
		DHCPRoutes:              dhcpRoutes,
		RIBRoutes:               ribRoutes,
		RIBRouteInventoryFailed: ribRouteInventoryFailed,
		PolicyOptions:           &cfg.PolicyOptions,
		ForwardingTableExport:   cfg.RoutingOptions.ForwardingTableExport,
		InterfaceBandwidths:     ifaceBandwidths,
		InterfacePointToPoint:   ifaceP2P,
		RethMap:                 cfg.RethToPhysical(),
		DeclaredNetdevs:         declaredNetdevs,
		IPv6NextHopInterfaces:   ipv6NextHopInterfaces,
		ClusterMode:             d.cluster != nil,
		PreferredRoutes:         overlay,
		// #9405: protocol interface references are stored as the AUTHORED
		// Junos reference (`ge-0/0/1.0`, `reth0.50`). The FRR renderer wrote
		// them verbatim, so `interface ge-0/0/1.0` never bound a netdev and no
		// OSPF/OSPFv3/IS-IS/RIP adjacency formed — on a commit that succeeded
		// with no warning. ResolveKernelIfName is the canonical resolver the
		// RA path already uses (daemon_ra.go), so the two protocol consumers
		// name the same device.
		IfNameResolver: cfg.ResolveKernelIfName,
	}
	for _, ri := range cfg.RoutingInstances {
		vrfName := "vrf-" + ri.Name
		tableID := 0
		forwarding := ri.InstanceType == "forwarding"
		if forwarding {
			// Forwarding instances have no VRF device; their statics
			// render into the instance's dedicated kernel table so the
			// kernel agrees with the FBF/PBR ip rules AND the userspace
			// dataplane's `<ri>.inet.0` snapshot table (#1827 PR-2
			// divergence fix — previously these leaked into the default
			// table).
			vrfName = ""
			tableID = ri.TableID
		}
		instanceProtocols := config.ProtocolsConfig{
			OSPF: ri.OSPF, OSPFv3: ri.OSPFv3, BGP: ri.BGP, RIP: ri.RIP, ISIS: ri.ISIS,
		}
		if !forwarding {
			instanceProtocols = filterFRRProtocolInterfaces11310(instanceProtocols, ri.Name, protocolOwners)
		}
		instanceProtocols = haState.filterProtocols(cfg, instanceProtocols, ri.Interfaces)
		inst := frr.InstanceConfig{
			Name:              ri.Name,
			VRFName:           vrfName,
			TableID:           tableID,
			OSPF:              instanceProtocols.OSPF,
			OSPFv3:            instanceProtocols.OSPFv3,
			BGP:               instanceProtocols.BGP,
			RIP:               instanceProtocols.RIP,
			ISIS:              instanceProtocols.ISIS,
			StaticRoutes:      haState.filterStaticRoutes(cfg, ri.StaticRoutes, ipv6NextHopInterfaces[vrfName], ri.Interfaces),
			Inet6StaticRoutes: haState.filterStaticRoutes(cfg, ri.Inet6StaticRoutes, ipv6NextHopInterfaces[vrfName], ri.Interfaces),
		}
		if forwarding {
			// #9409: DROP the protocols rather than carry them through.
			//
			// The `vrfName = ""` above is correct for statics and fatal for
			// instance-scoped BGP neighbor to the GLOBAL AS. Measured before
			// this change: TWO `router ospf` blocks, neither carrying a `vrf`
			// suffix, and the instance's `peer-as 65002` neighbor rendered under
			// a second `router bgp 65001`.
			//
			// The composition is rejected at strict commit
			// (validateForwardingInstanceProtocolsStrict), so reaching here
			// means the config arrived on a TOLERANT path — boot from an
			// already-persisted config, or HA peer-sync — where #1960 forbids
			// refusing to start. Dropping is what makes that downgrade safe:
			// the box boots and the unsupported stanza is INERT, rather than
			// booting and quietly rewriting the global routing table.
			if ri.OSPF != nil || ri.OSPFv3 != nil || ri.BGP != nil ||
				ri.RIP != nil || ri.ISIS != nil {
				slog.Warn("dropping protocols under instance-type forwarding: "+
					"a forwarding instance has no VRF device, so FRR would "+
					"activate them in the GLOBAL routing instance (#9409)",
					"instance", ri.Name)
			}
			inst.OSPF, inst.OSPFv3, inst.BGP, inst.RIP, inst.ISIS = nil, nil, nil, nil, nil
		}
		fc.Instances = append(fc.Instances, inst)
	}
	return fc
}

// collectFRRClasslessRIBRoutes snapshots installed same-table routes that
// classless DHCP routes must not override. FRR's own static routes are handled
// from config, and its DHCP classless routes are stamped as staticd routes in
// the kernel, so importing either static protocol entry would make a learned
// route suppress itself on the next apply. Preferred routes are already carried
// separately in FullConfig.
func (d *Daemon) collectFRRClasslessRIBRoutes(
	cfg *config.Config,
	dhcpRoutes []frr.DHCPRoute,
) ([]frr.RIBRoute, bool) {
	if cfg == nil {
		return nil, false
	}
	hasClassless := false
	for _, route := range dhcpRoutes {
		if !route.Discard && route.Destination != "" && route.Destination != "0.0.0.0/0" {
			hasClassless = true
			break
		}
	}
	if !hasClassless {
		return nil, false
	}
	if d.routing == nil {
		slog.Warn("FRR classless route RIB inventory is unavailable (#11426)")
		return nil, true
	}

	tables, err := d.routing.GetAllTableRoutes(cfg.RoutingInstances)
	if err != nil {
		slog.Warn("FRR classless route RIB inventory is partial (#11426)", "err", err)
	}
	var routes []frr.RIBRoute
	for _, table := range tables {
		vrf, ok := frrRouteTableVRF(table.Name)
		if !ok {
			continue
		}
		for _, entry := range table.Entries {
			// Configured statics are checked against renderable config, while
			// DHCP-owned staticd routes must not become their own suppression
			// evidence. Other protocols, including dynamic routes over tunnels,
			// represent paths already present in this RIB.
			if entry.Protocol == "static" || entry.Protocol == "dhcp" {
				continue
			}
			routes = append(routes, frr.RIBRoute{
				Destination: entry.Destination,
				VRF:         vrf,
			})
		}
	}
	return routes, err != nil
}

func frrRouteTableVRF(table string) (string, bool) {
	switch table {
	case "inet.0", "inet6.0":
		return "", true
	case "": // No unknown/empty table is allowed to alias the default VRF.
		return "", false
	}
	for _, suffix := range []string{".inet.0", ".inet6.0"} {
		if strings.HasSuffix(table, suffix) {
			return strings.TrimSuffix(table, suffix), true
		}
	}
	return "", false
}

// applyFRRConfig applies an assembled FullConfig and handles the
// shared post-ApplyFull consistent-hash sysctl. Both the full apply
// path and the actuator go through here.
//
// Return contract (#9947 F-007): the ApplyFull outcome verbatim — nil on
// a full-diff convergence, ErrFRRReloadDegraded (errors.Is) on an
// additive-fallback reload where the new lines ARE live but stale-config
// removal is deferred to the in-manager retry, or a hard error where
// NOTHING converged. Callers branch: the actuator treats degraded as
// publishable success (new routes live — publishing keeps the kernel and
// userspace FIBs in agreement, #3757/#1880) and aborts only on hard;
// the operator-commit full path (applyFRRFull) fails the commit closed
// on hard AND on transient degraded, tolerating only the persistent
// pytools-missing degraded state (IsFRRReloadPyMissing) with gauge +
// warn, so a removal that did not happen is never reported as an
// unqualified success.
func (d *Daemon) applyFRRConfig(fc *frr.FullConfig) error {
	return d.applyFRRConfigWithLog(fc, true)
}

func (d *Daemon) applyFRRConfigWithLog(fc *frr.FullConfig, logHardErr bool) error {
	if d.frr == nil {
		return nil
	}
	err := d.frr.ApplyFull(fc)
	if err != nil {
		if errors.Is(err, frr.ErrFRRReloadDegraded) {
			slog.Warn("FRR reload degraded: additive vtysh -f applied; stale-config removal deferred to the in-manager retry", "err", err)
		} else if logHardErr {
			slog.Warn("failed to apply FRR config", "err", err)
		}
	}

	// Set L4 ECMP hash when consistent-hash is configured; restore the
	// captured prior when it is removed (#17068 — previously assert-only,
	// so deleting load-balance consistent-hash left L4 hashing on until
	// reboot). Independent of the reload outcome (an idempotent procfs
	// knob); attempted even on a degraded/hard-failed reload so it is
	// not stranded.
	d.reconcileFibMultipathHashPolicy(consistentHashConfigured(fc))
	return err
}

// applyFRRConfigIfCurrent applies an HA reconcile render made under
// applySem, after applySem was released (#18561). seq is the HA render
// sequence and writeGen the FRR manager's UNCONDITIONAL write generation, both
// captured at render time. The render is written only while (a) no later HA
// render or ownership edge has bumped the sequence, (b) no predicate-free FRR
// write (the commit path's ApplyFull, a Clear) has actually happened since (a
// refused render does not move it, and neither does an older HA render that
// is still writing, which would otherwise drop this newer one), and (c) no
// factory reset is in progress. The FRR manager judges this under its
// build lock before building and again under reloadMu before the write, and
// factoryReset passes frr.Manager.BuildBarrier after raising its flag, so the
// wipe's strip cannot be followed by this write. A superseded render is
// dropped: whatever superseded it renders, or has written, the newer state.
func (d *Daemon) applyFRRConfigIfCurrent(fc *frr.FullConfig, seq, writeGen uint64) error {
	if d.frr == nil {
		return nil
	}
	err := d.frr.ApplyFullIfCurrent(fc, func() bool {
		return d.frrApplySeq.Load() == seq && d.frr.UnconditionalWriteGeneration() == writeGen && !d.isResetting()
	})
	if errors.Is(err, frr.ErrFRRApplySuperseded) {
		slog.Debug("HA routing reconcile render superseded by a newer FRR write; skipped")
		return nil
	}
	if err != nil {
		if errors.Is(err, frr.ErrFRRReloadDegraded) {
			slog.Warn("FRR reload degraded: additive vtysh -f applied; stale-config removal deferred to the in-manager retry", "err", err)
		} else {
			slog.Warn("failed to apply FRR config", "err", err)
		}
	}
	d.reconcileFibMultipathHashPolicy(consistentHashConfigured(fc))
	return err
}

// consistentHashConfigured reports whether fc's forwarding-table export
// policy selects load-balance consistent-hash. resolveECMP only runs
// inside buildManagedSection, which ApplyFull skips when the config has
// no routes/protocols/cluster content (it goes straight to Clear), so on
// that path fc.ConsistentHash is never set even though the operator's
// policy still selects consistent-hash. The knob reconcile must not
// depend on that render side effect: derive the answer from the same
// policy resolveECMP reads, falling back to the rendered flag so a
// caller that already ran the render keeps its answer.
func consistentHashConfigured(fc *frr.FullConfig) bool {
	if fc.ConsistentHash {
		return true
	}
	if fc.ForwardingTableExport == "" || fc.PolicyOptions == nil {
		return false
	}
	ps, ok := fc.PolicyOptions.PolicyStatements[fc.ForwardingTableExport]
	if !ok || ps == nil {
		return false
	}
	for _, term := range ps.Terms {
		if term != nil && term.Action != "reject" && term.LoadBalance == "consistent-hash" {
			return true
		}
	}
	if ps.DefaultThen != nil && ps.DefaultAction != "reject" && ps.DefaultThen.Action != "reject" &&
		ps.DefaultThen.LoadBalance == "consistent-hash" {
		return true
	}
	return false
}

// fibMultipathHashPolicyPath is overridable in tests.
var fibMultipathHashPolicyPath = "/proc/sys/net/ipv4/fib_multipath_hash_policy"

// reconcileFibMultipathHashPolicy asserts fib_multipath_hash_policy=1
// while consistent-hash is configured and releases it (restoring the
// value captured on first assert) when it is not. Best-effort: failures
// are warned, never fatal to the FRR apply.
//
// Restart contract (the registry is in-memory only): the operator value
// of this knob is the kernel default 0 (L3-only hashing) — no shipped
// sysctl.d payload or documented operator workflow sets it, and 1 (L4)
// is only ever written here under a live consistent-hash config. So on
// the first apply after a restart the knob can only hold 1 if a previous
// daemon asserted it; capturing that 1 as "prior" would restore the leak
// itself. The durable record of that fact is this function, not a state
// file: a first assert that finds the knob already at the asserted value
// restores 0 on release instead of the poisoned capture (see
// fibPriorOnFirstAssert17068). Restore-on-unset is therefore bounded by
// "no restart between assert and unset" only for an operator who set the
// knob to the asserted value themselves before first starting xpfd — the
// documented sysctl.d route for such a baseline.
func (d *Daemon) reconcileFibMultipathHashPolicy(enabled bool) {
	// #18561: the HA reconcile calls this outside applySem; serialize the
	// knob owner's assert/release against the commit path.
	d.fibHashMu.Lock()
	defer d.fibHashMu.Unlock()
	if enabled {
		prior := fibPriorOnFirstAssert17068(d)
		if prior != "" {
			// First assert after a (re)start found the knob already at
			// the asserted value: a previous daemon left it there, so
			// seed the restore target with the operator default instead
			// of capturing the asserted value as prior.
			d.knobs().SeedPrior(fibMultipathHashPolicyPath, prior, knobOwnerFib)
		}
		if err := d.knobs().Assert(fibMultipathHashPolicyPath, "1", knobOwnerFib, fsatomic.RestorePrior); err != nil {
			slog.Warn("failed to set fib_multipath_hash_policy", "err", err)
		} else {
			slog.Info("enabled L4 ECMP hashing (consistent-hash)")
		}
		return
	}
	for _, path := range d.knobs().Release(knobOwnerFib) {
		slog.Warn("failed to restore fib_multipath_hash_policy; will retry on next apply", "path", path)
	}
}

// fibPriorOnFirstAssert17068 returns the restore target to seed before
// the first fib assert of this process when the knob already holds the
// asserted value, or "" when no seeding is needed (the registry already
// holds a capture, the knob holds a genuine operator prior, or the knob
// cannot be read — the assert's own capture read will surface that).
func fibPriorOnFirstAssert17068(d *Daemon) string {
	if _, owned := d.knobs().Owner(fibMultipathHashPolicyPath); owned {
		return ""
	}
	current, err := fsatomic.ReadKernelKnob(fibMultipathHashPolicyPath)
	if err != nil || current != "1" {
		return ""
	}
	return "0"
}

// actuateRouteOverlay is the routes-only actuator (#1827 plan §4.3,
// Path D-routes-only). Invoked from the ipmon engine's single run-loop
// goroutine after debounce + throttle; the engine guarantees at most
// one invocation in flight. It snapshots the overlay at run time
// (last-writer-wins under flap storms).
// actuateRouteOverlay returns whether the overlay converged
// consistently; the ipmon engine keeps the state dirty and retries when
// it returns false (#3757).
//
// ctx is the engine's actuation context (cancelled on ipmon.Stop, i.e.
// daemon shutdown/reconcile). It is threaded into the apply-semaphore
// acquire so a shutdown aborts a wait that would otherwise wedge the
// ipmon run loop — and, through it, shutdown — behind an in-flight
// apply that never releases the semaphore (#3758). On cancellation the
// actuator returns false WITHOUT touching FRR or the userspace snapshot
// (no half-actuation): the engine keeps the state dirty and re-actuates
// on the next sweep if the daemon is still up, and shutdown proceeds
// otherwise.
func (d *Daemon) actuateRouteOverlay(ctx context.Context) bool {
	permit, ok := d.acquireApplyForBackground(ctx, applyBgOpts{who: "actuateRouteOverlay"})
	if !ok {
		return false
	}
	defer permit.Release()

	if d.store == nil {
		return true // nothing to actuate — converged
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil {
		return true
	}
	return d.actuateRouteOverlayLocked(cfg)
}

// actuateRouteOverlayLocked is the actuator body; MUST be called with
// d.applySem held. Split out so the publish-before-bump ordering is
// directly testable. Returns true only when kernel FRR and the
// userspace snapshot are left in a consistent, converged state; a false
// return signals the engine to keep the state dirty and retry (#3757).
func (d *Daemon) actuateRouteOverlayLocked(cfg *config.Config) bool {
	// #5281: refuse to actuate once a factory reset has entered the terminal
	// reset generation. This actuator re-renders /etc/frr/frr.conf (the WORLD-
	// readable file that carries the xpf-managed BGP-MD5 / OSPF / IS-IS routing-
	// auth keys) from the still-resident in-memory ActiveConfig. In the ~1s
	// wipe→stop window (or the graceful-shutdown drain) an ip-monitoring sweep
	// triggered by a probe flap would otherwise acquire the just-released
	// applySem and re-materialize the ERASED routing-auth keys into a file that
	// SURVIVES the post-zeroize reboot — defeating the wipe. Return false so the
	// ipmon engine keeps the state dirty (no half-actuation); the daemon is
	// being wiped/stopped, so the retry never fires.
	if d.isResetting() {
		return false
	}

	overlay := d.ipmonActiveOverlay()

	// 1. Re-render FRR through the shared constructor. A HARD FRR reload
	// error means NOTHING converged (frr manager contract) — the kernel
	// FIB still holds the previous routes. Publishing the userspace
	// snapshot now would split the FIB (#3757 H1): kernel on the old
	// route, dataplane on the new one. Abort WITHOUT publishing and
	// report failure so the engine keeps the state dirty and retries on
	// the next sweep; the prior consistent kernel+snapshot state is
	// preserved. A DEGRADED reload (#1880) is deliberately publishable:
	// the new routes ARE live, so the matching snapshot publish keeps
	// the two FIBs in agreement while the frr manager's own retry
	// converges stale-config removal. (#9947: applyFRRConfig now
	// returns the degraded sentinel verbatim so the commit path can
	// fail closed on it; the actuator's contract is unchanged and is
	// therefore branched explicitly here rather than via a nil return.)
	// #19137: suppress applyFRRConfig's generic hard-error WARN here because
	// this actuator logs the hard failure itself with episode rate-limiting
	// (preventing a 3 s retry loop from flooding WARN while dirty).
	degraded := false
	if err := d.applyFRRConfigWithLog(d.assembleFRRConfigForActiveConfig(cfg, overlay), false); err != nil {
		if !errors.Is(err, frr.ErrFRRReloadDegraded) {
			d.logIPMonFRRReloadFailure19137(err)
			return false
		}
		degraded = true
		// Degraded: fall through to publish (both FIBs agree on the new routes).
	}
	d.logIPMonFRRReloadRecovered19137(degraded)

	// 2. Publish the dataplane snapshot (routes-only partial republish,
	// no Compile, no helper restart).
	pub, ok := d.dataplane().(routeOverlayPublisher)
	if !ok {
		// No dataplane publisher (helperless): FRR is the only routing
		// consumer and it converged — nothing more to do.
		return true
	}
	schedulerState, schedulerFailClosed := policySchedulerPublicationState(d.scheduler.Load(), time.Now())
	published, err := pub.PublishRouteOverlaySnapshotWithLatch(cfg, overlay, schedulerState, schedulerFailClosed)
	if err != nil {
		// #3757 H2: a transient publish failure keeps the state dirty for
		// an autonomous retry (report failure). pendingFIBBump is
		// deliberately unchanged: a pending retry from an earlier bump
		// failure stays pending across a failed publish.
		slog.Warn("ip-monitoring: route overlay snapshot publish failed — NOT bumping FIB generation; staying dirty for retry",
			"err", err)
		return false
	}
	if !published && !d.pendingFIBBump {
		// Duplicate-skip (content unchanged) or helperless caching:
		// the dataplane routes did not move and the previous bump was
		// confirmed, so do not churn established-flow route caches
		// with a FIB-generation bump (Codex PR #1843 MED). Converged.
		return true
	}

	// 3. Only after a REAL apply_snapshot success (or with an
	// unconfirmed bump pending from an earlier actuation, #1844 Codex
	// r2-1): invalidate cached flow routes so established flows
	// re-resolve onto the new routes. pendingFIBBump is mutated only
	// here, under d.applySem — no extra locking.
	if _, err := pub.BumpFIBGeneration(); err != nil {
		d.pendingFIBBump = true
		// #3757 H3: report failure so the engine keeps the state dirty
		// and the bump retries autonomously on the next throttle-paced
		// sweep — not only on a future unrelated actuation.
		slog.Warn("ip-monitoring: FIB generation bump unconfirmed — staying dirty; will retry on next sweep",
			"err", err)
		return false
	}
	d.pendingFIBBump = false
	if !published {
		slog.Info("ip-monitoring: retried FIB generation bump after earlier failure")
		return true
	}
	slog.Info("ip-monitoring route overlay actuated", "overlay_routes", len(overlay))
	return true
}

func (d *Daemon) ipmonNow19137() time.Time {
	if d.ipmonNowFn != nil {
		return d.ipmonNowFn()
	}
	return time.Now()
}

// logIPMonFRRReloadFailure19137 rate-limits the ip-monitoring hard FRR reload
// failure WARN across 3 s dirty retries (#19137). Caller holds applySem.
func (d *Daemon) logIPMonFRRReloadFailure19137(err error) {
	action, attempts, suppressed := d.ipmonFRRFail19137.RecordFailure(
		d.ipmonNow19137(), frr.DefaultReloadFailLogInterval19137, err,
	)
	switch action {
	case frr.ReloadFailLogFirst19137:
		slog.Warn("ip-monitoring: FRR reload failed — NOT publishing the userspace snapshot (would split the FIB); staying dirty for retry",
			"err", err)
	case frr.ReloadFailLogChanged19137:
		slog.Warn("ip-monitoring: FRR reload failed (failure class changed) — NOT publishing the userspace snapshot (would split the FIB); staying dirty for retry",
			"failed_attempts", attempts, "suppressed", suppressed, "err", err)
	case frr.ReloadFailLogPeriodic19137:
		slog.Warn("ip-monitoring: FRR reload still failing — NOT publishing the userspace snapshot (would split the FIB); staying dirty for retry",
			"failed_attempts", attempts, "suppressed", suppressed, "err", err)
	case frr.ReloadFailLogSuppressed19137:
		slog.Debug("ip-monitoring: FRR reload still failing (suppressed) — staying dirty for retry",
			"failed_attempts", attempts, "suppressed", suppressed, "err", err)
	}
}

// logIPMonFRRReloadRecovered19137 ends an active ip-monitoring FRR reload
// failure episode with one INFO once FRR reload succeeds or falls back to
// publishable additive mode (#19137). Caller holds applySem.
func (d *Daemon) logIPMonFRRReloadRecovered19137(degraded bool) {
	if had, attempts, suppressed := d.ipmonFRRFail19137.Reset(); had {
		slog.Info("ip-monitoring: FRR reload recovered; resuming route overlay actuation",
			"failed_attempts", attempts, "suppressed", suppressed, "degraded", degraded)
	}
}

// reconcileIPMon applies the committed ip-monitoring policy set to the
// engine (preserving FAIL state across unrelated commits) and seeds it
// with the current probe results. Runs as a late applyConfigLocked
// step, after reconcileRPM has the probe set running.
func (d *Daemon) reconcileIPMon(cfg *config.Config) {
	if d.ipmon == nil || cfg == nil {
		return
	}
	// RPM.ResultsVersioned returns a non-nil authoritative snapshot, even
	// when empty, together with its transition generation (#15233 A49-03).
	// Keep nil reserved for an unavailable manager so Apply preserves state.
	var results []*rpm.ProbeResult
	var generation uint64
	if d.rpm != nil {
		results, generation = d.rpm.ResultsVersioned()
	}
	d.ipmon.ApplyVersioned(cfg.Services.IPMonitoring, results, generation)
}

// ipmonPublishAllowed implements §4.4 primary-only overlay
// publication: standalone nodes always publish; cluster nodes publish
// while primary for ANY data RG.
//
// The gate is IsLocalPrimaryAny() rather than IsLocalPrimary of the
// lowest data RG (#3764). Probe HA gating is per test
// (filterRPMForHAGating / rpmProbeTestGating, #15074) — a gated test runs only
// on the node that is primary for its RETH's RG — so a node only ever
// genuinely FAILs the policies whose RG it owns. Publishing whenever
// this node is primary for ANY RG is therefore both safe and precise:
// in a multi-data-RG cluster with split primaryship (RG1 primary on
// node A, RG2 primary on node B), node B publishes its RG2 overlay and
// node A publishes its RG1 overlay, while a true standby (primary for
// nothing) still publishes nothing. Keying on the lowest data RG alone
// suppressed the ENTIRE overlay on any node that was not primary for
// that lowest RG — so node B never injected the RG2 failover route it
// genuinely owns and detects as failed (a functional failover MISS for
// RG2). With a single data RG (the common case) IsLocalPrimaryAny() is
// identical to IsLocalPrimary(lowestDataRG), so there is zero regression.
//
// This is complete for RETH-bound probes. The residual — an in-scope
// probe with NO RETH binding, which rpmProbeGatingRGs defaults to the
// lowest data RG — is deferred (Layer 2: a per-policy publish allow-set,
// or a commit-check requiring HA-gated probes to bind a RETH).
func (d *Daemon) ipmonPublishAllowed(cfg *config.Config) bool {
	if d.cluster == nil || cfg == nil || cfg.Chassis.Cluster == nil {
		return true
	}
	return d.cluster.IsLocalPrimaryAny()
}

// reconcileIPMonGating re-evaluates HA gating after an RG transition:
// the probe set (gated probes run only on the primary) and the overlay
// publication gate. Newly enabled ip-monitoring probes run their initial
// test cycles without normal probe/test intervals; the first fresh failure
// is then actuated immediately, subject to the shared throttle.
func (d *Daemon) reconcileIPMonGating() {
	if d.store == nil {
		return
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil {
		return
	}
	// Hash-gated: only re-applies when the gating filter actually
	// changed the effective probe set.
	changed := d.reconcileRPMForHATransition(cfg)
	if d.ipmon == nil {
		return
	}
	if changed {
		// Probe set changed (gated probes started/stopped): re-seed
		// the engine from the fresh results so stale FAIL state from
		// the pre-transition probe set cannot inject routes.
		d.reconcileIPMon(cfg)
	}
	d.ipmon.SetPublishEnabled(d.ipmonPublishAllowed(cfg))
}

// scheduleIPMonGating re-evaluates ip-monitoring HA gating off the
// event goroutine (#16690), mirroring scheduleFRRHAReconcile: the work
// acquires applySem so queued edges coalesce to the latest ownership,
// and event handlers never perform RPM/engine work inline. It is safe
// on daemons without ip-monitoring wiring (nil applySem/store are
// no-ops inside reconcileIPMonGating / the semaphore guard).
func (d *Daemon) scheduleIPMonGating(reason string) {
	if d == nil || d.store == nil || !d.hasApplyLock() || d.isResetting() {
		return
	}
	ctx := d.applyCancelCtx()
	// #18561: coalesce behind the RG-edge debounce. When the gate changes,
	// the reconcile holds applySem across an FRR reload and a snapshot
	// publish (300-600 ms). On a crash takeover it started between RG1's and
	// RG2's activations and RG2's synchronous connected-route republish
	// (#16270) waited for it: RG2 went active 0.52 s after peer loss on loss
	// (0.0.26110). One reconcile after the burst reads the gate predicate at
	// run time, so it covers every joined edge.
	d.ipmonGateHA.schedule(frrHAReconcileDebounce, func() {
		permit, ok := d.acquireApplyForBackground(ctx, applyBgOpts{
			who:         "scheduleIPMonGating",
			retestReset: true,
		})
		if !ok {
			return
		}
		defer permit.Release()
		d.reconcileIPMonGating()
		_ = reason
	})
}
