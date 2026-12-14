// Package routing manages static routes, GRE/IPIP tunnels, VRFs, XFRM
// interfaces, policy-based / rib-group / next-table route leaking, bonds,
// RETH cleanup, and interface-monitor status via netlink.
//
// The package is organised as a thin façade (*Manager) over a set of
// unexported per-domain managers, each owning its own sub-state and lock
// and depending on a narrow netlink-facing ops interface (see #1698):
//
//   - vrfManager       (vrf.go)        — VRF lifecycle + interface binding
//   - routeReader      (routes.go)     — kernel routing-table reads
//   - tunnelManager    (tunnel.go)     — GRE/IPIP tunnels + keepalive
//   - xfrmManager      (xfrm.go)       — XFRM/IPsec interface lifecycle
//   - nextTableManager,
//     ribGroupManager,
//     pbrManager       (rules.go)      — policy-routing ip-rule reconcilers
//   - probePinManager  (probe_pin.go)  — RPM probe next-hop pin reconciler (#1827)
//   - bondManager      (bond.go)       — bond device lifecycle
//   - rethManager      (reth.go)       — stale RETH bond cleanup
//   - monitorManager   (monitor.go)    — interface-monitor HA signal
//
// Manager is the sole owner of the *netlink.Handle; the domain managers
// borrow it (or a narrow interface over it) and never close it. Every
// public method below is a delegation to the owning domain, preserving
// the historical API surface byte-for-byte.
package routing

import (
	"fmt"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

// Manager is a façade over the routing domain managers. It owns the
// shared netlink handle and delegates each public method to the domain
// that owns the corresponding state.
type Manager struct {
	nlHandle *netlink.Handle // sole owner; closed exactly once in Close()

	// closeHandleFn performs the handle-release step of Close. New() binds it
	// to the handle it just created; the partial *ForTest constructors in
	// test_seams.go leave it nil along with nlHandle.
	//
	// #5718 fold r3: the step is indirected so the #848 ORDERING contract —
	// keepalives drain BEFORE the handle is released — is testable without a
	// live netlink handle. Observing it through a real *netlink.Handle means
	// the test skips wherever netlink is unavailable, and a skipped test
	// reports PASS: it then accepts every implementation, so a mutation run
	// against it yields a green cell that looks like evidence and is not. A
	// guard that only fires on a box with netlink is not a guard for the merge
	// gate. Binding the release to an injectable step lets the contract hold in
	// CI, with the real-handle test kept as a supplementary check.
	closeHandleFn func()

	vrf       *vrfManager
	routes    *routeReader
	tunnel    *tunnelManager
	xfrm      *xfrmManager
	nextTbl   *nextTableManager
	ribGroup  *ribGroupManager
	pbr       *pbrManager
	probePin  *probePinManager
	bond      *bondManager
	reth      *rethManager
	monitor   *monitorManager
	ephemeral *EphemeralRIB
}

// New creates a new routing Manager and its domain managers.
func New() (*Manager, error) {
	h, err := netlink.NewHandle()
	if err != nil {
		return nil, fmt.Errorf("netlink handle: %w", err)
	}
	m := &Manager{nlHandle: h}
	// Bind the release step to the handle we just created, so a later
	// reassignment of m.nlHandle cannot redirect Close at the handle this
	// Manager actually owns.
	m.closeHandleFn = h.Close
	m.vrf = &vrfManager{ops: h, term: dscpRuleOps{h}} // #9819 miss terminator
	m.routes = &routeReader{ops: h}
	// tunnel depends on vrf for BindInterfaceToVRF (no lock-ordering
	// cycle: BindInterfaceToVRF takes no lock); vrf is constructed first.
	m.tunnel = &tunnelManager{ops: h, vrfBinder: m.vrf, keepalives: make(map[string]*keepaliveRunner)}
	m.xfrm = &xfrmManager{ops: h}
	m.nextTbl = &nextTableManager{ops: dscpRuleOps{h}, learnedRoutes: ImportLearnedRoutes}
	m.ribGroup = &ribGroupManager{ops: dscpRuleOps{h}}
	m.pbr = &pbrManager{ops: dscpRuleOps{h}}
	m.probePin = &probePinManager{ops: h}
	m.bond = &bondManager{ops: h}
	m.reth = &rethManager{ops: h} // Clear is live (LinkList/LinkDel)
	m.monitor = &monitorManager{ops: h, monitorStatus: make(map[int][]InterfaceMonitorStatus)}
	m.ephemeral = NewEphemeralRIB(EphemeralRIBOptions{
		Applier: &netlinkEphemeralApplier{handle: h},
	})
	return m, nil
}

// Close stops ephemeral RIB leases (withdrawing all leased kernel routes while
// the netlink handle is still live), stops all keepalive probes, and releases
// the netlink handle (#848, #19596).
//
// Close is called once during daemon shutdown after API mutations and
// background routing writers have been quiesced. It drains ephemeral routes
// and keepalive goroutines BEFORE closing the handle so no in-flight operation
// can use-after-close the handle.
// #5718 A7-b02-C01: every domain and closeHandleFn is nil-guarded so partial
// test managers remain safe to `defer m.Close()`.
func (m *Manager) Close() error {
	var err error
	if m.ephemeral != nil {
		err = m.ephemeral.CloseWithError()
	}
	if m.tunnel != nil {
		m.tunnel.stopAll()
	}
	if m.closeHandleFn != nil {
		m.closeHandleFn()
	}
	return err
}

// BeginEphemeralShutdown non-blockingly fences subsequent ephemeral RIB
// mutations during daemon shutdown before Close() drains and withdraws leased
// routes (#19596).
func (m *Manager) BeginEphemeralShutdown() {
	if m == nil || m.ephemeral == nil {
		return
	}
	m.ephemeral.BeginShutdown()
}

// ClearStaleEphemeralRoutes sweeps orphaned RTProtoEphemeral (0x59) routes
// left in Linux from a prior daemon run without touching foreign routes (#19596).
func (m *Manager) ClearStaleEphemeralRoutes() (int, error) {
	if m == nil || m.ephemeral == nil {
		return 0, nil
	}
	return m.ephemeral.ReconcileResidualRoutes()
}

// EphemeralRIB returns the manager's TTL-leased ephemeral RIB store.
func (m *Manager) EphemeralRIB() *EphemeralRIB {
	if m == nil {
		return nil
	}
	return m.ephemeral
}

// --- VRF domain ---

// CreateVRF creates a Linux VRF device and assigns it a routing table.
// Prefer ReconcileVRFs for multi-VRF config apply; CreateVRF is retained
// for callers that need single-VRF semantics.
func (m *Manager) CreateVRF(name string, tableID int) error {
	return m.vrf.Create(name, tableID)
}

// IsManagedVRF reports whether the given logical VRF name is currently
// in the manager's tracked set.
func (m *Manager) IsManagedVRF(name string) bool { return m.vrf.IsManaged(name) }

// ReconcileVRFs brings the manager's owned-VRF set to match desired.
// See vrfManager.Reconcile for the full ownership contract.
func (m *Manager) ReconcileVRFs(desired []VRFSpec) error { return m.vrf.Reconcile(desired) }

// ReassertVRFMissTerminator restores the manager's desired miss-terminator
// state after activation: it installs both families while an owned VRF exists,
// retries a pending removal when ownership is empty, and otherwise is a no-op.
// The apply path uses this after networkd activation because those operations
// can remove a rule that ReconcileVRFs installed before realizing the VRF
// devices (#10421).
func (m *Manager) ReassertVRFMissTerminator() error {
	return m.vrf.ReassertMissTerminator()
}

// VRFMissTerminatorNeedsReconcile reports whether the VRF manager still owns
// terminator state that an apply boundary must restore or remove.
func (m *Manager) VRFMissTerminatorNeedsReconcile() bool {
	return m != nil && m.vrf != nil && m.vrf.MissTerminatorNeedsReconcile()
}

// BindInterfaceToVRF binds a network interface to a VRF device.
func (m *Manager) BindInterfaceToVRF(ifaceName, instanceName string) error {
	return m.vrf.BindInterfaceToVRF(ifaceName, instanceName)
}

// VRFMasterMoveSeq reports how many times this manager has changed the VRF
// master of the named link (#18597). An idempotent bind of a link already in
// its VRF does not count, so two equal reads mean the daemon did not move the
// link in between.
func (m *Manager) VRFMasterMoveSeq(ifaceName string) uint64 {
	if m == nil || m.vrf == nil {
		return 0
	}
	return m.vrf.MasterMoveSeq(ifaceName)
}

// UnbindInterfaceFromVRFs detaches an interface only if its current master is
// one of the named routing-instance VRFs. Unrelated masters are left intact.
func (m *Manager) UnbindInterfaceFromVRFs(ifaceName string, instanceNames []string) (bool, error) {
	if m == nil || m.vrf == nil {
		return false, nil
	}
	return m.vrf.UnbindInterfaceFromVRFs(ifaceName, instanceNames)
}

// VRFInterfaceMembers lists the current slaves of the named routing-instance
// VRFs, matched by their live device type and ifindex.
func (m *Manager) VRFInterfaceMembers(instanceNames []string) ([]VRFInterfaceMember, error) {
	if m == nil || m.vrf == nil {
		return nil, nil
	}
	return m.vrf.InterfaceMembers(instanceNames)
}

// --- Route reads ---

// GetRoutesForTable reads routes from a specific kernel routing table.
func (m *Manager) GetRoutesForTable(tableID int) ([]RouteEntry, error) {
	return m.routes.GetRoutesForTable(tableID)
}

// GetRoutes reads the main kernel routing table.
func (m *Manager) GetRoutes() ([]RouteEntry, error) { return m.routes.GetRoutes() }

// StreamRoutes visits the main routing table incrementally. Returning false
// stops the kernel dump without decoding or retaining later route records.
func (m *Manager) StreamRoutes(fn func(RouteEntry) bool) (stopped bool, err error) {
	return m.routes.StreamRoutes(fn)
}

// GetVRFRoutes reads routes from a VRF's routing table by routing-instance name (#16664).
func (m *Manager) GetVRFRoutes(vrfName string) ([]RouteEntry, error) {
	return m.routes.GetVRFRoutes(vrfName)
}

// GetInstanceRoutes reads a configured routing-instance table by name.
func (m *Manager) GetInstanceRoutes(instanceName string, instances []*config.RoutingInstanceConfig) ([]RouteEntry, error) {
	return m.routes.GetInstanceRoutes(instanceName, instances)
}

// GetTableRoutes returns routes for a Junos-style table name, resolving
// configured routing instances through their table IDs before VRF lookup.
func (m *Manager) GetTableRoutes(tableName string, instances []*config.RoutingInstanceConfig) ([]RouteEntry, error) {
	return m.routes.GetTableRoutes(tableName, instances)
}

// GetAllTableRoutes returns routes from the main table and all configured VRFs.
func (m *Manager) GetAllTableRoutes(instances []*config.RoutingInstanceConfig) ([]TableRoutes, error) {
	return m.routes.GetAllTableRoutes(instances)
}

// --- Tunnel domain ---

// ApplyTunnels creates GRE tunnel interfaces, brings them up, and assigns
// addresses. Previous tunnels are removed first. Starts keepalive probes
// for tunnels that have keepalive configured.
func (m *Manager) ApplyTunnels(tunnels []*config.TunnelConfig) error {
	return m.tunnel.Apply(tunnels)
}

// SetTunnelLivenessChangeCallback registers a callback for committed
// keepalive-driven link transitions. It runs after the successful netlink
// operation and outside the keepalive state lock.
func (m *Manager) SetTunnelLivenessChangeCallback(callback func(tunnelName string, up bool)) {
	if m.tunnel != nil {
		m.tunnel.setLivenessChangeCallback(callback)
	}
}

// ClearTunnels removes all previously created tunnel interfaces.
func (m *Manager) ClearTunnels() error { return m.tunnel.Clear() }

// GetTunnelStatus returns the status of managed tunnel interfaces.
func (m *Manager) GetTunnelStatus() ([]TunnelStatus, error) { return m.tunnel.GetStatus() }

// GetKeepaliveState returns the keepalive state for a tunnel, or nil if
// no keepalive is configured.
func (m *Manager) GetKeepaliveState(tunnelName string) *KeepaliveState {
	return m.tunnel.GetKeepaliveState(tunnelName)
}

// TunnelHeldDown reports whether a live keepalive runner currently
// holds the named tunnel down (#16582). See
// tunnelManager.TunnelHeldDown for the exact predicate.
func (m *Manager) TunnelHeldDown(tunnelName string) bool {
	if m == nil || m.tunnel == nil {
		return false
	}
	return m.tunnel.TunnelHeldDown(tunnelName)
}

// --- XFRM domain ---

// ApplyXfrmi creates XFRM virtual interfaces for IPsec VPN tunnels.
func (m *Manager) ApplyXfrmi(vpns map[string]*config.IPsecVPN) error { return m.xfrm.Apply(vpns) }

// ClearXfrmi removes all previously created xfrmi interfaces.
func (m *Manager) ClearXfrmi() error { return m.xfrm.Clear() }

// --- Rule domains (next-table / rib-group / PBR) ---

// ApplyNextTableRules creates ip rules implementing next-table inter-VRF
// route leaking. ingressIfaces scopes every emitted rule to an ingress
// interface of the instance that authored the leak (#9420) — see
// DefaultInstanceIngressIfaces and nextTableManager.Apply.
func (m *Manager) ApplyNextTableRules(routes []*config.StaticRoute, instances []*config.RoutingInstanceConfig, ingressIfaces []string) error {
	return m.nextTbl.Apply(routes, instances, ingressIfaces)
}

// RefreshNextTableCarveouts reconciles ONLY the main-table exception band of
// the next-table rules against the current config plus the live main-table
// dump (#17971, #19426). Target lookups and miss shadows are left installed;
// zero-leak configs short-circuit with zero netlink calls.
func (m *Manager) RefreshNextTableCarveouts(routes []*config.StaticRoute, instances []*config.RoutingInstanceConfig, ingressIfaces []string) error {
	return m.nextTbl.RefreshCarveouts(routes, instances, ingressIfaces)
}

// PrepareNextTableCarveouts performs the read-only live main-table dump and
// derives the bounded desired carve-out set without mutating kernel rules
// (#19426), allowing callers to run the dump outside applySem before
// reconciling under applySem via ReconcilePreparedNextTableCarveouts.
func (m *Manager) PrepareNextTableCarveouts(routes []*config.StaticRoute, instances []*config.RoutingInstanceConfig, ingressIfaces []string) (PreparedNextTableCarveouts, error) {
	return m.nextTbl.PrepareCarveouts(routes, instances, ingressIfaces)
}

// ReconcilePreparedNextTableCarveouts converges the kernel's slot-0 main-table
// carve-out band to a precomputed plan using make-before-break differential
// reconciliation (#19426).
func (m *Manager) ReconcilePreparedNextTableCarveouts(prepared PreparedNextTableCarveouts) error {
	return m.nextTbl.ReconcilePreparedCarveouts(prepared)
}

// NextTableCarveoutsMayExist reports whether any main-table carve-out rule may
// still be installed in the kernel (#19426).
func (m *Manager) NextTableCarveoutsMayExist() bool {
	if m == nil || m.nextTbl == nil {
		return false
	}
	return m.nextTbl.CarveoutsMayExist()
}

// NextTableLearnedCapShedKey returns the canonical #8355 shed-group key that
// the last applied next-table carve-out reconciliation converged against
// (#19426).
func (m *Manager) NextTableLearnedCapShedKey() string {
	if m == nil || m.nextTbl == nil {
		return ""
	}
	return m.nextTbl.LastLearnedCapShedKey()
}

// ApplyRibGroupRules creates ip rules implementing rib-group route leaking.
// connectedPrefixes is keyed by routing-instance name and holds each source
// instance's connected network prefixes (v4+v6 mixed); the per-prefix leak
// rules (#3876) are installed for the prefixes of instances whose
// interface-routes rib-group imports the main table.
func (m *Manager) ApplyRibGroupRules(ribGroups map[string]*config.RibGroup, instances []*config.RoutingInstanceConfig, connectedPrefixes map[string][]string) error {
	return m.ribGroup.Apply(ribGroups, instances, connectedPrefixes)
}

// ApplyPBRRules creates ip rules implementing policy-based routing.
func (m *Manager) ApplyPBRRules(rules []PBRRule) error {
	return m.pbr.Apply(rules)
}

// --- RPM probe pin domain (#1827) ---

// ApplyProbePins clears the probe-pin band and programs one fwmark rule
// plus one pinned host route per RPM next-hop pin. It returns the
// per-test install failures keyed by ProbePin.TestKey (empty/nil = all
// installed); callers must thread the result into pkg/rpm so tests
// with unbacked pins hold state instead of probing the default path
// (#1895).
func (m *Manager) ApplyProbePins(pins []ProbePin) map[string]error { return m.probePin.Apply(pins) }

// VerifyProbePins reads back the desired probe-pin rules and routes. It
// returns only missing, mismatched, or unreadable pins keyed by TestKey;
// nil means every pin is installed as requested. The check is read-only.
func (m *Manager) VerifyProbePins(pins []ProbePin) map[string]error {
	return m.probePin.Verify(pins)
}

// ClearProbePins removes all probe pin rules and flushes the reserved
// probe tables. The daemon calls it at startup only when xpf owns host
// routing posture, preserving shared bands on uncommitted foreign hosts.
func (m *Manager) ClearProbePins() error { return m.probePin.clear() }

// --- Bond domain ---

// ApplyBonds creates Linux bond devices for fabric-options member-interfaces.
func (m *Manager) ApplyBonds(interfaces []*config.InterfaceConfig) error {
	return m.bond.Apply(interfaces)
}

// ApplyClusterBonds is ApplyBonds with the local chassis-cluster identity
// (#16587): peer-owned fabs are not bonded, and — when reapGhosts is set —
// a pre-fix slave-less ghost bond left by an older binary is removed.
func (m *Manager) ApplyClusterBonds(interfaces []*config.InterfaceConfig, inCluster bool, nodeID int, reapGhosts bool) error {
	return m.bond.ApplyCluster(interfaces, inCluster, nodeID, reapGhosts)
}

// ClearBonds removes all previously created bond devices.
func (m *Manager) ClearBonds() error { return m.bond.Clear() }

// --- RETH cleanup ---

// ApplyRethInterfaces is a no-op (RETH bonds are no longer created).
func (m *Manager) ApplyRethInterfaces(interfaces map[string]*config.InterfaceConfig) error {
	return m.reth.Apply(interfaces)
}

// ClearRethInterfaces removes all RETH bond devices from the system.
func (m *Manager) ClearRethInterfaces() error { return m.reth.Clear() }

// RethNames returns the names of currently managed RETH interfaces.
func (m *Manager) RethNames() []string { return m.reth.Names() }

// --- Interface-monitor HA signal ---

// ApplyInterfaceMonitors checks link state for monitored interfaces in
// each redundancy group and stores the results for display.
func (m *Manager) ApplyInterfaceMonitors(groups []*config.RedundancyGroup) {
	m.monitor.Apply(groups)
}

// InterfaceMonitorStatuses returns the current monitor state for all
// redundancy groups. Returns nil if no monitors are configured.
func (m *Manager) InterfaceMonitorStatuses() map[int][]InterfaceMonitorStatus {
	return m.monitor.Statuses()
}
