package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
)

// fabricOverlaySpec names one configured fabric IPVLAN overlay: the physical
// parent, the fab* device name, the addresses it carries, and the configured
// MTU to reconcile.
type fabricOverlaySpec struct {
	parent string
	name   string
	addrs  []string
	mtu    int
}

// configuredFabricOverlays extracts the configured fabric IPVLAN overlays
// (fab* interfaces with a LocalFabricMember) from cfg, sorted by Linux
// interface name for deterministic reconciliation.
func configuredFabricOverlays(cfg *config.Config) []fabricOverlaySpec {
	var out []fabricOverlaySpec
	config.RangeInterfaces(cfg, func(ifName string, ifCfg *config.InterfaceConfig) {
		if ifCfg.LocalFabricMember == "" || !strings.HasPrefix(ifName, "fab") {
			return
		}
		var addrs []string
		if unit, ok := config.LookupUnit(ifCfg, 0); ok {
			addrs = unit.Addresses
		}
		out = append(out, fabricOverlaySpec{
			parent: config.LinuxIfName(ifCfg.LocalFabricMember),
			name:   config.LinuxIfName(ifName),
			addrs:  addrs,
			mtu:    ifCfg.MTU,
		})
	})
	sort.Slice(out, func(i, j int) bool {
		return out[i].name < out[j].name
	})
	return out
}

// applyFabricIPVLAN creates/reconciles the fabric-member IPVLAN overlays
// (fab0/fab1) for cluster heartbeat + VRRP in this apply, and cleans up stale
// fabric IPVLAN overlays not in the current config. A creation or
// reconciliation failure is joined into the commit (#6791/#17343).
//
// With the userspace dataplane active and the XSK bind not yet notified, it
// does not delete an existing configured overlay before reconciling it (#19150:
// the pre-bind deferral was disabled in dcc59c67df, so deleting before
// immediately recreating only caused a first-apply link flap). Instead it
// registers a single post-XSK-bind reconcile callback (OnXSKBound) that
// re-reads the active config from the store rather than capturing a stale
// slice from this apply (#8372/#19150), ensuring configured overlays and their
// #9813 vrf-mgmt bind after XSK binding completes.
//
// Extracted from applyConfigLocked (#4407); runs in the same slot, after the
// interface-creation reconcile and before the RETH-MAC pre-check.
func (d *Daemon) applyFabricIPVLAN(cfg *config.Config) error {
	// #6791: accumulates the overlays whose creation is genuinely terminal —
	// retries exhausted and no working fab* device. Joined and returned so the
	// commit fails closed instead of acknowledging a cluster whose heartbeat
	// and session-sync transport does not exist.
	var fabricErrs []error
	// 1.9. Create IPVLAN interfaces for fabric members (fab0, fab1).
	// The physical member (ge-0-0-0) keeps its name; fab0 is IPVLAN L2
	// on top for IP addressing. BPF attaches to the parent.
	// Track which overlays are configured so stale ones can be cleaned up (#128).
	overlays := configuredFabricOverlays(cfg)
	activeFabricOverlays := make(map[string]bool, len(overlays))
	for _, ov := range overlays {
		activeFabricOverlays[ov.name] = true
		if err := fabricEnsureFn(ov.parent, ov.name, ov.addrs, ov.mtu); err != nil {
			// Fabric overlay is critical for cluster heartbeat and VRRP.
			// Retry up to 5 times with 1s delay — the parent interface
			// might not be ready yet after a power cycle.
			var retryErr error
			for retry := 0; retry < 5; retry++ {
				time.Sleep(fabricIPVLANRetryDelay)
				slog.Info("retrying fabric IPVLAN creation/reconciliation",
					"parent", ov.parent, "name", ov.name,
					"mtu", fabricMTU10216(ov.mtu), "attempt", retry+2)
				retryErr = fabricEnsureFn(ov.parent, ov.name, ov.addrs, ov.mtu)
				if retryErr == nil {
					break
				}
			}
			if retryErr != nil {
				slog.Error("CRITICAL: fabric IPVLAN creation/reconciliation failed after retries — cluster heartbeat will not work",
					"parent", ov.parent, "name", ov.name,
					"mtu", fabricMTU10216(ov.mtu), "err", retryErr)
				// #6791/#10216: do not acknowledge a fabric whose overlay
				// or configured MTU has no usable writer.
				fabricErrs = append(fabricErrs, fmt.Errorf(
					"fabric IPVLAN %s on %s: %w", ov.name, ov.parent, retryErr))
			}
			continue
		}
	}
	// Register a single post-bind reconcile (OnXSKBound) on the userspace
	// manager when the bind has not yet been notified. The callback re-reads
	// the active config from d.store instead of capturing this apply's list
	// (#19150), and preserves the #9813 vrf-mgmt bind.
	if len(overlays) > 0 {
		if bindingCtrl, ok := d.dataplane().(userspaceXSKBindingController); ok && bindingCtrl != nil && !bindingCtrl.XSKBoundNotified() {
			bindingCtrl.SetOnXSKBound(func() { d.reconcileFabricOverlaysAfterXSKBind() })
		}
	}
	// Clean up stale fabric IPVLAN overlays not in current config (#128).
	// Enumerated via the #8372 single source (#17224).
	for _, name := range fabricOverlayNames() {
		if activeFabricOverlays[name] {
			continue
		}
		if link, err := d.fabricLinkByName(name); err == nil {
			if _, ok := link.(*netlink.IPVlan); ok {
				_ = d.deleteFabricOverlay(link, "stale fabric IPVLAN")
			}
		}
	}
	// Every overlay above was created (or failed) in this apply, and a failure
	// is joined into the commit here, including the pre-XSK-bind ones (#17343).
	// The OnXSKBound callback re-reconciles the active config after the bind,
	// outside the apply; fabricIPVLANReassertLoop (#6791) is the retry owner
	// for a failure there and for a transient failure outlasting the in-apply
	// retries.
	return errors.Join(fabricErrs...)
}

// applyVRFReconcile reconciles routing-instance VRFs during a config apply:
// the #2926-C1 context-cancellation boundary check, ReconcileVRFs (create/
// update/orphan-delete vrf-* devices), binding routing-instance member
// interfaces to their VRFs, binding management interfaces (fxp*/fab*/em*) to
// vrf-mgmt when it is managed, and applying the management-VRF routes.
// Extracted verbatim from applyConfigLocked (#4407).
//
// Returns TWO errors (#5700). ctxErr is the #2926-C1 ctx-cancellation check (the
// block's sole early return), which applyConfigLocked propagates unchanged
// through the host-authorization closeout — the C1 abort semantics are
// UNCHANGED. vrfErr is the DEFERRED VRF-device-setup failure: a ReconcileVRFs
// error means the vrf-* device could not be created/reconciled, yet
// reconcileVRFs's partial-failure contract still records the VRF in the
// managed/tracked set (IsManagedVRF returns true below), so the commit used to
// report the VRF configured while it was absent on the kernel — a false
// convergence with no retry owner. vrfErr is threaded into the tail commit-error
// join exactly like the #5310 ifaceErr / #5696 routeLeakErr / #5844
// routingRuleErr deferred errors, so a failed commit fails closed and is the
// retry owner (the next apply re-reconciles). Runs in the same slot, before the
// interface-creation reconcile.
func (d *Daemon) applyVRFReconcile(ctx context.Context, cfg *config.Config) (ctxErr error, vrfErr error) {
	// #2926 boundary C1: before the netlink reconcile phase. Nothing in the
	// kernel / dataplane / FRR has been touched yet (the SNMP swap above is an
	// idempotent in-memory pointer flip), so a cancellation here skips the
	// entire pipeline cleanly. This is the cheapest, safest place to honor a
	// daemon stop.
	if err := ctx.Err(); err != nil {
		return err, nil
	}

	// 0. Reconcile VRF devices (routing-instance VRFs + management VRF).
	// ReconcileVRFs is idempotent: VRFs already present with the correct
	// table ID are preserved (ifindex unchanged). Removed-from-config
	// VRFs are deleted. #847: orphan VRF devices not in desired and not
	// in m.vrfs (e.g. left over from a routing-instance rename across
	// a daemon restart) are also reaped. Link type stays authoritative
	// (#12062): same-name non-VRF links are foreign and refused, never
	// adopted or deleted. Operators MUST NOT pre-create vrf-<name>
	// outside xpfd config.
	//
	// (The original docs/pr/844-vrf-idempotent/plan.md described an
	// earlier design where external VRFs were left alone; the
	// namespace-claim policy in this code supersedes that plan. See
	// the godoc on routing.ReconcileVRFs for the current contract.)
	const mgmtVRFName = config.ManagementVRFInstanceName // #9622: the one definition
	const mgmtTableID = config.ManagementVRFTableID
	mgmtIfaces := managementVRFIfaceSet(cfg)

	if d.routing != nil {
		var desired []routing.VRFSpec
		for _, ri := range cfg.RoutingInstances {
			if ri.InstanceType == "forwarding" {
				slog.Info("forwarding instance, skipping VRF creation",
					"instance", ri.Name)
				continue
			}
			if config.IsReservedRoutingInstanceName(ri.Name) {
				// #9622 belt: pkg/config quarantines this on every compile path;
				// never plan a second VRF of a reserved name if one slips through.
				slog.Warn("routing instance uses a reserved VRF name, skipping VRF creation",
					"instance", ri.Name)
				continue
			}
			desired = append(desired, routing.VRFSpec{
				Name:    ri.Name,
				TableID: ri.TableID,
			})
		}
		if len(mgmtIfaces) > 0 {
			desired = append(desired, routing.VRFSpec{
				Name:    mgmtVRFName,
				TableID: mgmtTableID,
			})
		}
		if err := d.routing.ReconcileVRFs(desired); err != nil {
			// #5700: the VRF DEVICE setup failed (vrf-* could not be created/
			// reconciled). reconcileVRFs still records the VRF as managed on a
			// partial failure, so surface this into commit truth rather than
			// swallowing it at WARN — otherwise the commit reports the VRF
			// configured while it is not on the kernel (false convergence). This is
			// transient-free: VRF device creation depends on no other interface.
			slog.Warn("failed to reconcile VRFs", "err", err)
			vrfErr = errors.Join(vrfErr, fmt.Errorf("reconcile VRFs: %w", err))
		}
	}

	// 0a. Bind routing-instance interfaces to their VRFs.
	// The config-level member resolver is shared with the tunnel manager's
	// RIListMember scan, so tunnel unbind vetoes and this loop use identical
	// Linux-device identities, including alias and tunnel fanout.
	//
	// #5700: deliberately best-effort (WARN, not surfaced). This runs BEFORE
	// applyInterfaceReconcile creates tunnel/xfrmi devices, so a routing-instance
	// member that is a later-created tunnel is legitimately "not found" here — an
	// EXPECTED transient absence that must NOT be promoted into a permanent
	// commit failure.
	//
	// #6805: and because it is legitimately absent here, this pass alone left it
	// UNBOUND. The tunnel manager will not bind a list-only member either — its
	// case-2 arm only OBSERVES, because "0a owns list binds" — so on a FIRST
	// apply the tunnel came up outside its VRF, in the default table, and stayed
	// there until some later apply happened to run this loop while the device
	// existed. rebindRoutingInstanceMembers re-drives the SAME loop after the
	// devices exist; see its comment.
	d.bindRoutingInstanceMembers(cfg)

	// 0b. Bind management interfaces (fxp*/fab*/em*) to vrf-mgmt, but
	// only if ReconcileVRFs actually got vrf-mgmt into the managed set.
	// If reconcile errored out before vrf-mgmt could be created,
	// downstream code (applyMgmtVRFRoutes, HA sync) would otherwise
	// run against a non-existent VRF.
	// Compute the final management-VRF interface set, then publish it with a
	// single atomic Store (#5113) so a lock-free DHCP-callback reader never
	// observes the transient nil the old two-step (= nil then = mgmtIfaces)
	// published. mgmtSet stays nil (readers see the safe empty state) unless
	// reconcile actually got vrf-mgmt into the managed set.
	var mgmtSet map[string]bool
	if d.routing != nil && len(mgmtIfaces) > 0 && d.routing.IsManagedVRF(mgmtVRFName) {
		mgmtSet = mgmtIfaces
		for ifName := range mgmtIfaces {
			// #5700: this PRE-networkd bind is best-effort (WARN, not surfaced).
			// The AUTHORITATIVE management-VRF bind is the post-networkd
			// rebindManagementVRFIfaces (whose failure IS surfaced into commit
			// truth). Before #18597 networkd's reconfigure stripped the binding
			// right after this phase; it now renders KeepMaster=yes and leaves
			// it alone, but the post-networkd pass stays authoritative (a
			// tagged unit or fabric link can be created after this phase).
			if err := d.routing.BindInterfaceToVRF(ifName, mgmtVRFName); err != nil {
				slog.Warn("failed to bind interface to management VRF",
					"interface", ifName, "err", err)
			}
		}
	}
	d.publishMgmtVRFIfaces(mgmtSet)

	// #18597: if this pass moved the control link (vrf-mgmt was recreated by
	// ReconcileVRFs above, or the link had drifted out), the heartbeat
	// sockets bound through it are stale. Restart them now, right after the
	// move, rather than at the end of the apply: RestartHeartbeat's peer
	// keepalive and restart grace then cover the gap from its start. An
	// unmoved control link keeps its sockets.
	//
	// A failure here is NOT joined into commit truth. It leaves the restart
	// owed (#9751), and the post-networkd pass of this same apply retries the
	// debt and reports ITS outcome into networkdErr. Joining it here too
	// failed a commit whose heartbeat the 2.7 retry had already restored.
	if mgmtSet != nil {
		if err := d.restartHeartbeatIfControlLinkMoved(cfg, false); err != nil {
			slog.Warn("cluster: heartbeat restart after the pre-networkd management-VRF bind failed; "+
				"the post-networkd pass retries it", "err", err)
		}
	}

	// #5867: the DHCP management-VRF route program+reconcile (formerly step 0.6
	// here) now runs in applyConfigLocked immediately after this reconcile
	// returns, so its RouteReplace / cleanup error is threaded into the tail
	// commit-error join (fail-closed but complete) instead of being swallowed at
	// this early phase. Moving it out of applyVRFReconcile also keeps a stale-
	// route-pin failure from aborting the whole apply early (it must NOT skip the
	// dataplane apply). Ordering is unchanged: it still runs after this reconcile
	// (which publishes the mgmt-interface set it reads) and before the interface/
	// dataplane reconciles.
	return nil, vrfErr
}

// chassisClusterFabricInterfaces returns the Linux names of chassis cluster
// fabric interfaces in the SAME config being applied: `fab*` stanzas with a
// fabric member (fabric-options member-interfaces or a bond member list), plus
// matching `fab*` chassis cluster fabric-interface / fabric1-interface leaves.
// #18034: these devices are created BY this apply (applyFabricIPVLAN runs just
// before the dataplane core), so a first apply from an empty config DB can
// reach the post-networkd re-bind while one is still absent (e.g. its in-apply
// creation failed, a failure #6791 joins into the commit), and the re-bind
// must not fail on its absence. Only fab* names are added, so a malformed fabric
// leaf that aliases a non-fabric management interface cannot weaken that
// interface's existing missing-link error.
func chassisClusterFabricInterfaces(cfg *config.Config) map[string]bool {
	out := make(map[string]bool)
	if cfg == nil {
		return out
	}
	for name, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil || !strings.HasPrefix(name, "fab") {
			continue
		}
		if ifc.LocalFabricMember != "" || len(ifc.FabricMembers) > 0 {
			out[config.LinuxIfName(name)] = true
		}
	}
	if cc := cfg.Chassis.Cluster; cc != nil {
		for _, name := range []string{cc.FabricInterface, cc.Fabric1Interface} {
			if name != "" && strings.HasPrefix(name, "fab") {
				out[config.LinuxIfName(name)] = true
			}
		}
	}
	return out
}

// rebindManagementVRFIfaces re-binds the published management-VRF interface set
// to vrf-mgmt after applyNetworkdConfig. Before #18597 networkd's `networkctl
// reconfigure` stripped the VRF master binding (`VRF=` names a daemon-created
// device networkd cannot resolve); the .network now renders KeepMaster=yes,
// so for a link that stayed bound this is an idempotent no-op that moves
// nothing. It still binds a link that is not yet a member (a fabric or VLAN
// unit created by this apply, or one that drifted out). This is the
// AUTHORITATIVE, load-bearing management-VRF bind:
// #5700 aggregates and RETURNS the per-interface bind failures so the caller can
// join them into commit truth (via networkdErr) instead of swallowing at WARN.
// Management base devices must exist by this phase. A configured tagged VLAN
// unit may not have a kernel link when it is unzoned; only a confirmed absence
// for such a unit is skipped. A chassis cluster fabric interface from the SAME
// config being applied (#18034) may likewise not exist yet when this runs —
// its creation is itself part of this apply and can fail there (joined into
// the commit by #6791) — so only its confirmed absence is skipped. The fabric creation/reassertion
// paths own binding it once it exists. Other lookup and bind failures remain
// fatal.
func (d *Daemon) rebindManagementVRFIfaces(cfg *config.Config) error {
	mgmtSet := d.mgmtVRFIfaceSet()
	if d.routing == nil || len(mgmtSet) == 0 {
		return nil
	}
	vlanUnitSet := managementVRFVLANUnitSet(cfg)
	fabricSet := chassisClusterFabricInterfaces(cfg)
	var errs []error
	for ifName := range mgmtSet {
		if vlanUnitSet[ifName] || fabricSet[ifName] {
			if _, err := d.fabricLinkByName(ifName); err != nil {
				var notFound netlink.LinkNotFoundError
				if errors.As(err, &notFound) {
					if fabricSet[ifName] {
						slog.Info("chassis cluster fabric interface not created yet; deferring management VRF re-bind until the interface exists",
							"interface", ifName)
					} else {
						slog.Info("configured management VLAN unit has no kernel link; skipping VRF re-bind",
							"interface", ifName)
					}
					continue
				}
			}
		}
		if err := d.routing.BindInterfaceToVRF(ifName, config.ManagementVRFInstanceName); err != nil {
			slog.Warn("failed to re-bind interface to management VRF",
				"interface", ifName, "err", err)
			errs = append(errs, fmt.Errorf("re-bind %s to management VRF: %w", ifName, err))
		}
	}
	return errors.Join(errs...)
}

// bindRoutingInstanceMembers binds every non-forwarding routing-instance's
// `interface` list members to their VRF.
//
// ONE implementation, deliberately, called from BOTH the pre-networkd step-0a
// pass and the post-device late re-bind (#6805). The two passes must agree on
// exactly which names they bind: the tunnel manager's unbind VETO
// (reconcileVRFClaimLocked case 2) is written against "whatever 0a binds", and a
// second loop that drifted from this one would make that veto guard a different
// set than the one being bound. Name resolution goes through the shared
// config.RoutingInstanceMemberDeviceKeys helper and cfg.TunnelNameMap(), so
// aliases, RETH local-member mapping, VLAN units, and tunnels have the same
// device identity everywhere.
//
// Best-effort at WARN in both passes. A routing-instance `interface` list can
// legitimately name an interface that is genuinely absent on this chassis, so
// promoting a bind failure to a commit failure here would reject configs that
// are correct for the fleet — a different defect from the one #6805 fixes.
func (d *Daemon) bindRoutingInstanceMembers(cfg *config.Config) {
	if d.routing == nil || cfg == nil {
		return
	}
	tunMap := cfg.TunnelNameMap()
	stanzaOwned := tunnelsWithTheirOwnRIStanza(cfg)
	conflicts := riMemberDeviceConflicts(cfg)
	conflictByDevice := make(map[string]config.RoutingInstanceMemberDeviceConflict, len(conflicts))
	for _, conflict := range conflicts {
		conflictByDevice[conflict.LinuxName] = conflict
		logRIMemberDeviceConflict(conflict)
		// A tolerant config has already had its conflicting references removed,
		// but a link can retain its old master across restart. Non-management
		// conflicts are detached here; management-class links belong to vrf-mgmt.
		if !config.IsManagementIfName(conflict.LinuxName) {
			d.detachRIMemberDeviceConflict(conflict)
		}
	}
	for _, ri := range cfg.RoutingInstances {
		if ri == nil || ri.InstanceType == "forwarding" || config.IsReservedRoutingInstanceName(ri.Name) {
			continue
		}
		for _, key := range config.RoutingInstanceMemberDeviceKeysForInstance(cfg, tunMap, ri) {
			linuxName := key.LinuxName
			if config.IsManagementIfName(linuxName) {
				continue // #11392: vrf-mgmt owns management-class devices
			}
			if _, found := conflictByDevice[linuxName]; found {
				continue
			}
			if stanzaOwned[linuxName] {
				continue // tunnel manager owns an explicit stanza binding
			}
			if err := d.routing.BindInterfaceToVRF(linuxName, ri.Name); err != nil {
				slog.Warn("failed to bind interface to VRF",
					"interface", key.InterfaceKey, "linux", linuxName,
					"instance", ri.Name, "err", err)
			}
		}
	}

	// #11390: list-binding intent does not carry old membership across applies.
	// Reconcile surviving VRF slaves against the complete current owner set.
	for _, member := range d.riMembersOutsideTheirVRF(cfg) {
		if member.unbind {
			d.detachRemovedRIMemberFromVRF(member)
		}
	}
}

func logRIMemberDeviceConflict(conflict config.RoutingInstanceMemberDeviceConflict) {
	claims := make([]string, 0, len(conflict.Claims))
	for _, claim := range conflict.Claims {
		claims = append(claims, claim.Instance+" (member "+claim.Member+")")
	}
	message, issue := "routing-instance interface device has conflicting ownership; leaving it unbound", "#11060"
	if config.IsManagementIfName(conflict.LinuxName) {
		message = "routing-instance interface device has conflicting ownership; management-class device is reserved for vrf-mgmt"
		issue = "#11060/#11392"
	}
	slog.Error(message, "linux", conflict.LinuxName, "claims", claims, "issue", issue)
}

// rebindRoutingInstanceMembers is the #6805 late pass: the step-0a bind, re-run
// after the tunnel / xfrmi devices actually exist.
//
// Step 0a is the designated owner of routing-instance list binds — the tunnel
// manager's `reconcileVRFClaimLocked` case 2 refuses to bind a list-only member
// and only OBSERVES whether the link's master is already its VRF, with an
// explicit "0a owns list binds" veto against unbinding. But 0a runs BEFORE
// applyInterfaceReconcile creates those devices, so on a FIRST apply the owner
// ran before the thing it owns existed: 0a warned "not found", the tunnel
// manager observed a link with no master and took no claim, and the tunnel came
// up OUTSIDE its VRF — forwarding in the default table on a commit that reported
// success, until some later apply happened to run 0a while the device existed.
//
// The veto is on UNBIND and stays correct; nothing about it requires the first
// apply to leave the member unbound. The bug was the ordering, so the fix is a
// second pass at the point where the devices are real, not a bind moved into the
// tunnel manager.
//
// Idempotent: BindInterfaceToVRF checks the current master and calls
// LinkSetMaster only when it differs from the target. Re-driving an already
// bound member therefore avoids another master change. That is why the whole
// loop is re-run rather than narrowed to "only the tunnels" — narrowing would
// need a second notion of which members are late-created, and that is exactly
// the kind of second list that drifts from the first.
func (d *Daemon) rebindRoutingInstanceMembers(cfg *config.Config) {
	d.bindRoutingInstanceMembers(cfg)
}

// applyInterfaceReconcile creates/reconciles the interface-level network
// devices during a config apply: tunnel interfaces (interface + per-unit),
// xfrmi interfaces for IPsec VPNs (before BPF compilation so compileZones can
// map them to zones), fabric bond/LAG member interfaces, and cleanup of legacy
// RETH bond devices. Extracted verbatim from applyConfigLocked (#4407); all
// steps are idempotent reconciles (unchanged config = no-op). Runs in the same
// slot, after the VRF reconcile and before fabric IPVLAN creation.
//
// Fail-closed (#5310): each sub-stage's GENUINE reconcile failure is
// accumulated with errors.Join and returned so the caller can join it into the
// commit result. Before this the function was void and every sub-stage error
// was swallowed at WARN — a route-based IPsec VPN whose xfrmi failed to be
// created (xfrmManager.Apply used to return nil unconditionally) or a fabric
// bond that could not be realized (#4823) reported a SUCCESSFUL commit while the
// interface carried no traffic. The tolerated idempotent conditions stay
// non-errors inside each manager (an already-exists link is adopted, an
// already-gone delete is a no-op — #4901/#5119/#5261), so a benign re-apply
// still returns nil and keeps succeeding. All steps still run (no early return)
// so a failure in one does not skip the others.
func (d *Daemon) applyInterfaceReconcile(cfg *config.Config) error {
	if d.routing == nil {
		return nil
	}

	var errs []error

	// 1. Create tunnel interfaces (interface-level + per-unit tunnels)
	if err := d.routing.ApplyTunnels(collectAppliedTunnels(cfg)); err != nil {
		slog.Warn("failed to apply tunnels", "err", err)
		errs = append(errs, fmt.Errorf("apply tunnels: %w", err))
	}

	// 1.5. Create xfrmi interfaces for IPsec VPN tunnels.
	// Must happen before BPF compilation so compileZones() can discover
	// the xfrmi interfaces and map them to security zones.
	// Always call ApplyXfrmi so stale xfrmi devices are removed when VPNs
	// are deleted from config.
	if err := d.routing.ApplyXfrmi(cfg.Security.IPsec.VPNs); err != nil {
		slog.Warn("failed to apply xfrmi interfaces", "err", err)
		errs = append(errs, fmt.Errorf("apply xfrmi interfaces: %w", err))
	}

	// 1.6. Provision persistent Tailscale logical TUN interface (default ts0)
	// BEFORE dataplane ConfigSnapshot compilation so compileZones() and
	// ifindex_to_zone_id discover it on the first commit (#19970).
	if tc := cfg.EffectiveTailscaleConfig(); tc != nil {
		if _, err := ensureTailscaleLogicalLink(tc, activeTailscaleLinkOps()); err != nil {
			slog.Warn("failed to provision tailscale logical interface",
				"interface", tc.Interface, "err", err)
			errs = append(errs, fmt.Errorf("apply tailscale logical interface: %w", err))
		}
	}

	// #16420: bind freshly created xfrmi (and any tunnel created above) into
	// their routing-instance VRF NOW, before stageIpsecCapture samples the
	// live MasterIndex for the NFQUEUE divert. Step 0a ran before ApplyXfrmi
	// created these devices and the #6805 late pass inside
	// applyDataplaneAndHACore runs AFTER the stage, so without this pass a
	// first deploy / every reboot stages an iifname-only divert for a tunnel
	// that is enslaved by commit time and never matches. Reuses the ONE
	// bindRoutingInstanceMembers implementation so this pass cannot drift
	// from 0a/late; BindInterfaceToVRF is idempotent, so re-driving
	// already-bound members issues no second master change.
	d.bindRoutingInstanceMembers(cfg)

	// 1.7. Create bond (LAG) interfaces for fabric-options member-interfaces.
	// Always call ApplyClusterBonds (even with empty list) so stale bonds
	// from previous configs get cleaned up. #16587: pass the cluster
	// identity so a peer-owned fab is not realized as a local empty bond;
	// reapGhosts is armed only on this process's first reconcile, the
	// upgrade window in which a pre-fix ghost may exist untracked.
	var bondIfaces []*config.InterfaceConfig
	for _, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil {
			continue
		}
		if len(ifc.FabricMembers) > 0 {
			bondIfaces = append(bondIfaces, ifc)
		}
	}
	bondIfaces = append(bondIfaces, routing.AEBondConfigsForApply(cfg)...)
	inCluster := cfg.Chassis.Cluster != nil
	nodeID := 0
	if inCluster {
		nodeID = cfg.Chassis.Cluster.NodeID
	}
	reapGhosts := !d.bondGhostReapDone.Swap(true)
	if err := d.routing.ApplyClusterBonds(bondIfaces, inCluster, nodeID, reapGhosts); err != nil {
		slog.Warn("failed to apply bonds", "err", err)
		errs = append(errs, fmt.Errorf("apply bonds: %w", err))
	}
	if len(cfg.AEBondSpecsForLocalNode()) > 0 {
		// Newly created ae* kernel bonds did not exist during step 1.6's
		// bindRoutingInstanceMembers pass; re-run so VRF-bound ae* bonds are
		// enslaved to their routing-instance VRF before dataplane apply (#20932).
		d.bindRoutingInstanceMembers(cfg)
	}

	// 1.8. Clean up legacy RETH bond devices from previous binary versions.
	// VRRP now runs directly on physical member interfaces — no bonds needed.
	// ClearRethInterfaces returns an error on a netlink LinkList failure OR on
	// any per-bond LinkDel failure (aggregated with errors.Join, #5704); surface
	// it so a stale legacy reth bond left in the kernel fails the commit closed.
	if err := d.routing.ClearRethInterfaces(); err != nil {
		slog.Warn("failed to clean up legacy RETH bonds", "err", err)
		errs = append(errs, fmt.Errorf("clean up legacy RETH bonds: %w", err))
	}

	return errors.Join(errs...)
}

// managementVRFIfaceSet is the set of Linux interface names the daemon binds to
// vrf-mgmt, keyed as the DHCP-callback readers expect: config.LinuxIfName for
// base devices and config.LogicalUnitDeviceKey for tagged VLAN units. Extracted
// from the apply path so the class rule has a callable, testable entry point.
//
// #7515 / #10308: the class comes from config.IsManagementIfName, the SSOT
// shared with the networkd `KeepMaster=yes` emitter (#18597) and the ip-monitoring next-hop
// validator. Zone names are deliberately irrelevant: a data NIC in a zone
// named `mgmt`/`control` is not vrf-mgmt-isolated, while fxp*/fab*/em*
// lifelines remain isolated wherever they are zoned.
func managementVRFIfaceSet(cfg *config.Config) map[string]bool {
	out := make(map[string]bool)
	if cfg == nil {
		return out
	}
	for name := range cfg.Interfaces.Interfaces {
		if config.IsManagementIfName(name) {
			out[config.LinuxIfName(name)] = true
		}
	}
	for name := range managementVRFVLANUnitSet(cfg) {
		out[name] = true
	}
	return out
}

// managementVRFVLANUnitSet returns the configured tagged-unit link names for
// management interfaces. Some such units are not materialized in the kernel
// when their parent is unzoned, so callers distinguish confirmed absence from
// a genuine bind failure.
func managementVRFVLANUnitSet(cfg *config.Config) map[string]bool {
	out := make(map[string]bool)
	if cfg == nil {
		return out
	}
	for name, ifc := range cfg.Interfaces.Interfaces {
		if !config.IsManagementIfName(name) || ifc == nil || !ifc.TaggingEnabled() {
			continue
		}
		linuxName := config.LinuxIfName(name)
		for unitNum, unit := range ifc.Units {
			if unit == nil || unit.VlanID <= 0 {
				continue
			}
			out[config.LogicalUnitDeviceKey(linuxName, unitNum, unit)] = true
		}
	}
	return out
}

// hasDesiredVRF reports whether the committed configuration owns at least one
// VRF device. It mirrors the desired-device filters in applyVRFReconcile and
// prevents the post-activation sweep from installing a global miss terminator
// for a configuration with no VRFs.
func hasDesiredVRF(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	for _, ri := range cfg.RoutingInstances {
		if ri.InstanceType != "forwarding" && !config.IsReservedRoutingInstanceName(ri.Name) {
			return true
		}
	}
	return len(managementVRFIfaceSet(cfg)) > 0
}

// shouldReassertVRFMissTerminator is the daemon-side ownership guard. The
// config check covers a normal desired VRF; the manager state covers a stale
// owned device or failed removal that must converge before the rule can clear.
func (d *Daemon) shouldReassertVRFMissTerminator(cfg *config.Config) bool {
	return d.routing != nil &&
		(hasDesiredVRF(cfg) || d.routing.VRFMissTerminatorNeedsReconcile())
}
