package daemon

import (
	"context"
	"log/slog"
	"sort"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/vishvananda/netlink"
)

// #9813, tenant half. A routing-instance `interface` list member is bound to
// vrf-<instance> only on the apply path: step 0a (bindRoutingInstanceMembers)
// and the #6805 late pass (rebindRoutingInstanceMembers) at apply step 2.7.
// Nothing re-asserts that membership between applies, so a member netdev
// re-created outside an apply — a driver re-probe, a VF reset — or unbound out
// of band with `ip link set nomaster` forwards in the DEFAULT table until the
// next apply of any kind. The fabric half of this issue fixed the same shape
// for fab0/fab1 and vrf-mgmt.
//
// Three properties keep this loop from fighting the code that owns these binds:
//
//   - It binds only a member whose master is NOT its VRF. BindInterfaceToVRF
//     checks the live master before issuing LinkSetMaster, but still performs
//     netlink lookups; checking drift first keeps healthy ticks free of those
//     unnecessary calls.
//   - It skips a tunnel that carries its own `routing-instance` stanza. Those
//     are the tunnel manager's claim: it binds them in reconcileVRFClaimLocked
//     case 1 and records the claim in appliedRI ONLY from its own successful
//     bind, so a daemon-side bind would move the master with the claim
//     bookkeeping left behind. List members are step 0a's — the #1884 case-2
//     veto says so in as many words — and they are what this loop re-asserts.
//   - It skips a Linux device claimed by multiple RI list members. Strict
//     commits reject the ambiguity (#11060), but an older persisted config
//     must still boot on the tolerant path. There is no unique intended owner
//     for its link, so reasserting it would alternate the master on every tick.

// riMemberVRFReassertInterval paces the re-assert, matching its siblings
// (fabricIPVLANReassertLoop, proxyARPReassertLoop, raDeadSenderReassertLoop).
var riMemberVRFReassertInterval = 30 * time.Second

// riMemberVRFReassertLoop is the always-on owner of routing-instance list-member
// VRF membership between applies. It re-reads the active config every tick, so
// an instance or member added by a later commit is picked up without a restart.
func (d *Daemon) riMemberVRFReassertLoop(ctx context.Context) {
	t := time.NewTicker(riMemberVRFReassertInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			d.reassertRIMemberVRFOnce(ctx)
		}
	}
}

// reassertRIMemberVRFOnce binds one round of drifted list members.
//
// It takes applySem BEFORE the config read that drives the binding (#4001, the
// reason the proxy-ARP and #6791 loops do the same): a tick that acted on a
// config read outside the semaphore could bind a member a concurrent commit has
// just removed from its instance. The cheap gate runs first, outside the
// semaphore, so a healthy node never queues behind a commit for nothing, and
// the pass re-derives its work inside, because the commit it queued behind may
// have bound everything already.
func (d *Daemon) reassertRIMemberVRFOnce(ctx context.Context) {
	if d.store == nil || d.routing == nil {
		return
	}
	if cfg := d.store.ActiveConfig(); cfg == nil || (len(d.riMembersOutsideTheirVRF(cfg)) == 0 && len(d.webMgmtStaleTenantVRFDevices()) == 0) {
		return // cheap path: nothing configured, or every member and listener is where it belongs
	}
	permit, ok := d.acquireApplyForBackground(ctx, applyBgOpts{who: "reassertRIMemberVRFOnce"})
	if !ok {
		return // ctx cancelled (daemon shutdown) — do not reconcile.
	}
	defer permit.Release()

	cfg := d.store.ActiveConfig()
	if cfg == nil {
		return
	}
	d.rebindRIMembersOutsideTheirVRF(cfg)
}

// rebindRIMembersOutsideTheirVRF restores desired list members, detaches
// quarantined conflicts, and identity-gated-detaches unclaimed slaves from
// surviving routing-instance VRFs. Unrelated masters are never detached.
// A desired VRF device deleted out of band is re-created first (#15223),
// once per instance, so its members bind in the same tick.
func (d *Daemon) rebindRIMembersOutsideTheirVRF(cfg *config.Config) {
	ensured := make(map[string]bool)
	rebindVRFs := make(map[string]bool)
	failedVRFs := make(map[string]bool)
	moved := false
	for _, m := range d.riMembersOutsideTheirVRF(cfg) {
		if m.conflict != nil {
			d.detachRIMemberDeviceConflict(*m.conflict)
			moved = true
			continue
		}
		if m.unbind {
			d.detachRemovedRIMemberFromVRF(m)
			moved = true
			continue
		}
		if m.needsDevice {
			dev := "vrf-" + m.instance
			if !ensured[m.instance] {
				ensured[m.instance] = true
				if !d.ensureVRFDeviceForReassert(routing.VRFSpec{Name: m.instance, TableID: m.tableID}) {
					failedVRFs[dev] = true
					continue
				}
				rebindVRFs[dev] = true
			} else if failedVRFs[dev] {
				continue
			}
			// Re-derive this member's drift against the re-created device:
			// skip only if it is already enslaved to it.
			if vrf, err := d.fabricLinkByName(dev); err == nil && vrf != nil && vrf.Attrs() != nil {
				if link, err := d.fabricLinkByName(m.linuxName); err == nil && link != nil && link.Attrs() != nil &&
					link.Attrs().MasterIndex == vrf.Attrs().Index && vrf.Attrs().Index != 0 {
					continue
				}
			}
		}
		slog.Warn("routing-instance member outside its VRF — re-binding",
			"interface", m.linuxName, "instance", m.instance)
		if err := d.routing.BindInterfaceToVRF(m.linuxName, m.instance); err != nil {
			slog.Error("routing-instance member VRF bind failed; will retry",
				"interface", m.linuxName, "instance", m.instance, "err", err)
		} else {
			moved = true
		}
	}
	for _, dev := range d.webMgmtStaleTenantVRFDevices() {
		if !failedVRFs[dev] {
			rebindVRFs[dev] = true
		}
	}
	if len(rebindVRFs) > 0 {
		devs := make([]string, 0, len(rebindVRFs))
		for dev := range rebindVRFs {
			devs = append(devs, dev)
		}
		sort.Strings(devs)
		for _, dev := range devs {
			d.rebindWebMgmtForVRFRecreate(dev, cfg)
		}
	}
	if moved || len(rebindVRFs) > 0 {
		d.reconcileDHCPRelayAfterVRFReassert(cfg)
	}
}

func (d *Daemon) detachRemovedRIMemberFromVRF(member riMember) {
	detached, err := d.routing.UnbindInterfaceFromVRFs(member.linuxName, []string{member.instance})
	if err != nil {
		slog.Error("removed routing-instance member VRF detach failed; will retry",
			"interface", member.linuxName, "instance", member.instance, "err", err)
		return
	}
	if detached {
		slog.Warn("removed routing-instance member detached to default routing context",
			"interface", member.linuxName, "instance", member.instance)
	}
}

// riMember names one routing-instance list member that needs reconciliation.
// A non-nil conflict requests a safe detach; unbind marks a kernel VRF slave
// that no current routing-instance member or tunnel claim wants. needsDevice
// marks a member whose desired VRF device is absent (#15223): the rebind
// pass re-creates it (with tableID) before binding.
type riMember struct {
	linuxName   string
	instance    string
	conflict    *config.RoutingInstanceMemberDeviceConflict
	unbind      bool
	needsDevice bool
	tableID     int
}

// riMemberDeviceConflicts combines freshly derived ambiguity with evidence
// retained by the tolerant compiler after it has removed the bad memberships.
// The latter is essential: kernel state can still carry the old VRF master even
// though the sanitized config no longer contains either claimant.
func riMemberDeviceConflicts(cfg *config.Config) []config.RoutingInstanceMemberDeviceConflict {
	if cfg == nil {
		return nil
	}
	byDevice := make(map[string]map[string]config.RoutingInstanceMemberClaim)
	add := func(conflict config.RoutingInstanceMemberDeviceConflict) {
		if conflict.LinuxName == "" {
			return
		}
		claims := byDevice[conflict.LinuxName]
		if claims == nil {
			claims = make(map[string]config.RoutingInstanceMemberClaim)
			byDevice[conflict.LinuxName] = claims
		}
		for _, claim := range conflict.Claims {
			claims[claim.Instance+"\x00"+claim.Member] = claim
		}
	}
	for _, conflict := range cfg.QuarantinedRIMemberDeviceConflicts {
		add(conflict)
	}
	for _, conflict := range config.RoutingInstanceMemberDeviceConflicts(cfg, cfg.TunnelNameMap()) {
		add(conflict)
	}
	devices := make([]string, 0, len(byDevice))
	for device := range byDevice {
		devices = append(devices, device)
	}
	sort.Strings(devices)
	out := make([]config.RoutingInstanceMemberDeviceConflict, 0, len(devices))
	for _, device := range devices {
		claimKeys := make([]string, 0, len(byDevice[device]))
		for key := range byDevice[device] {
			claimKeys = append(claimKeys, key)
		}
		sort.Strings(claimKeys)
		conflict := config.RoutingInstanceMemberDeviceConflict{LinuxName: device}
		for _, key := range claimKeys {
			conflict.Claims = append(conflict.Claims, byDevice[device][key])
		}
		out = append(out, conflict)
	}
	return out
}

// riMembersOutsideTheirVRF returns configured members needing a bind or detach.
// Quarantined conflicts produce detach actions only while their link remains
// mastered by one of the claimant VRFs; unrelated masters are never detached.
// Management-class devices are owned by vrf-mgmt and never enter this tenant
// bind/detach path (#11392).
func (d *Daemon) riMembersOutsideTheirVRF(cfg *config.Config) []riMember {
	if cfg == nil {
		return nil
	}
	conflicts := riMemberDeviceConflicts(cfg)
	conflictByDevice := make(map[string]config.RoutingInstanceMemberDeviceConflict, len(conflicts))
	var out []riMember
	for _, conflict := range conflicts {
		conflictByDevice[conflict.LinuxName] = conflict
		if config.IsManagementIfName(conflict.LinuxName) {
			continue
		}
		if !d.riMemberConflictNeedsDetach(conflict) {
			continue
		}
		c := conflict
		out = append(out, riMember{linuxName: conflict.LinuxName, conflict: &c})
	}

	stanza := tunnelsWithTheirOwnRIStanza(cfg)
	desiredDevices := make(map[string]struct{}, len(stanza)+len(conflictByDevice))
	for name := range stanza {
		desiredDevices[name] = struct{}{}
	}
	for name := range conflictByDevice {
		desiredDevices[name] = struct{}{}
	}
	tunMap := cfg.TunnelNameMap()
	instanceNames := make([]string, 0, len(cfg.RoutingInstances))
	for _, ri := range cfg.RoutingInstances {
		if ri == nil || ri.InstanceType == "forwarding" || config.IsReservedRoutingInstanceName(ri.Name) {
			continue
		}
		instanceNames = append(instanceNames, ri.Name)
		// Keep the stale-slave desired set on the same resolved device
		// identities as the apply bind loop. RETH names map to the local
		// physical netdev here, so its existing VRF membership is preserved.
		keys := config.RoutingInstanceMemberDeviceKeysForInstance(cfg, tunMap, ri)
		for _, key := range keys {
			desiredDevices[key.LinuxName] = struct{}{}
		}
		vrf, err := d.fabricLinkByName("vrf-" + ri.Name)
		deviceMissing := err != nil || vrf == nil || vrf.Attrs() == nil
		if !deviceMissing {
			if _, ok := vrf.(*netlink.Vrf); !ok {
				continue // foreign occupant: never bind into a non-VRF (#12062)
			}
		}
		for _, key := range keys {
			linuxName := key.LinuxName
			if config.IsManagementIfName(linuxName) {
				continue // #11392: vrf-mgmt owns management-class devices
			}
			if _, found := conflictByDevice[linuxName]; found {
				continue // #11060: quarantine owns this device, never bind it
			}
			if stanza[linuxName] {
				continue // the tunnel manager's claim, not step 0a's
			}
			link, err := d.fabricLinkByName(linuxName)
			if err != nil || link == nil || link.Attrs() == nil {
				continue // absent on this chassis
			}
			if deviceMissing {
				// #15223: desired device deleted out of band. Emit the
				// member so the rebind pass re-creates the device and
				// binds it in the same tick, instead of skipping until
				// the next apply. No stale-slave enumeration runs below
				// for this instance without its device.
				out = append(out, riMember{linuxName: linuxName, instance: ri.Name, needsDevice: true, tableID: ri.TableID})
				continue
			}
			if link.Attrs().MasterIndex == vrf.Attrs().Index {
				continue // already a member
			}
			out = append(out, riMember{linuxName: linuxName, instance: ri.Name})
		}
	}

	if d.routing != nil && len(instanceNames) > 0 {
		members, err := d.routing.VRFInterfaceMembers(instanceNames)
		if err != nil {
			slog.Warn("failed to enumerate routing-instance VRF members; stale-member cleanup will retry",
				"err", err)
		}
		for _, member := range members {
			if config.IsManagementIfName(member.InterfaceName) {
				continue // #11392: vrf-mgmt owns this device, not stale tenant cleanup
			}
			if _, wanted := desiredDevices[member.InterfaceName]; wanted {
				continue
			}
			out = append(out, riMember{
				linuxName: member.InterfaceName,
				instance:  member.InstanceName,
				unbind:    true,
			})
		}
	}
	return out
}

func (d *Daemon) riMemberConflictNeedsDetach(conflict config.RoutingInstanceMemberDeviceConflict) bool {
	link, err := d.fabricLinkByName(conflict.LinuxName)
	if err != nil || link == nil || link.Attrs() == nil || link.Attrs().MasterIndex == 0 {
		return false
	}
	for _, claim := range conflict.Claims {
		if claim.Instance == "" || config.IsReservedRoutingInstanceName(claim.Instance) {
			continue
		}
		vrf, err := d.fabricLinkByName("vrf-" + claim.Instance)
		if err == nil && vrf != nil && vrf.Attrs() != nil &&
			link.Attrs().MasterIndex == vrf.Attrs().Index {
			return true
		}
	}
	return false
}

func (d *Daemon) detachRIMemberDeviceConflict(conflict config.RoutingInstanceMemberDeviceConflict) {
	if d.routing == nil {
		return
	}
	instances := make([]string, 0, len(conflict.Claims))
	seen := make(map[string]struct{}, len(conflict.Claims))
	for _, claim := range conflict.Claims {
		if claim.Instance == "" || config.IsReservedRoutingInstanceName(claim.Instance) {
			continue
		}
		if _, found := seen[claim.Instance]; found {
			continue
		}
		seen[claim.Instance] = struct{}{}
		instances = append(instances, claim.Instance)
	}
	detached, err := d.routing.UnbindInterfaceFromVRFs(conflict.LinuxName, instances)
	if err != nil {
		slog.Error("quarantined routing-instance member detach failed; will retry",
			"interface", conflict.LinuxName, "claims", instances, "err", err, "issue", "#11060")
		return
	}
	if detached {
		slog.Warn("quarantined routing-instance member detached to default routing context",
			"interface", conflict.LinuxName, "claims", instances, "issue", "#11060")
	}
}

// tunnelsWithTheirOwnRIStanza names every effective tunnel device with an
// explicit routing-instance stanza. The tunnel manager owns those bindings;
// list-member reconciliation must not bind or reassert them.
//
// Shares collectEffectiveTunnels with collectAppliedTunnels so usability
// gating (#9156), interface-level WireGuard authority, non-inherited parent
// suppression (#12520/#13139), and unit precedence (#19007) cannot drift.
func tunnelsWithTheirOwnRIStanza(cfg *config.Config) map[string]bool {
	return tunnelsWithTheirOwnRIStanzaFromEffective(collectEffectiveTunnels(cfg, false))
}

func tunnelsWithTheirOwnRIStanzaFromEffective(effective []*config.TunnelConfig) map[string]bool {
	out := map[string]bool{}
	for _, tc := range effective {
		if tc != nil && tc.RoutingInstance != "" && tc.Name != "" {
			out[tc.Name] = true
		}
	}
	return out
}
