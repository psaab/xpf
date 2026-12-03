package daemon

import (
	"log/slog"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/vishvananda/netlink"
)

// #9813: a fabric overlay (fab0/fab1) carries the session-sync address, and it
// is a member of the management VRF because session sync binds its sockets to
// that VRF. Only the apply path bound it: step 0b before networkd, and the
// authoritative re-bind at step 2.7 after it. An overlay created outside an
// apply stayed outside vrf-mgmt, and session sync over that fabric stayed down
// until the next apply of any kind. Two paths reconcile one outside an apply:
// the #6791 re-assert loop and the post-XSK-bind OnXSKBound reconcile (#19150).
// An overlay can also lose its master without being re-created, for example
// through an out-of-band `ip link set nomaster`.

// mgmtVRFDeviceName is the management VRF's kernel device, named the way
// routing.BindInterfaceToVRF names it.
const mgmtVRFDeviceName = "vrf-" + config.ManagementVRFInstanceName

// fabricOverlayOutsideMgmtVRF reports whether overlay name belongs to the
// management VRF and is not in it. It is false when name is not in the
// published management-VRF set (the last apply did not manage vrf-mgmt),
// when the overlay is absent, and when the overlay's master is already
// the VRF. A missing VRF device counts as outside (#15223): every present
// published overlay then needs the device re-created and a bind.
func (d *Daemon) fabricOverlayOutsideMgmtVRF(name string) bool {
	if !d.mgmtVRFIfaceSet()[name] {
		return false
	}
	link, err := d.fabricLinkByName(name)
	if err != nil || link == nil || link.Attrs() == nil {
		return false
	}
	vrf, err := d.fabricLinkByName(mgmtVRFDeviceName)
	if err != nil || vrf == nil || vrf.Attrs() == nil {
		return true // #15223: desired device absent — needs re-create + bind
	}
	if _, ok := vrf.(*netlink.Vrf); !ok {
		return false // foreign occupant: never bind into a non-VRF
	}
	return link.Attrs().MasterIndex != vrf.Attrs().Index
}

// bindFabricOverlayToMgmtVRF binds overlay name to the management VRF when
// fabricOverlayOutsideMgmtVRF says it belongs there and is not. It reports
// whether it attempted a bind. A missing vrf-mgmt is re-created first
// (#15223); a foreign occupant or failed re-create skips the bind.
func (d *Daemon) bindFabricOverlayToMgmtVRF(name string) (bool, error) {
	if d.routing == nil || !d.fabricOverlayOutsideMgmtVRF(name) {
		return false, nil
	}
	if d.vrfDeviceMissing(mgmtVRFDeviceName) {
		if !d.ensureVRFDeviceForReassert(routing.VRFSpec{
			Name: config.ManagementVRFInstanceName, TableID: config.ManagementVRFTableID,
		}) {
			return false, nil
		}
	}
	return true, d.routing.BindInterfaceToVRF(name, config.ManagementVRFInstanceName)
}

// fabricOverlaysOutsideMgmtVRF returns the configured fabric overlays that
// exist outside the management VRF they belong to. With no published
// management-VRF set it does no lookups at all; otherwise it costs, like
// missingFabricOverlays, a name lookup per configured fab device, plus one for
// the VRF device.
func (d *Daemon) fabricOverlaysOutsideMgmtVRF(cfg *config.Config) []string {
	var out []string
	for _, ov := range configuredFabricOverlays(cfg) {
		if d.fabricOverlayOutsideMgmtVRF(ov.name) {
			out = append(out, ov.name)
		}
	}
	return out
}

// rebindFabricOverlaysToMgmtVRF binds every configured fabric overlay that sits
// outside the management VRF. A failure is logged, and the next tick retries.
func (d *Daemon) rebindFabricOverlaysToMgmtVRF(cfg *config.Config) {
	for _, name := range d.fabricOverlaysOutsideMgmtVRF(cfg) {
		slog.Warn("fabric IPVLAN outside the management VRF — re-binding", "name", name)
		if _, err := d.bindFabricOverlayToMgmtVRF(name); err != nil {
			slog.Error("fabric IPVLAN management-VRF bind failed; will retry",
				"name", name, "err", err)
			continue
		}
		slog.Info("fabric IPVLAN bound to the management VRF", "name", name)
	}
}

// reconcileFabricOverlaysAfterXSKBind is the OnXSKBound callback
// applyFabricIPVLAN registers on the userspace dataplane (#19150). Rather than
// replaying a slice captured at the first apply (#8372 stale-list class), it
// serializes on applySem under the construction-time background-apply fence
// (avoiding any boot race against d.applyCancelContext), honors daemon
// shutdown/reset, and re-reads the active config from d.store. It can run
// after the apply's step-2.7 management-VRF re-bind, so it binds each
// reconciled overlay into vrf-mgmt itself (#9813). Any ensure or bind failure
// is left to the #6791 re-assert loop, which retries it.
func (d *Daemon) reconcileFabricOverlaysAfterXSKBind() {
	if d == nil || d.store == nil || d.isResetting() || d.applyFencedForBackground() {
		return
	}
	ctx := d.backgroundApplyCtx()
	if ctx.Err() != nil {
		return
	}
	if d.applySem != nil {
		if err := d.applySem.Acquire(ctx, 1); err != nil {
			return // background applies fenced (shutdown/abort) — do not reconcile.
		}
		defer d.applySem.Release(1)
	}
	if d.isResetting() || d.applyFencedForBackground() || ctx.Err() != nil {
		return
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil {
		return
	}
	for _, ov := range configuredFabricOverlays(cfg) {
		if d.isResetting() || d.applyFencedForBackground() || ctx.Err() != nil {
			return
		}
		slog.Info("XSK bound — reconciling fabric IPVLAN",
			"parent", ov.parent, "name", ov.name,
			"mtu", fabricMTU10216(ov.mtu))
		if err := fabricEnsureFn(ov.parent, ov.name, ov.addrs, ov.mtu); err != nil {
			slog.Error("post-XSK-bind fabric IPVLAN reconciliation failed",
				"parent", ov.parent, "name", ov.name,
				"mtu", fabricMTU10216(ov.mtu), "err", err)
			continue
		}
		if _, err := d.bindFabricOverlayToMgmtVRF(ov.name); err != nil {
			slog.Warn("post-XSK-bind fabric IPVLAN management-VRF bind failed; the re-assert loop retries",
				"name", ov.name, "err", err)
		}
	}
}
