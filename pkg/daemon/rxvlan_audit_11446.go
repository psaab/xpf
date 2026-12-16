package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

var rxVlanAuditInterval = 10 * time.Second

var (
	rxVlanAuditLinkByName    = netlink.LinkByName
	rxVlanAuditLinkSetDown   = netlink.LinkSetDown
	rxVlanAuditLinkSubscribe = defaultLinkStateSubscribe
)

type rxVlanAuditState struct {
	quarantined           map[string]bool
	forcedDown            map[string]bool
	transitSuppressed     bool
	restoreDataplaneArmed bool
}

func newRxVlanAuditState() *rxVlanAuditState {
	return &rxVlanAuditState{
		quarantined: make(map[string]bool),
		forcedDown:  make(map[string]bool),
	}
}

func (d *Daemon) startRxVlanAuditLoop(ctx context.Context, wg *sync.WaitGroup) {
	if d == nil || ctx == nil || wg == nil {
		return
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		d.rxVlanAuditLoop(ctx)
	}()
}

func (d *Daemon) rxVlanAuditLoop(ctx context.Context) {
	state := newRxVlanAuditState()
	for {
		if !d.runRxVlanAuditLinkSubscription(ctx, state) {
			return
		}
		if !nlWatchBackoffWait(ctx, nlWatchBackoffDefault) {
			return
		}
	}
}

func (d *Daemon) runRxVlanAuditLinkSubscription(ctx context.Context, state *rxVlanAuditState) bool {
	if state == nil {
		state = newRxVlanAuditState()
	}
	ticker := time.NewTicker(rxVlanAuditInterval)
	defer ticker.Stop()
	audit := func() { _ = d.rxVlanAuditOnce(ctx, "", state) }
	subscribe := rxVlanAuditLinkSubscribe
	if subscribe == nil {
		subscribe = defaultLinkStateSubscribe
	}
	watch := nlWatch[netlink.LinkUpdate]{
		Name:           "rxvlan-audit",
		Subscribe:      subscribe,
		Buf:            64,
		OnGap:          audit,
		OnGapOnFailure: true,
		OnChannelClosed: func() {
			_ = d.rxVlanAuditOnce(ctx, "", state)
		},
		Watch: func() <-chan time.Time { return ticker.C },
		WatchTick: func() bool {
			_ = d.rxVlanAuditOnce(ctx, "", state)
			return false
		},
		OnEvent: func(update netlink.LinkUpdate) {
			if update.Header.Type != unix.RTM_NEWLINK {
				return
			}
			attrs := update.Attrs()
			if attrs == nil || attrs.Name == "" || attrs.Flags&net.FlagUp == 0 {
				return
			}
			name := attrs.Name
			if state.transitSuppressed {
				name = ""
			}
			_ = d.rxVlanAuditOnce(ctx, name, state)
		},
	}
	return watch.runOne(ctx)
}

// rxVlanParentNames mirrors the compiler's physical-parent selection across
// every XDP-adjudicated Ethernet parent on this node (#11446, #19474):
//   - when security zones are configured, standalone and RETH parents are
//     scoped to zoned surfaces (excluding DroppedEnforcementChild zones),
//     plus active local cluster fabric members (LocalFabricMember);
//   - when no security zones are configured (minimal/unit configs), enabled
//     local RETHs, local fabric members, and standalone interfaces with an
//     active unit are audited.
//
// Control-plane netdevs (fxp*, em*), non-zoned cluster ControlInterface,
// loopbacks (lo/lo0 and dotted units), virtuals (irb, vlan, fab* overlays),
// unimplemented 802.3ad LAGs (ae*, LAGParent), tunnels (interface/unit
// tunnels and bound IPsec st* interfaces), administratively disabled parents,
// and remote cluster node slots are excluded because they are never
// XDP-adjudicated Ethernet parents on this node.
func rxVlanParentNames(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	rethToPhysical := cfg.RethToPhysical()
	hasZones := len(cfg.Security.Zones) > 0
	zonedBases := zonedRxVlanParentBaseNames(cfg)
	zonedLinux := make(map[string]bool, len(zonedBases))
	for base := range zonedBases {
		zonedLinux[config.LinuxIfName(base)] = true
	}
	declaredLinux := make(map[string]bool, len(cfg.Interfaces.Interfaces))
	for name := range cfg.Interfaces.Interfaces {
		declaredLinux[config.LinuxIfName(name)] = true
	}
	isZoned := func(n string) bool {
		return zonedBases[n] || zonedLinux[config.LinuxIfName(n)]
	}
	controlParents := clusterControlParentNames(cfg)
	parents := make(map[string]struct{})
	add := func(name string) {
		if name != "" {
			parents[config.LinuxIfName(name)] = struct{}{}
		}
	}
	for name, iface := range cfg.Interfaces.Interfaces {
		if iface == nil {
			continue
		}
		if physical, isReth := rethToPhysical[name]; isReth {
			if iface.Disable {
				continue
			}
			if hasZones && !isZoned(name) && !isZoned(physical) {
				continue
			}
			memberCfg := cfg.Interfaces.Interfaces[physical]
			if isAuditableRxVlanParent(cfg, physical, memberCfg, controlParents, zonedLinux) {
				add(physical)
			}
			continue
		}
		if iface.RedundantParent != "" {
			physical, local := rethToPhysical[iface.RedundantParent]
			if !local || physical != name {
				continue
			}
			if hasZones && !isZoned(iface.RedundantParent) && !isZoned(name) {
				continue
			}
			reth := cfg.Interfaces.Interfaces[iface.RedundantParent]
			if reth != nil && reth.Disable {
				continue
			}
			if isAuditableRxVlanParent(cfg, name, iface, controlParents, zonedLinux) {
				add(name)
			}
			continue
		}
		if iface.RedundancyGroup != 0 || strings.HasPrefix(name, "reth") {
			continue
		}
		if strings.HasPrefix(name, "fab") || iface.LocalFabricMember != "" {
			if !iface.Disable && iface.LocalFabricMember != "" {
				memberCfg := cfg.Interfaces.Interfaces[iface.LocalFabricMember]
				if isAuditableRxVlanParent(cfg, iface.LocalFabricMember, memberCfg, controlParents, zonedLinux) {
					add(iface.LocalFabricMember)
				}
			}
			continue
		}
		if !isAuditableRxVlanParent(cfg, name, iface, controlParents, zonedLinux) {
			continue
		}
		if hasZones {
			if !isZoned(name) {
				continue
			}
		} else if !interfaceHasActiveAuditUnit(iface) {
			continue
		}
		add(name)
	}
	for base := range zonedBases {
		if _, declared := cfg.Interfaces.Interfaces[base]; declared || declaredLinux[config.LinuxIfName(base)] {
			continue
		}
		if strings.HasPrefix(base, "reth") || strings.HasPrefix(base, "fab") {
			continue
		}
		if isAuditableRxVlanParent(cfg, base, nil, controlParents, zonedLinux) {
			add(base)
		}
	}
	out := make([]string, 0, len(parents))
	for name := range parents {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func zonedRxVlanParentBaseNames(cfg *config.Config) map[string]bool {
	if cfg == nil || len(cfg.Security.Zones) == 0 {
		return nil
	}
	out := make(map[string]bool)
	for _, zone := range cfg.Security.Zones {
		if zone == nil || zone.DroppedEnforcementChild {
			continue
		}
		for _, ref := range zone.Interfaces {
			if ref == "" {
				continue
			}
			if _, isSecureTunnel := cfg.SecureTunnelNetdevForRef(ref); isSecureTunnel {
				continue
			}
			if cfg.Interfaces.Interfaces != nil {
				if _, exact := cfg.Interfaces.Interfaces[ref]; exact {
					out[ref] = true
					continue
				}
			}
			base, _, _ := config.SplitIfaceRef(ref)
			if base != "" {
				out[base] = true
			}
		}
	}
	return out
}

func clusterControlParentNames(cfg *config.Config) map[string]bool {
	if cfg == nil || cfg.Chassis.Cluster == nil {
		return nil
	}
	raw := strings.TrimSpace(cfg.Chassis.Cluster.ControlInterface)
	if raw == "" {
		return nil
	}
	out := make(map[string]bool)
	add := func(s string) {
		if s == "" {
			return
		}
		out[s] = true
		out[config.LinuxIfName(s)] = true
	}
	add(raw)
	if base, _, hasSuffix := config.SplitIfaceRef(raw); hasSuffix && base != "" {
		add(base)
	}
	if resolved := cfg.ResolveKernelIfName(raw); resolved != "" {
		add(resolved)
		if base, _, hasSuffix := config.SplitIfaceRef(resolved); hasSuffix && base != "" {
			add(base)
		}
	}
	return out
}

func isUnimplementedAEName(name string) bool {
	base, _, _ := config.SplitIfaceRef(name)
	if !strings.HasPrefix(base, "ae") || len(base) <= 2 {
		return false
	}
	for i := 2; i < len(base); i++ {
		if base[i] < '0' || base[i] > '9' {
			return false
		}
	}
	return true
}

func interfaceHasActiveAuditUnit(iface *config.InterfaceConfig) bool {
	if iface == nil {
		return false
	}
	for _, unit := range iface.Units {
		if unit != nil && !unit.Disable {
			return true
		}
	}
	return false
}

func interfaceAllUnitsAreTunnels(iface *config.InterfaceConfig) bool {
	if iface == nil || len(iface.Units) == 0 {
		return false
	}
	seenEnabled := false
	for _, unit := range iface.Units {
		if unit == nil || unit.Disable {
			continue
		}
		seenEnabled = true
		if unit.Tunnel == nil {
			return false
		}
	}
	return seenEnabled
}

func interfaceAllUnitsAreBoundSecureTunnels(cfg *config.Config, name string, iface *config.InterfaceConfig) bool {
	if cfg == nil || iface == nil || len(iface.Units) == 0 {
		return false
	}
	seenEnabled := false
	for _, unit := range iface.Units {
		if unit == nil || unit.Disable {
			continue
		}
		seenEnabled = true
		if _, bound := cfg.SecureTunnelNetdevForRef(fmt.Sprintf("%s.%d", name, unit.Number)); !bound {
			return false
		}
	}
	return seenEnabled
}

func isAuditableRxVlanParent(
	cfg *config.Config,
	name string,
	iface *config.InterfaceConfig,
	controlParents map[string]bool,
	zonedLinux map[string]bool,
) bool {
	if name == "" {
		return false
	}
	if iface != nil && iface.Disable {
		return false
	}
	if _, isControlPlane := config.ControlPlaneNetdevNameClass(name); isControlPlane {
		return false
	}
	if controlParents[name] || controlParents[config.LinuxIfName(name)] {
		if !zonedLinux[config.LinuxIfName(name)] {
			return false
		}
	}
	if name == "lo0" || name == "lo" || strings.HasPrefix(name, "lo0.") || strings.HasPrefix(name, "lo.") ||
		name == "irb" || strings.HasPrefix(name, "irb.") ||
		name == "vlan" || strings.HasPrefix(name, "vlan.") ||
		strings.HasPrefix(name, "fab") || isUnimplementedAEName(name) {
		return false
	}
	if cfg != nil {
		if cfg.Chassis.Cluster != nil {
			if slot := config.InterfaceSlot(name); slot >= 0 && config.SlotToNodeID(slot) != cfg.Chassis.Cluster.NodeID {
				return false
			}
		}
		if _, isSecureTunnel := cfg.SecureTunnelNetdevForRef(name); isSecureTunnel {
			return false
		}
		if interfaceAllUnitsAreBoundSecureTunnels(cfg, name, iface) {
			return false
		}
	}
	if iface != nil {
		if iface.LAGParent != "" || iface.AggregatedEtherOpts != nil {
			return false
		}
		if iface.Tunnel != nil || interfaceAllUnitsAreTunnels(iface) {
			return false
		}
	}
	return true
}

func (d *Daemon) rxVlanAuditParents(ctx context.Context) ([]string, error) {
	if d == nil || d.store == nil || !d.hasApplyLock() {
		return nil, nil
	}
	permit, err := d.acquireApplyForRequest(ctx, false)
	if err != nil {
		return nil, err
	}
	defer permit.Release()

	parents := d.rxVlanAuditParentsLocked()
	out := make([]string, 0, len(parents))
	for name := range parents {
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

func (d *Daemon) rxVlanAuditOnce(ctx context.Context, onlyName string, state *rxVlanAuditState) error {
	if d == nil || d.store == nil || !d.hasApplyLock() {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if state == nil {
		state = newRxVlanAuditState()
	}
	parents, err := d.rxVlanAuditParents(ctx)
	if err != nil {
		return err
	}
	var auditErr error
	allSafe := true
	for _, parent := range parents {
		if onlyName != "" && onlyName != parent {
			continue
		}
		link, err := rxVlanAuditLinkByName(parent)
		if err != nil {
			slog.Warn("rxvlan audit: configured XDP parent is not present", "iface", parent, "err", err)
			if state.transitSuppressed {
				allSafe = false
			}
			continue
		}
		attrs := link.Attrs()
		if attrs == nil || attrs.Index <= 0 {
			auditErr = errors.Join(auditErr,
				fmt.Errorf("rxvlan audit: %s has no valid link index", parent))
			allSafe = false
			continue
		}
		// Skip netdevs affirmatively known to use non-Ethernet framing
		// (loopback, TUN/xfrm, GRE, IPIP, SIT): they never receive the XDP shim.
		if attrs.EncapType != "" && attrs.EncapType != "ether" {
			continue
		}
		if state.transitSuppressed && attrs.Flags&net.FlagUp == 0 {
			allSafe = false
		}

		attached, attachmentKnown := rxVlanXDPAttached(d.dataplane(), attrs.Index)
		alreadyQuarantined := state.quarantined[parent] && attachmentKnown && !attached && !state.forcedDown[parent]

		out, queryErr := runCommandTimeout("ethtool", "-k", parent)
		offloadState := dataplane.ClassifyRxVlanOffload(out, queryErr)
		if offloadState == dataplane.RxVlanOffloadOff || offloadState == dataplane.RxVlanOffloadAbsent {
			if state.forcedDown[parent] {
				if attrs.Flags&net.FlagUp != 0 {
					delete(state.forcedDown, parent)
				} else {
					allSafe = false
				}
			}
			if !state.forcedDown[parent] {
				delete(state.quarantined, parent)
				d.setRxVlanParentQuarantined(parent, false)
			}
			continue
		}

		d.journalRecordFeatures(parent, []string{"rxvlan"})
		_, disableErr := runCommandTimeout("ethtool", "-K", parent, "rxvlan", "off")
		if disableErr == nil {
			if state.forcedDown[parent] {
				if attrs.Flags&net.FlagUp != 0 {
					delete(state.forcedDown, parent)
				} else {
					allSafe = false
				}
			}
			if !state.forcedDown[parent] {
				delete(state.quarantined, parent)
				d.setRxVlanParentQuarantined(parent, false)
			}
			continue
		}
		d.journalForgetFeatures(parent, []string{"rxvlan"})

		if alreadyQuarantined {
			allSafe = false
			slog.Error("rxvlan offload remains enabled on an already quarantined XDP parent",
				"iface", parent, "query_err", queryErr, "disable_err", disableErr)
			auditErr = errors.Join(auditErr,
				fmt.Errorf("rxvlan parent %s: disable failed: %w", parent, disableErr))
			continue
		}

		quarantined, quarantineErr := d.quarantineRxVlanBinding(ctx, parent, state)
		if quarantined {
			state.quarantined[parent] = true
			// quarantineRxVlanBinding publishes this before releasing
			// applySem; keep the audit state and Manager mirror aligned.
			d.setRxVlanParentQuarantined(parent, true)
			if state.transitSuppressed {
				allSafe = false
			}
			slog.Error("rxvlan offload could not be disabled; XDP parent bind quarantined",
				"iface", parent, "query_err", queryErr, "disable_err", disableErr,
				"quarantine_err", quarantineErr)
		} else {
			allSafe = false
			slog.Error("rxvlan offload could not be disabled and XDP parent bind is not quarantined",
				"iface", parent, "query_err", queryErr, "disable_err", disableErr,
				"quarantine_err", quarantineErr)
		}
		auditErr = errors.Join(auditErr,
			fmt.Errorf("rxvlan parent %s: disable failed: %w", parent, disableErr))
		if quarantineErr != nil {
			auditErr = errors.Join(auditErr, quarantineErr)
		}
	}
	if onlyName == "" && state.transitSuppressed && allSafe {
		state.transitSuppressed = false
		state.forcedDown = make(map[string]bool)
		if state.restoreDataplaneArmed {
			d.markDataplaneArmed("rxvlan-audit-recovery")
		}
		state.restoreDataplaneArmed = false
	}
	return auditErr
}

func (d *Daemon) quarantineRxVlanBinding(ctx context.Context, parent string, state *rxVlanAuditState) (bool, error) {
	if !d.hasApplyLock() {
		return false, errors.New("rxvlan quarantine: apply semaphore unavailable")
	}
	if state == nil {
		state = newRxVlanAuditState()
	}
	permit, err := d.acquireApplyForRequest(ctx, false)
	if err != nil {
		return false, fmt.Errorf("rxvlan quarantine: acquire apply semaphore: %w", err)
	}
	defer permit.Release()
	markQuarantined := func() {
		if state.quarantined == nil {
			state.quarantined = make(map[string]bool)
		}
		state.quarantined[parent] = true
		d.setRxVlanParentQuarantined(parent, true)
	}

	current := d.rxVlanAuditParentsLocked()
	if !current[parent] {
		return false, nil
	}
	link, err := rxVlanAuditLinkByName(parent)
	if err != nil {
		return false, fmt.Errorf("rxvlan quarantine: lookup %s: %w", parent, err)
	}
	attrs := link.Attrs()
	if attrs == nil || attrs.Index <= 0 {
		return false, fmt.Errorf("rxvlan quarantine: %s has no valid link index", parent)
	}
	if attrs.EncapType != "" && attrs.EncapType != "ether" {
		return false, nil
	}
	if !d.shouldManageTransitGate() {
		return false, errors.New("rxvlan quarantine: daemon does not own the transit gate")
	}

	if !state.transitSuppressed {
		state.restoreDataplaneArmed = d.dataplaneArmed.Load()
	}

	var ipv6Raised bool
	defer func() {
		if ipv6Raised {
			d.resendRABurstAfterTransitReopen("rxvlan-audit")
		}
	}()
	d.transitGateMu.Lock()
	defer d.transitGateMu.Unlock()
	var barrierErr error
	if nftInst() == nil {
		barrierErr = errors.New("nft transit barrier installer unavailable")
	} else {
		barrierErr = d.applyTransitBarrier(false)
	}
	writeTransitForwardSysctls(false)
	if barrierErr != nil {
		// The old allowlist may still contain this ifname. Never detach before
		// the unconditional barrier is installed; isolate the physical parent
		// and keep the daemon unarmed if that closeout cannot be established.
		d.dataplaneArmed.Store(false)
		d.dataplaneDisarmOrigin.Store(uint32(dataplaneDisarmRxVlan))
		_, crashLooping := d.helperSupervisorState()
		d.applyTransitElectionDebt(false, crashLooping)
		state.transitSuppressed = true
		downErr := rxVlanAuditLinkSetDown(link)
		if downErr == nil {
			state.forcedDown[parent] = true
			markQuarantined()
			return true, fmt.Errorf("rxvlan quarantine: barrier install failed; %s administratively down: %w", parent, barrierErr)
		}
		return false, errors.Join(fmt.Errorf("rxvlan quarantine: barrier install failed: %w", barrierErr),
			fmt.Errorf("rxvlan quarantine: LinkSetDown(%s): %w", parent, downErr))
	}
	_, crashLooping := d.helperSupervisorState()
	d.applyTransitElectionDebt(false, crashLooping)

	backend := dataplane.Unwrap(d.dataplane())
	detacher, ok := backend.(interface{ DetachXDP(int) error })
	if !ok {
		d.dataplaneArmed.Store(false)
		d.dataplaneDisarmOrigin.Store(uint32(dataplaneDisarmRxVlan))
		_, crashLooping := d.helperSupervisorState()
		d.applyTransitElectionDebt(false, crashLooping)
		state.transitSuppressed = true
		markQuarantined()
		return true, errors.New("rxvlan quarantine: dataplane has no XDP detach capability; transit remains closed")
	}
	detachErr := detacher.DetachXDP(attrs.Index)
	attached, known := rxVlanXDPAttached(backend, attrs.Index)
	if detachErr != nil && (!known || attached) {
		d.dataplaneArmed.Store(false)
		d.dataplaneDisarmOrigin.Store(uint32(dataplaneDisarmRxVlan))
		_, crashLooping := d.helperSupervisorState()
		d.applyTransitElectionDebt(false, crashLooping)
		state.transitSuppressed = true
		markQuarantined()
		return true, fmt.Errorf("rxvlan quarantine: detach %s failed and transit remains closed: %w", parent, detachErr)
	}
	if detachErr == nil && known && attached {
		d.dataplaneArmed.Store(false)
		d.dataplaneDisarmOrigin.Store(uint32(dataplaneDisarmRxVlan))
		_, crashLooping := d.helperSupervisorState()
		d.applyTransitElectionDebt(false, crashLooping)
		state.transitSuppressed = true
		markQuarantined()
		return true, fmt.Errorf("rxvlan quarantine: detach %s returned success but the XDP census still includes ifindex %d; transit remains closed",
			parent, attrs.Index)
	}
	markQuarantined()

	kernelReady := d.dataplaneArmed.Load() && d.attachedXDPLinks() > 0
	helperRunning, crashLooping := d.helperSupervisorState()
	opened, ipv6Raised := d.writeTransitGateStatusLocked("rxvlan-audit", kernelReady && helperRunning)
	// F2: same preserve-only rule as markDataplaneArmed above.
	if !helperRunning && !crashLooping {
		d.applyTransitElectionDebtKeepArm(false, false, true)
	} else {
		d.applyTransitElectionDebt(kernelReady && opened, crashLooping)
	}
	if detachErr != nil {
		return true, fmt.Errorf("rxvlan quarantine: %s removed from XDP census despite detach error: %w", parent, detachErr)
	}
	if kernelReady && helperRunning && !opened {
		return true, fmt.Errorf("rxvlan quarantine: %s detached; transit remains closed while the remaining fence is retried", parent)
	}
	return true, nil
}

func (d *Daemon) setRxVlanParentQuarantined(parent string, quarantined bool) {
	if d == nil {
		return
	}
	if manager := d.interfaceLinkSnapshotManager(); manager != nil {
		manager.SetRxVlanParentQuarantined(parent, quarantined)
	}
}

// rxVlanAuditParentsLocked requires d.applySem and includes both the promoted
// config and the last successfully applied parent set. A failed replacement
// can leave the prior dataplane snapshot live (#5679).
func (d *Daemon) rxVlanAuditParentsLocked() map[string]bool {
	if d == nil || d.store == nil {
		return nil
	}
	parents := make(map[string]bool)
	for _, name := range rxVlanParentNames(d.store.ActiveConfig()) {
		parents[name] = true
	}
	appliedParents := d.rxVlanAppliedParents
	if provider, ok := dataplane.Unwrap(d.dataplane()).(interface {
		AppliedConfig() *config.Config
	}); ok {
		if applied := provider.AppliedConfig(); applied != nil {
			// The helper may finish a deferred snapshot outside ApplyConfig;
			// its applied config is authoritative when available.
			appliedParents = make(map[string]struct{})
			for _, name := range rxVlanParentNames(applied) {
				appliedParents[name] = struct{}{}
			}
		}
	}
	for name := range appliedParents {
		parents[name] = true
	}
	return parents
}

func rxVlanXDPAttached(provider any, ifindex int) (bool, bool) {
	backend := dataplane.Unwrap(provider)
	census, ok := backend.(interface{ AttachedXDPIfindexes() []int })
	if !ok {
		return false, false
	}
	for _, attached := range census.AttachedXDPIfindexes() {
		if attached == ifindex {
			return true, true
		}
	}
	return false, true
}

// retainRxVlanAppliedParents records which physical XDP parents can still be
// governed by the dataplane. Failed/deferred replacements retain both sides;
// only a complete apply drops parents from the previous accepted snapshot.
func (d *Daemon) retainRxVlanAppliedParents(cfg *config.Config, complete bool) {
	rt := d.dataplane()
	if rt == nil || cfg == nil {
		return
	}
	next := make(map[string]struct{})
	if !complete {
		for parent := range d.rxVlanAppliedParents {
			next[parent] = struct{}{}
		}
	}
	for _, parent := range rxVlanParentNames(cfg) {
		next[parent] = struct{}{}
	}
	d.rxVlanAppliedParents = next
}
