package daemon

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/tailscale"
)

var (
	tailscalePuntPollInterval  = 200 * time.Millisecond
	tailscaleMapSyncInterval   = 5 * time.Second
	tailscaleRetryBaseInterval = 1 * time.Second
	tailscaleRetryMaxInterval  = 30 * time.Second

	tailscaleLoopModes sync.Map // map[*Daemon]string ("active" | "standby_cleanup")
)

type tailscaleReplayHookSetter interface {
	SetTailscaleReplayHook(fn func())
}

// tailscaleStatus returns the live native Tailscale status snapshot for the
// CLI (`show services tailscale status` / `show tailscale status`), gRPC, REST,
// and Prometheus `xpf_tailscale_*` collectors (#19578).
// Synchronized via d.tailscaleMu so concurrent reconcileTailscale/stopTailscale
// calls have zero data races.
func (d *Daemon) tailscaleStatus() tailscale.Status {
	if d == nil {
		return tailscale.Status{Enabled: false, State: "unconfigured"}
	}
	d.tailscaleMu.Lock()
	ctrl := d.tailscale
	d.tailscaleMu.Unlock()
	if ctrl != nil {
		return ctrl.Status()
	}
	if d.store != nil {
		if cfg := d.store.ActiveConfig(); cfg != nil {
			if tc := cfg.EffectiveTailscaleConfig(); tc != nil {
				return tailscale.StatusFromConfig(tc, d.isTailscaleRGActive(tc.RedundancyGroup))
			}
		}
	}
	return tailscale.Status{Enabled: false, State: "unconfigured"}
}

// isTailscaleRGActive reports whether this node owns rgID.
// Fail-closed: whenever rgID > 0 and cluster state is absent, returns false
// so standby or uninitialized nodes never double-login or advertise routes.
func (d *Daemon) isTailscaleRGActive(rgID int) bool {
	if rgID <= 0 {
		return true
	}
	if d == nil || d.cluster == nil {
		return false
	}
	return d.cluster.IsLocalPrimary(rgID)
}

// reconcileTailscale reconciles the native Tailscale controller against cfg and
// current HA RG ownership. Serialized via d.tailscaleOpMu against HA gating and
// shutdown; honors the d.tailscaleStopped latch so shutdown can never race loop
// respawn.
func (d *Daemon) reconcileTailscale(ctx context.Context, cfg *config.Config) {
	if d == nil {
		return
	}
	d.tailscaleOpMu.Lock()
	defer d.tailscaleOpMu.Unlock()

	d.tailscaleMu.Lock()
	stopped := d.tailscaleStopped
	d.tailscaleMu.Unlock()
	if stopped {
		return
	}

	var tc *config.TailscaleConfig
	if cfg != nil {
		tc = cfg.EffectiveTailscaleConfig()
	}
	if tc == nil {
		d.stopTailscaleLoopLocked()
		d.tailscaleMu.Lock()
		ctrl := d.tailscale
		d.tailscaleMu.Unlock()
		if ctrl != nil {
			_ = ctrl.Stop(ctx)
		}
		return
	}

	d.tailscaleMu.Lock()
	if d.tailscale == nil {
		d.tailscale = tailscale.NewController(
			tailscale.WithRouteManager(&daemonTailscaleRouteManager{daemon: d}),
			tailscale.WithPolicyChecker(&daemonTailscalePolicyChecker{daemon: d}),
		)
	}
	ctrl := d.tailscale
	d.tailscaleMu.Unlock()

	if dp, ok := d.dataplane().(tailscale.DataplaneClient); ok {
		ctrl.SetDataplane(dp)
		if setter, ok := dp.(tailscaleReplayHookSetter); ok {
			setter.SetTailscaleReplayHook(d.scheduleTailscaleHAReconcile)
		}
	}
	haActive := d.isTailscaleRGActive(tc.RedundancyGroup)
	if err := ctrl.Reconcile(ctx, tc, haActive); err != nil {
		slog.Warn("tailscale reconcile failed", "interface", tc.Interface, "err", tailscale.SanitizeError(err.Error()))
	}
	if haActive {
		d.ensureTailscaleLoopLocked(ctrl)
	} else if ctrl.HasPendingStandbyCleanup() {
		d.ensureTailscaleStandbyCleanupLoopLocked(ctrl)
	} else {
		d.stopTailscaleLoopLocked()
	}
}

// scheduleTailscaleHAReconcile dispatches Tailscale HA gating reconciliation
// asynchronously (coalesced so a burst of RG transitions or helper crash
// respawns never blocks reconcileRGState / VRRP / RA / Kea failover!).
func (d *Daemon) scheduleTailscaleHAReconcile() {
	if d == nil {
		return
	}
	d.tailscaleMu.Lock()
	stopped := d.tailscaleStopped
	d.tailscaleMu.Unlock()
	if stopped {
		return
	}
	d.tailscaleHAPending.Store(true)
	if !d.tailscaleHARunning.CompareAndSwap(false, true) {
		return
	}
	go func() {
		for {
			d.tailscaleHAPending.Store(false)
			d.reconcileTailscaleGating()
			if !d.tailscaleHAPending.Load() {
				d.tailscaleHARunning.Store(false)
				// Re-check once after clearing running so no edge is missed.
				if !d.tailscaleHAPending.Load() || !d.tailscaleHARunning.CompareAndSwap(false, true) {
					return
				}
			}
		}
	}()
}

// reconcileTailscaleGating re-evaluates Tailscale HA RG ownership against the
// active config (runs off the HA hot path via scheduleTailscaleHAReconcile).
func (d *Daemon) reconcileTailscaleGating() {
	if d == nil || d.store == nil {
		return
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil || cfg.EffectiveTailscaleConfig() == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	d.reconcileTailscale(ctx, cfg)
}

// stopTailscale latches tailscaleStopped, stops the background Tailscale
// punt/map loop cleanly (waiting on its per-loop done channel with no shared
// WaitGroup reuse), and stops the controller within maxBudget.
func (d *Daemon) stopTailscale(maxBudget time.Duration) {
	if d == nil {
		return
	}
	d.tailscaleMu.Lock()
	d.tailscaleStopped = true
	d.tailscaleMu.Unlock()

	d.tailscaleOpMu.Lock()
	defer d.tailscaleOpMu.Unlock()

	d.stopTailscaleLoopLocked()
	d.tailscaleMu.Lock()
	ctrl := d.tailscale
	d.tailscaleMu.Unlock()
	if ctrl == nil {
		return
	}
	if maxBudget <= 0 {
		maxBudget = 300 * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), maxBudget)
	defer cancel()
	_ = ctrl.Stop(ctx)
}

// Caller holds d.tailscaleOpMu.
func (d *Daemon) ensureTailscaleLoopLocked(ctrl *tailscale.Controller) {
	if mode, ok := tailscaleLoopModes.Load(d); ok && mode == "standby_cleanup" {
		d.stopTailscaleLoopLocked()
	}
	d.tailscaleMu.Lock()
	if d.tailscaleStopped || d.tailscaleLoopCancel != nil {
		d.tailscaleMu.Unlock()
		return
	}
	loopCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	d.tailscaleLoopCancel = cancel
	d.tailscaleLoopDone = done
	tailscaleLoopModes.Store(d, "active")
	d.tailscaleMu.Unlock()

	go func() {
		defer close(done)
		puntTicker := time.NewTicker(tailscalePuntPollInterval)
		mapTicker := time.NewTicker(tailscaleMapSyncInterval)
		defer puntTicker.Stop()
		defer mapTicker.Stop()

		retryDelay := tailscaleRetryBaseInterval
		if retryDelay <= 0 {
			retryDelay = 100 * time.Millisecond
		}
		retryMax := tailscaleRetryMaxInterval
		if retryMax < retryDelay {
			retryMax = retryDelay
		}
		var retryTimer *time.Timer
		var retryCh <-chan time.Time
		armRetry := func(delay time.Duration) {
			if retryTimer == nil {
				retryTimer = time.NewTimer(delay)
			} else {
				if !retryTimer.Stop() {
					select {
					case <-retryTimer.C:
					default:
					}
				}
				retryTimer.Reset(delay)
			}
			retryCh = retryTimer.C
		}
		defer func() {
			if retryTimer != nil {
				retryTimer.Stop()
			}
		}()

		if ctrl.NeedsActiveReconcile() {
			armRetry(retryDelay)
		}

		for {
			select {
			case <-loopCtx.Done():
				return
			case <-retryCh:
				retryCh = nil
				if !ctrl.NeedsActiveReconcile() {
					retryDelay = tailscaleRetryBaseInterval
					continue
				}
				retryCtx, retryCancel := context.WithTimeout(loopCtx, 5*time.Second)
				err := ctrl.RetryActiveReconcile(retryCtx)
				retryCancel()
				if err != nil {
					slog.Warn("tailscale registration retry failed", "err", tailscale.SanitizeError(err.Error()))
				}
				if ctrl.NeedsActiveReconcile() {
					retryDelay *= 2
					if retryDelay > retryMax {
						retryDelay = retryMax
					}
					armRetry(retryDelay)
				} else {
					retryDelay = tailscaleRetryBaseInterval
				}
			case <-puntTicker.C:
				_, _ = ctrl.DrainAndProcessPunts(128)
			case <-mapTicker.C:
				if ctrl.NeedsActiveReconcile() {
					if retryCh == nil {
						armRetry(retryDelay)
					}
					continue
				}
				syncCtx, syncCancel := context.WithTimeout(loopCtx, 3*time.Second)
				_ = ctrl.SyncMap(syncCtx)
				syncCancel()
			}
		}
	}()
}

// Caller holds d.tailscaleOpMu.
func (d *Daemon) ensureTailscaleStandbyCleanupLoopLocked(ctrl *tailscale.Controller) {
	if mode, ok := tailscaleLoopModes.Load(d); ok && mode == "active" {
		d.stopTailscaleLoopLocked()
	}
	d.tailscaleMu.Lock()
	if d.tailscaleStopped || d.tailscaleLoopCancel != nil {
		d.tailscaleMu.Unlock()
		return
	}
	loopCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	d.tailscaleLoopCancel = cancel
	d.tailscaleLoopDone = done
	tailscaleLoopModes.Store(d, "standby_cleanup")
	d.tailscaleMu.Unlock()

	go func() {
		defer close(done)
		delay := tailscaleRetryBaseInterval
		if delay <= 0 {
			delay = 100 * time.Millisecond
		}
		maxDelay := tailscaleRetryMaxInterval
		if maxDelay < delay {
			maxDelay = delay
		}
		timer := time.NewTimer(delay)
		defer timer.Stop()
		for {
			select {
			case <-loopCtx.Done():
				return
			case <-timer.C:
				if !ctrl.HasPendingStandbyCleanup() {
					return
				}
				retryCtx, retryCancel := context.WithTimeout(loopCtx, 5*time.Second)
				err := ctrl.RetryPendingStandbyCleanup(retryCtx)
				retryCancel()
				if err == nil || !ctrl.HasPendingStandbyCleanup() {
					return
				}
				delay *= 2
				if delay > maxDelay {
					delay = maxDelay
				}
				timer.Reset(delay)
			}
		}
	}()
}

// Caller holds d.tailscaleOpMu.
func (d *Daemon) stopTailscaleLoopLocked() {
	d.tailscaleMu.Lock()
	cancel := d.tailscaleLoopCancel
	done := d.tailscaleLoopDone
	d.tailscaleLoopCancel = nil
	d.tailscaleLoopDone = nil
	tailscaleLoopModes.Delete(d)
	d.tailscaleMu.Unlock()
	if cancel != nil {
		cancel()
		if done != nil {
			<-done
		}
	}
}

// daemonTailscaleRouteManager bridges Tailscale accepted subnet routes with the
// daemon routing subsystem and logs route changes for operator visibility.
type daemonTailscaleRouteManager struct {
	daemon *Daemon
	mu     sync.Mutex
	routes map[string][]netip.Prefix
}

func (rm *daemonTailscaleRouteManager) SyncTailscaleRoutes(iface, routingInstance string, prefixes []netip.Prefix) error {
	rm.mu.Lock()
	if rm.routes == nil {
		rm.routes = make(map[string][]netip.Prefix)
	}
	key := routingInstance + "/" + iface
	if len(prefixes) == 0 {
		delete(rm.routes, key)
	} else {
		rm.routes[key] = append([]netip.Prefix(nil), prefixes...)
	}
	rm.mu.Unlock()
	slog.Debug("tailscale routes synced",
		"interface", iface,
		"routing_instance", routingInstance,
		"prefix_count", len(prefixes))
	return nil
}

// daemonTailscalePolicyChecker evaluates configured security policies for
// Tailscale zone transit including source/destination address-book prefix
// matching (fail-closed unless permitted by a matching zone-pair policy or
// security.policies.default-policy permit-all).
type daemonTailscalePolicyChecker struct {
	daemon *Daemon
}

func (pc *daemonTailscalePolicyChecker) AllowZoneTransit(fromZone, toZone string, src, dst netip.Addr) bool {
	if pc == nil || pc.daemon == nil || pc.daemon.store == nil || !src.IsValid() || !dst.IsValid() {
		return false
	}
	cfg := pc.daemon.store.ActiveConfig()
	if cfg == nil {
		return false
	}
	for _, zp := range cfg.Security.Policies {
		if zp == nil || zp.FromZone != fromZone || zp.ToZone != toZone {
			continue
		}
		for _, p := range zp.Policies {
			if p == nil {
				continue
			}
			srcMatch := policyAddrListMatches(cfg, fromZone, p.Match.SourceAddresses, src)
			if p.Match.SourceAddressExcluded {
				srcMatch = !srcMatch
			}
			if !srcMatch {
				continue
			}
			dstMatch := policyAddrListMatches(cfg, toZone, p.Match.DestinationAddresses, dst)
			if p.Match.DestinationAddressExcluded {
				dstMatch = !dstMatch
			}
			if !dstMatch {
				continue
			}
			switch p.Action {
			case config.PolicyPermit:
				return true
			case config.PolicyDeny, config.PolicyReject:
				return false
			}
		}
	}
	return cfg.Security.DefaultPolicy == config.PolicyPermit
}

func policyAddrListMatches(cfg *config.Config, zone string, names []string, ip netip.Addr) bool {
	if len(names) == 0 {
		return false
	}
	var zoneBook *config.AddressBook
	if cfg.Security.Zones != nil {
		if z := cfg.Security.Zones[zone]; z != nil {
			zoneBook = z.AddressBook
		}
	}
	globalBook := cfg.Security.AddressBook
	for _, raw := range names {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}
		switch strings.ToLower(name) {
		case "any":
			return true
		case "any-ipv4":
			if ip.Is4() {
				return true
			}
			continue
		case "any-ipv6":
			if ip.Is6() {
				return true
			}
			continue
		}
		if pfx, err := netip.ParsePrefix(name); err == nil {
			if pfx.Contains(ip) {
				return true
			}
			continue
		}
		if zoneBook != nil && addressBookEntryMatches(zoneBook, name, ip, make(map[string]bool)) {
			return true
		}
		if globalBook != nil && addressBookEntryMatches(globalBook, name, ip, make(map[string]bool)) {
			return true
		}
	}
	return false
}

func addressBookEntryMatches(book *config.AddressBook, name string, ip netip.Addr, visited map[string]bool) bool {
	if book == nil || visited[name] {
		return false
	}
	visited[name] = true
	if book.Addresses != nil {
		if addr := book.Addresses[name]; addr != nil {
			if pfx, err := netip.ParsePrefix(strings.TrimSpace(addr.Value)); err == nil && pfx.Contains(ip) {
				return true
			}
		}
	}
	if book.AddressSets != nil {
		if set := book.AddressSets[name]; set != nil {
			for _, member := range set.Addresses {
				if addressBookEntryMatches(book, member, ip, visited) {
					return true
				}
			}
			for _, sub := range set.AddressSets {
				if addressBookEntryMatches(book, sub, ip, visited) {
					return true
				}
			}
		}
	}
	return false
}
