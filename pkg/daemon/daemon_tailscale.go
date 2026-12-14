package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/psaab/xpf/pkg/tailscale"
)

var (
	tailscalePuntPollInterval     = 200 * time.Millisecond
	tailscaleIdlePuntPollInterval = 1 * time.Second
	tailscaleMapSyncInterval      = 5 * time.Second
	tailscaleSTUNProbeInterval    = 15 * time.Second
	tailscaleRetryBaseInterval    = 1 * time.Second
	tailscaleRetryMaxInterval     = 30 * time.Second

	tailscaleLoopModes     sync.Map // map[*Daemon]string ("active" | "standby_cleanup")
	tailscaleUDPTransports sync.Map // map[*Daemon]*daemonTailscaleUDPTransport
	tailscaleHAWorkers     sync.Map // map[*Daemon]*tailscaleHAWorker
)

type tailscaleHAWorker struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// Caller holds d.tailscaleMu.
func (d *Daemon) getOrCreateTailscaleHAWorkerLocked() *tailscaleHAWorker {
	if existing, ok := tailscaleHAWorkers.Load(d); ok {
		return existing.(*tailscaleHAWorker)
	}
	ctx, cancel := context.WithCancel(context.Background())
	w := &tailscaleHAWorker{ctx: ctx, cancel: cancel}
	actual, loaded := tailscaleHAWorkers.LoadOrStore(d, w)
	if loaded {
		cancel()
	}
	return actual.(*tailscaleHAWorker)
}

// detachAndCancelTailscaleHAWorkerLocked removes and cancels any active HA
// reconcile worker for d under d.tailscaleMu so no concurrent
// scheduleTailscaleHAReconcile can Add(1) or re-insert an entry after stop.
func (d *Daemon) detachAndCancelTailscaleHAWorkerLocked() *tailscaleHAWorker {
	existing, ok := tailscaleHAWorkers.LoadAndDelete(d)
	if !ok {
		return nil
	}
	w := existing.(*tailscaleHAWorker)
	w.cancel()
	return w
}

func waitTailscaleHAWorker(w *tailscaleHAWorker, maxBudget time.Duration) {
	if w == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		w.wg.Wait()
		close(done)
	}()
	if maxBudget <= 0 {
		maxBudget = 300 * time.Millisecond
	}
	timer := time.NewTimer(maxBudget)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

func (d *Daemon) getOrCreateTailscaleTransport() *daemonTailscaleUDPTransport {
	if existing, ok := tailscaleUDPTransports.Load(d); ok {
		return existing.(*daemonTailscaleUDPTransport)
	}
	tr := newDaemonTailscaleUDPTransport()
	actual, _ := tailscaleUDPTransports.LoadOrStore(d, tr)
	return actual.(*daemonTailscaleUDPTransport)
}

func (d *Daemon) closeTailscaleTransport() {
	if existing, ok := tailscaleUDPTransports.LoadAndDelete(d); ok {
		existing.(*daemonTailscaleUDPTransport).Close()
	}
}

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
		d.closeTailscaleTransport()
		d.tailscaleMu.Lock()
		ctrl := d.tailscale
		d.tailscaleMu.Unlock()
		if ctrl != nil {
			_ = ctrl.Stop(ctx)
		}
		return
	}

	transport := d.getOrCreateTailscaleTransport()
	d.tailscaleMu.Lock()
	if d.tailscale == nil {
		d.tailscale = tailscale.NewController(
			tailscale.WithRouteManager(&daemonTailscaleRouteManager{daemon: d}),
			tailscale.WithPolicyChecker(&daemonTailscalePolicyChecker{daemon: d}),
			tailscale.WithDiscoSender(transport.Send),
		)
	}
	ctrl := d.tailscale
	d.tailscaleMu.Unlock()
	// Always re-bind DISCO/STUN sender to the active transport so disable ->
	// re-enable cycles never keep pointing at a closed transport instance (#19617).
	ctrl.SetDiscoSender(transport.Send)
	transport.SetRecvHandler(func(_ netip.AddrPort, payload []byte) {
		if tailscale.IsSTUN(payload) {
			ctrl.HandleInboundSTUN(payload)
		}
	})

	if dp, ok := d.dataplane().(tailscale.DataplaneClient); ok {
		ctrl.SetDataplane(dp)
		if setter, ok := dp.(tailscaleReplayHookSetter); ok {
			setter.SetTailscaleReplayHook(d.scheduleTailscaleHAReconcile)
		}
	}
	haActive := d.isTailscaleRGActive(tc.RedundancyGroup)
	transport.Configure(tc, haActive)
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
	if d.tailscaleStopped {
		d.tailscaleMu.Unlock()
		return
	}
	d.tailscaleHAPending.Store(true)
	if !d.tailscaleHARunning.CompareAndSwap(false, true) {
		d.tailscaleMu.Unlock()
		return
	}
	// Hold d.tailscaleMu across worker creation and wg.Add(1) so stopTailscale's
	// LoadAndDelete + cancel + wg.Wait() is strictly linearized with Add(1)
	// and can never panic on WaitGroup Add/Wait race or leak a post-stop entry.
	w := d.getOrCreateTailscaleHAWorkerLocked()
	w.wg.Add(1)
	d.tailscaleMu.Unlock()
	go func() {
		defer w.wg.Done()
		for {
			if w.ctx.Err() != nil {
				d.tailscaleHARunning.Store(false)
				return
			}
			d.tailscaleHAPending.Store(false)
			d.reconcileTailscaleGating(w.ctx)
			if !d.tailscaleHAPending.Load() || w.ctx.Err() != nil {
				d.tailscaleHARunning.Store(false)
				// Re-check once after clearing running so no edge is missed.
				if w.ctx.Err() != nil || !d.tailscaleHAPending.Load() || !d.tailscaleHARunning.CompareAndSwap(false, true) {
					return
				}
			}
		}
	}()
}

// reconcileTailscaleGating re-evaluates Tailscale HA RG ownership against the
// active config (runs off the HA hot path via scheduleTailscaleHAReconcile).
func (d *Daemon) reconcileTailscaleGating(parentCtx context.Context) {
	if d == nil || d.store == nil {
		return
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if parentCtx.Err() != nil {
		return
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil || cfg.EffectiveTailscaleConfig() == nil {
		return
	}
	ctx, cancel := context.WithTimeout(parentCtx, 5*time.Second)
	defer cancel()
	d.reconcileTailscale(ctx, cfg)
}

// stopTailscale latches tailscaleStopped, cancels and joins any in-flight HA
// reconcile worker, stops the background Tailscale punt/map loop cleanly, and
// stops the controller within maxBudget.
func (d *Daemon) stopTailscale(maxBudget time.Duration) {
	if d == nil {
		return
	}
	if maxBudget <= 0 {
		maxBudget = 300 * time.Millisecond
	}
	d.tailscaleMu.Lock()
	d.tailscaleStopped = true
	haWorker := d.detachAndCancelTailscaleHAWorkerLocked()
	d.tailscaleMu.Unlock()

	waitTailscaleHAWorker(haWorker, maxBudget)

	d.tailscaleOpMu.Lock()
	defer d.tailscaleOpMu.Unlock()

	d.stopTailscaleLoopLocked()
	d.closeTailscaleTransport()
	d.tailscaleMu.Lock()
	ctrl := d.tailscale
	d.tailscaleMu.Unlock()
	if ctrl == nil {
		return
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
		defer func() {
			cancel()
			d.tailscaleMu.Lock()
			if d.tailscaleLoopDone == done {
				d.tailscaleLoopCancel = nil
				d.tailscaleLoopDone = nil
				tailscaleLoopModes.Delete(d)
			}
			d.tailscaleMu.Unlock()
			close(done)
		}()
		puntTicker := time.NewTicker(tailscalePuntPollInterval)
		mapTicker := time.NewTicker(tailscaleMapSyncInterval)
		stunInterval := tailscaleSTUNProbeInterval
		if stunInterval <= 0 {
			stunInterval = 15 * time.Second
		}
		stunTicker := time.NewTicker(stunInterval)
		defer puntTicker.Stop()
		defer mapTicker.Stop()
		defer stunTicker.Stop()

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

		probeSTUN := func() {
			probeCtx, probeCancel := context.WithTimeout(loopCtx, 2*time.Second)
			_ = ctrl.ProbeSTUN(probeCtx)
			probeCancel()
		}

		if ctrl.NeedsActiveReconcile() {
			armRetry(retryDelay)
		} else {
			probeSTUN()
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
					probeSTUN()
				}
			case <-puntTicker.C:
				drained, _ := ctrl.DrainAndProcessPuntsContext(loopCtx, 128)
				derpCtx, derpCancel := context.WithTimeout(loopCtx, 2*time.Second)
				derpDrained, _ := ctrl.DrainDERPRelay(derpCtx, 64)
				derpCancel()
				pubCtx, pubCancel := context.WithTimeout(loopCtx, 3*time.Second)
				_ = ctrl.RepublishEndpointsIfChanged(pubCtx)
				pubCancel()
				// Throttle idle punt polling to 1/s on the shared helper socket (#19620),
				// snapping back to active cadence immediately whenever frames are drained.
				if tailscalePuntPollInterval >= 100*time.Millisecond && tailscaleIdlePuntPollInterval > tailscalePuntPollInterval {
					if drained == 0 && derpDrained == 0 {
						puntTicker.Reset(tailscaleIdlePuntPollInterval)
					} else {
						puntTicker.Reset(tailscalePuntPollInterval)
					}
				}
			case <-stunTicker.C:
				if !ctrl.NeedsActiveReconcile() {
					probeSTUN()
				}
			case <-ctrl.MapUpdateCh():
				if !ctrl.NeedsActiveReconcile() {
					syncCtx, syncCancel := context.WithTimeout(loopCtx, 3*time.Second)
					_ = ctrl.SyncMap(syncCtx)
					syncCancel()
				}
			case <-mapTicker.C:
				if ctrl.NeedsActiveReconcile() {
					if retryCh == nil {
						armRetry(retryDelay)
					}
					continue
				}
				syncCtx, syncCancel := context.WithTimeout(loopCtx, 3*time.Second)
				_ = ctrl.RepublishEndpointsIfChanged(syncCtx)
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
		defer func() {
			cancel()
			d.tailscaleMu.Lock()
			if d.tailscaleLoopDone == done {
				d.tailscaleLoopCancel = nil
				d.tailscaleLoopDone = nil
				tailscaleLoopModes.Delete(d)
			}
			d.tailscaleMu.Unlock()
			close(done)
		}()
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

// daemonTailscaleRouteManager bridges Tailscale tailnet and accepted subnet
// routes into the daemon's EphemeralRIB / Linux kernel FIB for the configured
// logical interface and routing-instance (#19609).
type daemonTailscaleRouteManager struct {
	daemon     *Daemon
	rib        *routing.EphemeralRIB // optional override for tests; defaults to daemon.routing.EphemeralRIB()
	mu         sync.Mutex
	lastSource string
}

const tailscaleRoutePreference = 110

func tailscaleRouteSourceName(iface string) string {
	iface = strings.TrimSpace(iface)
	if iface == "" {
		iface = "ts0"
	}
	var b strings.Builder
	b.WriteString("tailscale-")
	for i := 0; i < len(iface) && b.Len() < 60; i++ {
		c := iface[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func (rm *daemonTailscaleRouteManager) ephemeralRIB() *routing.EphemeralRIB {
	if rm == nil {
		return nil
	}
	if rm.rib != nil {
		return rm.rib
	}
	if rm.daemon != nil && rm.daemon.routing != nil {
		return rm.daemon.routing.EphemeralRIB()
	}
	return nil
}

func (rm *daemonTailscaleRouteManager) resolveTable(routingInstance string) (string, error) {
	ri := strings.TrimSpace(routingInstance)
	if ri == "" || ri == "main" || ri == "default" || ri == "inet.0" || ri == "inet6.0" {
		return "main", nil
	}
	if rm.daemon != nil && rm.daemon.store != nil {
		if cfg := rm.daemon.store.ActiveConfig(); cfg != nil && len(cfg.RoutingInstances) > 0 {
			found := false
			for _, inst := range cfg.RoutingInstances {
				if inst != nil && inst.Name == ri {
					found = true
					break
				}
			}
			if !found {
				return "", fmt.Errorf("tailscale routes: unknown routing-instance %q", ri)
			}
		}
	}
	return strconv.Itoa(config.StableRoutingInstanceTableID(ri)), nil
}

func (rm *daemonTailscaleRouteManager) SyncTailscaleRoutes(iface, routingInstance string, prefixes []netip.Prefix) error {
	if strings.TrimSpace(iface) == "" {
		iface = "ts0"
	}
	source := tailscaleRouteSourceName(iface)
	rm.mu.Lock()
	prevSource := rm.lastSource
	rm.mu.Unlock()

	if rib := rm.ephemeralRIB(); rib != nil {
		// Unregister the previous interface's route source on live interface rename (#19609).
		if prevSource != "" && prevSource != source {
			if _, err := rib.UnregisterSource(prevSource); err != nil && !errors.Is(err, routing.ErrEphemeralSourceNotFound) {
				return fmt.Errorf("tailscale withdraw previous route source (%s): %w", prevSource, err)
			}
		}
		if len(prefixes) == 0 {
			if _, err := rib.UnregisterSource(source); err != nil && !errors.Is(err, routing.ErrEphemeralSourceNotFound) {
				return fmt.Errorf("tailscale withdraw routes (%s): %w", source, err)
			}
		} else {
			table, err := rm.resolveTable(routingInstance)
			if err != nil {
				return err
			}
			if _, err := rib.RegisterSource(source, tailscaleRoutePreference, routing.MaxEphemeralTTL); err != nil {
				return fmt.Errorf("tailscale register route source (%s): %w", source, err)
			}
			ephRoutes := make([]routing.EphemeralRoute, 0, len(prefixes))
			for _, p := range prefixes {
				if !p.IsValid() {
					continue
				}
				ephRoutes = append(ephRoutes, routing.EphemeralRoute{
					Table:  table,
					Prefix: p.Masked(),
					NextHops: []routing.EphemeralNextHop{{
						Interface: iface,
					}},
					Preference: tailscaleRoutePreference,
				})
			}
			if _, err := rib.SyncRoutes(source, ephRoutes); err != nil {
				return fmt.Errorf("tailscale sync routes (%s table %s): %w", source, table, err)
			}
		}
	}

	rm.mu.Lock()
	if len(prefixes) == 0 {
		if rm.lastSource == source || rm.lastSource == prevSource {
			rm.lastSource = ""
		}
	} else {
		rm.lastSource = source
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
