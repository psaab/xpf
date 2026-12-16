package daemon

import (
	"context"
	"log/slog"
	"maps"
	"sync"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/ipsec"
)

// ipsecPeerFailoverJoinTimeout bounds how long shutdown waits to join the
// multi-address IPsec peer failover monitor goroutine, mirroring
// ipsecRebindJoinTimeout (#6397, #19108, #19368).
const ipsecPeerFailoverJoinTimeout = 3 * time.Second

// ipsecPeerFailoverState tracks the single-flight background monitor goroutine
// that watches active multi-address IKE gateways and rotates remote_addrs onto
// backup peers when the current primary fails to establish (#19368).
// lastAppliedPrepared is guarded by Daemon.ipsecApplyMu (not mu).
type ipsecPeerFailoverState struct {
	mu                  sync.Mutex
	active              bool
	stopped             bool
	joined              bool
	cancel              context.CancelFunc
	wg                  sync.WaitGroup
	interval            time.Duration
	lastAppliedPrepared *config.IPsecConfig
	// Cached multi-address targets and change-only failure diagnostics (#20323)
	// so steady-state 5s health ticks avoid full swanctl re-renders and do not
	// repeat render-skip or persistent pass-failed WARNs every tick.
	cachedPrepared     *config.IPsecConfig
	cachedPassive      map[string]bool
	cachedTargets      []ipsec.MultiAddrTarget
	cachedTargetsValid bool
	lastPassErrMsg     string
	lastDeferredErrMsg string
}

// syncIPsecPeerFailoverLoop starts the background multi-address gateway
// failover monitor when prepared+passive has at least one active,
// initiator-capable multi-address connection, and disarms it when none remain
// (#19368). Single-address, responder-only, and HA-standby passive setups pay
// zero polling overhead. This helper (together with disarm/cancel/stop) is the
// sole arm/disarm authority so background ticks never race arm/disarm on HA RG
// transitions.
func (d *Daemon) syncIPsecPeerFailoverLoop(prepared *config.IPsecConfig, passive map[string]bool) {
	if d.ipsec == nil {
		d.disarmIPsecPeerFailoverLoop()
		return
	}
	if d.isResetting() || d.applyFencedForBackground() || d.inBootstrap() {
		d.ipsec.PrunePeerFailoverTargets(nil)
		d.disarmIPsecPeerFailoverLoop()
		return
	}
	targets := d.ipsec.MultiAddrTargets(prepared, passive)
	d.storeIPsecPeerFailoverTargetsCache(prepared, passive, targets)
	d.ipsec.PrunePeerFailoverTargets(targets)
	if len(targets) == 0 {
		d.disarmIPsecPeerFailoverLoop()
		return
	}
	d.armIPsecPeerFailoverLoop()
}

func (d *Daemon) storeIPsecPeerFailoverTargetsCache(prepared *config.IPsecConfig, passive map[string]bool, targets []ipsec.MultiAddrTarget) {
	s := &d.ipsecPeerFailover
	s.mu.Lock()
	s.cachedPrepared = prepared
	s.cachedPassive = maps.Clone(passive)
	s.cachedTargets = targets
	s.cachedTargetsValid = true
	s.mu.Unlock()
}

func (d *Daemon) cachedIPsecPeerFailoverTargets(prepared *config.IPsecConfig, passive map[string]bool) []ipsec.MultiAddrTarget {
	s := &d.ipsecPeerFailover
	s.mu.Lock()
	if s.cachedTargetsValid && s.cachedPrepared == prepared && maps.Equal(s.cachedPassive, passive) {
		targets := s.cachedTargets
		s.mu.Unlock()
		return targets
	}
	s.mu.Unlock()
	targets := d.ipsec.MultiAddrTargets(prepared, passive)
	d.storeIPsecPeerFailoverTargetsCache(prepared, passive, targets)
	return targets
}

func (d *Daemon) recordIPsecFailoverPassErr(err error) {
	s := &d.ipsecPeerFailover
	s.mu.Lock()
	if err == nil {
		s.lastPassErrMsg = ""
		s.mu.Unlock()
		return
	}
	msg := err.Error()
	warn := msg != s.lastPassErrMsg
	s.lastPassErrMsg = msg
	s.mu.Unlock()
	if warn {
		slog.Warn("IPsec multi-address gateway failover pass failed", "err", err)
	} else {
		slog.Debug("IPsec multi-address gateway failover pass failed (unchanged)", "err", err)
	}
}

func (d *Daemon) recordIPsecDeferredInitErr(err error) {
	s := &d.ipsecPeerFailover
	s.mu.Lock()
	if err == nil {
		s.lastDeferredErrMsg = ""
		s.mu.Unlock()
		return
	}
	msg := err.Error()
	warn := msg != s.lastDeferredErrMsg
	s.lastDeferredErrMsg = msg
	s.mu.Unlock()
	if warn {
		slog.Warn("IPsec multi-address gateway deferred failover initiation failed", "err", err)
	} else {
		slog.Debug("IPsec multi-address gateway deferred failover initiation failed (unchanged)", "err", err)
	}
}

// resyncIPsecPeerFailoverAfterFailedReset re-arms the multi-address gateway
// failover monitor after a failed factory reset exits reset generation
// (#19368): restoreIPsecAfterFailedReset ran while d.resetting was still true,
// so re-syncing after exitResetGeneration restores monitoring for restored
// multi-address tunnels.
func (d *Daemon) resyncIPsecPeerFailoverAfterFailedReset() {
	if d.isResetting() || d.ipsec == nil {
		return
	}
	d.ipsecApplyMu.Lock()
	defer d.ipsecApplyMu.Unlock()
	if d.isResetting() || d.ipsec == nil {
		return
	}
	cfg := d.ipsecLastAppliedCfg
	if cfg == nil {
		cfg = d.ipsecLoadedCfg.Load()
	}
	if cfg == nil || len(cfg.Security.IPsec.VPNs) == 0 {
		d.ipsec.PrunePeerFailoverTargets(nil)
		d.disarmIPsecPeerFailoverLoop()
		return
	}
	prepared := d.ipsecPeerFailover.lastAppliedPrepared
	if prepared == nil {
		prepared = ipsec.PrepareConfig(cfg)
		d.ipsecPeerFailover.lastAppliedPrepared = prepared
	}
	d.syncIPsecPeerFailoverLoop(prepared, d.passiveIPsecVPNs(cfg))
}

// armIPsecPeerFailoverLoop ensures the single-flight multi-address gateway
// failover monitor goroutine is running while shutdown has not latched (#19368).
func (d *Daemon) armIPsecPeerFailoverLoop() {
	s := &d.ipsecPeerFailover
	s.mu.Lock()
	defer s.mu.Unlock()
	if d.daemonCtx == nil || s.active || s.stopped {
		return
	}
	ctx, cancel := context.WithCancel(d.daemonCtx)
	s.active = true
	s.cancel = cancel
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		d.ipsecPeerFailoverLoop(ctx)
	}()
}

// disarmIPsecPeerFailoverLoop cancels any active failover monitor goroutine
// without latching permanent shutdown stop, so a later config apply or HA
// promotion adding an active multi-address gateway can re-arm it (#19368).
func (d *Daemon) disarmIPsecPeerFailoverLoop() {
	s := &d.ipsecPeerFailover
	s.mu.Lock()
	cancel := s.cancel
	s.cancel = nil
	s.active = false
	s.cachedPrepared = nil
	s.cachedPassive = nil
	s.cachedTargets = nil
	s.cachedTargetsValid = false
	s.lastPassErrMsg = ""
	s.lastDeferredErrMsg = ""
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// cancelIPsecPeerFailoverLoop non-blockingly latches shutdown stop and cancels
// the failover monitor ahead of Tier 2 HA teardown (#19108, #19368).
func (d *Daemon) cancelIPsecPeerFailoverLoop() {
	s := &d.ipsecPeerFailover
	s.mu.Lock()
	s.stopped = true
	cancel := s.cancel
	s.cancel = nil
	s.active = false
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// stopIPsecPeerFailoverLoop cancels and joins the multi-address gateway
// failover monitor at shutdown with the default join timeout (#19368).
func (d *Daemon) stopIPsecPeerFailoverLoop() {
	d.stopIPsecPeerFailoverLoopWithBudget(ipsecPeerFailoverJoinTimeout)
}

// stopIPsecPeerFailoverLoopWithBudget cancels and latches the multi-address
// gateway failover monitor, bounding WaitGroup join to min(budget,
// ipsecPeerFailoverJoinTimeout) (#19108, #19368).
func (d *Daemon) stopIPsecPeerFailoverLoopWithBudget(budget time.Duration) bool {
	s := &d.ipsecPeerFailover
	s.mu.Lock()
	if s.joined {
		s.mu.Unlock()
		return true
	}
	s.stopped = true
	s.joined = true
	cancel := s.cancel
	s.cancel = nil
	s.active = false
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}

	wait := clampBudget(budget, ipsecPeerFailoverJoinTimeout)
	if wait <= 0 {
		slog.Warn("shutdown: skipping IPsec multi-address failover monitor join because shutdown budget is exhausted",
			"issue", "#19368")
		return false
	}
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		slog.Warn("shutdown: timed out joining IPsec multi-address failover monitor; proceeding to teardown",
			"timeout", wait, "issue", "#19368")
		return false
	}
}

func (d *Daemon) ipsecPeerFailoverLoop(ctx context.Context) {
	s := &d.ipsecPeerFailover
	s.mu.Lock()
	interval := s.interval
	s.mu.Unlock()
	if interval <= 0 {
		interval = ipsec.DefaultPeerFailoverInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.tryIPsecPeerFailoverTick(ctx)
		}
	}
}

// tryIPsecPeerFailoverTick runs one serialized multi-address gateway failover
// pass against the already-applied IPsec config (#19368). It checks context
// cancellation, factory-reset, Tier 0 shutdown background-apply fencing, and
// bootstrap mode both before and under ipsecApplyMu so a cancelled or fenced
// tick never mutates xpf.conf or calls swanctl during teardown.
func (d *Daemon) tryIPsecPeerFailoverTick(ctx context.Context) {
	if ctx.Err() != nil || d.isResetting() || d.applyFencedForBackground() || d.inBootstrap() || d.ipsec == nil {
		return
	}
	d.ipsecApplyMu.Lock()
	defer d.ipsecApplyMu.Unlock()
	if ctx.Err() != nil || d.isResetting() || d.applyFencedForBackground() || d.inBootstrap() || d.ipsec == nil {
		return
	}
	cfg := d.ipsecLastAppliedCfg
	if cfg == nil {
		cfg = d.ipsecLoadedCfg.Load()
	}
	if cfg == nil || len(cfg.Security.IPsec.VPNs) == 0 {
		d.ipsec.PrunePeerFailoverTargets(nil)
		return
	}
	prepared := d.ipsecPeerFailover.lastAppliedPrepared
	if prepared == nil {
		prepared = ipsec.PrepareConfig(cfg)
		d.ipsecPeerFailover.lastAppliedPrepared = prepared
	}
	passive := d.passiveIPsecVPNs(cfg)
	targets := d.cachedIPsecPeerFailoverTargets(prepared, passive)
	if len(targets) == 0 {
		d.ipsec.PrunePeerFailoverTargets(nil)
		return
	}

	// #19886: evaluate read-only SA health under ipsecApplyMu BEFORE
	// bracketing ipsecApplyActive/ipsecApplySeq so a healthy no-decision tick
	// never bumps the generation sequence or spuriously invalidates concurrent
	// ipsecStableMarkedGeneration reads.
	decisions, err := d.ipsec.EvaluatePeerFailoverForTargets(targets)
	if err != nil {
		d.recordIPsecFailoverPassErr(err)
		return
	}
	if len(decisions) == 0 {
		d.recordIPsecFailoverPassErr(nil)
		// #20324: drain any post-rotation child initiations deferred by an
		// earlier tick's budget cap (zero swanctl overhead when none exist).
		d.recordIPsecDeferredInitErr(d.ipsec.DrainDeferredFailoverInitiatesContext(ctx, targets))
		return
	}

	var applied []ipsec.PeerFailoverDecision
	_, err = d.withIPsecApplyGenerationLocked(cfg, passive, func(gen string, hooks ipsec.ApplyHooks) error {
		var applyErr error
		applied, applyErr = d.ipsec.ApplyPeerFailoverDecisionsContext(ctx, prepared, decisions, gen, hooks)
		return applyErr
	})
	if err != nil {
		d.recordIPsecFailoverPassErr(err)
		if len(applied) > 0 {
			d.ipsecLastAppliedPassive = nil
			d.ipsecLastAppliedValid = false
		}
		return
	}
	d.recordIPsecFailoverPassErr(nil)
	if len(applied) > 0 {
		d.ipsecLastAppliedCfg = cfg
		d.ipsecPeerFailover.lastAppliedPrepared = prepared
		d.ipsecLastAppliedPassive = maps.Clone(passive)
		d.ipsecLastAppliedValid = true
	}
}
