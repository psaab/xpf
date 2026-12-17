package daemon

// Daemon lifecycle wiring for RFC 7854 BMP provenance receiver (pkg/bmp) and
// Intent-Based Weighted Forwarding Groups (pkg/forwarding) (#19579).

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/bmp"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/forwarding"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// forwardingGroupsDataplane is an optional interface implemented by
// *dpuserspace.Manager to sync compiled forwarding groups, BMP eligibility
// tries, and dataplane counters with the userspace helper (#19579).
type forwardingGroupsDataplane interface {
	InstallForwardingGroups(spec forwarding.ProgramDataplaneSpec) error
	UpdateForwardingGroupsElig(tableIdx uint8, state forwarding.EligState, entries []forwarding.EligPrefixEntry) error
	ForwardingGroupsStats() (*forwarding.DataplaneStatsOverlay, error)
}

func (d *Daemon) forwardingManager() *forwarding.Manager {
	d.fwdMgrOnce.Do(func() {
		mgr := forwarding.NewManager()
		mgr.SetDataplaneHooks(
			func(spec forwarding.ProgramDataplaneSpec) {
				if d.bmpShuttingDown.Load() {
					return
				}
				dp, ok := d.dataplane().(forwardingGroupsDataplane)
				if !ok || dp == nil {
					return
				}
				if err := dp.InstallForwardingGroups(spec); err != nil {
					slog.Warn("forwarding groups dataplane install failed", "err", err)
				}
			},
			func(tableIdx uint8, table string, entries []forwarding.EligPrefixEntry, state forwarding.EligState) {
				if d.bmpShuttingDown.Load() {
					return
				}
				dp, ok := d.dataplane().(forwardingGroupsDataplane)
				if !ok || dp == nil {
					return
				}
				if err := dp.UpdateForwardingGroupsElig(tableIdx, state, entries); err != nil {
					slog.Warn("forwarding groups dataplane eligibility sync failed", "table", table, "err", err)
				}
			},
			func() *forwarding.DataplaneStatsOverlay {
				if d.bmpShuttingDown.Load() {
					return nil
				}
				dp, ok := d.dataplane().(forwardingGroupsDataplane)
				if !ok || dp == nil {
					return nil
				}
				ov, err := dp.ForwardingGroupsStats()
				if err != nil {
					return nil
				}
				return ov
			},
		)
		mgr.SetTargetsCallback(func(table string, targets map[netip.Addr]uint32) {
			if d.bmpShuttingDown.Load() {
				return
			}
			d.bmpMu.Lock()
			srv := d.bmpSrv
			d.bmpMu.Unlock()
			if srv != nil && srv.Table() == table {
				srv.SetTargets(targets)
			}
		})
		d.fwdMgr.Store(mgr)
	})
	return d.fwdMgr.Load()
}

// bmpPendingStale holds daemon-owned stale eligibility state and its expiry
// timer across BMP listener teardown/rebind failures so stale tables expire
// on schedule even when no bmp.Server is bound, and early rebinds inherit only
// the remaining window (#20652).
type bmpPendingStale struct {
	table    string
	snapshot bmp.Snapshot
	expiry   time.Duration
	timer    *time.Timer
	seq      uint64
	expired  bool
}

var (
	bmpPendingStaleMu  sync.Mutex
	bmpPendingStaleMap = map[*Daemon]*bmpPendingStale{}
	bmpPendingStaleSeq atomic.Uint64
)

func effectiveBMPExpiry(cfg *config.BMPConfig) time.Duration {
	if cfg != nil && cfg.ExpirySeconds > 0 {
		return config.SecondsToDuration(cfg.ExpirySeconds, 0)
	}
	return bmp.DefaultExpiry
}

func bmpStaleBase(snap bmp.Snapshot) time.Time {
	if !snap.StaleSince.IsZero() {
		return snap.StaleSince
	}
	return snap.CompletedAt
}

func cloneBMPSnapshotForAdopt(snap bmp.Snapshot) *bmp.Snapshot {
	cp := snap
	if len(snap.Targets) > 0 {
		cp.Targets = make(map[netip.Addr]uint32, len(snap.Targets))
		for k, v := range snap.Targets {
			cp.Targets[k] = v
		}
	}
	return &cp
}

func (d *Daemon) getPendingBMPStaleLocked() *bmpPendingStale {
	bmpPendingStaleMu.Lock()
	st := bmpPendingStaleMap[d]
	bmpPendingStaleMu.Unlock()
	return st
}

func (d *Daemon) setPendingBMPStaleLocked(st *bmpPendingStale) {
	bmpPendingStaleMu.Lock()
	prev := bmpPendingStaleMap[d]
	bmpPendingStaleMap[d] = st
	bmpPendingStaleMu.Unlock()
	if prev != nil && prev != st && prev.timer != nil {
		prev.timer.Stop()
		prev.timer = nil
	}
}

func (d *Daemon) clearPendingBMPStaleLocked() string {
	bmpPendingStaleMu.Lock()
	prev := bmpPendingStaleMap[d]
	delete(bmpPendingStaleMap, d)
	bmpPendingStaleMu.Unlock()
	if prev == nil {
		return ""
	}
	if prev.timer != nil {
		prev.timer.Stop()
		prev.timer = nil
	}
	return prev.table
}

func (d *Daemon) stopPendingBMPStaleTimerLocked() {
	if st := d.getPendingBMPStaleLocked(); st != nil && st.timer != nil {
		st.timer.Stop()
		st.timer = nil
	}
}

func (d *Daemon) armPendingBMPStaleLocked(tbl string, snap bmp.Snapshot, expiry, remaining time.Duration) bool {
	if d.bmpShuttingDown.Load() {
		d.clearPendingBMPStaleLocked()
		return false
	}
	seq := bmpPendingStaleSeq.Add(1)
	st := &bmpPendingStale{
		table:    tbl,
		snapshot: snap,
		expiry:   expiry,
		seq:      seq,
	}
	st.timer = time.AfterFunc(remaining, func() {
		d.expirePendingBMPStale(seq, tbl)
	})
	d.setPendingBMPStaleLocked(st)
	return true
}

func (d *Daemon) markPendingBMPStaleExpiredLocked(tbl string, expiry time.Duration) bool {
	if d.bmpShuttingDown.Load() {
		d.clearPendingBMPStaleLocked()
		return false
	}
	d.setPendingBMPStaleLocked(&bmpPendingStale{
		table:   tbl,
		expiry:  expiry,
		expired: true,
	})
	return true
}

func (d *Daemon) cleanupBMPShutdownReconcile(mgr *forwarding.Manager, tables ...string) {
	d.bmpMu.Lock()
	clearedTbl := d.clearPendingBMPStaleLocked()
	retryCancel, _ := d.stopBMPRetryLoopLocked()
	d.bmpSrv = nil
	d.bmpCfg = nil
	d.bmpErr = ""
	d.bmpMu.Unlock()
	if retryCancel != nil {
		retryCancel()
	}
	if mgr == nil {
		return
	}
	seen := make(map[string]struct{}, len(tables)+1)
	for _, t := range append(tables, clearedTbl) {
		if t == "" {
			continue
		}
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		mgr.SetEligibility(t, nil, forwarding.EligOff)
	}
}

func (d *Daemon) expirePendingBMPStale(seq uint64, tbl string) {
	if d == nil || d.bmpShuttingDown.Load() {
		return
	}
	d.bmpReconcileMu.Lock()
	defer d.bmpReconcileMu.Unlock()

	if d.bmpShuttingDown.Load() {
		return
	}
	d.bmpMu.Lock()
	if d.bmpShuttingDown.Load() || d.bmpSrv != nil {
		d.bmpMu.Unlock()
		return
	}
	st := d.getPendingBMPStaleLocked()
	if st == nil || st.expired || st.seq != seq || st.table != tbl {
		d.bmpMu.Unlock()
		return
	}
	st.expired = true
	st.snapshot = bmp.Snapshot{}
	if st.timer != nil {
		st.timer.Stop()
		st.timer = nil
	}
	d.bmpMu.Unlock()

	if mgr := d.fwdMgr.Load(); mgr != nil {
		mgr.SetEligibility(tbl, forwarding.NewEligBuilder(0).Build(), forwarding.EligExpired)
	}
	slog.Warn("bmp eligibility expired while listener unbound", "table", tbl)
}

func (d *Daemon) bmpStatus(includeProvenance bool, limit int) bmp.StatusSnapshot {
	d.bmpMu.Lock()
	srv := d.bmpSrv
	bmCfg := d.bmpCfg
	lastErr := d.bmpErr
	var (
		unboundState  forwarding.EligState
		unboundNets   int
		kickExpireSeq uint64
		kickExpireTbl string
	)
	if srv == nil && lastErr != "" && bmCfg != nil {
		tbl := bmCfg.Table
		if tbl == "" {
			tbl = forwarding.DefaultTable
		}
		unboundState = forwarding.EligPending
		if st := d.getPendingBMPStaleLocked(); st != nil && st.table == tbl {
			switch {
			case st.expired:
				unboundState = forwarding.EligExpired
			case st.snapshot.Table != nil:
				base := bmpStaleBase(st.snapshot)
				if !base.IsZero() && time.Since(base) >= st.expiry {
					// Strictly non-mutating: report expired immediately and
					// let expirePendingBMPStale commit under bmpReconcileMu.
					unboundState = forwarding.EligExpired
					kickExpireSeq = st.seq
					kickExpireTbl = tbl
				} else {
					unboundState = forwarding.EligStale
					unboundNets = st.snapshot.Table.Nets4 + st.snapshot.Table.Nets6
				}
			}
		}
	}
	d.bmpMu.Unlock()

	if kickExpireSeq != 0 && !d.bmpShuttingDown.Load() {
		go d.expirePendingBMPStale(kickExpireSeq, kickExpireTbl)
	}

	if srv == nil {
		if lastErr != "" && bmCfg != nil {
			tbl := bmCfg.Table
			if tbl == "" {
				tbl = forwarding.DefaultTable
			}
			return bmp.StatusSnapshot{
				Configured:  true,
				Listen:      bmCfg.Listen,
				Table:       tbl,
				State:       unboundState.String(),
				PrefixCount: unboundNets,
				Allow:       append([]string(nil), bmCfg.Allow...),
				Error:       lastErr,
			}
		}
		return bmp.StatusSnapshot{State: forwarding.EligOff.String()}
	}
	return srv.Status(includeProvenance, limit)
}

// cancelBMPNonBlocking is the Tier-0 shutdown latch (#19108/#19579): it fences
// any concurrent reconcileBMPAndForwarding from starting a new listener and
// signals the running BMP server to abort I/O without waiting on goroutines.
func (d *Daemon) cancelBMPNonBlocking() {
	d.bmpShuttingDown.Store(true)
	d.bmpMu.Lock()
	srv := d.bmpSrv
	retryCancel := d.bmpRetryCancel
	d.stopPendingBMPStaleTimerLocked()
	d.bmpMu.Unlock()
	if retryCancel != nil {
		retryCancel()
	}
	if srv != nil {
		srv.CancelNonBlocking()
	}
}

func (d *Daemon) stopBMP() {
	d.bmpShuttingDown.Store(true)
	d.bmpMu.Lock()
	srv := d.bmpSrv
	retryCancel := d.bmpRetryCancel
	retryDone := d.bmpRetryDone
	staleTbl := d.clearPendingBMPStaleLocked()
	d.bmpSrv = nil
	d.bmpCfg = nil
	d.bmpErr = ""
	d.bmpRetryCancel = nil
	d.bmpRetryDone = nil
	d.bmpRetryWake = nil
	d.bmpMu.Unlock()

	if retryCancel != nil {
		retryCancel()
	}
	if retryDone != nil {
		<-retryDone
	}
	if srv != nil {
		tbl := srv.Table()
		_ = srv.Close()
		if mgr := d.fwdMgr.Load(); mgr != nil {
			mgr.SetEligibility(tbl, nil, forwarding.EligOff)
		}
	} else if staleTbl != "" {
		if mgr := d.fwdMgr.Load(); mgr != nil {
			mgr.SetEligibility(staleTbl, nil, forwarding.EligOff)
		}
	}
}

func (d *Daemon) stopBMPRetryLoopLocked() (context.CancelFunc, chan struct{}) {
	cancel := d.bmpRetryCancel
	done := d.bmpRetryDone
	d.bmpRetryCancel = nil
	d.bmpRetryDone = nil
	d.bmpRetryWake = nil
	return cancel, done
}

// ensureBMPRetryLoopLocked starts at most one bounded backoff + nudge retry
// goroutine bound to the current authoritative bmpGen when a configured BMP
// listener bind failed (e.g. a cluster VIP not yet owned at boot or before
// interface bring-up) (#20179).
func (d *Daemon) ensureBMPRetryLoopLocked() {
	if d.bmpRetryCancel != nil || d.bmpShuttingDown.Load() {
		return
	}
	parentCtx := d.daemonCtx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithCancel(parentCtx)
	done := make(chan struct{})
	wake := make(chan struct{}, 1)
	d.bmpRetryCancel = cancel
	d.bmpRetryDone = done
	d.bmpRetryWake = wake
	baseInterval := d.bmpRetryInterval
	gen := d.bmpGen
	go d.runBMPBindRetryLoop(ctx, done, wake, baseInterval, gen)
}

func (d *Daemon) runBMPBindRetryLoop(
	ctx context.Context,
	done chan struct{},
	wake <-chan struct{},
	baseInterval time.Duration,
	gen uint64,
) {
	defer func() {
		d.bmpMu.Lock()
		if d.bmpRetryDone == done {
			d.bmpRetryCancel = nil
			d.bmpRetryDone = nil
			d.bmpRetryWake = nil
		}
		d.bmpMu.Unlock()
		close(done)
	}()
	backoff := baseInterval
	if backoff <= 0 {
		backoff = 2 * time.Second
	}
	maxBackoff := 30 * time.Second
	if baseInterval > 0 && baseInterval > maxBackoff {
		maxBackoff = baseInterval
	}
	timer := time.NewTimer(backoff)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-wake:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			// Reset backoff on an explicit RG/address transition wake.
			if baseInterval > 0 {
				backoff = baseInterval
			} else {
				backoff = 2 * time.Second
			}
		case <-timer.C:
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}

		if d.bmpShuttingDown.Load() || ctx.Err() != nil {
			return
		}
		d.retryBMPListenerBind(ctx, gen)

		d.bmpMu.Lock()
		stop := d.bmpGen != gen || d.bmpSrv != nil || d.bmpCfg == nil || d.bmpCfg.Listen == ""
		d.bmpMu.Unlock()
		if stop {
			return
		}
		timer.Reset(backoff)
	}
}

// scheduleBMPHAReconcile nudges any pending BMP listener bind retry immediately
// on RG ownership / VIP transitions (#20179). Zero overhead when BMP is bound
// or unconfigured.
func (d *Daemon) scheduleBMPHAReconcile() {
	if d == nil || d.bmpShuttingDown.Load() {
		return
	}
	d.bmpMu.Lock()
	if d.bmpSrv != nil || d.bmpCfg == nil || d.bmpCfg.Listen == "" {
		d.bmpMu.Unlock()
		return
	}
	if d.bmpRetryWake == nil {
		d.ensureBMPRetryLoopLocked()
	}
	wake := d.bmpRetryWake
	d.bmpMu.Unlock()
	if wake != nil {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
}

func (d *Daemon) reconcileBMPAndForwarding(cfg *config.Config) {
	if cfg == nil {
		return
	}
	mgr := d.forwardingManager()
	prog := buildForwardingProgramConfig(cfg)
	if err := mgr.ApplyConfig(prog); err != nil {
		slog.Warn("forwarding groups reconcile failed", "err", err)
	} else if len(prog.Groups) > 0 {
		d.syncForwardingLinkHealthWithConfig(mgr, cfg)
	}
	d.reconcileBMPListener(cfg.RoutingOptions.BMP)
}

func (d *Daemon) reconcileBMPListener(desired *config.BMPConfig) {
	d.reconcileBMPListenerInner(desired, false, 0, nil)
}

func (d *Daemon) retryBMPListenerBind(ctx context.Context, gen uint64) {
	d.reconcileBMPListenerInner(nil, true, gen, ctx)
}

func (d *Daemon) reconcileBMPListenerInner(
	desired *config.BMPConfig,
	isRetry bool,
	retryGen uint64,
	retryCtx context.Context,
) {
	mgr := d.forwardingManager()
	d.bmpReconcileMu.Lock()
	defer d.bmpReconcileMu.Unlock()

	if d.bmpShuttingDown.Load() {
		return
	}

	d.bmpMu.Lock()
	if isRetry {
		if (retryCtx != nil && retryCtx.Err() != nil) ||
			d.bmpGen != retryGen ||
			d.bmpSrv != nil ||
			d.bmpCfg == nil ||
			d.bmpCfg.Listen == "" {
			d.bmpMu.Unlock()
			return
		}
		cp := *d.bmpCfg
		cp.Allow = append([]string(nil), d.bmpCfg.Allow...)
		desired = &cp
	}
	curSrv := d.bmpSrv
	curCfg := d.bmpCfg
	// Retry when a previous boot bind or config validation failed (curSrv == nil)
	// even if desired config has not changed.
	changed := isRetry || !reflect.DeepEqual(curCfg, desired) || (desired != nil && desired.Listen != "" && curSrv == nil)
	if !changed {
		d.bmpMu.Unlock()
		if curSrv != nil {
			curSrv.SetTargets(mgr.EligibilityTargets(curSrv.Table()))
		}
		return
	}
	var staleRetryCancel context.CancelFunc
	if !isRetry {
		// Authoritative config commit advances bmpGen so any in-flight retry
		// waiting on bmpReconcileMu sees the newer generation and aborts (#20179).
		d.bmpGen++
		staleRetryCancel, _ = d.stopBMPRetryLoopLocked()
	}
	// Detach old server under lock, then Close outside d.bmpMu so readers
	// (bmpStatus) and Tier-0 shutdown never block on socket teardown.
	d.bmpSrv = nil
	var (
		prevPendingTbl     string
		prevPendingSnap    bmp.Snapshot
		prevPendingExpired bool
		hasPrevPending     bool
	)
	if curSrv == nil {
		if st := d.getPendingBMPStaleLocked(); st != nil {
			hasPrevPending = true
			prevPendingTbl = st.table
			prevPendingSnap = st.snapshot
			prevPendingExpired = st.expired
		}
	}
	d.bmpMu.Unlock()
	if staleRetryCancel != nil {
		staleRetryCancel()
	}

	var adopt *bmp.Snapshot
	var oldTbl string
	if curSrv != nil {
		snap := curSrv.Snapshot()
		oldTbl = curSrv.Table()
		_ = curSrv.Close()
		if snap.Table != nil && snap.State != forwarding.EligPending {
			if snap.State == forwarding.EligFresh {
				snap.StaleSince = time.Now()
				snap.State = forwarding.EligStale
			} else if snap.State == forwarding.EligStale && snap.StaleSince.IsZero() {
				if !snap.CompletedAt.IsZero() {
					snap.StaleSince = snap.CompletedAt
				} else {
					snap.StaleSince = time.Now()
				}
			}
			adopt = &snap
		}
	} else if hasPrevPending {
		oldTbl = prevPendingTbl
		if prevPendingExpired {
			adopt = &bmp.Snapshot{TableName: prevPendingTbl, State: forwarding.EligExpired}
		} else if prevPendingSnap.Table != nil {
			cpSnap := prevPendingSnap
			adopt = &cpSnap
		}
	}

	if desired == nil || desired.Listen == "" {
		d.bmpMu.Lock()
		d.bmpCfg = nil
		d.bmpErr = ""
		clearedTbl := d.clearPendingBMPStaleLocked()
		retryCancel, _ := d.stopBMPRetryLoopLocked()
		d.bmpMu.Unlock()
		if retryCancel != nil {
			retryCancel()
		}
		if oldTbl == "" {
			oldTbl = clearedTbl
		}
		if oldTbl != "" {
			// Clear eligibility back to EligOff when BMP is removed so
			// forwarding groups do not get stuck in permanent EligStale.
			mgr.SetEligibility(oldTbl, nil, forwarding.EligOff)
		}
		return
	}

	cp := *desired
	cp.Allow = append([]string(nil), desired.Allow...)

	tbl := desired.Table
	if tbl == "" {
		tbl = forwarding.DefaultTable
	}
	expiry := effectiveBMPExpiry(desired)
	if oldTbl != "" && oldTbl != tbl {
		// Table changed: clear old table eligibility and do not adopt across tables.
		d.bmpMu.Lock()
		d.clearPendingBMPStaleLocked()
		d.bmpMu.Unlock()
		mgr.SetEligibility(oldTbl, nil, forwarding.EligOff)
		adopt = nil
	} else if adopt != nil {
		switch {
		case adopt.State == forwarding.EligExpired:
			d.bmpMu.Lock()
			ok := d.markPendingBMPStaleExpiredLocked(tbl, expiry)
			d.bmpMu.Unlock()
			if !ok {
				d.cleanupBMPShutdownReconcile(mgr, oldTbl, tbl)
				return
			}
			if curSrv != nil {
				mgr.SetEligibility(tbl, forwarding.NewEligBuilder(0).Build(), forwarding.EligExpired)
			}
			adopt = nil
		case adopt.Table != nil && adopt.State == forwarding.EligStale:
			staleBase := bmpStaleBase(*adopt)
			if staleBase.IsZero() {
				staleBase = time.Now()
				adopt.StaleSince = staleBase
			}
			remaining := expiry - time.Since(staleBase)
			if remaining <= 0 {
				d.bmpMu.Lock()
				ok := d.markPendingBMPStaleExpiredLocked(tbl, expiry)
				d.bmpMu.Unlock()
				if !ok {
					d.cleanupBMPShutdownReconcile(mgr, oldTbl, tbl)
					return
				}
				mgr.SetEligibility(tbl, forwarding.NewEligBuilder(0).Build(), forwarding.EligExpired)
				adopt = nil
			} else {
				d.bmpMu.Lock()
				ok := d.armPendingBMPStaleLocked(tbl, *adopt, expiry, remaining)
				d.bmpMu.Unlock()
				if !ok {
					d.cleanupBMPShutdownReconcile(mgr, oldTbl, tbl)
					return
				}
				if curSrv != nil {
					mgr.SetEligibilityState(tbl, forwarding.EligStale)
				}
			}
		default:
			adopt = nil
		}
	}

	// Fail closed if ANY allow-list prefix is malformed: record error, stop any
	// retry loop (permanent config error), and refuse to start listener.
	var allow []netip.Prefix
	for _, s := range desired.Allow {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			errMsg := fmt.Sprintf("invalid bmp allow prefix %q: %v", s, err)
			d.bmpMu.Lock()
			if d.bmpShuttingDown.Load() {
				d.bmpMu.Unlock()
				d.cleanupBMPShutdownReconcile(mgr, oldTbl, tbl)
				return
			}
			d.bmpCfg = &cp
			d.bmpErr = errMsg
			retryCancel, _ := d.stopBMPRetryLoopLocked()
			d.bmpMu.Unlock()
			if retryCancel != nil {
				retryCancel()
			}
			slog.Warn("bmp receiver config invalid; refusing to start", "listen", desired.Listen, "err", errMsg)
			return
		}
		allow = append(allow, p)
	}

	listenFn := d.bmpListenFn
	if listenFn == nil {
		listenFn = bmp.Listen
	}
	buildListenCfg := func(adoptSnap *bmp.Snapshot) bmp.Config {
		return bmp.Config{
			Listen:           desired.Listen,
			Table:            tbl,
			Settle:           config.MillisToDuration(desired.SettleMS, 0),
			Expiry:           config.SecondsToDuration(desired.ExpirySeconds, 0),
			Idle:             config.SecondsToDuration(desired.IdleSeconds, 0),
			MaxRoutesPerPeer: desired.MaxRoutesPerPeer,
			Targets:          mgr.EligibilityTargets(tbl),
			Allow:            allow,
			Adopt:            adoptSnap,
			Publish: func(tab *forwarding.EligTable, state forwarding.EligState) {
				if d.bmpShuttingDown.Load() {
					return
				}
				mgr.SetEligibility(tbl, tab, state)
			},
			Log: slog.Default(),
		}
	}

	var adoptForListen *bmp.Snapshot
	if adopt != nil {
		adoptForListen = cloneBMPSnapshotForAdopt(*adopt)
	}
	srv, err := listenFn(buildListenCfg(adoptForListen))
	if err != nil {
		d.bmpMu.Lock()
		if d.bmpShuttingDown.Load() {
			d.bmpMu.Unlock()
			d.cleanupBMPShutdownReconcile(mgr, oldTbl, tbl)
			return
		}
		// Keep bmpCfg for bmpStatus reporting and arm bounded retry loop so
		// transient boot/VIP-unavailable binds recover automatically (#20179).
		// Any daemon-owned pending stale snapshot + expiry timer stays armed
		// across bind retries (#20652).
		d.bmpCfg = &cp
		d.bmpErr = err.Error()
		d.ensureBMPRetryLoopLocked()
		d.bmpMu.Unlock()
		slog.Warn("bmp receiver listen failed; retry armed", "listen", desired.Listen, "table", tbl, "err", err)
		return
	}

	if d.bmpShuttingDown.Load() {
		_ = srv.Close()
		d.cleanupBMPShutdownReconcile(mgr, oldTbl, tbl)
		return
	}

	// If the stale window elapsed while listenFn was running, do NOT install a
	// server holding an already-expired EligStale snapshot: close it, publish
	// EligExpired, and re-bind cleanly with Adopt: nil (#20652).
	if adopt != nil && time.Since(bmpStaleBase(*adopt)) >= expiry {
		_ = srv.Close()
		d.bmpMu.Lock()
		ok := d.markPendingBMPStaleExpiredLocked(tbl, expiry)
		d.bmpMu.Unlock()
		if !ok {
			d.cleanupBMPShutdownReconcile(mgr, oldTbl, tbl)
			return
		}
		mgr.SetEligibility(tbl, forwarding.NewEligBuilder(0).Build(), forwarding.EligExpired)
		adopt = nil

		srv, err = listenFn(buildListenCfg(nil))
		if err != nil {
			d.bmpMu.Lock()
			if d.bmpShuttingDown.Load() {
				d.bmpMu.Unlock()
				d.cleanupBMPShutdownReconcile(mgr, oldTbl, tbl)
				return
			}
			d.bmpCfg = &cp
			d.bmpErr = err.Error()
			d.ensureBMPRetryLoopLocked()
			d.bmpMu.Unlock()
			slog.Warn("bmp receiver listen failed after stale expiry; retry armed", "listen", desired.Listen, "table", tbl, "err", err)
			return
		}
		if d.bmpShuttingDown.Load() {
			_ = srv.Close()
			d.cleanupBMPShutdownReconcile(mgr, oldTbl, tbl)
			return
		}
	}

	d.bmpMu.Lock()
	if d.bmpShuttingDown.Load() {
		d.bmpMu.Unlock()
		_ = srv.Close()
		d.cleanupBMPShutdownReconcile(mgr, oldTbl, tbl)
		return
	}
	d.clearPendingBMPStaleLocked()
	d.bmpCfg = &cp
	d.bmpErr = ""
	d.bmpSrv = srv
	retryCancel, _ := d.stopBMPRetryLoopLocked()
	d.bmpMu.Unlock()
	if retryCancel != nil {
		retryCancel()
	}

	mgr.SetEligibility(tbl, srv.Snapshot().Table, srv.State())
	slog.Info("bmp receiver listening", "listen", srv.Addr().String(), "table", tbl)
}

func (d *Daemon) forwardingActiveConfig() *config.Config {
	if d == nil || d.store == nil {
		return nil
	}
	return d.store.ActiveConfig()
}

// syncForwardingLinkHealth seeds member link-up state from the kernel netlink
// link table for all currently configured forwarding group member interfaces.
func (d *Daemon) syncForwardingLinkHealth(mgr *forwarding.Manager) {
	d.syncForwardingLinkHealthWithConfig(mgr, d.forwardingActiveConfig())
}

func (d *Daemon) syncForwardingLinkHealthWithConfig(mgr *forwarding.Manager, cfg *config.Config) {
	if mgr == nil {
		return
	}
	memberIfaces := mgr.MemberInterfaces()
	if len(memberIfaces) == 0 {
		return
	}
	lister := d.linkStateList
	if lister == nil {
		lister = netlink.LinkList
	}
	links, err := lister()
	if err != nil {
		return
	}
	byName := make(map[string]bool, len(links))
	for _, l := range links {
		if l == nil {
			continue
		}
		if attrs := l.Attrs(); attrs != nil {
			byName[attrs.Name] = linkOperUp(attrs)
		}
	}
	// Collect all member health observations from this census and apply in a
	// single batch so forwarding groups recompile and republish at most once
	// per census (#20775).
	updates := make(map[string]bool, len(memberIfaces))
	for _, mIface := range memberIfaces {
		if up, ok := matchKernelLinkHealth(cfg, mIface, byName); ok {
			updates[mIface] = up
		} else {
			// Treat an interface absent from the kernel link census as down
			// so a dropped RTM_DELLINK never leaves a vanished member live (#20169).
			updates[mIface] = false
		}
	}
	mgr.SetLinkHealthBatch(updates)
}

func (d *Daemon) resyncForwardingLinkHealth() {
	if d == nil {
		return
	}
	if mgr := d.fwdMgr.Load(); mgr != nil {
		d.syncForwardingLinkHealth(mgr)
	}
}

// isPhysicalLinkDelete reports whether update is a real netdev deletion
// (RTM_DELLINK for a non-AF_BRIDGE family). Linux bridge-port detach emits
// AF_BRIDGE RTM_DELLINK for a still-existing physical port (#20705).
func isPhysicalLinkDelete(update netlink.LinkUpdate) bool {
	return update.Header.Type == unix.RTM_DELLINK && update.IfInfomsg.Family != unix.AF_BRIDGE
}

// lookupForwardingLinkUp queries live kernel operational carrier state for a
// single Linux netdev name. Returns (up, true) when link presence/absence is
// conclusively known and (false, false) on transient lookup errors so a live
// forwarding member is never flapped down on a transient netlink error (#20705).
func (d *Daemon) lookupForwardingLinkUp(linuxName string) (up bool, ok bool) {
	if d != nil && d.linkStateList != nil {
		links, err := d.linkStateList()
		if err != nil {
			return false, false
		}
		for _, l := range links {
			if l == nil {
				continue
			}
			if attrs := l.Attrs(); attrs != nil && attrs.Name == linuxName {
				return linkOperUp(attrs), true
			}
		}
		return false, true
	}
	l, err := netlink.LinkByName(linuxName)
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if errors.As(err, &notFound) || errors.Is(err, unix.ENODEV) || errors.Is(err, unix.ENOENT) {
			return false, true
		}
		return false, false
	}
	if l == nil || l.Attrs() == nil {
		return false, false
	}
	return linkOperUp(l.Attrs()), true
}

// updateForwardingLinkHealth forwards live netlink link state changes into
// forwarding.Manager so link failures immediately drain/exclude affected group
// members and sync to userspace-dp (#19579).
func (d *Daemon) updateForwardingLinkHealth(update netlink.LinkUpdate) {
	if d == nil || update.Link == nil {
		return
	}
	mgr := d.fwdMgr.Load()
	if mgr == nil {
		return
	}
	attrs := update.Link.Attrs()
	if attrs == nil || attrs.Name == "" || attrs.Name == "lo" {
		return
	}
	cfg := d.forwardingActiveConfig()
	var matched []string
	for _, mIface := range mgr.MemberInterfaces() {
		if memberIfaceMatchesLinux(cfg, mIface, attrs.Name) {
			matched = append(matched, mIface)
		}
	}
	if len(matched) == 0 {
		return
	}
	var up bool
	if update.IfInfomsg.Family == unix.AF_BRIDGE {
		// #20705: AF_BRIDGE link updates (e.g. bridge-port detach) are not
		// physical netdev deletions. Re-query physical carrier state only for
		// matched forwarding members instead of marking live links down.
		var ok bool
		up, ok = d.lookupForwardingLinkUp(attrs.Name)
		if !ok {
			return
		}
	} else {
		up = !isPhysicalLinkDelete(update) && linkOperUp(attrs)
	}
	if len(matched) == 1 {
		mgr.SetLinkHealth(matched[0], up)
		return
	}
	batch := make(map[string]bool, len(matched))
	for _, mIface := range matched {
		batch[mIface] = up
	}
	mgr.SetLinkHealthBatch(batch)
}

// resolveForwardingMemberKernelName returns the canonical kernel netdev name
// for memberIface when cfg resolves it (VLAN-remapped unit, RETH, tunnel, IRB,
// or declared unit). Lexical fallbacks apply only when cfg is nil or does not
// model the reference, preventing a sibling VLAN netdev (e.g. ge-0-0-1.10) from
// colliding with a remapped member (e.g. unit 10 -> VLAN 100, ge-0-0-1.100) (#20664).
func resolveForwardingMemberKernelName(cfg *config.Config, memberIface string) (string, bool) {
	if cfg == nil || memberIface == "" {
		return "", false
	}
	resolved := cfg.ResolveKernelIfName(memberIface)
	if resolved == "" {
		return "", false
	}
	// If cfg does not declare a unit-0 stanza for a ".0" reference,
	// ResolveKernelIfName fell through to raw LinuxIfName(ref) preserving ".0".
	// Treat that unmodeled ".0" reference as unresolved so the unit-0 -> base
	// fallback still applies.
	if base, unit, ok := strings.Cut(memberIface, "."); ok && unit == "0" &&
		resolved == config.LinuxIfName(memberIface) {
		if _, declaredExact := cfg.Interfaces.Interfaces[memberIface]; !declaredExact {
			if _, ifc, hasBase := config.LookupInterfaceByLinuxName(cfg, base); !hasBase {
				return "", false
			} else if _, hasUnit0 := config.LookupUnit(ifc, 0); !hasUnit0 {
				return "", false
			}
		}
	}
	return resolved, true
}

func memberIfaceMatchesLinux(cfg *config.Config, memberIface, linuxName string) bool {
	if resolved, ok := resolveForwardingMemberKernelName(cfg, memberIface); ok {
		return resolved == linuxName
	}
	if memberIface == linuxName {
		return true
	}
	mapped := config.LinuxIfName(memberIface)
	if mapped == linuxName {
		return true
	}
	// Unit 0 logical interface ("ge-0/0/0.0") maps to base Linux link ("ge-0-0-0").
	if base, unit, ok := strings.Cut(memberIface, "."); ok && unit == "0" {
		if config.LinuxIfName(base) == linuxName || base == linuxName {
			return true
		}
	}
	return false
}

func matchKernelLinkHealth(cfg *config.Config, memberIface string, byName map[string]bool) (bool, bool) {
	if resolved, ok := resolveForwardingMemberKernelName(cfg, memberIface); ok {
		up, found := byName[resolved]
		return up, found
	}
	if up, ok := byName[memberIface]; ok {
		return up, true
	}
	if up, ok := byName[config.LinuxIfName(memberIface)]; ok {
		return up, true
	}
	if base, unit, ok := strings.Cut(memberIface, "."); ok && unit == "0" {
		if up, ok := byName[config.LinuxIfName(base)]; ok {
			return up, true
		}
		if up, ok := byName[base]; ok {
			return up, true
		}
	}
	return false, false
}

func buildForwardingProgramConfig(cfg *config.Config) forwarding.ProgramConfig {
	var out forwarding.ProgramConfig
	for _, ispec := range config.ForwardingInterfaceSpecs(cfg) {
		out.Interfaces = append(out.Interfaces, forwarding.InterfaceSpec{
			Name:    ispec.Name,
			Aliases: ispec.Aliases,
		})
	}
	fo := cfg.ForwardingOptions

	gNames := make([]string, 0, len(fo.ForwardingGroups))
	for name := range fo.ForwardingGroups {
		gNames = append(gNames, name)
	}
	sort.Strings(gNames)
	for _, gName := range gNames {
		g := fo.ForwardingGroups[gName]
		if g == nil {
			continue
		}
		fb := forwarding.FallbackFIB
		if strings.EqualFold(g.Fallback, "drop") {
			fb = forwarding.FallbackDrop
		}
		degPct := uint8(forwarding.DefaultDegradedPct)
		if g.DegradedWeight >= 1 && g.DegradedWeight <= 100 {
			degPct = uint8(g.DegradedWeight)
		}
		gs := forwarding.GroupSpec{
			Name:              g.Name,
			RoutingTable:      g.RoutingTable,
			Fallback:          fb,
			BGPEligibility:    g.BGPEligibility,
			DegradedWeightPct: degPct,
		}
		order := g.MemberOrder
		if len(order) == 0 && len(g.Members) > 0 {
			order = make([]string, 0, len(g.Members))
			for mn := range g.Members {
				order = append(order, mn)
			}
			sort.Strings(order)
		}
		for _, mName := range order {
			m := g.Members[mName]
			if m == nil {
				continue
			}
			ms := forwarding.MemberSpec{
				Name:      m.Name,
				Interface: m.Interface,
				Weight:    uint16(m.Weight),
				Drain:     m.Drain,
			}
			if m.NextHop != "" {
				if a, err := netip.ParseAddr(m.NextHop); err == nil {
					ms.NextHop = a.Unmap()
				}
			}
			if m.BGPNeighbor != "" {
				if a, err := netip.ParseAddr(m.BGPNeighbor); err == nil {
					ms.BGPNeighbor = a.Unmap()
				}
			}
			gs.Members = append(gs.Members, ms)
		}
		out.Groups = append(out.Groups, gs)
	}

	pNames := make([]string, 0, len(fo.ForwardingPolicies))
	for name := range fo.ForwardingPolicies {
		pNames = append(pNames, name)
	}
	sort.Strings(pNames)
	for _, pName := range pNames {
		p := fo.ForwardingPolicies[pName]
		if p == nil {
			continue
		}
		ps := forwarding.PolicySpec{
			Name:       p.Name,
			Interfaces: append([]string(nil), p.AttachInterfaces...),
		}
		for _, t := range p.Terms {
			if t == nil {
				continue
			}
			ts := forwarding.TermSpec{
				Name:         t.Name,
				Applications: append([]string(nil), t.Applications...),
				Group:        t.ForwardingGroup,
			}
			if len(t.Applications) > 0 {
				seenID := make(map[uint32]struct{}, len(t.Applications))
				for _, appName := range t.Applications {
					if id, ok := appid.ResolveAppIDByName(cfg, appName); ok && id != 0 {
						u := uint32(id)
						if _, dup := seenID[u]; !dup {
							seenID[u] = struct{}{}
							ts.AppIDs = append(ts.AppIDs, u)
						}
					}
				}
				if len(ts.AppIDs) == 0 {
					// Fail closed: keep the application predicate non-empty so
					// an unresolved app name never over-matches all traffic (#19645).
					ts.AppIDs = []uint32{forwarding.UnmatchedAppIDSentinel}
				}
			}
			if t.ForwardFIB {
				ts.Group = ""
			}
			invalidMatch := false
			for _, s := range t.SourceAddresses {
				if pfx, err := netip.ParsePrefix(s); err == nil {
					ts.SrcPrefixes = append(ts.SrcPrefixes, pfx)
				} else {
					invalidMatch = true
					slog.Warn("forwarding-policy term has invalid source-address; failing term closed",
						"policy", p.Name, "term", t.Name, "value", s)
				}
			}
			for _, s := range t.DestinationAddresses {
				if pfx, err := netip.ParsePrefix(s); err == nil {
					ts.DstPrefixes = append(ts.DstPrefixes, pfx)
				} else {
					invalidMatch = true
					slog.Warn("forwarding-policy term has invalid destination-address; failing term closed",
						"policy", p.Name, "term", t.Name, "value", s)
				}
			}
			for _, pr := range t.Protocols {
				if n, ok := config.ParseForwardingProto(pr); ok {
					ts.Protocols = append(ts.Protocols, n)
				} else {
					invalidMatch = true
					slog.Warn("forwarding-policy term has invalid protocol; failing term closed",
						"policy", p.Name, "term", t.Name, "value", pr)
				}
			}
			for _, sp := range t.SourcePorts {
				if lo, hi, ok := config.ParseForwardingPortRange(sp); ok {
					ts.SrcPorts = append(ts.SrcPorts, forwarding.PortRange{Min: lo, Max: hi})
				} else {
					invalidMatch = true
					slog.Warn("forwarding-policy term has invalid source-port; failing term closed",
						"policy", p.Name, "term", t.Name, "value", sp)
				}
			}
			for _, dp := range t.DestinationPorts {
				if lo, hi, ok := config.ParseForwardingPortRange(dp); ok {
					ts.DstPorts = append(ts.DstPorts, forwarding.PortRange{Min: lo, Max: hi})
				} else {
					invalidMatch = true
					slog.Warn("forwarding-policy term has invalid destination-port; failing term closed",
						"policy", p.Name, "term", t.Name, "value", dp)
				}
			}
			if invalidMatch {
				// Fail closed on both Go explain and Rust dataplane (#20042):
				// an invalid match token must never silently drop and widen the term.
				ts.Unmatched = true
				ts.AppIDs = []uint32{forwarding.UnmatchedAppIDSentinel}
			}
			ps.Terms = append(ps.Terms, ts)
		}
		out.Policies = append(out.Policies, ps)
	}
	return out
}
