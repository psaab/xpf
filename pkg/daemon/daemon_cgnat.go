package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/flowexport"
	"github.com/psaab/xpf/pkg/logging"
)

// CGNAT PBA HA replication, RFC 8158 attribution logging, test-logging, and
// live consistency audit integration for the daemon (#19581).

// userspaceManagerForCGNAT resolves the active userspace-dp Manager,
// unwrapping `*LegacyDataPlaneAdapter` (published by `dpuserspace.Boot()`) as
// well as a direct `*dpuserspace.Manager` (Seat 2 #8).
func (d *Daemon) userspaceManagerForCGNAT() *dpuserspace.Manager {
	if d == nil || !d.dataplaneArmed.Load() {
		return nil
	}
	rt := d.dataplane()
	if rt == nil {
		return nil
	}
	if mgr, ok := rt.(*dpuserspace.Manager); ok {
		return mgr
	}
	if adapter, ok := rt.(interface{ Manager() *dpuserspace.Manager }); ok {
		return adapter.Manager()
	}
	return nil
}

func (d *Daemon) ensureNATAttributionExporter(cfg *config.Config) *flowexport.NATAttributionExporter {
	hostname := ""
	if cfg != nil {
		hostname = cfg.System.HostName
	}
	d.cgnatMu.Lock()
	exp := d.natAttrExporter
	if exp == nil {
		exp = flowexport.NewNATAttributionExporter(
			hostname,
			flowexport.NATLogDefaultObservationDomainID,
			16384,
		)
		d.natAttrExporter = exp
		d.cgnatMu.Unlock()
		return exp
	}
	d.cgnatMu.Unlock()
	if cfg != nil {
		exp.SetHostname(hostname)
	}
	return exp
}

// pbaImportBatch carries a coalesced full-set HA PBA lease snapshot together
// with the daemon's monotonic receipt timestamp so queue residence is aged out
// before the first helper import (#19875).
type pbaImportBatch struct {
	leases     []dpuserspace.PBABlockSyncWire
	receivedAt time.Time
}

type pbaLeaseImporter interface {
	PBAImportSyncLeasesAt(records []dpuserspace.PBABlockSyncWire, receivedAt time.Time) (uint64, error)
}

func (d *Daemon) cgnatNow() time.Time {
	if d != nil && d.cgnatNowFn != nil {
		return d.cgnatNowFn()
	}
	return time.Now()
}

func (d *Daemon) ensureCGNATChannels() (chan pbaImportBatch, chan struct{}) {
	d.cgnatMu.Lock()
	defer d.cgnatMu.Unlock()
	if d.pbaImportCh == nil {
		d.pbaImportCh = make(chan pbaImportBatch, 1)
	}
	if d.pbaSyncNudgeCh == nil {
		d.pbaSyncNudgeCh = make(chan struct{}, 1)
	}
	return d.pbaImportCh, d.pbaSyncNudgeCh
}

// wirePBABlockLeaseCallbacks installs the non-blocking receive callback on
// `SessionSync` BEFORE `ss.Start()` (called from `wireSessionSyncConfigCallbacks`,
// Seat 2 #10). Incoming lease snapshots are coalesced into `pbaImportCh` so
// `SessionSync.receiveLoop` NEVER blocks on `Manager.mu` or helper IPC.
func (d *Daemon) wirePBABlockLeaseCallbacks(ss *cluster.SessionSync) {
	if d == nil || ss == nil {
		return
	}
	importCh, _ := d.ensureCGNATChannels()
	ss.OnPBABlockLeasesReceived = func(leases []dpuserspace.PBABlockSyncWire) {
		if d.cgnatShuttingDown.Load() {
			return
		}
		// Copy slice and stamp monotonic receipt time before coalescing into
		// the 1-slot channel (newest full snapshot wins, #19875).
		snap := make([]dpuserspace.PBABlockSyncWire, len(leases))
		copy(snap, leases)
		batch := pbaImportBatch{
			leases:     snap,
			receivedAt: d.cgnatNow(),
		}
		select {
		case importCh <- batch:
		default:
			select {
			case <-importCh:
			default:
			}
			select {
			case importCh <- batch:
			default:
			}
		}
	}
}

// nudgePBABlockLeaseSync requests an immediate primary->standby PBA lease push
// (triggered on peer connect / bulk sync, Seat 2 #10).
func (d *Daemon) nudgePBABlockLeaseSync() {
	if d == nil || d.cgnatShuttingDown.Load() {
		return
	}
	_, nudgeCh := d.ensureCGNATChannels()
	select {
	case nudgeCh <- struct{}{}:
	default:
	}
}

// cgnatSyslogHostMinSeverity evaluates a syslog host's facility/severity
// selectors for RFC 8158 NAT attribution records (which are stamped local0 at
// info for lifecycle and warning for refusals, #20142). Returns (minSeverity,
// admitted): hosts with explicit selectors that match neither `any` nor a
// recognized `local0` facility (unrecognized names must not default to local0
// or displace `any none`), or whose effective threshold excludes both warning
// and info (such as `any none`, `local0 none`, `local0 error`, or
// `any critical`), are rejected and never dialed.
func cgnatSyslogHostMinSeverity(facilities []config.SyslogFacility) (int, bool) {
	if len(facilities) == 0 {
		return 0, true
	}
	applicable := make([]config.SyslogFacility, 0, len(facilities))
	for _, f := range facilities {
		if logging.FacilityIsWildcard(f.Facility) {
			applicable = append(applicable, f)
			continue
		}
		if fac, ok := logging.ParseFacilityChecked(f.Facility); ok && fac == logging.FacilityLocal0 {
			applicable = append(applicable, f)
		}
	}
	if len(applicable) == 0 {
		return logging.SeverityNone, false
	}
	minSev := syslogHostMinSeverity(applicable, logging.FacilityLocal0)
	c := &logging.SyslogClient{MinSeverity: minSev}
	if !c.ShouldSend(logging.SyslogWarning) && !c.ShouldSend(logging.SyslogInfo) {
		return minSev, false
	}
	return minSev, true
}

// collectCGNATCollectorTargets resolves eligible RFC 8158 IPFIX and syslog
// destinations from committed config using the shared flow-server exclusion
// predicate, export-version binding, per-collector/family/host source-address
// binding, and syslog host facility/severity selectors (#20142).
func collectCGNATCollectorTargets(cfg *config.Config) (ipfixTargets []flowexport.NATCollectorTarget, syslogTargets []flowexport.NATCollectorTarget) {
	if cfg == nil {
		return nil, nil
	}
	fm := cfg.Services.FlowMonitoring
	hasV9 := fm != nil && fm.Version9 != nil
	hasIPFIX := fm != nil && fm.VersionIPFIX != nil

	if cfg.ForwardingOptions.Sampling != nil && len(cfg.ForwardingOptions.Sampling.Instances) > 0 {
		names := make([]string, 0, len(cfg.ForwardingOptions.Sampling.Instances))
		for name := range cfg.ForwardingOptions.Sampling.Instances {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			inst := cfg.ForwardingOptions.Sampling.Instances[name]
			if inst == nil {
				continue
			}
			for _, fam := range []*config.SamplingFamily{inst.FamilyInet, inst.FamilyInet6} {
				if fam == nil {
					continue
				}
				for _, fs := range fam.FlowServers {
					if config.FlowServerExcludedReason(fs) != "" {
						continue
					}
					if flowexport.ResolveFlowServerVersion(fs, hasV9, hasIPFIX) != config.FlowServerVersionIPFIX {
						continue
					}
					srcAddr := fs.SourceAddress
					if srcAddr == "" {
						srcAddr = fam.SourceAddress
					}
					if srcAddr == "" {
						srcAddr = fam.InlineJflowSourceAddress
					}
					ipfixTargets = append(ipfixTargets, flowexport.NATCollectorTarget{
						Address:       net.JoinHostPort(fs.Address, strconv.Itoa(fs.Port)),
						SourceAddress: srcAddr,
					})
				}
			}
		}
	}
	if cfg.System.Syslog != nil {
		for _, host := range cfg.System.Syslog.Hosts {
			if host == nil || host.Address == "" {
				continue
			}
			minSev, ok := cgnatSyslogHostMinSeverity(host.Facilities)
			if !ok {
				continue
			}
			port := host.Port
			if port <= 0 {
				port = 514
			}
			srcAddr := host.SourceAddress
			if srcAddr == "" {
				srcAddr = cfg.System.Syslog.DefaultSourceAddress
			}
			syslogTargets = append(syslogTargets, flowexport.NATCollectorTarget{
				Address:       net.JoinHostPort(host.Address, strconv.Itoa(port)),
				SourceAddress: srcAddr,
				MinSeverity:   minSev,
			})
		}
	}
	return ipfixTargets, syslogTargets
}

func collectCGNATFlowServerAddrs(cfg *config.Config) (ipfixAddrs []string, syslogAddrs []string) {
	ipfixTargets, syslogTargets := collectCGNATCollectorTargets(cfg)
	if len(ipfixTargets) > 0 {
		ipfixAddrs = make([]string, 0, len(ipfixTargets))
		for _, t := range ipfixTargets {
			ipfixAddrs = append(ipfixAddrs, t.Address)
		}
	}
	if len(syslogTargets) > 0 {
		syslogAddrs = make([]string, 0, len(syslogTargets))
		for _, t := range syslogTargets {
			syslogAddrs = append(syslogAddrs, t.Address)
		}
	}
	return ipfixAddrs, syslogAddrs
}

func configHasActiveCGNATPools(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	for _, pool := range cfg.Security.NAT.SourcePools {
		if pool == nil {
			continue
		}
		if pool.BlockAllocation != nil || pool.PortOverloadingFactor > 1 {
			return true
		}
	}
	return false
}

// reconcileCGNAT updates the RFC 8158 attribution exporter's collector list
// from active flow-monitoring / syslog config (non-blocking, diff-guarded)
// and tracks whether any CGNAT PBA/overloading pools are configured (#19581).
func (d *Daemon) reconcileCGNAT(cfg *config.Config) {
	if d == nil || d.cgnatShuttingDown.Load() {
		return
	}
	d.cgnatActivePools.Store(configHasActiveCGNATPools(cfg))
	exp := d.ensureNATAttributionExporter(cfg)
	ipfixTargets, syslogTargets := collectCGNATCollectorTargets(cfg)
	exp.SetCollectorTargets(ipfixTargets, syslogTargets)
}

type cgnatLoopHooks struct {
	drainTick   <-chan time.Time
	interimTick <-chan time.Time
	syncTick    <-chan time.Time
	onImport    func(pbaImportBatch)
	onNudge     func()
	onDrain     func()
	onInterim   func(context.Context)
	onSync      func()
}

func (d *Daemon) startCGNATLoops(ctx context.Context) {
	d.startCGNATLoopsWithHooks(ctx, nil)
}

func (d *Daemon) startCGNATLoopsWithHooks(ctx context.Context, hooks *cgnatLoopHooks) {
	if d == nil || d.cgnatShuttingDown.Load() {
		return
	}
	importCh, nudgeCh := d.ensureCGNATChannels()
	d.cgnatMu.Lock()
	if d.cgnatLoopCancel != nil {
		d.cgnatMu.Unlock()
		return
	}
	var cfg *config.Config
	if d.store != nil {
		cfg = d.store.ActiveConfig()
	}
	d.cgnatMu.Unlock()

	exp := d.ensureNATAttributionExporter(cfg)
	d.cgnatMu.Lock()
	if d.cgnatLoopCancel != nil || d.cgnatShuttingDown.Load() {
		d.cgnatMu.Unlock()
		return
	}
	loopCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	d.cgnatLoopCancel = cancel
	d.cgnatLoopDone = done
	d.cgnatMu.Unlock()

	onImport := d.applyIncomingPBABlockLeases
	onNudge := func() { d.syncPBABlockLeasesToPeer(true) }
	onDrain := d.drainAndExportNATLogs
	onInterim := d.emitInterimNATLogsCtx
	onSync := func() { d.syncPBABlockLeasesToPeer(false) }
	if hooks != nil {
		if hooks.onImport != nil {
			onImport = hooks.onImport
		}
		if hooks.onNudge != nil {
			onNudge = hooks.onNudge
		}
		if hooks.onDrain != nil {
			onDrain = hooks.onDrain
		}
		if hooks.onInterim != nil {
			onInterim = hooks.onInterim
		}
		if hooks.onSync != nil {
			onSync = hooks.onSync
		}
	}

	go exp.Run(loopCtx)
	go func() {
		defer close(done)

		var drainTick, interimTick, syncTick <-chan time.Time
		if hooks == nil || hooks.drainTick == nil {
			t := time.NewTicker(2 * time.Second)
			defer t.Stop()
			drainTick = t.C
		} else {
			drainTick = hooks.drainTick
		}
		if hooks == nil || hooks.interimTick == nil {
			t := time.NewTicker(5 * time.Minute)
			defer t.Stop()
			interimTick = t.C
		} else {
			interimTick = hooks.interimTick
		}
		if hooks == nil || hooks.syncTick == nil {
			t := time.NewTicker(10 * time.Second)
			defer t.Stop()
			syncTick = t.C
		} else {
			syncTick = hooks.syncTick
		}

		// #19874: decouple multi-page interim attribution export from the HA
		// PBA replication select loop via a dedicated cancellable single-flight
		// worker so slow interim paging/collector writes never stall inbound
		// lease imports, outbound nudges, periodic sync, or lifecycle drains.
		interimTriggerCh := make(chan struct{}, 1)
		var interimRunning atomic.Bool
		var interimWG sync.WaitGroup
		interimWG.Add(1)
		go func() {
			defer interimWG.Done()
			for {
				select {
				case <-loopCtx.Done():
					return
				case <-interimTriggerCh:
					func() {
						defer interimRunning.Store(false)
						if loopCtx.Err() != nil {
							return
						}
						onInterim(loopCtx)
					}()
				}
			}
		}()
		defer interimWG.Wait()

		triggerInterim := func() {
			if !interimRunning.CompareAndSwap(false, true) {
				return
			}
			select {
			case interimTriggerCh <- struct{}{}:
			default:
				interimRunning.Store(false)
			}
		}

		for {
			select {
			case <-loopCtx.Done():
				return
			case batch := <-importCh:
				onImport(batch)
			case <-nudgeCh:
				onNudge()
			case <-drainTick:
				if d.cgnatActivePools.Load() || exp.HasCollectors() {
					onDrain()
				}
			case <-interimTick:
				if d.cgnatActivePools.Load() && exp.HasCollectors() {
					triggerInterim()
				}
			case <-syncTick:
				onSync()
			}
		}
	}()
}

// cgnatStopJoinBudget bounds how long stopCGNAT waits for both the CGNAT
// replication loop and NATAttributionExporter.Run's final flush before closing
// sockets (#20417). Package var so unit tests can exercise timeout bounds
// deterministically without sleeping 2 s.
var cgnatStopJoinBudget = 2 * time.Second

func (d *Daemon) stopCGNAT() {
	if d == nil {
		return
	}
	d.cgnatShuttingDown.Store(true)
	d.cgnatMu.Lock()
	cancel := d.cgnatLoopCancel
	done := d.cgnatLoopDone
	exp := d.natAttrExporter
	d.cgnatLoopCancel = nil
	d.cgnatLoopDone = nil
	d.cgnatMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		budget := cgnatStopJoinBudget
		if budget <= 0 {
			budget = 2 * time.Second
		}
		timer := time.NewTimer(budget)
		defer timer.Stop()
		timedOut := false
		select {
		case <-done:
		case <-timer.C:
			timedOut = true
		}
		// #20417: join NATAttributionExporter.Run within the same shutdown
		// budget BEFORE exp.Close() so queued final records flush on open
		// collector sockets rather than vanishing against nil conn lists.
		if !timedOut && exp != nil {
			if expDone := exp.Done(); expDone != nil {
				select {
				case <-expDone:
				case <-timer.C:
					timedOut = true
				}
			}
		}
		if timedOut {
			slog.Warn("cgnat: timed out waiting for CGNAT loop and NAT attribution exporter final flush before closing sockets (#20417)",
				"timeout", budget)
		}
	}
	if exp != nil {
		exp.Close()
	}
}

func (d *Daemon) applyIncomingPBABlockLeases(batch pbaImportBatch) {
	if d.cgnatShuttingDown.Load() {
		return
	}
	mgr := d.userspaceManagerForCGNAT()
	if mgr == nil {
		return
	}
	d.applyIncomingPBABlockLeasesTo(mgr, batch)
}

func (d *Daemon) applyIncomingPBABlockLeasesTo(importer pbaLeaseImporter, batch pbaImportBatch) {
	if d.cgnatShuttingDown.Load() || importer == nil {
		return
	}
	if _, err := importer.PBAImportSyncLeasesAt(batch.leases, batch.receivedAt); err != nil {
		slog.Debug("cgnat: import HA PBA block leases failed", "count", len(batch.leases), "err", err)
	}
}

func wireEventsToAttribution(events []dpuserspace.NATLogEventWire) []flowexport.NATAttributionEvent {
	now := time.Now().UTC()
	out := make([]flowexport.NATAttributionEvent, 0, len(events))
	for _, w := range events {
		subIP, _ := netip.ParseAddr(w.SubscriberIP)
		extIP, _ := netip.ParseAddr(w.ExternalIP)
		// Preserve real dataplane timestamp when it is wall-clock epoch ns;
		// monotonic timestamps (< 2020-01-01) fall back to current UTC wall time.
		ts := now
		const minWallClockNS uint64 = 1_577_836_800_000_000_000 // 2020-01-01T00:00:00Z
		if w.TimestampNS >= minWallClockNS {
			ts = time.Unix(0, int64(w.TimestampNS)).UTC()
		}
		out = append(out, flowexport.NATAttributionEvent{
			Kind:         w.Kind,
			PoolName:     w.PoolName,
			SubscriberIP: subIP,
			ExternalIP:   extIP,
			RoutingScope: w.RoutingScope,
			PortLow:      w.PortLow,
			PortHigh:     w.PortHigh,
			Limit:        w.Limit,
			Timestamp:    ts,
		})
	}
	return out
}

const (
	// natLogDrainPageSize is the per-RPC drain page limit, matching the
	// userspace-dp coordinator's bounded fair-share page size.
	natLogDrainPageSize uint32 = 512
	// natLogDrainMaxPagesPerTick bounds per-tick work-conserving drain pages
	// (up to 16 * 512 = 8,192 events/tick = a full per-pool ring) so allocation
	// bursts drain promptly without monopolizing control IPC or starving PBA
	// HA replication in the CGNAT select loop (#20019).
	natLogDrainMaxPagesPerTick = 16
)

type natLogDrainer interface {
	DrainNATLogs(max uint32) ([]dpuserspace.NATLogEventWire, uint64, uint64, error)
}

func (d *Daemon) drainAndExportNATLogs() {
	mgr := d.userspaceManagerForCGNAT()
	if mgr == nil {
		return
	}
	d.drainAndExportNATLogsFrom(mgr)
}

func (d *Daemon) drainAndExportNATLogsFrom(drainer natLogDrainer) {
	if d == nil || drainer == nil || d.cgnatShuttingDown.Load() {
		return
	}
	d.cgnatMu.Lock()
	exp := d.natAttrExporter
	d.cgnatMu.Unlock()
	if exp == nil {
		return
	}
	for page := 0; page < natLogDrainMaxPagesPerTick; page++ {
		if d.cgnatShuttingDown.Load() {
			return
		}
		events, emitted, dropped, err := drainer.DrainNATLogs(natLogDrainPageSize)
		if err != nil {
			slog.Debug("cgnat: drain NAT attribution logs failed", "page", page, "err", err)
			return
		}
		exp.RecordDataplaneTotals(emitted, dropped)
		if len(events) == 0 {
			return
		}
		queueFull := false
		for _, ev := range wireEventsToAttribution(events) {
			if !exp.Enqueue(ev) {
				queueFull = true
			}
		}
		if queueFull || len(events) < int(natLogDrainPageSize) {
			return
		}
	}
}

type natLogInterimPager interface {
	EmitNATLogInterimPaged(onPage func([]dpuserspace.NATLogEventWire) error) (uint64, uint64, error)
}

func (d *Daemon) emitInterimNATLogs() {
	d.emitInterimNATLogsCtx(context.Background())
}

func (d *Daemon) emitInterimNATLogsCtx(ctx context.Context) {
	mgr := d.userspaceManagerForCGNAT()
	if mgr == nil {
		return
	}
	d.emitInterimNATLogsFromCtx(ctx, mgr)
}

func (d *Daemon) emitInterimNATLogsFrom(pager natLogInterimPager) {
	d.emitInterimNATLogsFromCtx(context.Background(), pager)
}

func (d *Daemon) emitInterimNATLogsFromCtx(ctx context.Context, pager natLogInterimPager) {
	if pager == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil || d.cgnatShuttingDown.Load() {
		return
	}
	d.cgnatMu.Lock()
	exp := d.natAttrExporter
	d.cgnatMu.Unlock()
	if exp == nil {
		return
	}
	const interimFlushBatchSize = 64
	var pages, totalEvents int
	_, _, err := pager.EmitNATLogInterimPaged(func(page []dpuserspace.NATLogEventWire) error {
		if ctx.Err() != nil || d.cgnatShuttingDown.Load() {
			return context.Canceled
		}
		pages++
		attrs := wireEventsToAttribution(page)
		totalEvents += len(attrs)
		// Flush directly in bounded MTU-safe batches rather than flooding the
		// 4096-slot async lifecycle queue, preventing silent drops on large
		// interim populations while preserving real-time lifecycle headroom (#19749).
		for start := 0; start < len(attrs); start += interimFlushBatchSize {
			if ctx.Err() != nil || d.cgnatShuttingDown.Load() {
				return context.Canceled
			}
			end := start + interimFlushBatchSize
			if end > len(attrs) {
				end = len(attrs)
			}
			exp.FlushBatch(attrs[start:end])
		}
		return nil
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		slog.Warn("cgnat: interim attribution export failed",
			"pages", pages, "events", totalEvents, "err", err)
	}
}

func (d *Daemon) syncPBABlockLeasesToPeer(forceEmpty bool) {
	if d.cgnatShuttingDown.Load() {
		return
	}
	queueFn := d.pbaQueueSyncLeasesFn
	var ss *cluster.SessionSync
	if queueFn == nil {
		ss = d.getSessionSync()
		if ss == nil || !ss.PeerSupportsPBABlockLease() || !d.persistentNatLeaseGateOpen() {
			if forceEmpty {
				d.pbaLastSyncNonEmpty.Store(true)
			}
			return
		}
		queueFn = ss.QueuePBABlockLeases
	} else if !d.persistentNatLeaseGateOpen() {
		if forceEmpty {
			d.pbaLastSyncNonEmpty.Store(true)
		}
		return
	}

	var (
		leases []dpuserspace.PBABlockSyncWire
		err    error
	)
	if d.pbaExportSyncLeasesFn != nil {
		leases, err = d.pbaExportSyncLeasesFn()
	} else {
		mgr := d.userspaceManagerForCGNAT()
		if mgr == nil {
			if forceEmpty {
				d.pbaLastSyncNonEmpty.Store(true)
			}
			return
		}
		leases, err = mgr.PBAExportSyncLeases()
	}
	if err != nil {
		if forceEmpty {
			d.pbaLastSyncNonEmpty.Store(true)
		}
		slog.Debug("cgnat: export HA PBA block leases failed", "err", err)
		return
	}
	if len(leases) == 0 {
		// #20765: retain empty-publication debt until a frame is actually
		// written over an active sync connection. A failed write disconnects
		// only the active fabric; an already-primed surviving fabric does not
		// re-fire OnPeerConnected, so the next periodic sync tick must retry
		// the clear instead of silently dropping it.
		if !forceEmpty && !d.pbaLastSyncNonEmpty.Load() {
			return
		}
		if err := queueFn(leases); err != nil {
			d.pbaLastSyncNonEmpty.Store(true)
			slog.Debug("cgnat: queue HA PBA block leases failed", "count", 0, "err", err)
			return
		}
		d.pbaLastSyncNonEmpty.Store(false)
		return
	}
	d.pbaLastSyncNonEmpty.Store(true)
	if err := queueFn(leases); err != nil {
		slog.Debug("cgnat: queue HA PBA block leases failed", "count", len(leases), "err", err)
	}
}

// NATAttributionStats returns the live RFC 8158 attribution exporter stats
// snapshot for Prometheus (`xpf_nat_attribution_*`, #19581 Seat 2 #13).
func (d *Daemon) NATAttributionStats() *flowexport.NATAttributionStats {
	if d == nil {
		return nil
	}
	d.cgnatMu.Lock()
	exp := d.natAttrExporter
	d.cgnatMu.Unlock()
	if exp == nil {
		return nil
	}
	st := exp.Stats()
	return &st
}

// AuditNATConsistency runs a live two-pass NAT consistency audit on the
// userspace dataplane (`show security nat consistency`, #19581). Returns
// `nil, nil` when the userspace dataplane is not armed/available so callers
// report "unavailable" rather than a false `CONSISTENT` verdict (Seat 3 #2).
func (d *Daemon) AuditNATConsistency() (*dpuserspace.NATConsistencyReportWire, error) {
	mgr := d.userspaceManagerForCGNAT()
	if mgr == nil {
		return nil, nil
	}
	return mgr.AuditNATConsistency()
}

// TestNATLogging triggers a synthetic RFC 8158 attribution log event and
// flushes it to all configured IPFIX and RFC 5424 syslog sinks
// (`request security nat test-logging`, #19581).
func (d *Daemon) TestNATLogging() (string, error) {
	if d == nil || d.cgnatShuttingDown.Load() {
		return "", fmt.Errorf("NAT attribution logging is shutting down")
	}
	var cfg *config.Config
	if d.store != nil {
		cfg = d.store.ActiveConfig()
	}
	exp := d.ensureNATAttributionExporter(cfg)
	var events []flowexport.NATAttributionEvent
	if mgr := d.userspaceManagerForCGNAT(); mgr != nil {
		wire, _, _, err := mgr.EmitNATTestLog()
		if err != nil {
			return "", err
		}
		events = wireEventsToAttribution(wire)
	}
	if len(events) == 0 {
		events = []flowexport.NATAttributionEvent{{
			Kind:         "block-active",
			PoolName:     "test-pool",
			SubscriberIP: netip.MustParseAddr("100.64.0.1"),
			ExternalIP:   netip.MustParseAddr("198.51.100.1"),
			PortLow:      1024,
			PortHigh:     1087,
			Timestamp:    time.Now().UTC(),
		}}
	}
	ipfixSent, syslogSent := exp.FlushBatch(events)
	return fmt.Sprintf("Emitted %d NAT attribution test event(s) (IPFIX datagrams: %d, syslog records: %d)",
		len(events), ipfixSent, syslogSent), nil
}
