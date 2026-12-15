package api

import (
	"bufio"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/psaab/xpf/pkg/flowexport"
)

func (c *xpfCollector) collectDHCPMetrics(ch chan<- prometheus.Metric) {
	if c.deps.dhcp == nil {
		return
	}
	leases := c.deps.dhcp.Leases()
	var inet, inet6 int
	for _, l := range leases {
		if l.Family == 6 {
			inet6++
		} else {
			inet++
		}
	}
	c.emitConstMetric(ch, c.dhcpLeasesActive, prometheus.GaugeValue,
		float64(inet), "inet")
	c.emitConstMetric(ch, c.dhcpLeasesActive, prometheus.GaugeValue,
		float64(inet6), "inet6")
}

// collectDDNSMetrics emits the xpf_dhcp_ddns_* family from the DDNS
// manager's counter snapshot (#1387 inc-2). The family is omitted entirely
// when no DDNSStatsFn is wired or it returns nil (NoDataplane). Label
// cardinality is CLOSED: result in {ok,fail}; reason in
// {no-name,no-backend,conflict,ptr-notauth}.
func (c *xpfCollector) collectDDNSMetrics(ch chan<- prometheus.Metric) {
	if c.deps.ddnsStatsFn == nil {
		return
	}
	st := c.deps.ddnsStatsFn()
	if st == nil {
		return
	}
	c.emitConstMetric(ch, c.dhcpDDNSUpsertsTotal, prometheus.CounterValue,
		float64(st.UpsertOK), "ok")
	c.emitConstMetric(ch, c.dhcpDDNSUpsertsTotal, prometheus.CounterValue,
		float64(st.UpsertFail), "fail")
	c.emitConstMetric(ch, c.dhcpDDNSDeletesTotal, prometheus.CounterValue,
		float64(st.DeleteOK), "ok")
	c.emitConstMetric(ch, c.dhcpDDNSDeletesTotal, prometheus.CounterValue,
		float64(st.DeleteFail), "fail")
	c.emitConstMetric(ch, c.dhcpDDNSReconcileRunsTotal, prometheus.CounterValue,
		float64(st.ReconcileOK), "ok")
	c.emitConstMetric(ch, c.dhcpDDNSReconcileRunsTotal, prometheus.CounterValue,
		float64(st.ReconcileFail), "fail")
	c.emitConstMetric(ch, c.dhcpDDNSSkippedTotal, prometheus.CounterValue,
		float64(st.SkippedNoName), "no-name")
	c.emitConstMetric(ch, c.dhcpDDNSSkippedTotal, prometheus.CounterValue,
		float64(st.SkippedNoBackend), "no-backend")
	c.emitConstMetric(ch, c.dhcpDDNSSkippedTotal, prometheus.CounterValue,
		float64(st.SkippedConflict), "conflict")
	c.emitConstMetric(ch, c.dhcpDDNSSkippedTotal, prometheus.CounterValue,
		float64(st.SkippedPTRNotAuth), "ptr-notauth")
	c.emitConstMetric(ch, c.dhcpDDNSSkippedTotal, prometheus.CounterValue,
		float64(st.PTRDeferred), "ptr-deferred")
	c.emitConstMetric(ch, c.dhcpDDNSSkippedTotal, prometheus.CounterValue,
		float64(st.DeleteCoowned), "coowned")
	c.emitConstMetric(ch, c.dhcpDDNSOwnedRecords, prometheus.GaugeValue,
		float64(st.OwnedRecords))
	c.emitConstMetric(ch, c.dhcpDDNSPTRPending, prometheus.GaugeValue,
		float64(st.PTRPendingNow))
	var degraded float64
	if st.Degraded {
		degraded = 1
	}
	c.emitConstMetric(ch, c.dhcpDDNSDegraded, prometheus.GaugeValue, degraded)
	var unsignedActive float64
	if st.UnsignedNonLoopbackActive {
		unsignedActive = 1
	}
	c.emitConstMetric(ch, c.dhcpDDNSUnsignedActive, prometheus.GaugeValue, unsignedActive)
	var lastTs float64
	if !st.LastReconcile.IsZero() {
		lastTs = float64(st.LastReconcile.Unix())
	}
	c.emitConstMetric(ch, c.dhcpDDNSLastReconcileTs, prometheus.GaugeValue, lastTs)
	c.emitConstMetric(ch, c.dhcpDDNSLastReconcileN, prometheus.GaugeValue,
		float64(st.LastReconcileN))
}

// collectSurfaceADDNSMetrics emits the xpf_ddns_surface_a_* family from the
// Surface A (router/interface-address) DDNS manager snapshot (#2691 P2). The
// family is omitted entirely when no SurfaceAStatsFn is wired or it returns nil
// (NoDataplane). Label cardinality is CLOSED: result in {ok,fail}; reason in
// {unchanged,backoff,no-backend,observe-failed}.
func (c *xpfCollector) collectSurfaceADDNSMetrics(ch chan<- prometheus.Metric) {
	if c.deps.surfaceAStatsFn == nil {
		return
	}
	st := c.deps.surfaceAStatsFn()
	if st == nil {
		return
	}
	c.emitConstMetric(ch, c.surfaceADDNSUpsertsTotal, prometheus.CounterValue,
		float64(st.UpsertOK), "ok")
	c.emitConstMetric(ch, c.surfaceADDNSUpsertsTotal, prometheus.CounterValue,
		float64(st.UpsertFail), "fail")
	c.emitConstMetric(ch, c.surfaceADDNSDeletesTotal, prometheus.CounterValue,
		float64(st.DeleteOK), "ok")
	c.emitConstMetric(ch, c.surfaceADDNSDeletesTotal, prometheus.CounterValue,
		float64(st.DeleteFail), "fail")
	c.emitConstMetric(ch, c.surfaceADDNSSkippedTotal, prometheus.CounterValue,
		float64(st.Skipped), "unchanged")
	c.emitConstMetric(ch, c.surfaceADDNSSkippedTotal, prometheus.CounterValue,
		float64(st.BackedOff), "backoff")
	c.emitConstMetric(ch, c.surfaceADDNSSkippedTotal, prometheus.CounterValue,
		float64(st.SkippedNoBackend), "no-backend")
	c.emitConstMetric(ch, c.surfaceADDNSSkippedTotal, prometheus.CounterValue,
		float64(st.ObserveFail), "observe-failed")
	c.emitConstMetric(ch, c.surfaceADDNSScopes, prometheus.GaugeValue,
		float64(st.Scopes))
	c.emitConstMetric(ch, c.surfaceADDNSOrphaned, prometheus.GaugeValue,
		float64(st.Orphaned))
	c.emitConstMetric(ch, c.surfaceADDNSObserveFailing, prometheus.GaugeValue,
		float64(st.ObserveFailing))
	var degraded float64
	if st.Degraded {
		degraded = 1
	}
	c.emitConstMetric(ch, c.surfaceADDNSDegraded, prometheus.GaugeValue, degraded)
	var saUnsigned float64
	if st.UnsignedNonLoopbackActive {
		saUnsigned = 1
	}
	c.emitConstMetric(ch, c.surfaceADDNSUnsignedActive, prometheus.GaugeValue, saUnsigned)
}

// collectFlowExportMetrics emits the xpf_flow_export_collector_* family
// from the per-collector NetFlow v9 / IPFIX write-health snapshot
// (#2464). The family is omitted entirely when no FlowCollectorHealthFn
// is wired or when no flow export is configured (empty slice). Labels:
// protocol {netflow-v9,ipfix}, instance, template, the collector address,
// and source — all bounded (one series per configured flow-server group).
// These counters make a silently-unreachable collector observable:
// write_failures climbs while write_attempts climbs, healthy drops to 0,
// and last_success ages. The source label carries the per-collector local
// bind address (#3745), so two same-family collectors that bind distinct
// sources are distinct series and a source-bound failure is attributable;
// it is "" when the OS selected the source. The instance + template
// labels (#3741) disambiguate MULTIPLE health rows that share one
// (protocol, collector) pair — one per template group, per family-disjoint
// instance — which the daemon legitimately returns; without them the two
// rows collide on an identical labelset, and Prometheus either rejects the
// duplicate series (scrape error) or silently collapses the failing group.
func (c *xpfCollector) collectFlowExportMetrics(ch chan<- prometheus.Metric) {
	if c.deps.flowCollectorHealthFn != nil {
		for _, h := range c.deps.flowCollectorHealthFn() {
			// #19931: unbuilt constructor-failure entries are surfaced by passive
			// collector status views and xpf_flowexport_build_failed (#9166), not
			// as synthetic write-health counter series.
			if h.BuildFailed {
				continue
			}
			c.emitConstMetric(ch, c.flowExportCollectorWriteAttemptsTotal,
				prometheus.CounterValue, float64(h.WriteAttempts), h.Protocol, h.Instance, h.Template, h.Family, h.Address, h.SourceAddress)
			c.emitConstMetric(ch, c.flowExportCollectorWriteFailuresTotal,
				prometheus.CounterValue, float64(h.WriteFailures), h.Protocol, h.Instance, h.Template, h.Family, h.Address, h.SourceAddress)
			c.emitConstMetric(ch, c.flowExportCollectorWriteSkippedTotal,
				prometheus.CounterValue, float64(h.WriteSkipped), h.Protocol, h.Instance, h.Template, h.Family, h.Address, h.SourceAddress)
			healthy := 0.0
			if h.Healthy {
				healthy = 1
			}
			c.emitConstMetric(ch, c.flowExportCollectorHealthy,
				prometheus.GaugeValue, healthy, h.Protocol, h.Instance, h.Template, h.Family, h.Address, h.SourceAddress)
			var lastSuccess float64
			if !h.LastSuccessTime.IsZero() {
				lastSuccess = float64(h.LastSuccessTime.Unix())
			}
			c.emitConstMetric(ch, c.flowExportCollectorLastSuccessSeconds,
				prometheus.GaugeValue, lastSuccess, h.Protocol, h.Instance, h.Template, h.Family, h.Address, h.SourceAddress)
			var lastFailure float64
			if !h.LastFailureTime.IsZero() {
				lastFailure = float64(h.LastFailureTime.Unix())
			}
			c.emitConstMetric(ch, c.flowExportCollectorLastFailureSeconds,
				prometheus.GaugeValue, lastFailure, h.Protocol, h.Instance, h.Template, h.Family, h.Address, h.SourceAddress)
		}
	}
	c.collectFlowExportBatchMetrics(ch)
	c.collectRouteMaskCacheMetrics(ch)
}

func (c *xpfCollector) collectRouteMaskCacheMetrics(ch chan<- prometheus.Metric) {
	s := flowexport.RouteMaskCacheStats()
	c.emitConstMetric(ch, c.routeMaskCacheHits, prometheus.CounterValue, float64(s.Hits))
	c.emitConstMetric(ch, c.routeMaskCacheMisses, prometheus.CounterValue, float64(s.Misses))
	c.emitConstMetric(ch, c.routeMaskCacheFullClears, prometheus.CounterValue, float64(s.FullClears))
	c.emitConstMetric(ch, c.routeMaskCacheInflightDrops, prometheus.CounterValue, float64(s.InflightDrops))
	c.emitConstMetric(ch, c.routeMaskCacheLookupErrors, prometheus.CounterValue, float64(s.LookupErrors))
	c.emitConstMetric(ch, c.routeMaskCacheEntries, prometheus.GaugeValue, float64(s.Entries))
}

// collectFlowExportBatchMetrics emits per-exporter batch and exported-record
// counters from FlowExportBatchStatsFn. Metrics are omitted when the callback
// is unwired or returns an empty slice. Labels are protocol, instance,
// template, and address family — one bounded series per configured exporter
// group and family. The bounded batch gauges and drop counter expose backlog
// pressure; exported flow and data-packet counters count successful writes
// and exclude template refreshes (#13304).
func (c *xpfCollector) collectFlowExportBatchMetrics(ch chan<- prometheus.Metric) {
	if c.deps.flowExportBatchStatsFn == nil {
		return
	}
	for _, s := range c.deps.flowExportBatchStatsFn() {
		c.emitConstMetric(ch, c.flowExportBatchDepth,
			prometheus.GaugeValue, float64(s.Depth), s.Protocol, s.Instance, s.Template, s.Family)
		c.emitConstMetric(ch, c.flowExportBatchMaxDepth,
			prometheus.GaugeValue, float64(s.MaxDepth), s.Protocol, s.Instance, s.Template, s.Family)
		c.emitConstMetric(ch, c.flowExportBatchDroppedTotal,
			prometheus.CounterValue, float64(s.Dropped), s.Protocol, s.Instance, s.Template, s.Family)
		c.emitConstMetric(ch, c.flowExportFlowsExportedTotal,
			prometheus.CounterValue, float64(s.ExportedFlows), s.Protocol, s.Instance, s.Template, s.Family)
		c.emitConstMetric(ch, c.flowExportPacketsExportedTotal,
			prometheus.CounterValue, float64(s.ExportedPackets), s.Protocol, s.Instance, s.Template, s.Family)
		c.emitConstMetric(ch, c.flowExportRouteMaskUnresolvedTotal,
			prometheus.CounterValue, float64(s.RouteMaskUnresolved), s.Protocol, s.Instance, s.Template, s.Family)
		c.emitConstMetric(ch, c.flowExportMissingStartTimeTotal,
			prometheus.CounterValue, float64(s.EstimatedDurations), s.Protocol, s.Instance, s.Template, s.Family)
		c.emitConstMetric(ch, c.flowExportClockSkewClampedTotal,
			prometheus.CounterValue, float64(s.ClockSkewClamped), s.Protocol, s.Instance, s.Template, s.Family)
	}
}

func (c *xpfCollector) collectFlowExportSamplingMetrics(ch chan<- prometheus.Metric) {
	if c.deps.flowExportSamplingStatsFn == nil {
		return
	}
	for _, s := range c.deps.flowExportSamplingStatsFn() {
		c.emitConstMetric(ch, c.flowExportSamplingEvaluatedTotal,
			prometheus.CounterValue, float64(s.Evaluated), s.Protocol, s.Instance)
		c.emitConstMetric(ch, c.flowExportSamplingSelectedTotal,
			prometheus.CounterValue, float64(s.Selected), s.Protocol, s.Instance)
		c.emitConstMetric(ch, c.flowExportZoneFilteredTotal,
			prometheus.CounterValue, float64(s.ZoneFiltered), s.Protocol, s.Instance)
	}
}

func (c *xpfCollector) collectSystemMetrics(ch chan<- prometheus.Metric) {
	// Daemon uptime
	c.emitConstMetric(ch, c.daemonUptime, prometheus.GaugeValue,
		time.Since(c.deps.startTime).Seconds())

	// #1780: per-phase age of the Go periodic neighbor-maintenance loop.
	// A monotonically climbing age for any phase is the watchdog signal
	// that the phase's guarded goroutine is wedged on a stuck
	// netlink/probe syscall (the idle/overnight cold-connect hang).
	if c.deps.neighborPhaseAgeFn != nil {
		for phase, age := range c.deps.neighborPhaseAgeFn() {
			c.emitConstMetric(ch, c.neighborPeriodicAge,
				prometheus.GaugeValue, age, phase)
		}
	}

	// #1827: services ip-monitoring policy state.
	if c.deps.ipmonStatusFn != nil {
		routesApplied := 0
		routesDesired := 0
		unresolved := 0
		for _, ps := range c.deps.ipmonStatusFn() {
			failed := 0.0
			if ps.Failed {
				failed = 1.0
			}
			c.emitConstMetric(ch, c.ipmonPolicyFailed,
				prometheus.GaugeValue, failed, ps.Name)
			c.emitConstMetric(ch, c.ipmonPolicyTransitions,
				prometheus.CounterValue, float64(ps.Transitions), ps.Name)
			// #3761 H8: routes_applied must reflect what is ACTUALLY live
			// in the FIBs (the last converged actuation), not the desired
			// overlay — a failed FRR/snapshot/FIB actuation must not read
			// as applied. routes_desired exposes the winner-resolved
			// intent separately.
			routesApplied += len(ps.AppliedRoutes)
			routesDesired += len(ps.Routes)
			// #1844: Status() recomputes the overlay (including the
			// resolver skips), so the gauge is current on every scrape
			// without requiring an actuation.
			unresolved += len(ps.UnresolvedRoutes)
		}
		c.emitConstMetric(ch, c.ipmonRoutesApplied,
			prometheus.GaugeValue, float64(routesApplied))
		c.emitConstMetric(ch, c.ipmonRoutesDesired,
			prometheus.GaugeValue, float64(routesDesired))
		c.emitConstMetric(ch, c.ipmonUnresolvedNextHops,
			prometheus.GaugeValue, float64(unresolved))
	}
	// #4423 L: ip-monitoring actuation-failure counter — surfaces the
	// otherwise-silent #3757 self-heal retry loop so a stuck overlay
	// actuation (degraded failover) is observable. Independent of
	// ipmonStatusFn: it is meaningful even with zero FAILED policies.
	// #7437: the route-listener pair. Emitted independently so a nil fn on
	// one does not suppress the other -- they are read together and a missing
	// half is worse than an absent pair.
	if c.deps.routeListenerMarksFn != nil {
		c.emitConstMetric(ch, c.routeListenerMarks,
			prometheus.CounterValue, float64(c.deps.routeListenerMarksFn()))
	}
	if c.deps.routeListenerRepublishesFn != nil {
		c.emitConstMetric(ch, c.routeListenerRepublishes,
			prometheus.CounterValue, float64(c.deps.routeListenerRepublishesFn()))
	}
	if c.deps.ipmonActuationFailuresFn != nil {
		c.emitConstMetric(ch, c.ipmonActuationFailures,
			prometheus.CounterValue, float64(c.deps.ipmonActuationFailuresFn()))
	}
	c.collectLBMetrics(ch)

	// #2157: event-options remediation action observability. Makes the
	// previously-silent loss (drop on held config lock) visible.
	if c.deps.eventActionStatsFn != nil {
		st := c.deps.eventActionStatsFn()
		c.emitConstMetric(ch, c.eventActionsCommitted,
			prometheus.CounterValue, float64(st.Committed))
		c.emitConstMetric(ch, c.eventActionsCommittedWithDebt,
			prometheus.CounterValue, float64(st.CommittedWithDebt))
		c.emitConstMetric(ch, c.eventActionsRejected,
			prometheus.CounterValue, float64(st.Rejected))
		c.emitConstMetric(ch, c.eventActionsRetried,
			prometheus.CounterValue, float64(st.Retried))
		c.emitConstMetric(ch, c.eventActionsDropped,
			prometheus.CounterValue, float64(st.DroppedLockHeld), "lock_held")
		c.emitConstMetric(ch, c.eventActionsDropped,
			prometheus.CounterValue, float64(st.DroppedQueueFull), "queue_full")
		c.emitConstMetric(ch, c.eventActionsDropped,
			prometheus.CounterValue, float64(st.DroppedStale), "stale")
		c.emitConstMetric(ch, c.eventActionsDropped,
			prometheus.CounterValue, float64(st.DroppedGlobalBudget), "global_budget")
		c.emitConstMetric(ch, c.eventActionsSuperseded,
			prometheus.CounterValue, float64(st.Superseded))
		c.emitConstMetric(ch, c.eventActionsSkippedNoChange,
			prometheus.CounterValue, float64(st.SkippedNoChange))
		c.emitConstMetric(ch, c.eventActionsDeferred,
			prometheus.CounterValue, float64(st.DeferredBudget))
		c.emitConstMetric(ch, c.eventCooldownSuppressed,
			prometheus.CounterValue, float64(st.CooldownSuppressed))
		c.emitConstMetric(ch, c.eventPendingDeferred,
			prometheus.GaugeValue, float64(st.PendingDeferred))
		c.emitConstMetric(ch, c.eventAttributesInvalid,
			prometheus.CounterValue, float64(st.AttributesInvalid))
		c.emitConstMetric(ch, c.eventPlantClassInvalid,
			prometheus.CounterValue, float64(st.PlantClassInvalid))
		c.emitConstMetric(ch, c.eventActionQueueDepth,
			prometheus.GaugeValue, float64(st.QueueDepth))
	}

	// #5064: aggregate EventBuffer fan-out drops. The security/audit event
	// stream sheds records non-blocking when a subscriber's channel is full;
	// this counter makes that otherwise-silent loss visible so a gapped
	// forensic stream is not mistaken for a complete one.
	if c.deps.eventBuf != nil {
		c.emitConstMetric(ch, c.eventStreamSubscriberDropped,
			prometheus.CounterValue, float64(c.deps.eventBuf.DroppedTotal()))
		c.emitConstMetric(ch, c.eventStreamSubscriberRefusals,
			prometheus.CounterValue, float64(c.deps.eventBuf.SubscriberRefusals()))
		c.emitConstMetric(ch, c.eventStreamRingEvicted,
			prometheus.CounterValue, float64(c.deps.eventBuf.EvictedTotal()))
	}

	// #1895: currently-failed RPM probe-pin installs. Nonzero means
	// next-hop-pinned tests are holding state (their uplinks are not
	// being health-checked) until a pin retry succeeds.
	if c.deps.rpmPinFailedFn != nil {
		c.emitConstMetric(ch, c.rpmPinInstallFailures,
			prometheus.GaugeValue, c.deps.rpmPinFailedFn())
	}

	// Daemon RSS from /proc/self/statm (field 1 = RSS in pages)
	if data, err := os.ReadFile("/proc/self/statm"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) >= 2 {
			if rssPages, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				c.emitConstMetric(ch, c.daemonMemRSS, prometheus.GaugeValue,
					float64(rssPages)*float64(os.Getpagesize()))
			}
		}
	}

	// System memory from /proc/meminfo
	if f, err := os.Open("/proc/meminfo"); err == nil {
		defer f.Close()
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "MemTotal:") {
				if v := parseMemInfoKB(line); v > 0 {
					c.emitConstMetric(ch, c.sysMemTotal, prometheus.GaugeValue, float64(v)*1024)
				}
			} else if strings.HasPrefix(line, "MemAvailable:") {
				if v := parseMemInfoKB(line); v > 0 {
					c.emitConstMetric(ch, c.sysMemAvail, prometheus.GaugeValue, float64(v)*1024)
				}
			}
		}
	}

	// CPU usage from /proc/stat: report the bounded-window utilization delta,
	// NOT the since-boot cumulative average (#4707), and decouple sampling from
	// closely spaced multi-scraper bursts (#19505). sampleCPUUtilization
	// serializes /proc/stat reads under c.cpuMu, holds the cached utilization
	// within the minimum interval/tick window, and reports emit=false until a
	// valid window has completed.
	if userPct, systemPct, emit := c.sampleCPUUtilization(
		readProcStatCPU, time.Now, float64(runtime.NumCPU()),
	); emit {
		c.emitConstMetric(ch, c.sysCPUUser, prometheus.GaugeValue, userPct)
		c.emitConstMetric(ch, c.sysCPUSystem, prometheus.GaugeValue, systemPct)
	}
}

const (
	// cpuUtilMinTicksPerCPU is the minimum monotonic /proc/stat total-tick
	// delta per CPU core required before advancing cpuSamplePrev and
	// recomputing utilization (#19505). At Linux USER_HZ=100, 50 ticks/CPU
	// provides 0.5s of headroom under cpuUtilMinInterval (absorbing
	// nsec_to_clock_t truncation, CONFIG_HZ phase jitter, and up to 50%
	// offlined/quota-throttled cores) while still capping single-tick
	// quantization error to <= 2% of one CPU regardless of core count.
	// Scrapes arriving before this window elapses reuse the last valid cached
	// utilization instead of stealing the predecessor or emitting omitted /
	// {0,50,100}*NCPU quantized spikes.
	cpuUtilMinTicksPerCPU = 50.0

	// cpuUtilMinInterval bounds how often collectSystemMetrics opens and
	// parses /proc/stat once a predecessor sample is recorded (#19505).
	// Closely spaced scrapes inside this interval serve the cached
	// utilization without extra procfs syscalls or predecessor contention.
	cpuUtilMinInterval = time.Second
)

// readProcStatCPU opens /proc/stat and parses its aggregate "cpu " line.
func readProcStatCPU() (cpuSample, bool) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return cpuSample{}, false
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	if !scanner.Scan() {
		return cpuSample{}, false
	}
	return parseProcStatCPU(scanner.Text())
}

func isFiniteCPUSample(s cpuSample) bool {
	return !math.IsNaN(s.userNice) && !math.IsInf(s.userNice, 0) &&
		!math.IsNaN(s.system) && !math.IsInf(s.system, 0) &&
		!math.IsNaN(s.total) && !math.IsInf(s.total, 0) &&
		s.userNice >= 0 && s.system >= 0 && s.total >= 0
}

func isValidCPUCount(cpus float64) bool {
	return !math.IsNaN(cpus) && !math.IsInf(cpus, 0) && cpus > 0
}

// sampleCPUUtilization serializes /proc/stat reads with collector state
// transitions under c.cpuMu (#19505) so concurrent scrape lanes can never read
// /proc/stat out of order, and serves the cached utilization within
// cpuUtilMinInterval without reopening /proc/stat or stealing cpuSamplePrev.
func (c *xpfCollector) sampleCPUUtilization(
	readFn func() (cpuSample, bool),
	nowFn func() time.Time,
	cpus float64,
) (userPct, systemPct float64, emit bool) {
	if !isValidCPUCount(cpus) || readFn == nil || nowFn == nil {
		return 0, 0, false
	}
	c.cpuMu.Lock()
	defer c.cpuMu.Unlock()

	if c.cpuSampleValid && !c.cpuSampleAt.IsZero() {
		if elapsed := nowFn().Sub(c.cpuSampleAt); elapsed >= 0 && elapsed < cpuUtilMinInterval {
			return c.cpuUserPct, c.cpuSystemPct, c.cpuPctValid
		}
	}

	cur, ok := readFn()
	if !ok {
		return 0, 0, false
	}
	userPct, systemPct, emit, advanced := c.updateCPUUtilizationLocked(cur, cpus)
	if advanced {
		// Stamp completion time after readFn returns so a slow /proc/stat read
		// does not shorten the next minimum interval below cpuUtilMinInterval.
		c.cpuSampleAt = nowFn()
	}
	return userPct, systemPct, emit
}

// cpuSample holds the cumulative /proc/stat CPU tick counters needed to
// compute inter-scrape utilization deltas (#4707). userNice and system are the
// busy components exported as separate gauges; total is the sum of all tick
// fields (busy + idle + iowait + irq/softirq/steal).
type cpuSample struct {
	userNice float64
	system   float64
	total    float64
}

// parseProcStatCPU parses the aggregate "cpu " line from /proc/stat into a
// cpuSample. It returns ok=false when the line is not a valid aggregate cpu
// line. Field order: cpu user nice system idle iowait irq softirq steal ...
// iowait/irq/softirq/steal may be absent on older kernels and default to 0.
func parseProcStatCPU(line string) (cpuSample, bool) {
	if !strings.HasPrefix(line, "cpu ") {
		return cpuSample{}, false
	}
	fields := strings.Fields(line)
	if len(fields) < 5 {
		return cpuSample{}, false
	}
	user, _ := strconv.ParseFloat(fields[1], 64)
	nice, _ := strconv.ParseFloat(fields[2], 64)
	system, _ := strconv.ParseFloat(fields[3], 64)
	idle, _ := strconv.ParseFloat(fields[4], 64)
	total := user + nice + system + idle
	if len(fields) >= 6 {
		iowait, _ := strconv.ParseFloat(fields[5], 64)
		total += iowait
	}
	if len(fields) >= 9 {
		irq, _ := strconv.ParseFloat(fields[6], 64)
		softirq, _ := strconv.ParseFloat(fields[7], 64)
		steal, _ := strconv.ParseFloat(fields[8], 64)
		total += irq + softirq + steal
	}
	return cpuSample{userNice: user + nice, system: system, total: total}, true
}

// cpuUtilization computes the per-mode utilization percentages between two
// cumulative samples, scaled by the number of CPUs (matching the historical
// "percent of one CPU summed across cores" gauge scale). It returns ok=false
// when the totals did not advance (no elapsed ticks) or any busy counter went
// backwards (counter reset after suspend/hotplug), so the caller skips a bogus
// sample. This is the #4707 delta — NOT cur.userNice/cur.total (the reverted
// cumulative form yields a stale since-boot average).
func cpuUtilization(prev, cur cpuSample, cpus float64) (userPct, systemPct float64, ok bool) {
	if !isValidCPUCount(cpus) || !isFiniteCPUSample(prev) || !isFiniteCPUSample(cur) {
		return 0, 0, false
	}
	dTotal := cur.total - prev.total
	dUserNice := cur.userNice - prev.userNice
	dSystem := cur.system - prev.system
	if !(dTotal > 0) || !(dUserNice >= 0) || !(dSystem >= 0) {
		return 0, 0, false
	}
	// Guard against rare tickless-kernel idle jitter where busy deltas slightly
	// exceed dTotal, keeping userPct+systemPct bounded to 100*cpus.
	denom := dTotal
	busy := dUserNice + dSystem
	if math.IsInf(busy, 0) {
		return 0, 0, false
	}
	if busy > denom {
		denom = busy
	}
	userPct = dUserNice / denom * 100 * cpus
	systemPct = dSystem / denom * 100 * cpus
	if math.IsNaN(userPct) || math.IsInf(userPct, 0) ||
		math.IsNaN(systemPct) || math.IsInf(systemPct, 0) {
		return 0, 0, false
	}
	return userPct, systemPct, true
}

// updateCPUUtilization folds a serialized /proc/stat cpu sample into the
// collector's running state and returns the bounded-window utilization to emit
// (#4707, #19505). emit is false until a valid baseline + minimum tick window
// has completed. Closely spaced forward scrapes (< cpuUtilMinTicksPerCPU*cpus
// elapsed ticks) preserve cpuSamplePrev and reuse the last valid cached
// percentages. A backward counter reset rebaselines cpuSamplePrev and omits
// one scrape so the next valid window recovers cleanly.
func (c *xpfCollector) updateCPUUtilization(cur cpuSample, cpus float64) (userPct, systemPct float64, emit bool) {
	c.cpuMu.Lock()
	defer c.cpuMu.Unlock()
	userPct, systemPct, emit, _ = c.updateCPUUtilizationLocked(cur, cpus)
	return userPct, systemPct, emit
}

func (c *xpfCollector) updateCPUUtilizationLocked(cur cpuSample, cpus float64) (userPct, systemPct float64, emit, advanced bool) {
	if !isValidCPUCount(cpus) {
		return 0, 0, false, false
	}
	if !isFiniteCPUSample(cur) {
		if c.cpuPctValid {
			return c.cpuUserPct, c.cpuSystemPct, true, false
		}
		return 0, 0, false, false
	}
	if !c.cpuSampleValid {
		c.cpuSamplePrev = cur
		c.cpuSampleValid = true
		c.cpuPctValid = false
		return 0, 0, false, true
	}

	prev := c.cpuSamplePrev
	dTotal := cur.total - prev.total
	dUserNice := cur.userNice - prev.userNice
	dSystem := cur.system - prev.system

	// Counter wrap/reset or single-field backward regression on a serialized
	// /proc/stat stream: rebaseline immediately and omit this scrape so the
	// next full window recovers cleanly instead of wedging stale cached values.
	if dTotal < 0 || dUserNice < 0 || dSystem < 0 {
		c.cpuSamplePrev = cur
		c.cpuUserPct = 0
		c.cpuSystemPct = 0
		c.cpuPctValid = false
		return 0, 0, false, true
	}

	minTicks := cpuUtilMinTicksPerCPU * cpus
	if !(dTotal >= minTicks) {
		if c.cpuPctValid {
			return c.cpuUserPct, c.cpuSystemPct, true, false
		}
		return 0, 0, false, false
	}

	userPct, systemPct, ok := cpuUtilization(prev, cur, cpus)
	if !ok {
		if c.cpuPctValid {
			return c.cpuUserPct, c.cpuSystemPct, true, false
		}
		return 0, 0, false, false
	}

	c.cpuSamplePrev = cur
	c.cpuUserPct = userPct
	c.cpuSystemPct = systemPct
	c.cpuPctValid = true
	return userPct, systemPct, true, true
}

// parseMemInfoKB extracts the numeric kB value from a /proc/meminfo line.
func parseMemInfoKB(line string) uint64 {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return 0
	}
	v, _ := strconv.ParseUint(fields[1], 10, 64)
	return v
}
