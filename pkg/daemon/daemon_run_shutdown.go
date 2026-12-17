package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// markResetHandoffDirtyFn wraps configstore.MarkResetHandoffDirty so shutdown
// budget tests can inject a blocking durable writer without touching the host
// filesystem (#20723).
var markResetHandoffDirtyFn = configstore.MarkResetHandoffDirty

// applyCloseoutDrainTimeout bounds the shared apply-semaphore acquisition
// deadline for the shutdown sequence (and callers outside it). Sized at 2.5s
// (#19108) so a wedged apply cannot starve Tier 2 HA-critical shutdown actions
// while still giving the bounded nft/login host-authorization closeout
// (#5643 / M35) ample time to complete.
const applyCloseoutDrainTimeout = 2500 * time.Millisecond

// #19108: single overall shutdown budget strictly below test/incus/xpfd.service's
// TimeoutStopSec=20. Before #19108, nominal serial allowances summed to 37+3N s
// (plus Kea systemctl, RSS ethtool restore, FRR static-NHT settle, and unbounded
// WaitGroup joins), so a graceful stop hitting several bounds was SIGKILLed by
// systemd mid-shutdown before HA fail-closed and ownership-release steps ran.
//
// Sizing: 17s leaves a 3s margin below TimeoutStopSec=20 (strictly enforcing
// at least shutdownSystemdMargin = 2s headroom for process exit, Go runtime
// teardown, and systemd scheduling jitter).
//
// Priority tiers:
//   - Tier 0 (0s, non-blocking latches): signal guard (#16801), proxy ARP stop
//     (#8621), background-apply fence (#6788), dataplane control-socket bound
//     (#8526), DHCP QuiesceBegin (#6788), non-blocking cancel latches for
//     ipsecRebindRetryLoop, rpm, eventEngine, and natPoolAlarm (preventing
//     mid-shutdown commits/probes during Tier 2), and applyCancel (#2926).
//   - Tier 1 (max 4.0s): bounded pre-fence quiesce — DHCP recompile join (0.5s),
//     applySem drain (2.5s), bounded run wg.Wait (0.75s), IPsec capture divert
//     removal (0.25s). Strictly reserves shutdownHACriticalReserve (13.0s) so
//     hung pre-fence waits can never starve Tier 2.
//   - Tier 2 (max 13.0s == 13.0s reserve, 24 budgeted steps, #20351/#20723):
//     HA-critical fail-closed & ownership release core — transit close (0.15s),
//     rg_active clear (0.55s, #19093), Kea stop (2.5s, #6787), kernel
//     proxy-ARP/NDP withdraw (0.2s, #19324), planned-shutdown resign (0.1s,
//     #18540), RA clear/withdraw (0.15s), direct VIP removal (0.15s), DHCPv6-PD
//     stop (0.15s), VRRP stop (0.25s), cluster stop (0.25s), session-sync flush
//     (0.35s), FRR writer stops (pin-retry 0.1s + ipmon 0.1s + LB 0.1s + EVPN
//     exporter 0.15s) + FRR stop (2.5s, #19083), policy scheduler latch/cancel
//   - bounded join (0.1s, #5308/#8526), CNI unix/ports stop (0.15s + 0.3s),
//     final stats (0.1s), dataplane Close/Teardown (4.25s — covers full
//     2s+2s+Kill userspace helper stop), NIC-journal finish (0.15s, #19808),
//     and reset helper state sweep (0.2s, fail-closed dirty mark if
//     dataplane-stop timed out, #10769).
//   - Tier 3 (remainder of 17.0s): best-effort background worker joins, SNMP,
//     NetFlow v9 / IPFIX exporters (bounded O(1), never 3*N s), feeds, RPM,
//     archive timer, event engine, alarms, LLDP, host-tunable / RSS restore,
//     and final syslog drain (#16083).
const (
	shutdownTotalBudget   = 17 * time.Second
	shutdownSystemdMargin = 2 * time.Second

	// Tier 1: Pre-fence quiesce caps (sum = 4.0s).
	shutdownDHCPQuiesceCap  = 500 * time.Millisecond
	shutdownApplyDrainCap   = applyCloseoutDrainTimeout // 2.5s
	shutdownRunWGJoinCap    = 750 * time.Millisecond
	shutdownIpsecCaptureCap = 250 * time.Millisecond
	shutdownTier1Max        = shutdownDHCPQuiesceCap + shutdownApplyDrainCap + shutdownRunWGJoinCap + shutdownIpsecCaptureCap

	// shutdownHACriticalReserve is guaranteed to remain when entering Tier 2.
	shutdownHACriticalReserve = shutdownTotalBudget - shutdownTier1Max // 13.0s

	// Tier 2: HA-critical fail-closed, failover resign, ownership release,
	// session sync flush, FRR cleanup (#19083), CNI/LB/EVPN teardown, hitless
	// NIC-journal handoff (#19808), and dataplane/helper stop
	// (all 24 Tier-2 steps sum to 13.0s == shutdownHACriticalReserve, #20351/#20723).
	shutdownTransitCloseCap     = 150 * time.Millisecond
	shutdownRGClearCap          = 550 * time.Millisecond
	shutdownKeaStopCap          = 2500 * time.Millisecond
	shutdownProxyARPWithdrawCap = 200 * time.Millisecond
	shutdownResignCap           = 100 * time.Millisecond
	shutdownRAStopCap           = 150 * time.Millisecond
	shutdownDirectVIPCap        = 150 * time.Millisecond
	shutdownDHCPv6PDStopCap     = 150 * time.Millisecond
	shutdownVRRPStopCap         = 250 * time.Millisecond
	shutdownClusterStopCap      = 250 * time.Millisecond
	shutdownSessionSyncCap      = 350 * time.Millisecond
	shutdownPinRetryStopCap     = 100 * time.Millisecond
	shutdownIPMonStopCap        = 100 * time.Millisecond
	shutdownLBStopCap           = 100 * time.Millisecond
	shutdownEVPNExporterStopCap = 150 * time.Millisecond
	shutdownFRRStopCap          = 2500 * time.Millisecond
	shutdownSchedulerStopCap    = 100 * time.Millisecond
	shutdownCNIUnixStopCap      = 150 * time.Millisecond
	shutdownCNIPortsStopCap     = 300 * time.Millisecond
	shutdownFinalStatsCap       = 100 * time.Millisecond
	shutdownDataplaneStopCap    = 4250 * time.Millisecond
	shutdownNICJournalCap       = 150 * time.Millisecond
	shutdownResetSweepCap       = 125 * time.Millisecond
	shutdownResetDirtyCap       = 75 * time.Millisecond
	shutdownTier2Max            = shutdownTransitCloseCap +
		shutdownRGClearCap +
		shutdownKeaStopCap +
		shutdownProxyARPWithdrawCap +
		shutdownResignCap +
		shutdownRAStopCap +
		shutdownDirectVIPCap +
		shutdownDHCPv6PDStopCap +
		shutdownVRRPStopCap +
		shutdownClusterStopCap +
		shutdownSessionSyncCap +
		shutdownPinRetryStopCap +
		shutdownIPMonStopCap +
		shutdownLBStopCap +
		shutdownEVPNExporterStopCap +
		shutdownFRRStopCap +
		shutdownSchedulerStopCap +
		shutdownCNIUnixStopCap +
		shutdownCNIPortsStopCap +
		shutdownFinalStatsCap +
		shutdownDataplaneStopCap +
		shutdownNICJournalCap +
		shutdownResetSweepCap +
		shutdownResetDirtyCap

	// Tier 3: Best-effort background worker joins, telemetry exporters,
	// host-tunable / RSS restore, and final syslog drain.
	shutdownRoutingCloseCap     = 500 * time.Millisecond
	shutdownFlowRetryStopCap    = 400 * time.Millisecond
	shutdownAggregatorStopCap   = 400 * time.Millisecond
	shutdownIPsecRebindStopCap  = 400 * time.Millisecond
	shutdownSNMPStopCap         = 400 * time.Millisecond
	shutdownPCPStopCap          = 300 * time.Millisecond
	shutdownFlowExportStopCap   = 500 * time.Millisecond
	shutdownIPFIXExportStopCap  = 500 * time.Millisecond
	shutdownBMPStopCap          = 300 * time.Millisecond
	shutdownFeedsStopCap        = 300 * time.Millisecond
	shutdownTailscaleStopCap    = 300 * time.Millisecond
	shutdownRPMStopCap          = 300 * time.Millisecond
	shutdownGeoIPStopCap        = 300 * time.Millisecond
	shutdownArchiveStopCap      = 200 * time.Millisecond
	shutdownEventEngineStopCap  = 400 * time.Millisecond
	shutdownAlarmStopCap        = 200 * time.Millisecond
	shutdownLLDPStopCap         = 300 * time.Millisecond
	shutdownFlowSteeringStopCap = 800 * time.Millisecond
	shutdownTunablesRestoreCap  = 1200 * time.Millisecond
)

// shutdownTier2StepSpec pairs one Tier-2 shutdown step name with its declared
// worst-case cap (#20351). shutdown_tier2_census_20351_test.go AST-verifies
// 1:1 parity between this table and every step executed between the Tier-2
// and Tier-3 headers in runShutdownSequence.
type shutdownTier2StepSpec struct {
	name string
	cap  time.Duration
}

var shutdownTier2StepCaps = []shutdownTier2StepSpec{
	{name: "transit-close", cap: shutdownTransitCloseCap},
	{name: "rg-active-clear", cap: shutdownRGClearCap},
	{name: "kea-shutdown", cap: shutdownKeaStopCap},
	{name: "proxy-arp-withdraw", cap: shutdownProxyARPWithdrawCap},
	{name: "cluster-resign", cap: shutdownResignCap},
	{name: "ra-stop", cap: shutdownRAStopCap},
	{name: "direct-vip-remove", cap: shutdownDirectVIPCap},
	{name: "dhcpv6-pd-rg-remove", cap: shutdownDHCPv6PDStopCap},
	{name: "vrrp-stop", cap: shutdownVRRPStopCap},
	{name: "cluster-stop", cap: shutdownClusterStopCap},
	{name: "session-sync-stop", cap: shutdownSessionSyncCap},
	{name: "pin-retry-stop", cap: shutdownPinRetryStopCap},
	{name: "ipmon-stop", cap: shutdownIPMonStopCap},
	{name: "lb-stop", cap: shutdownLBStopCap},
	{name: "evpn-exporter-stop", cap: shutdownEVPNExporterStopCap},
	{name: "frr-stop", cap: shutdownFRRStopCap},
	{name: "policy-scheduler-stop", cap: shutdownSchedulerStopCap},
	{name: "cni-unix-stop", cap: shutdownCNIUnixStopCap},
	{name: "cni-ports-stop", cap: shutdownCNIPortsStopCap},
	{name: "dataplane-final-stats", cap: shutdownFinalStatsCap},
	{name: "dataplane-stop", cap: shutdownDataplaneStopCap},
	{name: "nic-journal-finish", cap: shutdownNICJournalCap},
	{name: "reset-helper-state-sweep", cap: shutdownResetSweepCap},
	{name: "reset-handoff-dirty", cap: shutdownResetDirtyCap},
}

// clampBudget returns the duration a shutdown step may spend: at most stepCap
// and never more than remaining. Non-positive remaining or stepCap returns 0.
func clampBudget(remaining, stepCap time.Duration) time.Duration {
	if remaining <= 0 || stepCap <= 0 {
		return 0
	}
	if stepCap > remaining {
		return remaining
	}
	return stepCap
}

// shutdownBudget tracks the single wall-clock deadline shared across every step
// of runShutdownSequence (#19108).
type shutdownBudget struct {
	total    time.Duration
	deadline time.Time
	observer func(step string, completed bool)
}

func newShutdownBudget(total time.Duration, observer func(step string, completed bool)) *shutdownBudget {
	if total <= 0 {
		total = shutdownTotalBudget
	}
	return &shutdownBudget{
		total:    total,
		deadline: time.Now().Add(total),
		observer: observer,
	}
}

func (b *shutdownBudget) remaining() time.Duration {
	rem := time.Until(b.deadline)
	if rem < 0 {
		return 0
	}
	return rem
}

// scaleCap returns nominal unchanged in production (total == shutdownTotalBudget),
// and scales it proportionally when a unit test injects a shorter total budget.
func (b *shutdownBudget) scaleCap(nominal time.Duration) time.Duration {
	if nominal <= 0 {
		return 0
	}
	if b.total == shutdownTotalBudget {
		return nominal
	}
	scaled := time.Duration(float64(nominal) * (float64(b.total) / float64(shutdownTotalBudget)))
	if scaled <= 0 {
		return time.Millisecond
	}
	return scaled
}

// stepBudget returns the clamped wall-clock allowance for one step, preserving
// nominalReserve for higher-priority steps that follow it.
func (b *shutdownBudget) stepBudget(nominalCap, nominalReserve time.Duration) time.Duration {
	avail := b.remaining() - b.scaleCap(nominalReserve)
	return clampBudget(avail, b.scaleCap(nominalCap))
}

func (b *shutdownBudget) observe(step string, completed bool) {
	if b.observer != nil {
		b.observer(step, completed)
	}
}

// runStep executes fn bounded by stepBudget(nominalCap, nominalReserve).
func (b *shutdownBudget) runStep(name string, nominalCap, nominalReserve time.Duration, fn func()) bool {
	return b.runStepWithDuration(name, b.stepBudget(nominalCap, nominalReserve), fn)
}

// runStepWithDuration executes fn bounded by an already-computed duration dur.
// When dur <= 0, it skips the blocking wait and returns false so the overall
// sequence cannot overrun its deadline.
func (b *shutdownBudget) runStepWithDuration(name string, dur time.Duration, fn func()) bool {
	if dur <= 0 {
		slog.Warn("shutdown: skipping step because shutdown budget is exhausted",
			"step", name, "remaining", b.remaining(), "issue", "#19108")
		b.observe(name, false)
		return false
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	timer := time.NewTimer(dur)
	defer timer.Stop()
	select {
	case <-done:
		b.observe(name, true)
		return true
	case <-timer.C:
		slog.Warn("shutdown: step exceeded its budget; proceeding to next step",
			"step", name, "budget", dur, "remaining", b.remaining(), "issue", "#19108")
		b.observe(name, false)
		return false
	}
}

// waitGroupWithBudget joins wg up to budget, abandoning the wait (not the
// exiting process) if budget expires (#19108).
func waitGroupWithBudget(wg *sync.WaitGroup, name string, budget time.Duration) bool {
	if wg == nil {
		return true
	}
	if budget <= 0 {
		slog.Warn("shutdown: skipping WaitGroup join because shutdown budget is exhausted",
			"step", name, "issue", "#19108")
		return false
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(budget)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		slog.Warn("shutdown: timed out waiting on WaitGroup; proceeding to next step",
			"step", name, "timeout", budget, "issue", "#19108")
		return false
	}
}

func newShutdownApplyContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), applyCloseoutDrainTimeout)
}

// slogShutdownDrainTimeout bounds the orderly drain of the async syslog
// writer at daemon exit (#16083 fold): queued records get at most this budget
// (further clamped to the remaining shutdownTotalBudget, #19108) to reach a
// healthy collector before the remaining backlog is dropped and counted.
const slogShutdownDrainTimeout = 2 * time.Second

// shutdownSlogHandlerWithBudget drains the async system-syslog writer within
// budget and closes its clients (#16083 fold, #19108). Without it, process
// exit silently discarded records Handle had already accepted — neither
// delivered nor counted. Nil-safe (handler never installed on early-abort
// paths before PHASE 1).
func (d *Daemon) shutdownSlogHandlerWithBudget(budget time.Duration) {
	if d.slogHandler == nil {
		return
	}
	if budget < 0 {
		budget = 0
	}
	d.slogHandler.ShutdownTimeout(budget)
}

// controlShutdownBounder is implemented by a dataplane runtime that can bound
// its own control-socket round trips once a stop has begun (#8526). The
// userspace runtime does: it holds its manager mutex across a control round
// trip whose reachable deadline is 67s, which is 3.35x this unit's
// TimeoutStopSec=20.
//
// It is an OPTIONAL interface rather than a method on RuntimeDataPlane because
// the bound is a property of the userspace helper's socket transport, not of
// every backend — but that makes the assertion below silent when it stops
// matching, so pkg/daemon asserts the concrete userspace types against this
// interface at compile time in daemon_control_shutdown_8526_test.go.
type controlShutdownBounder interface{ BeginControlShutdown() }

// runShutdownSequence performs ordered, priority-tiered post-run teardown under
// one shared wall-clock budget (shutdownTotalBudget = 17s < TimeoutStopSec=20,
// #19108):
//
//   - Tier 0: instant signal/apply/control-socket/DHCP/RPM/event-engine/rebind
//     cancel latches (non-blocking, 0s);
//   - Tier 1: bounded pre-fence quiesce (DHCP recompile join, applySem drain,
//     run wg.Wait, IPsec capture divert removal), strictly reserving
//     shutdownHACriticalReserve (13.0s);
//   - Tier 2: HA-critical fail-closed actions (transit close, rg_active clear,
//     Kea stop, kernel proxy-ARP/NDP withdraw), planned-shutdown resign,
//     RA/VIP/VRRP/cluster/session-sync teardown, FRR cleanup (#19083), policy
//     scheduler latch/cancel + bounded join, and dataplane Close/Teardown
//     (4.25s) + fail-closed reset helper sweep (13.0s worst-case sum ==
//     shutdownHACriticalReserve);
//   - Tier 3: best-effort background worker joins, SNMP, flow/IPFIX exporters,
//     feeds, RPM, archive timer, event engine, alarms, LLDP, host-tunable / RSS
//     restore, and final syslog drain.
//
// The ordering is load-bearing (see the per-step comments). Extracted from Run()
// so the 1690-LOC lifecycle stays reviewable (#4662 Increment 1). Returns runErr
// unchanged.
func (d *Daemon) runShutdownSequence(shutdownApplyCtx context.Context, wg *sync.WaitGroup, stop func(), runErr error) error {
	budget := newShutdownBudget(d.shutdownBudgetOverride, d.shutdownStepObserver)

	// Clamp the shared apply-semaphore context to Tier 1's drain cap (and any
	// tighter deadline the caller already supplied) so a wedged apply cannot
	// consume the HA-critical reserve (#17014, #19108).
	if drainCap := budget.stepBudget(shutdownApplyDrainCap, shutdownHACriticalReserve); drainCap > 0 {
		var cancel context.CancelFunc
		shutdownApplyCtx, cancel = context.WithTimeout(shutdownApplyCtx, drainCap)
		defer cancel()
	} else {
		var cancel context.CancelFunc
		shutdownApplyCtx, cancel = context.WithCancel(shutdownApplyCtx)
		cancel()
		defer cancel()
	}

	// ── TIER 0: INSTANT GUARDS & NON-BLOCKING CANCEL LATCHES (0s) ───────
	// #16801: absorb any second SIGTERM/SIGINT for the WHOLE sequence.
	// Installed BEFORE stop() so the stop()->guard gap is never exposed;
	// released on return. SIGKILL (TimeoutStopSec) remains the only hard stop.
	stopGuard := guardShutdownSignals()
	defer stopGuard()
	// #8621 / #19324: latch proxy-ARP shutdown and stop answering ARP for
	// source-NAT pool addresses FIRST so no unjoined apply or re-assert tick
	// can restart responders or re-install kernel NTF_PROXY entries during
	// teardown.
	d.proxyARPShuttingDown.Store(true)
	d.stopProxyARPResponders()
	// #19582: non-blocking PCP shutdown latch in Tier 0; socket close + worker
	// drain run bounded in Tier 3 so Tier 0 stays instant.
	d.pcpShuttingDown.Store(true)
	d.cgnatShuttingDown.Store(true)

	// #2926 / #6788: fence background applies FIRST, then bound control I/O,
	// latch DHCP quiesce and non-blocking cancel latches for autonomous
	// background producers, and cancel any in-flight apply.
	d.fenceBackgroundApplies()

	// #8526: bound the dataplane control socket FIRST, ahead of everything
	// below, because waits in this function can be blocked by a goroutine
	// holding the userspace manager mutex across a 67s control round trip.
	if b, ok := d.dataplane().(controlShutdownBounder); ok {
		b.BeginControlShutdown()
	}

	// #6788 / #19108: latch DHCP quiesce and disarm its 2s debounce timer
	// non-blockingly now (QuiesceBegin, NOT StopAll — preserves management NIC
	// addresses). The in-flight recompile callback join runs bounded in Tier 1
	// after applyCancel below so a parked callback unwinds cleanly.
	if d.dhcp != nil {
		d.dhcp.QuiesceBegin()
	}

	// #19596: non-blockingly reject new ephemeral RIB API mutations in Tier 0;
	// d.routing.Close() withdraws leased routes and releases the netlink handle
	// in Tier 3 after run-wg (API server), pin-retry, and dataplane stop finish.
	if d.routing != nil {
		d.routing.BeginEphemeralShutdown()
	}

	// #19108: non-blockingly cancel autonomous background producers BEFORE
	// Tier 2 begins so Tier 2's own VIP/FRR/dataplane teardown cannot trip
	// RPM -> eventEngine -> commitAndApply, ipmon FRR writes, IPsec rebind
	// applySem acquisitions, or NAT pool alarm sampling mid-shutdown. Their
	// goroutine joins remain bounded in Tier 3.
	if d.rpm != nil {
		d.rpm.Cancel()
	}
	if d.eventEngine != nil {
		d.eventEngine.BeginShutdown()
	}
	d.cancelIPsecRebindLoop()
	d.cancelIPsecPeerFailoverLoop()
	d.cancelNATPoolAlarm()
	d.cancelInFlightArchives()
	d.cancelFlowSteering()
	d.cancelBMPNonBlocking()
	if d.evpnExporter != nil {
		d.evpnExporter.Cancel()
	}
	if d.evpnMirror != nil {
		d.evpnMirror.Cancel()
	}
	if d.mplsWatcher != nil {
		d.mplsWatcher.Cancel()
	}
	d.beginCNIShutdown()
	d.cancelK8sReconcilerNonBlocking()

	if d.applyCancel != nil {
		d.applyCancel()
	}

	// ── TIER 1: BOUNDED PRE-FENCE QUIESCE (MAX 4.0s; RESERVES 13.0s) ────
	// Join any DHCP lease-change callback that was already in flight when
	// QuiesceBegin latched (#6788/#17018), bounded so a wedged callback cannot
	// starve Tier 2 (#19108).
	if d.dhcp != nil {
		dhcpOK := d.dhcp.WaitRecompileTimeout(budget.stepBudget(shutdownDHCPQuiesceCap, shutdownHACriticalReserve))
		if !dhcpOK {
			slog.Warn("shutdown: timed out waiting for in-flight DHCP lease callback; proceeding to teardown",
				"issue", "#19108")
		}
		budget.observe("dhcp-quiesce-wait", dhcpOK)
	}

	if d.applyCancel != nil {
		// #5643 (M35): drain applySem so an in-flight promoted apply completes
		// its bounded nft/login host-authorization closeout before teardown.
		if d.hasApplyLock() {
			if permit, err := d.acquireApplyForShutdown(shutdownApplyCtx); permit.Held() {
				permit.Release()
				budget.observe("apply-sem-drain", true)
			} else {
				slog.Warn("shutdown: timed out draining in-flight apply before teardown; "+
					"host-authorization closeout may be incomplete", "err", err)
				budget.observe("apply-sem-drain", false)
			}
		}
	}

	// Cancel context to stop background goroutines, then join bounded by Tier 1's
	// cap so a hung run goroutine cannot starve the HA fail-closed block (#5681, #19108).
	stop()
	wgOK := waitGroupWithBudget(wg, "run-wg", budget.stepBudget(shutdownRunWGJoinCap, shutdownHACriticalReserve))
	budget.observe("run-wg", wgOK)

	// #9506 S5: remove the kernel divert before closing transit / capture actors.
	// Runs after joined background loops so no new apply can stage a generation.
	budget.runStep("ipsec-capture", shutdownIpsecCaptureCap, shutdownHACriticalReserve, func() {
		d.shutdownIpsecCapture()
	})

	// ── TIER 2: HA-CRITICAL & FAIL-CLOSED CORE (GUARANTEED RESERVE) ─────
	//
	// Every HA-critical and fail-closed action runs BEFORE non-critical
	// background worker joins, telemetry exporters, SNMP, feeds, RPM, LLDP,
	// and host-tunable / RSS restoration (#9035, #19108). Because Tier 1
	// reserves shutdownHACriticalReserve (13.0s) and Tier 2's step caps sum to
	// 13.0s == 13.0s, every step in this tier is guaranteed its full allowance
	// even if every pre-fence wait hung.
	cfg := d.store.ActiveConfig()
	haMode := cfg != nil && cfg.Chassis.Cluster != nil
	hitless := !haMode // standalone = hitless by default
	if haMode && cfg.Chassis.Cluster.HitlessRestart {
		hitless = true // operator explicitly opted in
	}

	// #9686 / #10643: close kernel transit before detaching/closing the
	// dataplane (fail-closed HA stop and standalone stop; HA hitless-restart
	// leaves kernel-transit sysctls/barrier untouched while the peer takes over
	// via resign/priority-0 and userspace Close() stops the helper, #19101).
	if !hitless || !haMode {
		reason := "HA fail-closed stop: closing kernel transit before the dataplane detach"
		if !haMode {
			reason = "standalone stop: closing kernel transit before the dataplane close"
		}
		budget.runStep("transit-close", shutdownTransitCloseCap, 0, func() {
			d.markDataplaneNotArmed("shutdown", reason)
		})
	}

	// In HA fail-closed mode, clear rg_active and publish its inactive state to
	// the helper immediately, so the helper stops forwarding our RGs even if
	// subsequent cleanup steps hang (#9035, #19093). Zero the Go-owned watchdog
	// store as well. #2114: one snapshot for the whole HA-clear block.
	if rt := d.dataplane(); !hitless && rt != nil && cfg.Chassis.Cluster != nil {
		slog.Info("HA shutdown: clearing rg_active for all RGs")
		rgBudget := budget.stepBudget(shutdownRGClearCap, 0)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), rgBudget)
		defer cancel()
		rgAllOK := true
		for _, rg := range cfg.Chassis.Cluster.RedundancyGroups {
			err := runHAShutdownUpdate(shutdownCtx, func(ctx context.Context) error {
				return rt.HA().SetRGActive(ctx, rg.ID, false)
			})
			if err != nil {
				rgAllOK = false
				slog.Warn("failed to clear rg_active on shutdown", "rg", rg.ID, "err", err)
			}
			err = runHAShutdownUpdate(shutdownCtx, func(ctx context.Context) error {
				return rt.HA().SetHAWatchdog(ctx, rg.ID, 0)
			})
			if err != nil {
				rgAllOK = false
				slog.Warn("failed to clear ha_watchdog on shutdown", "rg", rg.ID, "err", err)
			}
		}
		budget.observe("rg-active-clear", rgAllOK)
	}

	// #6787: STOP THE KEA UNITS BEFORE RELINQUISHING OWNERSHIP (cluster mode only).
	// Placed after rg_active clear and strictly before resign, VRRP priority-0,
	// and cluster heartbeat stop so both nodes never serve DHCP simultaneously.
	if haMode && d.dhcpServer != nil {
		budget.runStep("kea-shutdown", shutdownKeaStopCap, 0, func() {
			if err := d.dhcpServer.Shutdown(); err != nil {
				slog.Warn("shutdown: failed to stop the DHCP server units — this "+
					"node may keep answering DHCP while the peer serves the same "+
					"segment", "err", err)
			} else {
				slog.Info("shutdown: DHCP server stopped before relinquishing ownership")
			}
		})
	}

	// #19357: latch directVIPShuttingDown non-blockingly (0s, #19108) BEFORE
	// cluster-resign and ra-stop so an unjoined watchClusterEvents goroutine
	// observing resign events cannot re-add VIPs/link-locals, re-start RA
	// senders across ra-stop, schedule announcements, or fire static-NHT
	// re-evals during Tier-2 teardown (even if RedundancyGroups is empty,
	// directVIPMu is contended, or later step budgets are tight).
	d.beginDirectVIPShutdown()

	// #19324: withdraw kernel NTF_PROXY (proxy-ARP/proxy-NDP) entries and
	// drive per-interface proxy_arp / proxy_ndp sysctls back to 0 BEFORE
	// relinquishing ownership (cluster-resign / VRRP stop) so this node stops
	// answering NS/ARP for NAT addresses before the peer takes over. Runs
	// after Tier 1 drained applySem and joined run-wg (and with
	// proxyARPShuttingDown latched in Tier 0), covering HA fail-closed, HA
	// hitless-restart (which still resigns RGs and removes VIPs), and
	// standalone stops (consistent with stopProxyARPResponders and transit
	// close).
	if d.hasKernelProxyARPToWithdraw(cfg) {
		budget.runStep("proxy-arp-withdraw", shutdownProxyARPWithdrawCap, 0, func() {
			d.withdrawKernelProxyARPOnShutdown(cfg)
		})
	}

	// #18540: HAND EVERY REDUNDANCY GROUP TO THE PEER NOW (after Kea stop and
	// before VIP removal, VRRP stop, and d.cluster.Stop which closes the
	// heartbeat sender). Non-blocking; no-op with no live peer.
	// #19109/#19122: snapshot the exact pre-resign primary RG set synchronously
	// before resigning, and record whether resign handed groups away so
	// frr-stop withdraws owned peerings and IFNAME-class statics only on a
	// peered HA stop (never on a lone-node or standalone stop).
	var (
		preResignOwn    preResignFRROwnership19109
		clusterResigned atomic.Int64
	)
	if haMode && d.cluster != nil {
		preResignOwn = snapshotPreResignFRROwnership19109(d.cluster, cfg)
		budget.runStep("cluster-resign", shutdownResignCap, 0, func() {
			clusterResigned.Store(int64(d.cluster.ResignForPlannedShutdown()))
		})
	}

	// Stop RA senders (silently in cluster mode so we don't withdraw the peer's
	// shared RETH router identity; graceful goodbye in standalone mode). Runs
	// before VRRP/VIP removal so standalone goodbye still has its link-local.
	if d.ra != nil {
		budget.runStep("ra-stop", shutdownRAStopCap, 0, func() {
			if haMode {
				if err := d.ra.Clear(); err != nil {
					slog.Warn("shutdown: failed to silently stop RA senders", "err", err)
				}
			} else if err := d.ra.Withdraw(); err != nil {
				slog.Warn("shutdown: failed to withdraw RA senders", "err", err)
			}
		})
	}

	// Direct-mode: remove VIPs and stable router link-locals under directVIPMu
	// before VRRP/cluster stop, latching directVIPShuttingDown so an unjoined
	// watchClusterEvents goroutine cannot re-add them (#19357).
	if haMode && d.isNoRethVRRP() {
		budget.runStep("direct-vip-remove", shutdownDirectVIPCap, 0, func() {
			for _, rg := range cfg.Chassis.Cluster.RedundancyGroups {
				if rg == nil {
					continue
				}
				d.directShutdownRemoveVIPs(rg.ID)
			}
		})
	}

	// #19359, #20351: remove any RG-owned ProtoDHCPv6PD-stamped LAN addresses
	// in BOTH direct-VIP and VRRP cluster modes (vrrpMgr.Stop only removes
	// VRRP VIPs).
	if haMode && cfg != nil && cfg.Chassis.Cluster != nil {
		budget.runStep("dhcpv6-pd-rg-remove", shutdownDHCPv6PDStopCap, 0, func() {
			for _, rg := range cfg.Chassis.Cluster.RedundancyGroups {
				if rg == nil {
					continue
				}
				d.removeDHCPv6PDAddressesForRG(rg.ID)
			}
		})
	}

	// Stop VRRP manager (removes VIPs, sends priority-0 burst).
	if d.vrrpMgr != nil {
		budget.runStep("vrrp-stop", shutdownVRRPStopCap, 0, func() {
			d.vrrpMgr.Stop()
		})
	}

	// Stop cluster monitor (heartbeats) immediately after VRRP priority-0 so
	// the peer's heartbeat timeout starts promptly instead of being delayed by
	// session-sync Stop below.
	if d.cluster != nil {
		budget.runStep("cluster-stop", shutdownClusterStopCap, 0, func() {
			d.cluster.Stop()
		})
	}

	// Stop session sync (bounded flush + stop so queued session deltas reach the
	// peer without burning 1s+5s of the stop budget).
	if ss := d.getSessionSync(); ss != nil {
		budget.runStep("session-sync-stop", shutdownSessionSyncCap, 0, func() {
			d.stopSyncReadyTimer()
			ss.Stop()
		})
	}

	// Stop FRR writers (probe-pin retry loop #5308 and ip-monitoring actuator;
	// RPM probes were already cancelled in Tier 0) before stopping FRR, then
	// run FRR Stop (kills any in-flight frr-reload.py #1880/#18561 and settles
	// any owed #19083 static NHT rebind).
	pinOK := d.stopPinRetryLoopWithBudget(budget.stepBudget(shutdownPinRetryStopCap, 0))
	budget.observe("pin-retry-stop", pinOK)
	if d.ipmon != nil {
		budget.runStep("ipmon-stop", shutdownIPMonStopCap, 0, func() {
			d.ipmon.Stop()
		})
	}
	if d.lb != nil {
		budget.runStep("lb-stop", shutdownLBStopCap, 0, func() {
			d.stopLBAgentPeerSync()
			d.lb.Stop()
		})
	}
	// #19809, #20351: retire exported local EVPN FDBs in Tier 2 BEFORE frr-stop
	// so FRR withdraws EVPN Type-2 routes cleanly before exiting and no export
	// loop contends with dataplane-stop.
	if d.evpnExporter != nil {
		budget.runStep("evpn-exporter-stop", shutdownEVPNExporterStopCap, 0, func() {
			d.evpnExporter.Stop()
		})
	}
	if d.frr != nil {
		d.clearClusterNull0Verifier19081()
		frrBudget := budget.stepBudget(shutdownFRRStopCap, 0)
		doWithdraw := haMode && clusterResigned.Load() > 0
		budget.runStepWithDuration("frr-stop", frrBudget, func() {
			if doWithdraw {
				// Use a fresh context bounded by frrBudget (never d.applyCancelCtx(),
				// which was cancelled in Tier 0), charging both the synthetic
				// withdrawal renders and vtysh execution to frrBudget.
				frrCtx, frrCancel := context.WithTimeout(context.Background(), frrBudget)
				defer frrCancel()
				withdrawIn := d.buildFRRGracefulShutdownWithdrawInput(cfg, preResignOwn)
				d.frr.StopWithGracefulWithdraw(frrCtx, withdrawIn)
				return
			}
			d.frr.Stop()
		})
	}

	// #5308 / #8526 / #17014 / #19108: ALWAYS latch schedulerStopped and cancel
	// schedulerCancel directly (never skipped even if remaining budget == 0),
	// bounding only schedulerWg.Wait to schedBudget so Run()'s defensive defer
	// is guaranteed to be an immediate no-op.
	schedBudget := budget.stepBudget(shutdownSchedulerStopCap, 0)
	d.shutdownSchedulerJoined.Store(false)
	d.shutdownSchedulerJoinBudget.Store(int64(schedBudget))
	d.shutdownSchedulerBudgetArmed.Store(true)
	d.stopPolicySchedulerLoopWithContext(shutdownApplyCtx)
	d.shutdownSchedulerBudgetArmed.Store(false)
	budget.observe("policy-scheduler-stop", d.shutdownSchedulerJoined.Load())

	// #19808, #20351: stop CNI Unix listener and (on non-hitless exit) detach
	// ephemeral CNI pod ports & routes BEFORE dataplane teardown and
	// routing-close, reserving Tier-2 budget for final-stats, dataplane-stop,
	// hitless NIC journal finish, and reset sweep.
	resetReserve := time.Duration(0)
	if d.isResetting() {
		resetReserve = shutdownResetSweepCap + shutdownResetDirtyCap
	}
	journalReserve := time.Duration(0)
	if hitless {
		journalReserve = shutdownNICJournalCap
	}
	cniReserve := shutdownFinalStatsCap + shutdownDataplaneStopCap + journalReserve + resetReserve
	if d.hasActiveCNIUnixSocket() {
		budget.runStep("cni-unix-stop", shutdownCNIUnixStopCap, cniReserve, func() {
			d.stopCNIUnixSocket()
		})
	}
	if d.hasActiveCNIManager() {
		budget.runStep("cni-ports-stop", shutdownCNIPortsStopCap, cniReserve, func() {
			d.stopCNIPorts(hitless)
		})
	}

	// #2114: second snapshot for final-stats + Close/Teardown (plan §5.3 rule 5).
	dataplaneStopped := true
	if rt := d.dataplane(); rt != nil {
		if ready, ok := rt.(dataplaneReadyProbe); ok {
			budget.runStep("dataplane-final-stats", shutdownFinalStatsCap, 0, func() {
				logFinalStats(ready, rt.Telemetry())
			})
		}
		dataplaneStopped = budget.runStep("dataplane-stop", shutdownDataplaneStopCap, journalReserve+resetReserve, func() {
			if hitless {
				// Hitless: preserve pinned BPF maps and XDP links instead of
				// tearing them down (#9847); on the userspace dataplane, Close()
				// still stops the helper so transit pauses (#19101).
				if err := rt.Close(); err != nil {
					slog.Error("hitless shutdown degraded: BPF state not preserved", "err", err)
				} else {
					slog.Info("hitless shutdown: preserving BPF state")
				}
			} else {
				// Fail-closed: tear down all pinned BPF state.
				slog.Info("HA shutdown: tearing down BPF state")
				rt.Teardown()
			}
		})
	}
	if hitless {
		// #19808, #20351: stamp the hitless handoff marker in Tier 2 under a
		// budgeted step so a slow fsync cannot overrun Tier 2 or starve reset
		// cleanup, while staying inside the guaranteed Tier-2 reserve.
		journalBudget := budget.stepBudget(shutdownNICJournalCap, resetReserve)
		budget.runStepWithDuration("nic-journal-finish", journalBudget, func() {
			jCtx, jCancel := context.WithTimeout(context.Background(), journalBudget)
			defer jCancel()
			d.finishNICJournalOnShutdown(jCtx, true)
		})
	}

	// #10769 d05-F6 / #19108 / #20723: on a reset shutdown, remove the helper's
	// final state file ONLY once the helper is proven stopped. If dataplane-stop
	// timed out, or if reset-helper-state-sweep itself timed out or was skipped
	// due to budget exhaustion, mark the reset handoff dirty inside a bounded
	// Tier-2 step so a stalled filesystem read/fsync cannot overrun the
	// shutdown envelope.
	if d.isResetting() {
		dirtyReason := ""
		if !dataplaneStopped {
			slog.Error("reset shutdown: dataplane/helper stop timed out; helper may still recreate its state file — marking reset handoff dirty (#10769, #19108)")
			dirtyReason = configstore.ResetHandoffReasonHelper + ": dataplane stop timed out during shutdown"
			budget.observe("reset-helper-state-sweep", false)
		} else {
			sweepOK := budget.runStep("reset-helper-state-sweep", shutdownResetSweepCap, shutdownResetDirtyCap, func() {
				d.removeResetHelperStateAfterStop(cfg)
			})
			if !sweepOK {
				slog.Error("reset shutdown: helper state sweep timed out or skipped; marking reset handoff dirty (#10769, #19108)")
				dirtyReason = configstore.ResetHandoffReasonHelper + ": helper state sweep timed out or skipped during shutdown"
			}
		}
		if dirtyReason != "" {
			dirtyBudget := budget.stepBudget(shutdownResetDirtyCap, 0)
			if dirtyBudget < 50*time.Millisecond {
				// #19108/#20723: preserve a bounded minimum floor (<= shutdownResetDirtyCap)
				// so fast local fsync still lands even when an earlier step exhausted the
				// budget or a test injected a tiny total budget, while a blocked durable
				// writer remains strictly capped inside the shutdown envelope.
				dirtyBudget = min(shutdownResetDirtyCap, 50*time.Millisecond)
			}
			budget.runStepWithDuration("reset-handoff-dirty", dirtyBudget, func() {
				if derr := markResetHandoffDirtyFn(dirtyReason); derr != nil {
					slog.Error("reset shutdown: cannot mark reset handoff dirty", "err", derr)
				}
			})
		} else {
			budget.observe("reset-handoff-dirty", true)
		}
	}

	// ── TIER 3: BEST-EFFORT BACKGROUND WORKERS, TELEMETRY & CLEANUP ─────
	//
	// Every step below draws strictly from whatever remains of shutdownTotalBudget.
	// Once the budget is exhausted, remaining non-critical waits are skipped so
	// the process exits cleanly before systemd's TimeoutStopSec=20 SIGKILL.

	// #19596: withdraw all leased ephemeral routes, stop tunnel keepalives,
	// and release the routing manager's netlink handle once API mutations,
	// pin-retry, and dataplane teardown have finished.
	if d.routing != nil {
		budget.runStep("routing-close", shutdownRoutingCloseCap, 0, func() {
			if err := d.routing.Close(); err != nil {
				slog.Warn("shutdown: routing manager close returned error", "err", err)
			}
		})
	}

	// #9166: stop flow-export build retry before tearing down exporters.
	flowRetryOK := d.stopFlowExportRetryLoopWithBudget(budget.stepBudget(shutdownFlowRetryStopCap, 0))
	budget.observe("flow-export-retry-stop", flowRetryOK)

	// #5523 C179-093: cancel + join the session-aggregation flush goroutine
	// (before event/syslog teardown so its #5313 final flush still has a sink)
	// and join the IPsec DHCP-rebind retry loop (already cancelled in Tier 0).
	aggOK := d.stopAggregatorWithBudget(budget.stepBudget(shutdownAggregatorStopCap, 0))
	budget.observe("aggregator-stop", aggOK)
	rebindOK := d.stopIPsecRebindLoopWithBudget(budget.stepBudget(shutdownIPsecRebindStopCap, 0))
	budget.observe("ipsec-rebind-stop", rebindOK)
	failoverOK := d.stopIPsecPeerFailoverLoopWithBudget(budget.stepBudget(shutdownIPsecRebindStopCap, 0))
	budget.observe("ipsec-peer-failover-stop", failoverOK)

	// Stop the SNMP agent + link-state trap monitor (#3967).
	budget.runStep("snmp-teardown", shutdownSNMPStopCap, 0, func() {
		d.teardownSNMP()
	})

	// Stop the PCP UDP listener and join its goroutines (#19582).
	budget.runStep("pcp-stop", shutdownPCPStopCap, 0, func() {
		d.stopPCP()
		d.stopCGNAT()
	})

	// Clean up flow exporters (O(1) bounded per family, never 3*N s across N groups).
	budget.runStep("flow-exporter-stop", shutdownFlowExportStopCap, 0, func() {
		d.stopFlowExporter()
	})
	budget.runStep("ipfix-exporter-stop", shutdownIPFIXExportStopCap, 0, func() {
		d.stopIPFIXExporter()
	})

	// Stop the RFC 7854 BMP provenance receiver (#19579).
	budget.runStep("bmp-stop", shutdownBMPStopCap, 0, func() {
		d.stopBMP()
	})
	// Stop K8s reconciler and finish NIC journal in separate bounded legs (#19808, #20272).
	budget.runStep("k8s-stop", shutdownRoutingCloseCap, 0, func() {
		d.stopK8sReconciler()
	})
	if !hitless {
		budget.runStep("nicjournal-finish", shutdownRoutingCloseCap, 0, func() {
			njCtx, njCancel := context.WithTimeout(context.Background(), shutdownRoutingCloseCap)
			defer njCancel()
			d.finishNICJournalOnShutdown(njCtx, false)
		})
	}

	// Clean up dynamic address feeds.
	if d.feeds != nil {
		budget.runStep("feeds-stop", shutdownFeedsStopCap, 0, func() {
			d.feeds.StopAll()
		})
	}

	// Stop native Tailscale background punt/map loop and deregister ephemeral nodes (#19578).
	budget.runStep("tailscale-stop", shutdownTailscaleStopCap, 0, func() {
		d.stopTailscale(shutdownTailscaleStopCap)
	})

	// Join RPM probe goroutines (contexts & callbacks already cancelled in Tier 0).
	if d.rpm != nil {
		budget.runStep("rpm-stop", shutdownRPMStopCap, 0, func() {
			d.rpm.StopAll()
		})
	}
	if d.geoip != nil {
		budget.runStep("geoip-close", shutdownGeoIPStopCap, 0, func() {
			d.geoip.Close()
		})
	}

	// Stop the periodic configuration-archival timer (#4078).
	budget.runStep("archive-timer-stop", shutdownArchiveStopCap, 0, func() {
		d.stopArchiveTimer()
	})

	// Join event-options workers & account abandoned actions (already cancelled in Tier 0).
	if d.eventEngine != nil {
		budget.runStep("event-engine-close", shutdownEventEngineStopCap, 0, func() {
			d.eventEngine.Close()
		})
	}

	// #2079/#2114 / #10025: join NAT-pool alarm monitor (already cancelled in
	// Tier 0) and stop the clock-skew alarm monitor.
	budget.runStep("alarms-stop", shutdownAlarmStopCap, 0, func() {
		d.stopAndDiscardNATPoolAlarm()
		d.stopAndDiscardClockSkewAlarm()
	})

	// Clean up LLDP.
	if d.lldpMgr != nil {
		budget.runStep("lldp-stop", shutdownLLDPStopCap, 0, func() {
			d.lldpMgr.Stop()
		})
	}
	// Clean up EVPN FDB mirror (#19576; loop already cancelled in Tier 0).
	if d.evpnMirror != nil {
		budget.runStep("evpn-mirror-stop", shutdownLLDPStopCap, 0, func() {
			d.evpnMirror.Stop()
		})
	}
	// Clean up live AF_MPLS netlink route watcher (#19810; loop already cancelled in Tier 0).
	if d.mplsWatcher != nil {
		budget.runStep("mpls-watcher-stop", shutdownLLDPStopCap, 0, func() {
			d.mplsWatcher.Stop()
		})
	}

	// Stop hardware flow-steering balancer and remove daemon-managed ntuple rules (#19108).
	flowSteerOK := d.stopFlowSteeringWithBudget(budget.stepBudget(shutdownFlowSteeringStopCap, 0))
	budget.observe("flow-steering-stop", flowSteerOK)

	// #801 B2 / #7619 / #17014: restore host-scope tunables and RSS tables
	// within the remaining budget so a hung ethtool cannot trigger SIGKILL.
	budget.runStep("restore-step0-tunables", shutdownTunablesRestoreCap, 0, func() {
		d.restoreStep0TunablesOnShutdownWithContext(shutdownApplyCtx)
	})

	slog.Info("shutdown complete")
	// #16083 fold / #19108: drain queued system-syslog records last, passing
	// the exact clamped budget to both runStepWithDuration and ShutdownTimeout.
	// When remaining == 0, skip without calling ShutdownTimeout(0) synchronously
	// (Close() sleeps up to 100ms per client).
	if d.slogHandler != nil {
		slogBudget := budget.stepBudget(slogShutdownDrainTimeout, 0)
		if slogBudget > 0 {
			budget.runStepWithDuration("slog-drain", slogBudget, func() {
				d.shutdownSlogHandlerWithBudget(slogBudget)
			})
		} else {
			slog.Warn("shutdown: skipping syslog drain because shutdown budget is exhausted",
				"remaining", budget.remaining(), "issue", "#19108")
			budget.observe("slog-drain", false)
		}
	}
	return runErr
}

// removeResetHelperStateAfterStop sweeps the userspace helper's effective
// state file after a factory-reset shutdown stopped the helper. The helper
// writes that file unconditionally on loop exit — after the wipe already
// erased it — so without this sweep the shutdown recreates the just-erased
// tenant snapshot. The path resolves exactly as at spawn (operator override
// or default), so a configured path outside /run/xpf is covered too. Any
// sweep/verify failure marks the handoff dirty (never a silent warn): the
// RPC already reported success, so residue must gate N+1 provisioning.
func (d *Daemon) removeResetHelperStateAfterStop(cfg *config.Config) {
	path := dpuserspace.StateFilePathForConfig(cfg)
	if path == "" {
		return
	}
	if err := sweepResetHelperStateVerified(path); err != nil {
		slog.Error("reset shutdown: helper state sweep failed; marking reset handoff dirty",
			"path", path, "err", err)
		if derr := configstore.MarkResetHandoffDirty(fmt.Sprintf(configstore.ResetHandoffReasonHelper+": helper state sweep failed: %v", err)); derr != nil {
			slog.Error("reset shutdown: cannot mark reset handoff dirty", "err", derr)
		}
	}
}

func runHAShutdownUpdate(ctx context.Context, update func(context.Context) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		done <- update(ctx)
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}
