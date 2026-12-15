// Package daemon implements the xpf daemon lifecycle.
package daemon

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/cli"
	"github.com/psaab/xpf/pkg/coalesce"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/dhcprelay"
	"github.com/psaab/xpf/pkg/feeds"
	"github.com/psaab/xpf/pkg/fwdstatus"
	"github.com/psaab/xpf/pkg/geoip"
	"github.com/psaab/xpf/pkg/ipmon"
	"github.com/psaab/xpf/pkg/lb"
	"github.com/psaab/xpf/pkg/lldp"
	"github.com/psaab/xpf/pkg/logging"
	"github.com/psaab/xpf/pkg/osident"
	"github.com/psaab/xpf/pkg/rpm"
)

// buildRuntimeDataPlane selects the userspace-native Boot() path for the
// default and explicit userspace selections, and falls through to
// dataplane.NewRuntimeDataPlane for every other type. After #1476
// (legacy eBPF retirement) and #1527 (DPDK Phase 2), the only
// operator-facing cases on the fall-through branch are the two
// retirement-error sentinels: explicit "dataplane-type ebpf" →
// ErrEBPFBackendRetired, and "dataplane-type dpdk" →
// ErrDPDKBackendRetired. Unknown/custom types and any future
// registry-backed types also flow through the same default branch
// and surface the legacy factory's error (including "unknown
// dataplane type") verbatim.
//
// Keeping the legacy branch routed through the dataplane factory
// preserves both retirement sentinel handlings unchanged AND
// preserves the existing AST canary in
// pkg/dataplane/retirement_boundary_canary_test.go
// (TestDaemonRuntimeEntryPointUsesRuntimeDataPlane) that requires
// daemon_run.go to reference dataplane.NewRuntimeDataPlane.
//
// This helper MUST stay in daemon_run.go for the canary above. Do not
// split into a separate file in pkg/daemon/ without updating the canary.
//
// #1520 (sub-#1451 S5): userspace daemon construction no longer detours
// through the runtime backend registry. The registry entry is retained
// as a compatibility / test seam (see pkg/dataplane/userspace/manager.go
// init()).
func buildRuntimeDataPlane(dpType string) (dataplane.RuntimeDataPlane, error) {
	switch dataplane.EffectiveType(dpType) {
	case dataplane.TypeUserspace:
		return dpuserspace.Boot(), nil
	default:
		return dataplane.NewRuntimeDataPlane(dpType)
	}
}

// bootAlarmNotice stores one #16016 unkeyed-authority notice until the
// event reader can send it. The hook runs during manager construction, before
// either event-reader startup path below has created its sink.
type bootAlarmNotice struct {
	severity int
	message  string
}

// bootAlarmReplay serializes the nil-reader queue and the readiness handoff.
// The queue exists only while a daemon is waiting for its event reader; the
// normal live path forwards synchronously without creating goroutines.
var bootAlarmReplay = struct {
	sync.Mutex
	pending map[*Daemon][]bootAlarmNotice
}{pending: make(map[*Daemon][]bootAlarmNotice)}

// setEventReader publishes the daemon's event sink and replays any boot-time
// authority notices in generation order. Holding the same lock used by
// forwardBootAlarm prevents a later notice from overtaking the queued prefix.
func (d *Daemon) setEventReader(er *logging.EventReader) {
	if d == nil || er == nil {
		return
	}
	bootAlarmReplay.Lock()
	d.eventReader = er
	for _, notice := range bootAlarmReplay.pending[d] {
		er.ForwardLogMsg(notice.severity, notice.message)
	}
	delete(bootAlarmReplay.pending, d)
	bootAlarmReplay.Unlock()
}

// forwardBootAlarm queues a boot notice until setEventReader publishes the
// sink, then forwards each notice synchronously. This avoids dropping or
// reordering short-lived fire-and-forget callbacks during startup.
func (d *Daemon) forwardBootAlarm(severity int, message string) {
	if d == nil {
		return
	}
	bootAlarmReplay.Lock()
	if d.eventReader == nil {
		bootAlarmReplay.pending[d] = append(bootAlarmReplay.pending[d],
			bootAlarmNotice{severity: severity, message: message})
		bootAlarmReplay.Unlock()
		return
	}
	d.eventReader.ForwardLogMsg(severity, message)
	bootAlarmReplay.Unlock()
}

// Run starts the daemon and blocks until shutdown.
//
// The singleton lease acquired by New is the process's first gate: a
// Daemon without it (a struct-literal construction) is refused before
// ANY startup mutation — in particular before the first-apply marker
// clear below, which would otherwise delete a LIVE owner's marker
// (#15085 A54-02). A New-constructed Daemon always carries the lease;
// New itself fails closed when another xpfd already holds it.
func (d *Daemon) Run(ctx context.Context) error {
	if d.daemonLockLease == nil {
		return fmt.Errorf("%w; use the 'cli' binary for remote commands, or 'systemctl restart xpfd' to restart the daemon (no singleton lock held)", ErrDaemonAlreadyRunning)
	}
	lease := d.daemonLockLease
	d.daemonLockLease = nil
	defer lease.release()
	// d.daemonCtx is the RAW parent (production: context.Background) for the
	// long-lived background goroutines and the dataplane/cluster runtimes. The
	// shutdown sequence tears those down EXPLICITLY and needs them LIVE during
	// teardown (logFinalStats via dp.Telemetry, the HA rg_active clear via
	// dp.HA()), so it is deliberately kept SEPARATE from — and never replaced by
	// — the shutdown-signal context below (#5807).
	d.daemonCtx = ctx
	// #10751 R7-A: a new process has installed nothing yet — drop any
	// first-apply marker from a dead predecessor so `ensure` cannot
	// mistake its frozen tables for current ownership of this process.
	clearHostInboundFirstApplyMarker()

	// #5807: capture the shutdown signals BEFORE the mutating startup phases
	// (config load / interface naming / manager init / dataplane setup). A
	// SIGTERM — or a daemon-mode SIGINT — that arrives DURING startup then
	// cancels this context instead of the process taking its default action
	// (immediate kill, no deferred cleanup): runStartupOrAbort below aborts the
	// remaining phases and runs the ordered teardown for whatever was already
	// initialized, so a signal mid-startup no longer strands partially-applied
	// links / routes / FRR / IPsec / DHCP / HA / dataplane state with none of
	// the fencing steady-state shutdown performs. The signal set matches the
	// pre-#5807 late install: interactive mode catches only SIGTERM (the CLI
	// keeps SIGINT for Ctrl-C command cancellation), daemon mode catches both.
	// `ctx` is reassigned to this signal context and carries through every later
	// phase, the apply-cancel context, and the main wait exactly as the old
	// PHASE 4 install did.
	// #15084: capture SIGHUP as an ignored no-op alongside the shutdown
	// set. Nothing else in the process notified or ignored SIGHUP, so the
	// default action killed xpfd with no shutdown sequence and systemd
	// scored the death clean (no Restart=on-failure revival). Installed
	// at the same TOP-of-Run point so a HUP during startup is inert too.
	// Stopped on every Run return via this defer; runShutdownSequence's
	// own stop() below only releases the shutdown-signal context.
	stopSIGHUP := ignoreSIGHUP()
	defer stopSIGHUP()
	ctx, stop := startupSignalContext(ctx)
	defer stop()
	// #16801: runShutdownSequence installs a second-signal guard
	// (guardShutdownSignals) before it calls stop() and releases it
	// on return, so a second SIGTERM/SIGINT during wg.Wait and the
	// fail-closed block is absorbed instead of killing xpfd. Run
	// needs no guard state of its own: the sequence owns the guard
	// for exactly its own lifetime, and return paths that never
	// reach the sequence never call stop() while exposed (the
	// deferred stop above still holds the NotifyContext capture).

	var shutdownApplyCtx context.Context
	var cancelShutdownApply context.CancelFunc
	shutdownApplyContext := func() context.Context {
		if shutdownApplyCtx == nil {
			shutdownApplyCtx, cancelShutdownApply = newShutdownApplyContext()
		}
		return shutdownApplyCtx
	}
	// #5308: guarantee the two daemonCtx-bound background loops (policy
	// scheduler + RPM probe-pin retry) are cancelled + joined even when Run
	// returns WITHOUT reaching runShutdownSequence — an early-error return
	// (config load / manager init / dataplane setup) or an embedded library
	// caller whose ctx cancels. On the normal path runShutdownSequence has
	// already stopped both (idempotent / nil-safe), so these defers are no-ops
	// there; they only do real work on the return paths that skip it. Both loops
	// may be started during initManagers' boot apply below, so registering the
	// defers here covers every subsequent return.
	defer d.stopPinRetryLoop()
	defer func() {
		shutdownApplyCtx := shutdownApplyContext()
		defer cancelShutdownApply()
		d.stopPolicySchedulerLoopWithContext(shutdownApplyCtx)
	}()
	// #5523 C179-093: the aggregator flush goroutine and the IPsec DHCP-rebind
	// retry loop are also started during the boot apply below and are NOT
	// covered by the run WaitGroup, so guarantee they are cancelled + joined on
	// every Run return — including the early-error / embedded-caller paths that
	// skip runShutdownSequence. On the normal path runShutdownSequence stops
	// and latches all of them first (#19108), so these defers fast-path return
	// immediately even if a wedged loop timed out during the bounded sequence.
	defer d.stopIPsecRebindLoop()
	defer d.stopIPsecPeerFailoverLoop() // #19368
	defer d.stopFlowExportRetryLoop()   // #9166
	defer d.stopFlowSteering()
	defer d.stopAggregator()
	defer d.stopBMP()                        // #19579
	defer d.clearClusterNull0Verifier19081() // #19081
	d.startPolicySchedulerLoopLocked()

	// WaitGroup for coordinated shutdown of background goroutines. Declared here
	// (before the mutating phases) so the #5807 startup-abort path can hand it to
	// runShutdownSequence; no goroutine is added until PHASE 5, so an early-abort
	// wg.Wait() is a no-op.
	var wg sync.WaitGroup

	// Wrap the default slog handler to support system syslog forwarding.
	// Syslog clients are added later when config is applied.
	d.slogHandler = logging.NewSyslogSlogHandler(slog.Default().Handler())
	slog.SetDefault(slog.New(d.slogHandler))

	slog.Info("starting xpf daemon",
		"config", d.opts.ConfigFile,
		"pid", os.Getpid())

	// Register the daemon-owned commit-confirmed timeout rollback executor
	// (#1922 Item 1a). Wiring it here — at daemon init, before any commit can
	// be issued — covers ALL commit-confirmed paths (gRPC/REST/remote-cli
	// service mode as well as the interactive in-process CLI), not just the
	// interactive shell. The executor acquires d.applySem then runs store
	// promotion + dataplane re-apply atomically; see executeConfirmedRollback.
	d.store.SetRollbackExecutor(d.executeConfirmedRollback)
	d.store.SetFirstCommitConfirmedHook(d.clearBootstrapLifelineNetwork)

	// Register the #1922 Item 4 protected-set resolver so the dataplane
	// reconcile (compileZones unmanaged strip) never brings down the
	// management lifeline / fxp0, even on an empty/absent/rolled-back
	// config. The resolver lives in the reconcile path (config-independent);
	// it reads the persisted PCI-keyed lifeline record + the (optional)
	// `system management-interface` leaf. Set even in NoDataplane mode is
	// harmless (the compiler is not exercised there).
	dataplane.SetProtectedInterfaceResolver(d.resolveProtectedInterfaces)
	// #16582: the dataplane zone compile must not re-up a GRE tunnel a
	// keepalive runner is holding down. d.routing is not constructed
	// until phase 3, so the resolver reads it lazily on each compile;
	// a nil routing manager (NoDataplane/test paths) answers not-held.
	// The keepalive runner also re-downs an externally re-upped link
	// on its next dead tick, so this is the fast path, not the only
	// defence.
	dataplane.SetTunnelHeldDownResolver(func(linuxName string) bool {
		if d.routing == nil {
			return false
		}
		return d.routing.TunnelHeldDown(linuxName)
	})

	// ===== PHASES 1-4: mutating startup, cancellable via the signal ctx (#5807) =====
	// Each phase mutates real host / manager / dataplane state. runStartupOrAbort
	// checks the shutdown-signal context BEFORE each phase, so a SIGTERM (or
	// daemon-mode SIGINT) that arrives partway through skips the remaining phases
	// and runs the ordered teardown for whatever was already initialized (every
	// runShutdownSequence step nil-guards its manager, so a partial init tears
	// down cleanly) — then Run returns the non-nil abort error rather than
	// proceeding into steady state. A PLAIN phase error keeps the historical
	// path: return the error and let the deferred loop stops (#5308) run.
	var configFailClosed bool
	var durableRollbackFilesystemTeardownDone bool
	// Phase order is LOAD-BEARING: reset-handoff-reconcile MUST precede
	// config-load-bootstrap so dirty-handoff repair runs before any
	// bootstrap promotion can import N+1 config (#10769 d05-F6 R1); it
	// also stays before the dataplane (and helper) starts so a dirty
	// flag gets its repair sweep while no live writer exists yet.
	// Order pinned by TestStartupPhasesReconcileBeforeBootstrap.
	phases := []startupPhase{
		{"reset-handoff-reconcile", func(context.Context) error {
			d.reconcileResetHandoffAtBoot()
			return nil
		}},
		{"config-load-bootstrap", func(context.Context) error {
			var e error
			configFailClosed, e = d.loadAndBootstrapConfig()
			return e
		}},
		{"interface-naming", func(context.Context) error {
			// #10751/B2: a barrier-gate refusal aborts startup before any
			// link activation; systemd backoff retries until protection
			// is available. Bootstrap lifeline naming never refuses.
			return d.setupInterfaceNaming()
		}},
		{"manager-init", func(context.Context) error {
			return d.initManagers(configFailClosed)
		}},
		{"durable-first-commit-teardown", func(context.Context) error {
			durableRollbackFilesystemTeardownDone = d.teardownRecoveredFirstCommitBeforeDataplane()
			return nil
		}},
		// #9615: after manager-init so the feed manager exists; an alarm only,
		// never a refusal to keep the recovered window armed.
		{"recovered-confirm-preflight", func(context.Context) error {
			d.checkRecoveredConfirmTarget()
			return nil
		}},
		{"dataplane-setup", func(context.Context) error {
			return d.setupDataplaneAndInitialConfig()
		}},
		{"durable-first-commit-dataplane-teardown", func(context.Context) error {
			d.completeRecoveredFirstCommitTeardown(durableRollbackFilesystemTeardownDone)
			return nil
		}},
	}
	eventBuf, startupErr := d.runStartupWithEventBuffer(ctx, phases, func(abortErr error) error {
		return d.runShutdownSequence(shutdownApplyContext(), &wg, stop, abortErr)
	})
	if startupErr != nil {
		return startupErr
	}
	// The gate's periodic kernel-truth census starts after startup has completed
	// and remains joined through the normal shutdown WaitGroup. Writer events
	// may wake it sooner, but never replace this tick.
	d.startTransitGateLoop(ctx, &wg)
	d.startIpsecSupervisorLoop(ctx, &wg)

	// #2926: dedicated apply-abort context. A child of the signal context
	// captured at the top of Run, so a real daemon stop (SIGTERM, plus SIGINT in
	// daemon mode)
	// cancels an in-flight commit/remediation apply at its next coarse
	// boundary (applyConfigLocked C1/C2/C3) instead of blocking termination
	// behind netlink + an FRR reload + a Rust control-socket sync. It is kept
	// SEPARATE from d.daemonCtx: d.daemonCtx stays the (production-uncancelled,
	// context.Background) parent of the long-lived background goroutines —
	// flow-export/IPFIX relays, RPM probe-pin retry, the policy scheduler,
	// cluster comms, and the dp.Start dataplane runtime — which the shutdown
	// sequence below tears down EXPLICITLY and which the orderly teardown
	// (logFinalStats through dp.Telemetry, the HA rg_active clear through
	// dp.HA()) still needs live. applyCancelCtx() returns this context; only
	// the commit/sync/confirmed-commit applies route through it. The boot /
	// DHCP / feed applies and executeConfirmedRollback still pass
	// context.Background() unconditionally so they always run to completion.
	d.applyCancelContext, d.applyCancel = context.WithCancel(ctx)
	defer d.applyCancel()

	// The event buffer was created before the startup phases so events emitted
	// during config loading are retained. It is shared between the event reader
	// and CLI.

	// (wg is declared at the top of Run so the #5807 startup-abort path can pass
	// it to runShutdownSequence.)

	// NOTE: session sync dp wiring + sweep start moved into startClusterComms
	// goroutine to avoid race: d.sessionSync is created asynchronously.

	// ===== PHASE 5: Background-service starts + HTTP/gRPC API =====
	// Start background services if dataplane is loaded
	var er *logging.EventReader
	if rt := d.dataplane(); rt != nil {
		// StartFIBSync is a no-op on every in-tree backend: eBPF
		// resolves FIB queries via bpf_fib_lookup in-kernel and the
		// userspace AF_XDP runtime wraps that no-op through the
		// legacy adapter.  Call site retained for backends that
		// need a userspace route populator (DPDK had one; retired
		// in #1527 / #1525).
		// fibSyncStarter is a no-op on both in-tree backends
		// (kernel bpf_fib_lookup handles FIB resolution); the probe
		// is retained for forward compatibility (a future backend
		// may need a userspace route populator).
		if starter, ok := rt.(fibSyncStarter); ok {
			starter.StartFIBSync(ctx)
		}

		// #17155: the pkg/conntrack GC sweep is retired. On the only
		// constructible runtime (userspace) SkipSweep was always true,
		// so the sweep body never ran; session expiry is owned by the
		// helper's per-worker GC and deletes are synced via the session
		// delta/event paths, not GC callbacks.

		// #8607: keep the persistent-NAT SHOW table populated.
		//
		// It is started HERE, beside where the retired GC used to sit
		// (#17155: the retired GC's never-run sweep was the reason this is needed), and NOT from cluster-comms wiring where the
		// #8121 lease PUSH loop lives. That loop is gated on being RG master,
		// which is right for a peer push and wrong for an operator table: a
		// standalone box with a persistent-NAT pool would keep the empty table
		// this exists to fix. The refresher is a no-op on any backend that
		// cannot export leases, so binding it to the run path costs nothing on
		// the others.
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.runPersistentNatShowRefreshLoop(ctx)
		}()

		evSrc, evErr := rt.Telemetry().NewEventSource()
		if evErr != nil {
			slog.Warn("failed to create event source", "err", evErr)
		}
		if evSrc != nil {
			er = logging.NewEventReader(evSrc, eventBuf)
			wg.Add(1)
			go func() {
				defer wg.Done()
				er.Run(ctx)
			}()

			// Wire ring buffer callback for near-real-time session sync.
			if d.getSessionSync() != nil {
				er.AddCallback(func(rec logging.EventRecord, raw []byte) {
					if rec.Type != "SESSION_OPEN" {
						return
					}
					if d.cluster == nil || !d.cluster.IsLocalPrimaryAny() {
						return
					}
					// Snapshot the session-sync object once per event (#4958)
					// so the connection check and both queue calls operate on
					// the same instance a concurrent comms restart cannot nil
					// between reads.
					ss := d.getSessionSync()
					if ss == nil || !ss.IsConnected() {
						return
					}
					if len(raw) < 56 {
						return
					}
					// #2114: one dataplane snapshot per event (plan §5.3
					// rule 7) — the closure runs on the event-reader
					// goroutine long after this block published it.
					rt := d.dataplane()
					if rt == nil {
						return
					}
					proto := raw[53]
					af := raw[55]
					if af == dataplane.AFInet6 {
						var key dataplane.SessionKeyV6
						copy(key.SrcIP[:], raw[8:24])
						copy(key.DstIP[:], raw[24:40])
						key.SrcPort = binary.BigEndian.Uint16(raw[40:42])
						key.DstPort = binary.BigEndian.Uint16(raw[42:44])
						key.Protocol = proto
						if val, err := rt.Sessions().GetV6(key); err == nil && val.IsReverse == 0 {
							if ss.ShouldSyncSessionV6(val) {
								ss.QueueSessionV6(key, val)
							}
						}
					} else {
						var key dataplane.SessionKey
						copy(key.SrcIP[:], raw[8:12])
						copy(key.DstIP[:], raw[24:28])
						key.SrcPort = binary.BigEndian.Uint16(raw[40:42])
						key.DstPort = binary.BigEndian.Uint16(raw[42:44])
						key.Protocol = proto
						if val, err := rt.Sessions().GetV4(key); err == nil && val.IsReverse == 0 {
							if ss.ShouldSyncSessionV4(val) {
								ss.QueueSessionV4(key, val)
							}
						}
					}
				})
			}

			// Set up syslog clients before publishing readiness, so replayed
			// boot alarms reach the configured sink rather than an empty reader.
			if cfg := d.store.ActiveConfig(); cfg != nil {
				d.applySyslogConfig(er, cfg)
			}
			d.setEventReader(er)

			// Start NetFlow v9 + IPFIX exporters if configured (#2075).
			// This post-EventReader block is load-bearing: the earlier
			// boot applyConfig ran before d.eventReader existed, so the
			// apply-path reconcileFlowExporters no-op'd. This call is
			// what first starts the exporters at boot; later commits go
			// through the apply path.
			if cfg := d.store.ActiveConfig(); cfg != nil {
				d.reconcileFlowExporters(cfg)
			}

			// Set up flow traceoptions if configured
			if cfg := d.store.ActiveConfig(); cfg != nil {
				d.applyFlowTrace(cfg, er)
			}
		}
		if er == nil {
			if _, ok := rt.(userspaceEventStreamProvider); ok {
				er = logging.NewEventReader(nil, eventBuf)
				cfg := d.store.ActiveConfig()
				if cfg != nil {
					d.applySyslogConfig(er, cfg)
				}
				d.setEventReader(er)
				if cfg != nil {
					d.reconcileFlowExporters(cfg)
					d.applyFlowTrace(cfg, er)
				}
			}
		}

		if _, ok := rt.(userspaceEventStreamProvider); ok && d.cluster == nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				d.runUserspaceEventStream(ctx)
			}()
		}

		// #2079: start the NAT source pool-utilization-alarm monitor HERE —
		// after the dataplane cell and d.eventReader are both fully assigned above — so the
		// monitor goroutine's sampler (reads the cell) and emitter (reads
		// d.eventReader) never race with their initialization. Slow (10s) loop
		// over the helper's last-applied NAT pool snapshot; raises/clears
		// `show security alarms` entries with hysteresis and emits one
		// structured RT_NAT syslog line per transition. (The whole block is
		// gated on a non-NoDataplane dataplane being present.)
		//
		// #2114: route through maybeStartNATPoolAlarm, which gates on
		// !inBootstrap() in addition to a constructed dataplane. In bootstrap
		// mode the dataplane object exists (published) but is not armed, and
		// the bootstrap-exit path may clear the cell on an arm failure;
		// launching the sampler here would race that write. The monitor is
		// instead started in runBootstrapExitStartup once the dataplane is
		// armed. On a normal (non-bootstrap) boot the gate passes and the
		// monitor starts here exactly as before.
		d.maybeStartNATPoolAlarm()
	}

	// Even without a dataplane/event source, retain a sink-capable reader so
	// manager-origin boot alarms buffered before this point reach local logs.
	// No Run goroutine is needed: this reader has no source, and alarm delivery
	// is an explicit Emit into its configured writers.
	if er == nil {
		er = logging.NewEventReader(nil, eventBuf)
		if cfg := d.store.ActiveConfig(); cfg != nil {
			d.applySyslogConfig(er, cfg)
		}
		d.setEventReader(er)
	}
	// #10025: start the daemon-resident clock monitor independently of the
	// dataplane gate; it samples the local chrony reference before fabric auth
	// can fail and remains useful in NoDataplane mode.
	d.maybeStartClockSkewAlarm()

	// Start cluster heartbeat + sync after event fanout is initialized.
	// This avoids an HA startup race where runUserspaceEventStream wires a
	// decode-only fallback callback before d.eventReader exists.
	if d.cluster != nil {
		d.startClusterComms(ctx)
	}

	// Reconcile DHCP clients for interfaces configured with dhcp/dhcpv6.
	// The startup applyConfig above already reconciled them (#1793), so
	// this is normally a no-op; it is kept as a safety net to preserve
	// the documented ordering guarantee: clients run only after BPF load
	// + config compile, so HOST_INBOUND_DHCP flags are active before
	// DHCP packets start flowing.
	if !d.opts.NoDataplane {
		if cfg := d.store.ActiveConfig(); cfg != nil {
			d.reconcileDHCPClients(cfg)
		}
	}

	// Construct the dynamic-address feed manager UNCONDITIONALLY (#5036) — even
	// when no feed servers are configured at boot — and reconcile it against
	// the active config. Before this the manager was built only if boot-time
	// feed servers existed and Apply was never re-invoked, so a feed server
	// added (or removed/edited) on a later commit was silently ignored until
	// restart: a deny policy bound to the new feed armed with zero prefixes
	// (fail-open). ensureFeedManager makes d.feeds non-nil so the day-2
	// reconcile path (reconcileFeeds, wired into applyConfigLocked) can start
	// the producers; reconcileFeeds here does the initial hash-gated Apply for
	// a config that already declares feed servers.
	if cfg := d.store.ActiveConfig(); cfg != nil {
		d.ensureFeedManager()
		d.reconcileFeeds(cfg)
	}
	d.startDNSAddressRefresher()

	// RPM probes are started by the hash-gated reconcileRPM step inside
	// the startup applyConfig above (#1827); this safety net covers the
	// no-dataplane path where the startup apply may have run before
	// d.daemonCtx-dependent wiring settled.
	if cfg := d.store.ActiveConfig(); cfg != nil {
		d.reconcileRPM(cfg)
	}

	// Start LLDP if configured. The Manager is always created here (not gated
	// on a non-nil/enabled LLDP config), mirroring d.dhcpRelay above: the
	// d.lldpMgr pointer is then written exactly once, at boot, so the lock-free
	// reads on the gRPC / CLI `show lldp neighbors` handler goroutines never
	// race a day-2 commit (#2372 finding 3 — a lazy day-2 reassignment would be
	// a data race on the pointer). reconcileLLDP is the single source of truth
	// for LLDP start/stop/reconfigure: it runs here at boot and again on every
	// day-2 commit from applyConfigLocked, so a config change to `protocols
	// lldp` takes effect without a daemon restart, and it only ever calls
	// Apply()/Stop() on this already-constructed manager.
	d.lldpMgr = lldp.New()
	d.initEVPNMirror()
	d.initMPLSWatcher()
	if cfg := d.store.ActiveConfig(); cfg != nil {
		d.reconcileLLDP(cfg)
		d.reconcileEVPNMirror(cfg)
		d.reconcileMPLSWatcher(cfg)
	}

	// Event-options engine safety net. The engine was already constructed and
	// its RPM callback registered earlier (initEventEngine, before probes
	// started, #3755), and the boot applyConfig reconciled the policy set via
	// applyConfigLocked step 17. This mirrors the reconcileRPM/reconcileLLDP
	// boot safety nets above: it covers the bootstrap-mode path where the boot
	// applyConfig was suppressed, so a bootstrap-exit still loads any policies.
	// reconcileEventOptions is idempotent (Apply reconciles state), so a repeat
	// on the normal path is harmless (#3752).
	if cfg := d.store.ActiveConfig(); cfg != nil {
		d.reconcileEventOptions(cfg)
	}

	// Start DHCP relay. The Manager is always created (not gated on a
	// non-nil relay config) so the apply pipeline (reconcileDHCPRelay,
	// #2348) can start a relay added on a day-2 commit and stop one
	// removed — Apply diffs desired-vs-running and a nil config stops all
	// relays. The relay goroutines bind to d.daemonCtx (== ctx here) so
	// they outlive each apply call and are torn down only at daemon stop.
	d.dhcpRelay = dhcprelay.NewManager()
	// #2456: gate the upstream relay-forward on this node's VRRP/cluster MASTER
	// state for the relay interface's redundancy group. On a shared client
	// segment both the master and the backup receive the client broadcast;
	// without this gate BOTH relay it upstream (duplicate relayed requests with
	// different per-node giaddrs). The gate is read per packet, so a backup that
	// becomes master starts relaying immediately. Standalone / non-RG-owned
	// interfaces always relay (the gate returns true).
	d.dhcpRelay.SetMasterGate(d.relayMasterGateOpen)
	// Boot goes through the SAME reconcile the day-2 commit path uses (#9406)
	// rather than calling Apply directly. Apply needs an interface-name
	// resolver wired for the config being applied, and two call sites is two
	// places to forget it — the boot one being the one that matters, since a
	// box that boots with a relay configured never sees a commit. d.daemonCtx
	// is already set (line 72) and is the ctx this call passed anyway.
	if cfg := d.store.ActiveConfig(); cfg != nil {
		if err := d.reconcileDHCPRelay(cfg); err != nil {
			return fmt.Errorf("reconcile DHCP relay on boot: %w", err)
		}
	}

	// Port mirroring
	if cfg := d.store.ActiveConfig(); cfg != nil && cfg.ForwardingOptions.PortMirroring != nil {
		for name, inst := range cfg.ForwardingOptions.PortMirroring.Instances {
			slog.Info("Port mirroring configured", "instance", name, "input", inst.Input, "output", inst.Output)
		}
	}

	// Start the SNMP agent if configured (#3967). This is the FIRST start; it
	// runs regardless of config-only / bootstrap mode (unlike the boot
	// applyConfig, which is gated on !NoDataplane and suppressed in bootstrap)
	// so the agent serves even in degraded modes, matching pre-#3967 behavior.
	// The agent + link-state monitor are bound to a lifetime context derived
	// from d.daemonCtx (via startSNMPLocked) and torn down explicitly at
	// shutdown (teardownSNMP), NOT on this run WaitGroup. Setting snmpBootReady
	// hands day-2 lifecycle changes over to reconcileSNMP (applyConfigLocked):
	// an earlier boot apply left the start gated on snmpBootReady==false so the
	// boot apply and this block never double-start.
	d.snmpReconMu.Lock()
	if cfg := d.store.ActiveConfig(); snmpEnabled(cfg) {
		// Record the running-config hash only if the listener actually bound.
		// A discarded bind failure would otherwise leave SNMP down while state
		// says "applied", so a later identical commit no-ops forever (#5110);
		// leaving the hash unrecorded lets the next commit retry the bind.
		if err := d.startSNMPLocked(cfg); err != nil {
			slog.Error("SNMP agent failed to start at boot; a later commit will retry", "err", err)
		} else {
			d.snmpHash, d.snmpHashSet = snmpConfigHash(cfg), true
		}
	}
	d.snmpBootReady = true
	d.snmpReconMu.Unlock()

	// Start periodic neighbor resolution to keep ARP entries warm for
	// known forwarding targets (DNAT pools, gateways, address-book hosts).
	// Without this, bpf_fib_lookup returns NO_NEIGH when ARP expires,
	// causing cold-start delays or connection failures for return traffic.
	if !d.opts.NoDataplane {
		if cfg := d.store.ActiveConfig(); cfg != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				d.runPeriodicNeighborResolution(ctx)
			}()
			// #1197: kernel-as-authority neighbor listener.
			// Subscribes to RTM_NEWNEIGH/DELNEIGH and triggers
			// snapshot regen on forwarding-relevant changes.
			wg.Add(1)
			go func() {
				defer wg.Done()
				d.neighborListener(ctx)
			}()
			// #7437: kernel route listener. Closes the learned-route
			// staleness window #7409 left — the helper FIB was only
			// republished on a commit or an ipmon actuation, so a route
			// the kernel learned in between still resolved NoRoute and
			// took the unadjudicated reinject. Marks only; the bounded
			// republish is pkg/coalesce's, because a per-event full
			// snapshot replace under BGP churn would starve session
			// installs on the shared control socket.
			wg.Add(1)
			go func() {
				defer wg.Done()
				d.routeListener(ctx, coalesce.New(d.actuateLearnedRouteRefresh))
			}()
		}

		// #9848: keep the transit gate synchronized with kernel device
		// unregisters that happen outside ApplyConfig. The subscription is
		// always on for an armed dataplane, independent of SNMP and HA; its
		// post-subscribe re-read also repairs notification gaps after ENOBUFS.
		d.startTransitGateLinkWatch(ctx, &wg)
		// #11446: RX VLAN stripping can re-enable after a driver reset without
		// an ApplyConfig; audit every configured VLAN parent on link-up and
		// periodically, detaching an unsafe XDP bind behind the transit fence.
		d.startRxVlanAuditLoop(ctx, &wg)

		// #2197 item 2: always-on proxy-ARP/NDP re-assert. Started
		// unconditionally (independent of ActiveConfig at start, which it
		// re-reads each tick) so a non-commit link cycle that re-defaults
		// the per-interface proxy_arp/proxy_ndp sysctl self-heals within
		// proxyARPReassertInterval. The reconcile is a no-op when no
		// proxy-arp entries are configured, so the loop is cheap on configs
		// that do not use proxy-arp. It covers BOTH standalone and cluster
		// modes (reconcileRGStateLoop is cluster-only; monitorLinkState is
		// SNMP-gated).
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.proxyARPReassertLoop(ctx)
		}()
	}

	// #6793: the always-on retry owner for an RA sender whose ASYNCHRONOUS conn
	// open failed. Started unconditionally, alongside the proxy-ARP re-assert
	// and for the same reason: standalone applies RA only from a config apply
	// and reconcileRGStateLoop is cluster-only, so a boot-time bind failure
	// otherwise left the interface silent until an operator happened to commit.
	// The loop is free when every sender opened (its gate is a map walk over
	// live senders), so it costs nothing on configs that do not use RA.
	wg.Add(1)
	go func() {
		defer wg.Done()
		d.raDeadSenderReassertLoop(ctx)
	}()

	// #16773: the standalone PD-renewal RA owner. Started unconditionally
	// (it only wakes on nudgeStandaloneRARenew from a content-identical
	// lease renewal and is digest-gated, so it costs nothing otherwise);
	// without it a fixed-lifetime PD renewal never reaches any RA applier
	// in standalone mode and the live sender omits the LAN PIO at the first
	// lease's valid expiry while the delegation is still held.
	wg.Add(1)
	go func() {
		defer wg.Done()
		d.standaloneRARenewLoop(ctx)
	}()

	// #6802: the always-on retry owner for a FAILED host-inbound conntrack
	// revocation. Started unconditionally, alongside the proxy-ARP and RA
	// re-assert loops and for the same reason: no ticker under pkg/daemon
	// re-runs applyConfig / applyHostInboundFilter / the flush, so before this
	// the only re-attempt was the next externally-triggered apply. The gate is a
	// single atomic pointer load, so the loop is free on a node whose
	// revocations have all succeeded.
	wg.Add(1)
	go func() {
		defer wg.Done()
		d.hostInboundConntrackReassertLoop(ctx)
	}()

	// #6803: the always-on retry owner for a management listener whose serve
	// loop exited unexpectedly. Started unconditionally, alongside the proxy-ARP
	// and RA re-assert loops and for the same reason: the ONLY caller of
	// reconcileWebManagement is applyConfigLocked, so before this the endpoint
	// came back only when an operator happened to commit — on a box whose
	// management API had just died, which is the box they can no longer reach to
	// commit from. The gate is a state read on the reconciler, so the loop is
	// free on a node whose listeners are healthy and a no-op with no reconciler
	// at all.
	wg.Add(1)
	go func() {
		defer wg.Done()
		d.mgmtListenerReassertLoop(ctx)
	}()

	// #6791: the always-on retry owner for a fabric IPVLAN overlay whose
	// creation failed. Started unconditionally, alongside the proxy-ARP and RA
	// re-asserts and for the same reason: BOTH standalone and cluster nodes
	// create fab0/fab1 only from a config apply, whose in-line retry gives up
	// after five seconds, so a boot-time netlink failure (a parent NIC still
	// being renamed after a power cycle) otherwise left the node with no
	// cluster heartbeat and no session-sync transport until an operator
	// happened to commit. It also covers the post-XSK-bind (OnXSKBound)
	// reconcile, which runs after the apply has returned and so cannot report
	// failure to the commit at all. The gate is one netlink name lookup per
	// configured fab device, so it costs nothing on a healthy node and nothing
	// at all on a config with no fabric interfaces.
	wg.Add(1)
	go func() {
		defer wg.Done()
		d.fabricIPVLANReassertLoop(ctx)
	}()

	// #9813: the same recovery shape for routing-instance interface-LIST
	// members. Step 0a and the #6805 late pass bind them, and both run only
	// from a config apply, so a member netdev re-created outside an apply (a
	// driver re-probe, a VF reset) or unbound out of band (`ip link set
	// nomaster`) forwards in the DEFAULT table until the next apply of any
	// kind. Started unconditionally beside the loop above; its gate is one
	// netlink name lookup per configured member plus one per instance VRF, and
	// nothing at all on a config with no routing instances.
	wg.Add(1)
	go func() {
		defer wg.Done()
		d.riMemberVRFReassertLoop(ctx)
	}()

	// #11448: fxp/em management interfaces have no owner that reasserts their
	// vrf-mgmt membership between applies. A driver reset or out-of-band
	// `nomaster` can otherwise leave management leases and routes in the main
	// table until the next commit. Healthy interfaces draw only link lookups;
	// drift is rebound and its management routes refreshed.
	wg.Add(1)
	go func() {
		defer wg.Done()
		d.mgmtVRFReassertLoop(ctx)
	}()

	// #6800: the always-on retry owner for an xpf-managed service
	// configuration file whose RUNTIME reload failed after the file itself
	// converged (rsyslog drop-ins, chrony sources/threshold). Started
	// unconditionally, alongside the three re-asserts above and for the same
	// reason: both appliers run only from a config apply and gate their reload
	// on "did the on-disk file set change", so a failed reload was erased by
	// the convergence that preceded it and never retried — the daemon kept
	// serving the previous ruleset until an unrelated syslog/NTP edit or a
	// reboot. The gate is three booleans under one mutex, so the loop costs
	// nothing on a node that owes nothing.
	wg.Add(1)
	go func() {
		defer wg.Done()
		d.serviceReloadDebtReassertLoop(ctx)
	}()

	// #9693: the always-on retry owner for the commit-tail routing reconcile
	// (next-table / rib-group / PBR ip rules plus the route-leak snapshot
	// republish). Both only ever ran from a config apply, so a transient failure
	// persisted until an unrelated commit. The gate is one boolean under a
	// mutex, so the loop costs nothing on a node that owes nothing.
	wg.Add(1)
	go func() {
		defer wg.Done()
		d.routingReconcileReassertLoop(ctx)
	}()

	// #9811: the always-on retry owner for a config apply that failed on a path
	// with NO CALLER to report to. Today that is the commit-confirmed
	// auto-rollback, where the store is promoted BEFORE the apply, so a failure
	// leaves the node enforcing the abandoned config while every surface
	// reports the promoted one. Started unconditionally; while nothing is owed
	// it costs one mutex read per tick.
	wg.Add(1)
	go func() {
		defer wg.Done()
		d.configApplyReassertLoop(ctx)
	}()
	// #14597: the always-on retry owner for a security-log stream
	// skipped at build time (a UDP source bind attempted before its
	// RETH VIP / interface address exists). The fingerprint no longer
	// latches over an incomplete build; this loop re-drives the apply
	// until every stream builds, so recovery needs no commit and no
	// restart. Started unconditionally; while nothing is owed it costs
	// one atomic load per tick.
	wg.Add(1)
	go func() {
		defer wg.Done()
		d.syslogStreamRetryLoop(ctx)
	}()
	// #11497: bounded retry owner for a double host-inbound real+gap nft
	// failure. The loop is idle except for one debt check per 30s interval
	// and is joined with the daemon lifetime on shutdown.
	wg.Add(1)
	go func() {
		defer wg.Done()
		d.hostInboundGapReassertLoop(ctx)
	}()
	// #15264: low-rate kernel-truth recheck for the host-inbound / lo0
	// applied-state latches. An out-of-band `nft flush ruleset` otherwise
	// leaves HostInboundApplied reporting Current over missing tables
	// until the next apply. Idle cost is two atomic loads and one
	// uncontended applySem round-trip per tick (#17861: the recheck
	// serializes its whole observe+clear pass with applies).
	wg.Add(1)
	go func() {
		defer wg.Done()
		d.hostKernelTruthLoop15264(ctx)
	}()

	// #11806: remote archive debt needs an owner independent of the periodic
	// timer, because transfer-on-commit can be the only configured trigger.
	// This loop is idle unless an archive attempt has left a site pending.
	wg.Add(1)
	go func() {
		defer wg.Done()
		d.remoteArchiveDebtReassertLoop(ctx)
	}()

	// #1387 inc-2: start the always-on DHCP dynamic-DNS reconcile loop. It
	// is constructed UNCONDITIONALLY (idle when disabled) so an
	// enabled→disabled commit can still withdraw published records; the loop
	// is file-I/O + DNS only (no control-socket contention) and is gated to
	// the HA-active node (MASTER for >=1 RG; always-open standalone).
	if !d.opts.NoDataplane && d.ddns != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.runDDNSReconcileLoop(ctx)
		}()
	}

	// #2691 P2: start the always-on Surface A (router/interface-address) DDNS
	// reconcile loop. Same lifecycle + control-socket-free + per-RG-gated
	// discipline as the lease loop above; it reads netlink + the DHCP client
	// lease set and publishes the firewall's own addresses.
	if !d.opts.NoDataplane && d.surfaceA.mgr != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.runSurfaceADDNSReconcileLoop(ctx)
		}()
	}

	// Start VRRP event watcher (manager was created earlier, before applyConfig).
	// Uses context.Background() — the watcher must outlive daemon ctx cancel
	// so it can process VRRP BACKUP events during shutdown (rg_active cleanup).
	// The watcher exits when eventCh is closed by vrrpMgr.Stop().
	go d.watchVRRPEvents(context.Background())

	// Start reconciliation loop — periodic safety net that corrects
	// rg_active and blackhole route drift from dropped events.
	if d.cluster != nil {
		d.startReconcileRGStateLoop(ctx, &wg)
	}

	// #19581: start CGNAT RFC 8158 attribution log drain/export and HA PBA
	// block lease sync/import loops.
	d.startCGNATLoops(ctx)

	// #881: forwarding-daemon CPU sampler (5s/1m/5m windows for
	// `show chassis forwarding` and Prometheus health metrics). Shared
	// between the REST/gRPC servers and local CLI.
	fwdSampler := fwdstatus.NewSampler(d.forwardingStatusDataplane(), fwdstatus.OSProcReader{})
	fwdSampler.Start(ctx)

	// Start HTTP API server if configured.
	if d.opts.APIAddr != "" {
		d.startHTTPServer(ctx, &wg, eventBuf, fwdSampler)
	}

	// Start gRPC API server.
	d.startGRPCServer(ctx, &wg, eventBuf, fwdSampler)

	// ===== PHASE 6: Main block / wait (interactive CLI or daemon-mode signal wait) =====
	// Start interactive CLI or block in daemon mode
	var runErr error
	if isInteractive() {
		// #2114 (r4): the LIVE indirection — cli.New stores dp on the CLI for
		// the console session's lifetime, so a startup snapshot outlived every
		// setDataplane(nil) and the console kept clearing counters on a
		// disowned backend. liveDataPlane (daemon_dp_live.go) re-reads the cell
		// per call and satisfies the local cliDataPlane probe
		// (runtime_probes.go) — structurally identical to pkg/cli's
		// package-private cliRuntime (pkg/cli/runtime.go, #1517). Go duck-types
		// the assignment to cli.New's dp parameter at this site; signature
		// drift surfaces as a compile error.
		var cliDP cliDataPlane
		if live, ok := d.liveDataplane(); ok {
			cliDP = live
		}
		shell := cli.New(d.store, cliDP, eventBuf, er, d.routing, d.frr, d.ipsec, d.dhcp, d.dhcpRelay, d.cluster)
		shell.SetVersion(d.opts.Version)
		shell.SetForwardingSampler(fwdSampler)
		// #797 H2 / #846: route in-process CLI commits through the
		// daemon's atomic commit+apply so they serialize against
		// HTTP/gRPC/event-engine commits under d.applySem.
		// applyConfigFn stays wired for non-commit paths (rollback,
		// confirm) that still need the full reconcile.
		shell.SetApplyConfigFn(d.applyConfig)
		// #5054: in-process CLI commits sync to the peer on the SAME
		// RG0-ownership policy as gRPC/REST — peer convergence is
		// transport-independent, decided in commitAndApplyOperator, not
		// by which API committed. Wiring lives in the shellCommitFn /
		// shellCommitConfirmedFn seams so it is fail-on-revert covered
		// (#5961, configsync_transport_5054_test.go).
		shell.SetCommitFns(d.shellCommitFn(), d.shellCommitConfirmedFn())
		// #5871: route the in-process `request system zeroize` through the
		// daemon's coordinated factory-reset transaction — the SAME function wired
		// into the gRPC server as grpcapi.Config.ZeroizeFn. factoryReset takes
		// d.applySem (draining any in-flight apply) and enters the terminal reset
		// generation BEFORE the wipe, so a console zeroize can no longer erase
		// state out-of-band while a concurrent commit / HA-sync / reconcile
		// re-creates the just-erased .configdb SSOT or re-renders the wiped secrets.
		shell.SetFactoryResetFn(d.factoryReset)
		// #6495: the #1930 kernel-channel state on the console. Before this,
		// an operator mid-roll had to leave the CLI for a root shell running
		// `xpfd upgrade kernel status`, or read journald — while the
		// xpf-deploy roll orchestrator polled that same verb over node_exec.
		// Automation had a path; the human did not.
		shell.SetKernelUpgradeStatusFn(d.kernelUpgradeStatus)
		// #6496: the day-0 config-import verdict for `show system
		// bootstrap-import` on the console. Same recorded snapshot /health and
		// the gRPC ShowText renderer read, so an operator standing at a fresh
		// box can answer "why didn't my day-0 config apply?" from the CLI they
		// are already in instead of leaving it to curl the loopback REST API.
		shell.SetBootstrapImportFn(d.bootstrapShowSnapshot)
		// #7181/#17323: the APPLIED state of the host-inbound nft surface on
		// the console, reading the exact same Daemon.HostInboundApplied latch
		// that gRPC and REST consume so all five zone surfaces agree.
		shell.SetHostInboundAppliedFn(d.HostInboundApplied)
		shell.SetRPMResultsFn(func() []*rpm.ProbeResult {
			if d.rpm != nil {
				return d.rpm.Results()
			}
			return nil
		})
		shell.SetIPMonStatusFn(func() []ipmon.PolicyStatus {
			if d.ipmon != nil {
				return d.ipmon.Status()
			}
			return nil
		})
		shell.SetLBStateFn(func() lb.StateSnapshot {
			if d.lb != nil {
				return d.lb.State()
			}
			return lb.StateSnapshot{}
		})
		shell.SetLBAgentsFn(func() []lb.AgentInfo {
			if d.lb != nil {
				return d.lb.Agents()
			}
			return nil
		})
		// #19579: RFC 7854 BMP receiver status & intent-based forwarding groups.
		shell.SetBMPStatusFn(d.bmpStatus)
		shell.SetForwardingMgrFn(d.forwardingManager)
		shell.SetGeoIPFns(
			func() geoip.Status {
				if d.geoip != nil {
					return d.geoip.Status()
				}
				return geoip.Status{}
			},
			func(ip netip.Addr) geoip.LookupResult {
				if d.geoip != nil {
					return d.geoip.Lookup(ip)
				}
				return geoip.LookupResult{IP: ip}
			},
		)
		shell.SetGeoIPViewFn(d.GeoIPView)
		shell.SetTailscaleStatusFn(d.tailscaleStatus)
		// #2079: active NAT pool-utilization alarms for `show security alarms`.
		shell.SetNATPoolAlarmsFn(d.natPoolAlarms)
		// #9902 F-026: active NAT pool-exhaustion alarms.
		shell.SetNATPoolExhaustionAlarmsFn(d.natPoolExhaustionAlarms)
		// #10025: active pre-break fabric-auth clock alarms.
		shell.SetClockSkewAlarmsFn(d.clockSkewAlarms)
		shell.SetPeerSnapshotProtocolAlarmFn(d.peerSnapshotProtocolDeferredAlarm)
		shell.SetDeltaSchemaWithheldFn(d.UserspaceDeltaSchemaWithheldCount)
		shell.SetFabricAuthUnarmedAlarmFn(func() string {
			srv := d.loadGRPCSrv()
			if srv == nil {
				return ""
			}
			return srv.FabricAuthUnarmedAlarm()
		})
		shell.SetFeedsFn(func() map[string]feeds.FeedInfo {
			if d.feeds != nil {
				return d.feeds.AllFeeds()
			}
			return nil
		})
		if d.feeds != nil {
			shell.SetFeedsAckFn(d.feeds.AcknowledgeFeedShrink)
		}
		// #3105: live feed-prefix overlay so the in-process CLI's
		// `show security match-policies` / `test policy` simulators resolve
		// feed-backed address-names to their live CIDRs, matching the REST/gRPC
		// simulators (same FeedOverlayFn) and what the AF_XDP helper enforces.
		// Reads daemon-local state (feedSnapshotsForConfig -> the feed
		// manager's in-memory snapshots) — no control-socket call.
		shell.SetFeedOverlayFn(func() map[string][]string {
			return d.feedSnapshotsForConfig(d.store.ActiveConfig())
		})
		shell.SetLLDPNeighborsFn(func() []*lldp.Neighbor {
			if d.lldpMgr != nil {
				return d.lldpMgr.Neighbors()
			}
			return nil
		})
		// #1387 inc-2: DHCP dynamic-DNS status hooks for the in-process CLI.
		shell.SetDDNSStatsFn(d.DDNSStats)
		shell.SetDDNSOwnedRecordsFn(d.OwnedDDNSRecords)
		shell.SetPCPCallbacks(d.PCPStats, d.PCPLeases, d.PCPClear)
		shell.SetCGNATCallbacks(d.AuditNATConsistency, d.TestNATLogging)
		shell.SetSurfaceADDNSStatsFn(d.SurfaceAStats)
		shell.SetSurfaceADDNSStatusFn(d.SurfaceAStatus)
		shell.SetSurfaceADDNSForceFn(d.ForceDDNSUpdate)
		shell.SetFlowCollectorHealthFn(d.FlowCollectorHealth)
		shell.SetFlowExportTestFn(d.TestFlowExport)
		shell.SetRatesFn(d.cliRatesSnapshot)
		// #6385: the local console `show system services` renderer reports the
		// EFFECTIVE post-bind listener addresses from the SAME daemon-owned
		// snapshot the remote gRPC renderer reads (grpcapi.Config.ListenersFn), so
		// local and remote never disagree.
		shell.SetListenersFn(d.effectiveListeners)
		shell.SetVRRPManager(d.vrrpMgr)
		// #17323: live embedded RA sender status for console `show ipv6
		// router-advertisement` (parity with gRPC ShowText).
		shell.SetRAManager(d.ra)
		shell.SetFabricPeer(d.fabricPeerAddrs, d.clusterPeerVRFDevice)

		// Set the RBAC login class for the in-process console shell (#6701).
		// See applyCLILoginClass (cli_rbac.go) for why identity comes from the
		// kernel, and for the THREE outcomes — an earlier revision of this
		// comment said "the default is the restrictive class, not super-user",
		// which is only two of them (#6706 review r11): a caller RBAC cannot
		// place gets the restrictive class, uid 0 keeps the Junos super-user
		// default, and a config with no `system login` at all leaves the class
		// UNSET, which is pkg/cli's legacy allow-everything mode. An earlier
		// revision called that "more permissive than super-user"; measured, the
		// two are BEHAVIOURALLY EQUIVALENT — checkPermission returns nil for
		// every command under both (`userClass == ""` short-circuits;
		// super-user holds PermAll) and showConfigRedacted is false for both,
		// so secrets render in cleartext either way (permissions.go).
		// #16071: ONE ActiveConfig() read feeds BOTH the startup
		// resolution and the refresher's seed, so the refresher can
		// never mistake a generation newer than the resolved one for
		// already-applied (which would strand the stale class).
		startupCfg := d.store.ActiveConfig()
		applyCLILoginClass(shell, startupCfg, osident.Current())
		// #16071: keep the assignment fresh — re-resolve when the
		// active config's `system login` projection changes, so a
		// revoked or re-classed console user loses (or gains) the
		// class on their next command, not at the next restart.
		shell.SetRefreshUserClassFn(consoleClassRefresher(shell, d.store.ActiveConfig, osident.Current(), startupCfg))

		// Run CLI in a goroutine so we can still handle signals
		errCh := make(chan error, 1)
		go func() {
			errCh <- shell.Run()
		}()

		select {
		case err := <-errCh:
			if err != nil {
				runErr = fmt.Errorf("CLI: %w", err)
			}
		case err := <-d.fatalCh:
			// #8233: shut down and carry the reason out as the process exit
			// status, rather than the zero a signal produces.
			slog.Error("fatal condition; shutting down", "err", err)
			runErr = err
		case <-ctx.Done():
			slog.Info("signal received, shutting down")
		}
	} else {
		slog.Info("daemon mode (non-interactive), waiting for signals")
		select {
		case err := <-d.fatalCh:
			// #8233: the only non-signal way out of the daemon-mode wait. Run
			// returns this, so cmd/xpfd exits NON-ZERO and the operator sees
			// which condition ended the daemon instead of a clean stop.
			slog.Error("fatal condition; shutting down", "err", err)
			runErr = err
		case <-ctx.Done():
			slog.Info("signal received, shutting down")
		}
	}

	// ===== PHASE 7: Shutdown sequence (extracted to runShutdownSequence, #4662) =====
	return d.runShutdownSequence(shutdownApplyContext(), &wg, stop, runErr)
}

// daemonSignals is the shutdown-signal set startupSignalContext captures
// (#15084). It is a named seam so a test can pin the exact set without
// delivering a real OS signal: daemon (non-interactive) mode captures
// SIGTERM and SIGINT; interactive mode captures only SIGTERM so the CLI
// keeps SIGINT for Ctrl-C command cancellation.
func daemonSignals(interactive bool) []os.Signal {
	if interactive {
		return []os.Signal{syscall.SIGTERM}
	}
	return []os.Signal{syscall.SIGTERM, syscall.SIGINT}
}

// ignoreSIGHUP installs an explicit no-op disposition for SIGHUP (#15084).
//
// SIGHUP has no reload semantics in xpfd: configuration changes go
// through commit, and there is no ExecReload on the unit. Before this
// capture nothing notified or ignored SIGHUP, so the process took the
// default action — immediate termination with NO runShutdownSequence
// (no HA fence, no rg_active clear, no priority-0 advert, no RA
// goodbye) — and systemd counted the death as a clean exit, so the
// unit's Restart=on-failure never restarted it: a stray
// `systemctl kill -s HUP xpfd`, a closing controlling terminal, or any
// other HUP sender took the firewall down indefinitely.
//
// The disposition is a channel capture, not signal.Ignore: while the
// returned stop func is live, each SIGHUP is logged (so an operator
// who sent one learns it did nothing and why) and then discarded; the
// daemon keeps forwarding. The channel is buffered so a burst cannot
// block the runtime's signal delivery. stop() restores the default
// disposition (signal.Stop), matching the NotifyContext stop idiom.
//
// This runs in BOTH modes: an interactive session whose terminal goes
// away must not kill the daemon out from under the operator either —
// the CLI has its own SIGINT handling for that. The capture is
// installed at the TOP of Run, before the mutating startup phases, for
// the same reason #5807 captures the shutdown set there.
// sighupIgnoredWarning is the line ignoreSIGHUP logs per received HUP. A const
// so the #19070 delivery cells, which count these records to know a HUP was
// consumed before releasing the capture, match the text the daemon logs:
// rewording it must not read as a signal regression.
const sighupIgnoredWarning = "SIGHUP received and ignored: xpfd has no reload-on-HUP; use commit to apply configuration changes (#15084)"

func ignoreSIGHUP() (stop func()) {
	sighupCh := make(chan os.Signal, 1)
	signal.Notify(sighupCh, syscall.SIGHUP)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-sighupCh:
				slog.Warn(sighupIgnoredWarning)
			case <-done:
				return
			}
		}
	}()
	return func() {
		signal.Stop(sighupCh)
		close(done)
	}
}

// shutdownSignalAbsorbedWarning is the line guardShutdownSignals logs per
// absorbed signal. A const so the #16801 cells, which count these records to
// know a signal was consumed before they release the guard (#19087), match the
// text the daemon logs: rewording it must not read as a signal regression.
const shutdownSignalAbsorbedWarning = "shutdown signal received while shutdown already in progress; ignoring until the fail-closed sequence completes (#16801)"

// guardShutdownSignals installs a long-lived sink for the shutdown
// signal set (daemonSignals) that absorbs — and logs — any SIGTERM /
// SIGINT delivered while runShutdownSequence is in progress (#16801).
//
// The defect: runShutdownSequence calls the NotifyContext stop()
// before wg.Wait() and the fail-closed block (#9035/#9686/#10643/
// #6787). signal.Stop restores the DEFAULT disposition, so a second
// SIGTERM/SIGINT in that window terminated xpfd immediately — before
// markDataplaneNotArmed closed kernel transit, before rg_active was
// cleared, and (HA) before Kea was stopped: the exact fail-open
// outcome those issues built the ordered stop to prevent. SIGKILL
// (systemd TimeoutStopSec) remains the only hard stop.
//
// The guard MUST be installed BEFORE stop() is called: installing it
// after would leave the stop()->install gap itself exposed. It is
// therefore installed at the top of runShutdownSequence and released
// via defer when the sequence returns; Run needs no guard of its own
// because return paths that never reach the sequence never call
// stop() while exposed (Run's deferred stop still holds the capture).
//
// Interactive mode: daemonSignals(true) is SIGTERM only, so a guard
// installed there absorbs a second SIGTERM but deliberately leaves
// SIGINT with the CLI's Ctrl-C handling, exactly as the primary
// capture does.
//
// The returned stop func is idempotent (sync.Once) so a deferred
// release after an explicit release cannot double-close. The channel
// is buffered (capacity 4) so a burst cannot block the runtime's
// signal delivery; each absorbed signal is logged so an operator who
// resends a stop learns shutdown is already in progress.
func guardShutdownSignals() (stop func()) {
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, daemonSignals(isInteractive())...)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case sig := <-ch:
				slog.Warn(shutdownSignalAbsorbedWarning, "signal", sig)
			case <-done:
				return
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			signal.Stop(ch)
			close(done)
		})
	}
}

// startupSignalContext returns a child of parent that is cancelled when the
// daemon receives a shutdown signal, captured at the TOP of Run so a signal
// during the mutating startup phases aborts startup instead of the process
// default-terminating (#5807). The signal set is mode-dependent and matches the
// historical late install: interactive mode catches only SIGTERM so the CLI
// keeps SIGINT for Ctrl-C command cancellation; daemon (non-interactive) mode
// catches SIGTERM and SIGINT. SIGHUP is deliberately NOT in this set: it is
// captured separately as an ignored no-op (ignoreSIGHUP, #15084) rather than
// treated as a shutdown, because systemd counts a SIGHUP death as a clean
// exit and Restart=on-failure would never revive the node. Extracted as a
// named seam so a test can assert the returned context is a cancellable child
// (not context.Background, whose Done() is nil) without delivering a real OS
// signal.
func startupSignalContext(parent context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(parent, daemonSignals(isInteractive())...)
}

// startupPhase is one ordered, MUTATING startup step run under the
// shutdown-signal context (#5807). name is used only for the abort log/error.
type startupPhase struct {
	name string
	run  func(context.Context) error
}

// runStartupPhases executes the mutating startup phases in order, checking the
// shutdown-signal context for cancellation BEFORE each phase and once more after
// the last (#5807). A SIGTERM / daemon-SIGINT that arrives mid-startup therefore
// stops the sequence at the next phase boundary — the remaining phases do NOT
// run and their mutations never happen — and the wrapped context error is
// returned. A phase's own error is returned as-is (unwrapped). It returns nil
// only when every phase ran and the context was never cancelled.
//
// Cancellation is observed BETWEEN phases (a phase already in flight runs to
// completion): the mutating phases use context.Background()-equivalent
// long-lived wiring internally, so this coarse, boundary-level cancellation is
// the abort granularity — matched to the coarse boot mutations it guards.
func (d *Daemon) runStartupPhases(ctx context.Context, phases []startupPhase) error {
	for _, p := range phases {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("startup aborted by shutdown signal before phase %q: %w", p.name, err)
		}
		if err := p.run(ctx); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("startup aborted by shutdown signal after the final phase: %w", err)
	}
	return nil
}

// runStartupOrAbort runs the mutating startup phases (runStartupPhases) and,
// when a shutdown signal cancelled startup mid-way, runs the ordered teardown
// for whatever was initialized before returning the non-nil abort error (#5807).
// teardown is injected (Run passes runShutdownSequence) so the abort→cleanup
// wiring is unit-testable without executing the real subsystem teardown.
//
// A PLAIN phase error (ctx NOT cancelled) is returned WITHOUT running teardown:
// that preserves the pre-#5807 early-error path, where Run's deferred
// stopPolicySchedulerLoop / stopPinRetryLoop (#5308) are the intended cleanup
// and running the full ordered teardown was deliberately not done. The
// distinguishing test is ctx.Err() (was the SIGNAL context cancelled), never the
// returned error's identity, so a phase error that merely wraps a context error
// is not mistaken for a signal abort.
func (d *Daemon) runStartupOrAbort(ctx context.Context, phases []startupPhase, teardown func(error) error) error {
	err := d.runStartupPhases(ctx, phases)
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		slog.Warn("xpf daemon: shutdown signal during startup — running teardown for the "+
			"initialized subset before exit (partial-init safe)", "err", err)
		return teardown(err)
	}
	if d.routing != nil {
		_ = d.routing.Close()
		d.routing = nil
	}
	return err
}

// runStartupWithEventBuffer creates the event buffer before executing startup
// phases. Phase 1 can emit bootstrap-import events, so initialization after
// runStartupOrAbort silently loses them.
func (d *Daemon) runStartupWithEventBuffer(ctx context.Context, phases []startupPhase, teardown func(error) error) (*logging.EventBuffer, error) {
	eventBuf := logging.NewEventBuffer(1000)
	d.eventBuf = eventBuf
	return eventBuf, d.runStartupOrAbort(ctx, phases, teardown)
}

// startReconcileRGStateLoop launches the RG-state reconcile safety-net loop and
// registers it on the run WaitGroup so runShutdownSequence's wg.Wait() JOINS it
// BEFORE HA ownership cleanup (rg_active clear, shared-identity RA sender stop,
// direct-mode VIP removal, VRRP Stop). #5681 / M23: as a bare goroutine the loop
// was never joined — stop() cancelled its ctx, but a tick already past the
// ctx.Done() select (or blocked mid-pass on a control-socket update) could
// complete AFTER wg.Wait() during ownership cleanup and re-assert mastership
// (re-enable forwarding / re-add VIPs), opening a transient dual-master /
// blackhole window on planned shutdown or failover. Quiescing it early removes
// no needed shutdown behavior: the VRRP BACKUP transition during shutdown is
// driven by watchVRRPEvents (deliberately on context.Background()), not this
// safety-net loop. Mirrors the sibling reconcile loops (DDNS/proxy-ARP/Surface
// A) that were already wg-registered.
func (d *Daemon) startReconcileRGStateLoop(ctx context.Context, wg *sync.WaitGroup) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		d.reconcileRGStateLoop(ctx)
	}()
}

// cliRatesSnapshot adapts the live API server's rolling rate history ring for
// the local console CLI `show interfaces rates` without introducing a pkg/cli ->
// pkg/api import edge (#19588).
func (d *Daemon) cliRatesSnapshot(window time.Duration, iface string) cli.RatesSnapshot {
	m := d.mgmt.Load()
	if m == nil {
		return cli.RatesSnapshot{Window: window.String(), StepSec: 1}
	}
	m.mu.Lock()
	srv := m.srv
	m.mu.Unlock()
	if srv == nil {
		return cli.RatesSnapshot{Window: window.String(), StepSec: 1}
	}
	r := srv.RatesSnapshot(window, iface)
	convert := func(in []api.RateSample) []cli.RateSample {
		out := make([]cli.RateSample, len(in))
		for i, s := range in {
			out[i] = cli.RateSample{
				Time:                      s.Time,
				RxBps:                     s.RxBps,
				TxBps:                     s.TxBps,
				RxPps:                     s.RxPps,
				TxPps:                     s.TxPps,
				DropPps:                   s.DropPps,
				ActiveSessions:            s.ActiveSessions,
				ActiveSessionsUnavailable: s.ActiveSessionsUnavailable,
			}
		}
		return out
	}
	out := cli.RatesSnapshot{
		Sampled:               r.Sampled,
		AsOf:                  r.AsOf,
		Window:                r.Window,
		StepSec:               r.StepSec,
		Total:                 convert(r.Total),
		Interfaces:            make(map[string][]cli.RateSample, len(r.Interfaces)),
		UnavailableInterfaces: append([]string(nil), r.UnavailableInterfaces...),
		PartialTotal:          r.PartialTotal,
		OmittedInterfaces:     r.OmittedInterfaces,
	}
	for k, v := range r.Interfaces {
		out.Interfaces[k] = convert(v)
	}
	return out
}
