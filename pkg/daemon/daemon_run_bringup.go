package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/ddns"
	"github.com/psaab/xpf/pkg/dhcp"
	"github.com/psaab/xpf/pkg/dhcpserver"
	"github.com/psaab/xpf/pkg/fabricsegment"
	"github.com/psaab/xpf/pkg/frr"
	"github.com/psaab/xpf/pkg/fsatomic"
	"github.com/psaab/xpf/pkg/ipmon"
	"github.com/psaab/xpf/pkg/ipsec"
	"github.com/psaab/xpf/pkg/lb"
	"github.com/psaab/xpf/pkg/networkd"
	"github.com/psaab/xpf/pkg/ra"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/psaab/xpf/pkg/rpm"
	"github.com/psaab/xpf/pkg/vrrp"
)

// constructClusterManager is the boot-only gate for creating the HA manager.
// Keep the config check and assignment together so startup and recovery tests
// exercise the same construction path.
func (d *Daemon) constructClusterManager(cfg *config.Config) bool {
	if cfg == nil || cfg.Chassis.Cluster == nil {
		return false
	}
	cc := cfg.Chassis.Cluster
	d.cluster = cluster.NewManager(cc.NodeID, cc.ClusterID)
	// #18585: the heartbeat-measured peer clock alarm reaches syslog in the
	// local reference alarm's RT_SYSTEM CLOCK_SKEW_ALARM_* shape. Wired at
	// construction, before any heartbeat can be admitted.
	d.cluster.SetPeerClockAlarmHook(d.peerClockAlarmSyslog)
	d.cluster.SetUnkeyedGraceAlarmHook(d.unkeyedAuthorityGraceAlarmSyslog)
	d.cluster.SetUnkeyedRecoveryAuditHook(d.unkeyedAuthorityRecoveryAuditSyslog)
	// #18719: frames from a non-peer source MAC on the fabric parent are
	// rendered in `show chassis cluster status`. The watcher itself is fed by
	// the userspace manager's SyncFabricState.
	d.cluster.SetFabricSegmentAlarmsFn(func() []string { return fabricsegment.Default().Alarms() })
	return true
}

// initManagers eagerly constructs the daemon's subsystem managers (routing,
// FRR, IPsec, RPM, ip-monitoring, event-options engine, DHCP, cluster, and
// VRRP), storing each on d.*, BEFORE the first applyConfig and the dataplane
// backend build that follow in Run(). Extracted verbatim from Run()'s PHASE 3
// (#4662 Increment 4); the creation order is load-bearing (e.g. the
// event-options engine registers an RPM callback and must exist before the
// first applyConfig reconciles RPM). failClosed is the #1960/#10297/#11802
// fail-closed flag threaded from PHASE 1 and used to clear stale FRR policy
// and install live-address host-input fences before runtime managers start.
// Returns a non-nil error only on a fatal DHCP
// manager-create failure (the sole early return in the original block), which
// Run propagates unchanged.
// initManagers constructs the routing/FRR/IPsec/RPM/ipmon/event-engine/DHCP/
// cluster/VRRP managers and runs the first applyConfig. Its long-lived runtimes
// (cluster monitor, cluster-event watcher, kernel self-recovery) bind to
// d.daemonCtx — the RAW, signal-uncancelled daemon-lifetime parent — NOT the
// startup-signal context, because the shutdown sequence tears them down
// EXPLICITLY and needs them live during teardown; a startup signal aborts at the
// phase boundary (runStartupPhases), it must not kill these runtimes underneath
// the teardown (#5807).
func (d *Daemon) initManagers(failClosed bool) error {
	// Initialize routing, FRR, and IPsec managers
	if !d.opts.NoDataplane {
		rm, err := routing.New()
		if err != nil {
			slog.Warn("failed to create routing manager", "err", err)
		} else {
			d.routing = rm
			d.attachRoutingManagerCallbacks(rm)
			// #10765: probe-pin tables and priorities are shared with host
			// policy routing until xpf owns the host. Sweep only while the
			// host-routing ownership gate is active.
			if err := d.clearStaleProbePinsAtStartup(); err != nil {
				slog.Warn("failed to clear stale probe pins", "err", err)
			}
			// #19596: sweep orphaned protocol-0x59 ephemeral routes left by a
			// prior daemon crash or failed shutdown cleanup without touching
			// foreign protocols or reserved tables.
			if removed, err := d.clearStaleEphemeralRoutesAtStartup(); err != nil {
				slog.Warn("failed to clear stale ephemeral routes at startup", "removed", removed, "err", err)
			} else if removed > 0 {
				slog.Info("cleared stale ephemeral routes at startup", "removed", removed)
			}
		}
		// #19808: adopt entries across a planned hitless restart or recover
		// stale NIC mutations left by a prior crash BEFORE new ports attach.
		d.initAndRecoverNICJournal()
		d.frr = frr.New()
		d.installClusterNull0Verifier19081()
		// #1993: on a compile-failure boot with NO preserved XDP attachments,
		// the last-good frr.conf managed section is still on disk and FRR (an
		// independent service) will form peerings + re-advertise prefixes for
		// routes this unarmed node cannot forward — a transit blackhole. Clear
		// ONLY the managed section, right after the manager exists and BEFORE
		// the run loop settles, so peers fail over to the HA partner. The
		// predicate PRESERVES the managed section on a hitless restart only when
		// the helper control socket reports forwarding is genuinely live
		// (enabled+armed); pinned XDP links are merely a cheap pre-filter, NOT
		// proof of live forwarding (a graceful stop leaves the pins but disarms
		// forwarding). Freeze-in-last-known-good for management (#1960) is
		// preserved: no .network/.link removal, no link-cycle.
		// #12155 is different: its durable FIRST rollback runs the full
		// bootstrap teardown immediately after manager-init. Skip this early
		// clear there so the full phase handles FRR exactly once.
		if !d.store.FirstCommitTeardownOwed() {
			d.clearFRRForFailClosedBoot(failClosed)
		}
		// #10732: bootstrap suppresses applyConfig, so its cold-boot nft
		// fences never see the retained addresses that networkd brought up.
		// Fence their live destinations now, preserving the management
		// lifeline, before the daemon starts its control surfaces.
		d.installBootstrapInputProtection(failClosed)

		d.ipsec = ipsec.New()
		d.ra = ra.New()
		d.networkd = networkd.New()
		// #1956 AGY r3 CRITICAL: exempt the #1922 management protected set
		// from networkd.Apply's stale-file sweep so the lifeline's rename +
		// addressing survive a commit that leaves it out of the config.
		d.networkd.SetProtectedResolver(d.resolveProtectedInterfaces)
		d.dhcpServer = dhcpserver.New()
		// #1387 inc-2: construct the DHCP dynamic-DNS manager UNCONDITIONALLY
		// (plan §4.2) — even when DDNS is disabled — so the always-on
		// reconcile loop can withdraw records on an enabled→disabled commit.
		// The nodeID is a node-stable watermark HINT only (never the
		// delete-matching key, Inc-1 ddns.go), so an empty seed in standalone
		// mode is harmless. The live rfc2136 backend is resolved per-Reconcile
		// from the current policy.
		d.ddns = dhcpserver.NewProductionDDNSManager(ddnsNodeIDSeed())
		// #2691 P2: the always-on Surface A manager (router/interface-address
		// publish). Constructed unconditionally for the same reason as the lease
		// manager — a binding removal must have a running loop to withdraw.
		d.surfaceA.mgr = ddns.NewSurfaceAManager()
		// #5748: cross-wire the two DDNS ownership surfaces so each teardown guard
		// can see a wire RR the OTHER surface co-owns and suppress a DELETE that
		// would clobber it (the cross-surface arm of the #5709 co-ownership guard).
		// Each accessor is a LOCK-FREE snapshot read (an atomic.Pointer load in the
		// peer, never taking the peer's mutex), so a teardown holding its own
		// manager's mu can consult the peer with no lock-order cycle / deadlock.
		d.ddns.SetSurfaceACoownerSource(d.surfaceA.mgr.WireRRClaims)
		d.surfaceA.mgr.SetLeaseCoownerSource(d.ddns.WireRRClaims)
		// #20147: install live per-RG HA writer gates at construction so a
		// post-boot factory reset before the first reconcile pass never sees a
		// nil gate and deletes peer-mastered DNS records.
		d.ddns.SetScopeGate(d.ddnsResetScopeGate())
		d.surfaceA.mgr.SetScopeGate(d.surfaceAResetScopeGate())
		// #15992: seed the unsigned-posture gauges from persisted
		// ownership + the boot config's endpoints BEFORE the first
		// reconcile or scrape, so a restart with persisted ownership
		// awaiting disabled unsigned cleanup never reports a false 0.
		// ActiveConfig may be nil pre-boot-apply; seeding is then a
		// no-op and the first reconcile establishes the posture.
		if cfg := d.store.ActiveConfig(); cfg != nil {
			d.ddns.SeedUnsignedPosture(&cfg.System.DHCPServer)
			var catalog map[string]*config.DDNSProvider
			if cfg.System.Services != nil && cfg.System.Services.DynamicDNS != nil {
				catalog = cfg.System.Services.DynamicDNS.Providers
			}
			d.surfaceA.mgr.SeedUnsignedPosture(catalog)
		}
	}

	// Create the RPM manager eagerly so the pointer is stable for the
	// CLI/gRPC results closures and so applyConfig's hash-gated
	// reconcileRPM (#1827) can start probes from the very first apply.
	d.rpm = rpm.New()

	// Create the ip-monitoring engine (#1827 PR-1b) before the first
	// applyConfig so reconcileIPMon can install committed policies.
	// The engine drives the routes-only actuator through its own
	// debounce/throttle loop; the RPM transition hook is its sensor.
	d.ipmon = ipmon.New(d.actuateRouteOverlay)
	d.rpm.SetTransitionCallback(d.ipmon.HandleTransition)
	d.initGeoIP()

	// Create the Maglev L4 load-balancer manager (#19580) before applyConfig.
	d.lb = lb.New(d.pushLBProgram, d.readLBStats)
	d.lb.SetIfIndexResolver(d.resolveLBIfIndex)

	// Construct the event-options engine and register its RPM event callback
	// HERE — BEFORE the first applyConfig runs reconcileRPM and starts the
	// probe goroutines (#3755). runProbeLoop runs its FIRST cycle immediately,
	// so a ping_probe_failed / ping_test_failed / ping_test_completed emitted by
	// that first cycle would be dropped (fireEvent is a no-op while onEvent is
	// nil) if the callback were installed later — a boot-time failover edge the
	// automation exists to handle, lost for long test-interval values. Wiring
	// the callback before probes start closes that gap; rpm additionally buffers
	// any event fired before a callback exists and replays it on registration,
	// as a belt against a future reorder. Idempotent (write-once pointer).
	d.initEventEngine()

	// Create the DHCP manager eagerly, beside the ipmon engine (#1844
	// plan §4.3, AGY r2-1/r2-2): d.dhcp is write-once at boot and
	// read-only thereafter — the engine's run-loop goroutine (via the
	// next-hop resolver) and the CLI/gRPC handlers read the pointer
	// bare, so the previous lazy-create-under-applySem was a Go data
	// race (and the first apply would have built the overlay against a
	// nil resolver target). A dhcp.New failure is FATAL: it means
	// netlink.NewHandle failed, and the daemon cannot manage interfaces
	// without netlink anyway — a silent nil d.dhcp would strand the
	// process DHCP-less for its lifetime with no retry path (SMR plan
	// r3). The gateway-change hook nil-guards d.ipmon so construction
	// order can never regress silently.
	if !d.opts.NoDataplane {
		// State dir for DUID persistence — same directory as config file.
		dm, err := dhcp.New(filepath.Dir(d.opts.ConfigFile), d.onDHCPAddressChange, func() {
			if e := d.ipmon; e != nil {
				e.NotifyNextHopChange()
			}
		})
		if err != nil {
			if d.routing != nil {
				_ = d.routing.Close()
				d.routing = nil
			}
			return fmt.Errorf("create DHCP manager: %w", err)
		}
		d.dhcp = dm
		dm.SetUnchangedLeaseCallback(d.onDHCPUnchangedLease)
	}

	// Resolver injection MUST precede Start(): the run-loop goroutine
	// reads the resolver field without further synchronization, and the
	// goroutine-creation happens-before edge also publishes d.dhcp.
	d.ipmon.SetNextHopResolver(d.resolveDHCPNextHop)
	d.ipmon.Start()
	d.lb.Start(d.daemonCtx)

	// Initialize cluster manager if configured (heartbeat/sync started after applyConfig).
	if cfg := d.store.ActiveConfig(); d.constructClusterManager(cfg) {
		cc := cfg.Chassis.Cluster
		d.cluster.SetSoftwareVersion(d.opts.Version)
		// #9530: a commit made while the peer is unreachable is marked unshared.
		d.store.SetPeerReachableFn(d.configPeerReachable)

		// #1930 INC-2: if THIS boot is a kernel-candidate trial (the kernel
		// journal is ARMED), set the unconditional election hold BEFORE the
		// FIRST election so the candidate can never win it (even isolated) until
		// the promotion gate verifies the dataplane. UpdateConfig() ITSELF runs
		// an election (single-node path when no peer is up yet, which is exactly
		// the candidate-boot case), so the hold MUST precede UpdateConfig — not
		// merely Start() — or the node is already StatePrimary by the time the
		// hold is set and Start()'s heartbeat/VRRP would advertise primary and
		// preempt the healthy peer. ManualFailover is in-memory (lost across the
		// reboot) and peerAlive is still false here, so the unconditional hold —
		// not ForceSecondary — is what keeps an unverified candidate from
		// blackholing traffic (r2 AGY Critical). No-op on an ordinary boot.
		d.holdSecondaryIfKernelCandidateArmed()

		d.cluster.UpdateConfigFromBoot(cc)
		d.cluster.Start(d.daemonCtx)
		d.cluster.SetMonitorConfig(cfg)
		// Wire event-drop callback: on dropped cluster events, trigger
		// immediate reconciliation so the safety net doesn't wait 2s.
		d.cluster.SetOnEventDrop(d.triggerReconcile)
		// Wire dual-active reaffirm-drop callback (#4867): if the
		// "winner stays" event is dropped on a full channel, the generic
		// reconcile above does NOT re-announce for a steady VIP owner, so
		// re-drive the direct-mode GARP/NA refresh directly. Runs off the
		// election goroutine (cluster m.mu held during the callback) — spawn
		// so the announce I/O never blocks election under that lock.
		d.cluster.SetOnDualActiveWinDrop(func(rgID int) {
			go func() {
				if d.isNoRethVRRP() {
					d.scheduleDirectAnnounce(rgID, "dual-active-win-drop")
				}
			}()
		})
		slog.Info("cluster manager initialized",
			"node", cc.NodeID, "cluster", cc.ClusterID)

		// Watch cluster events for state transitions (primary/secondary).
		go d.watchClusterEvents(d.daemonCtx)

		// #1930 INC-2: bounded local self-recovery for the LANE-1 HA kernel
		// channel — auto-rejoin if an external kernel-roll orchestrator crashed
		// while this node was drained+rebooting (no-op unless orphaned-drained).
		d.startKernelSelfRecovery(d.daemonCtx)
	}

	// #15147: the pre-networkd boot unit installed the transit barrier
	// unconditionally; on a host xpf does not own, release it before the
	// transit policy runs (the policy itself never actuates there).
	d.removeUnownedBootTransitBarrier15147()
	// Enable IP forwarding — required for the firewall to route packets —
	// or, in the two states that never arm, explicitly CLOSE it (#1922
	// suppression + the #5275 gate). See applyBootTransitPolicy.
	d.applyBootTransitPolicy()

	// Create VRRP manager eagerly — must exist before applyConfig runs.
	d.vrrpMgr = vrrp.NewManager()
	d.wireLiveVRRPSnapshotProvider20933()
	d.wireVRRPFollowRouteManager20935()
	// #14404: mirror the cluster kernel-upgrade hold (armed above, before
	// the first election) onto the VRRP manager and RG state machines
	// before any instance is built — a held candidate's RETH instances
	// must carry priority 0 and refuse MASTER from the first master-down
	// horizon (~3s), not just after the first 2s reconcile.
	d.syncRGKernelUpgradeHold()
	// Wire event-drop callback: on dropped VRRP events, trigger
	// immediate reconciliation.
	d.vrrpMgr.SetOnEventDrop(d.triggerReconcile)
	if err := d.vrrpMgr.Start(context.Background()); err != nil {
		slog.Warn("failed to start VRRP manager", "err", err)
	}
	// On fresh cluster daemon start, suppress VRRP preemption until session
	// bulk sync completes (or timeout) to avoid preempt-before-sync outages.
	// Only applies when VRRP is enabled — otherwise no RETH VRRP instances.
	if cfg := d.store.ActiveConfig(); cfg != nil && cfg.Chassis.Cluster != nil {
		cc := cfg.Chassis.Cluster
		if cc.FabricInterface != "" && cc.FabricPeerAddress != "" && cc.UsesRethVRRP() {
			d.vrrpMgr.SetSyncHold(30 * time.Second)
			if d.cluster != nil {
				d.cluster.SetStartupSyncHoldStatus("reth-vrrp", true, "")
				// #16741: the incumbent must not yield to this held
				// rejoiner under preempt; install the election debt that
				// advertises the arm floor until the hold releases by
				// either edge (bulk sync or the 30s timer).
				d.cluster.SetStartupSyncHold(true)
				d.vrrpMgr.SetOnSyncHoldRelease(func() {
					if d.cluster != nil {
						d.cluster.SetStartupSyncHold(false)
					}
					d.triggerReconcile()
				})
			}
		} else if cc.FabricInterface != "" && cc.FabricPeerAddress != "" {
			// #7162: the no-RETH sibling of the hold above. These modes route
			// takeover readiness through checkNoRethTakeoverReadiness, which is
			// VIP ownership alone, so without this a node promotes an RG before
			// bulk session sync has delivered any conntrack/NAT state and every
			// established flow resets. Bounded and armed ONCE, like SetSyncHold
			// — see daemon_ha_noreth_hold.go for why it must not become a
			// continuous IsSyncReady() conjunct (#110).
			d.armNoRethSyncHold(noRethSyncHoldTimeout)
		}
		// Private-rg-election mode takes no VRRP sync-hold (the branch
		// above excludes it), so arm the sync-ready timeout too. Be exact
		// about what THAT buys (#7102): cluster.Manager.syncReady still
		// does NOT gate RG promotion — it bounds a reported/logged state.
		//
		// #7162: startup promotion in this mode IS gated now, by the
		// bounded armNoRethSyncHold above, which is a DIFFERENT mechanism
		// with a different bound. Do not read the two as one; the hold
		// releases on its own timer regardless of sync or peer state,
		// while this timer's callback returns early while no sync peer is
		// connected. It is also not the
		// only arm: the cold-start branch of onSessionSyncPeerConnected
		// re-arms the timer (bumping syncReadyTimerGen, which supersedes
		// this one), and this timer's callback returns early while no sync
		// peer is connected. Whether promotion SHOULD be sync-gated is
		// #110; do not read this call as already doing it.
		if cc.RethOwnershipMode() == config.RethPrivateRG && cc.FabricInterface != "" && cc.FabricPeerAddress != "" {
			d.armSyncReadyTimer()
		}
	}
	// #19116: wire peer-confirmed-absent AFTER d.vrrpMgr and both startup
	// sync holds are initialized (no init-order race), and immediately check
	// for an edge that already fired before wiring.
	if d.cluster != nil {
		d.cluster.SetOnPeerConfirmedAbsent(d.onClusterPeerConfirmedAbsent)
		if d.cluster.PeerConfirmedAbsent() {
			d.onClusterPeerConfirmedAbsent()
		}
	}
	// #19808/#20272: fail closed at startup when unsupported XPF_LCP_MIRROR_SPECS
	// is configured (K8s reconciler starts after setupDataplaneAndInitialConfig).
	if err := d.initLCPMirrorsFromEnv(); err != nil {
		return err
	}
	return nil
}

// clearStaleProbePinsAtStartup removes stale probe pins only when xpf owns
// the host's routing posture. An uncommitted package install on a foreign
// host must preserve unrelated rules and routes in the same numeric bands.
func (d *Daemon) clearStaleProbePinsAtStartup() error {
	if !d.shouldManageTransitGate() {
		return nil
	}
	return d.routing.ClearProbePins()
}

// clearStaleEphemeralRoutesAtStartup reconciles any leftover RTProtoEphemeral
// (0x59) routes retained in the host kernel across a crash or failed shutdown
// cleanup so no orphaned lease survives restart without an expiry owner (#19596).
func (d *Daemon) clearStaleEphemeralRoutesAtStartup() (int, error) {
	if d == nil || d.routing == nil {
		return 0, nil
	}
	return d.routing.ClearStaleEphemeralRoutes()
}

// attachRoutingManagerCallbacks connects routing-manager change signals
// (tunnel keepalive transitions and ephemeral RIB FIB mutations) to the
// route-listener coalescer so helper FIB snapshots converge immediately (#19593).
func (d *Daemon) attachRoutingManagerCallbacks(rm *routing.Manager) {
	if rm == nil {
		return
	}
	rm.SetTunnelLivenessChangeCallback(func(string, bool) {
		d.markRouteListenerImmediately()
	})
	if eph := rm.EphemeralRIB(); eph != nil {
		eph.SetOnChange(func(source string, ops []routing.EphemeralFIBOp) {
			if source == "shutdown" || len(ops) == 0 {
				return
			}
			d.markRouteListenerImmediately()
		})
	}
}

// configlessHANodeStartupDiagnostic explains how to recover a node that has
// a node-id but no committed or importable config. Clustered topology cannot
// be installed by a live commit or peer sync when the boot did not construct
// the HA runtime; xpfd must restart with the clustered configuration.
func configlessHANodeStartupDiagnostic() string {
	return "xpf HA node has /etc/xpf/node-id but no committed config and no importable " +
		"xpf.conf; proceeding with EMPTY config takeover (NOT bootstrap mode) using STANDALONE " +
		"interface names. HA availability is NOT promised: the HA runtime is constructed only at " +
		"startup, so cluster config arrival cannot start it or reconcile interface naming. Install " +
		"the clustered configuration and restart xpfd into that configuration."
}

// loadAndBootstrapConfig loads persisted configuration, validates a file-only
// rescue source for never-committed empty state (including committed=0 recovery),
// and imports the text config only when allowed.
// It enforces the #1917 fatal-on-parse floor and derives the boot class +
// node-id state. The body was extracted from Run()'s PHASE 1 (#4662 Increment 5).
// It returns the combined #1960/#10297/#11802/#12155 fail-closed load flag
// (threaded onward to initManagers) and a non-nil error only for the fatal
// 'DB present but unreadable' floor, which Run propagates unchanged (fail closed,
// never blind).
func (d *Daemon) loadAndBootstrapConfig() (bool, error) {
	// Store.Load validates rescue for explicit operator recovery before the
	// daemon may import day-0 text config.
	// Fatal-on-parse floor (#1917 increment B, plan §6.4 / D1): a PRESENT
	// but unreadable active.json (JSON parse error, decrypt failure, or a
	// config compatibility envelope this build cannot read because it was
	// written by a NEWER xpf) must FAIL CLOSED — return the error from Run
	// instead of warning-and-proceeding to a blind bootstrapFromFile() that
	// would OVERWRITE the unreadable DB and silently wipe the operator's
	// config. This is the structural guard that makes a future config-format
	// change safe to roll out: an old reader refuses a too-new DB rather than
	// empty-loading it. A compile error (handled leniently inside Load) or an
	// absent DB (start-fresh) is NOT this case and still degrades gracefully.
	//
	// mgmt-never-stranded (#1922): on the appliance the day-0 + protected-set
	// lifeline keeps mgmt reachable through a fail-closed boot; #1922 hardens
	// the foreign/non-appliance host case (noted in the PR; not implemented
	// here).
	// configCompileFailed records the #1960 fail-closed case: a PRESENT,
	// previously-committed active.json read+parsed fine but no longer compiles.
	// absentActiveWithHistory records #10297's parallel case: active.json is
	// absent while rollback markers prove previously-persisted state.
	// rescueFallback records #11802's valid saved rescue, available only for
	// explicit operator staging while the store remains never-committed.
	configCompileFailed := false
	absentActiveWithHistory := false
	rescueFallback := false
	firstCommitTeardownOwed := false
	loadErr := d.store.Load()
	switch classifyLoadError(loadErr) {
	case loadFatalUnreadable:
		// Point recovery at the actual unreadable artifact — the config
		// DB under .configdb/, NOT the text config file (Copilot).
		dbPath := filepath.Join(filepath.Dir(d.opts.ConfigFile), ".configdb", "active.json")
		return false, fmt.Errorf("config DB is present but unreadable; refusing to "+
			"start and overwrite it (fail closed). Inspect/repair %s (the on-disk "+
			"config DB, NOT the text config file) or roll the xpf binary forward "+
			"to a build that can read it: %w",
			dbPath, loadErr)
	case loadCompileFailed:
		// #1960 fail-closed: a previously-committed config no longer
		// compiles. Store.Load set everCommitted=true but left compiled
		// nil, so without this the boot predicate would resolve to NORMAL
		// (ActiveConfig()==nil + everCommitted) and run the positional
		// claim-all interface rename — exactly the safety hole this fixes.
		// Surface it LOUDLY (Error, not the ignored Warn) and route into
		// the #1922 bootstrap/lifeline safe state below.
		configCompileFailed = true
		dbPath := filepath.Join(filepath.Dir(d.opts.ConfigFile), ".configdb", "active.json")
		slog.Error("active config DB is present but no longer compiles; refusing interface "+
			"takeover and entering BOOTSTRAP/lifeline safe state (management preserved, NO "+
			"positional claim-all). Fix the config from the CLI/gRPC and 'commit confirmed', "+
			"or repair/remove the on-disk config DB",
			"db_path", dbPath, "err", loadErr)
	case loadAbsentWithHistory:
		// #10297 fail-closed: active.json disappeared while rollback
		// markers survived, so this is a deleted/lost DB rather than a
		// never-booted store. Do not import the stale day-0 xpf.conf: its
		// commit would overwrite the surviving history. Keep management
		// alive in the lifeline-safe bootstrap state and leave rollback
		// history available for explicit recovery.
		absentActiveWithHistory = true
		slog.Error("active config DB is absent but rollback history survives; refusing "+
			"blind text-config bootstrap and entering BOOTSTRAP/lifeline safe state",
			"db_path", filepath.Join(filepath.Dir(d.opts.ConfigFile), ".configdb", "active.json"),
			"config_file", d.opts.ConfigFile, "err", loadErr)
	case loadRescueFallback:
		// #11802: Store.Load validated the saved rescue config for operator
		// recovery. It is not active state: keep the daemon in bootstrap/lifeline
		// mode, suppress day-0 import, and require explicit `load rescue` plus
		// `commit confirmed` for standalone recovery. HA topology needs offline
		// promotion so restart cannot select rescue.conf again.
		rescueFallback = true
		rescueConfigFile, rescueFile := d.rescueOfflinePromotionPaths()
		slog.Warn(fmt.Sprintf("valid saved rescue config is available but not installed; daemon remains in "+
			"BOOTSTRAP/lifeline mode. For standalone recovery, load rescue and commit confirmed; "+
			"for HA topology, stop xpfd, copy the validated rescue to %s, remove %s, "+
			"then restart for offline promotion", rescueConfigFile, rescueFile),
			"config_file", rescueConfigFile)
	case loadOtherError:
		slog.Warn("failed to load config from db", "err", loadErr)
	case loadOK:
		// nil error: absent DB (start-fresh) or a valid loaded config.
	}
	firstCommitTeardownOwed = d.store.FirstCommitTeardownOwed()
	// #19261: if Store.Load re-armed a pending non-first commit-confirmed
	// window whose rollback target has no compiled config (uncompilable
	// #1960/#6538 PrevTree or #10297 PrevAbsent), re-hydrate its armed
	// generation so a nested commit-confirmed extension stays allowed after
	// restart while keeping #17695's nil-target invariant fail-closed for
	// every other non-bootstrap arm.
	if gen, ok := d.store.RecoveredUncompiledConfirmGen(); ok {
		d.failClosedBootstrapConfirmGen.Store(gen)
	}

	// #10297: an absent active.json with surviving rollback markers is
	// another fail-closed case; importing xpf.conf would clobber history.
	// EverCommitted is authoritative here: Item 1b's committed=0 active.json
	// compiles to a non-nil empty config but still needs day-0 import/retry.
	if shouldBootstrapFromFile(d.store.ActiveConfig() != nil,
		d.store.EverCommitted(), configCompileFailed || absentActiveWithHistory || rescueFallback || firstCommitTeardownOwed) {
		if err := d.bootstrapFromFile(); err != nil {
			// #4186 (H-17): a missing text config file is the EXPECTED
			// factory/fresh-boot state unless the loader left its commit-check
			// REJECT signal. That signal distinguishes a rejected medium from
			// an absent medium even though neither installs xpf.conf.
			// #4184 (H-11): record the outcome so a failed import is visible
			// on /health + an event, not just here in journald.
			if errors.Is(err, os.ErrNotExist) {
				if detail := day0RejectMarkerDetail(d.opts.ConfigFile); detail != "" {
					slog.Warn("day-0 config rejected by commit-check; loader left no config file",
						"file", d.opts.ConfigFile, "err", detail)
					d.recordBootstrapImport(bootstrapImportFailed, detail)
				} else {
					slog.Info("no text config present to bootstrap from (factory/fresh boot)",
						"file", d.opts.ConfigFile)
					d.recordBootstrapImport(bootstrapImportNoConfig, "")
				}
			} else {
				slog.Warn("failed to bootstrap config from file", "err", err)
				d.recordBootstrapImport(bootstrapImportFailed, err.Error())
			}
		} else {
			d.recordBootstrapImport(bootstrapImportPending, "")
		}
	} else if configCompileFailed {
		// #19415: a previously committed active DB that failed to compile
		// forces fail-closed bootstrap mode (#1960), including when #9884
		// expired-confirm recovery healed ActiveConfig() on disk while
		// returning ErrConfigCompile. Never record no-config or loaded-from-db.
		detail := ""
		if loadErr != nil {
			detail = loadErr.Error()
		}
		if d.store.ActiveConfig() != nil {
			detail = fmt.Sprintf("%s (expired commit-confirmed rollback healed the active DB on disk, "+
				"but this boot remained fail-closed in bootstrap mode)", detail)
		}
		d.recordBootstrapImport(bootstrapImportDBCompileFailed, detail)
	} else if absentActiveWithHistory {
		// #19415: active.json disappeared while rollback/recovery markers
		// survive (#10297), or a factory reset is pending; day-0 import was
		// suppressed and boot failed closed. Never record factory no-config.
		detail := ""
		if loadErr != nil {
			detail = loadErr.Error()
		}
		d.recordBootstrapImport(bootstrapImportDBAbsentWithHistory, detail)
	} else if rescueFallback {
		d.recordBootstrapImport(bootstrapImportRescueFallback, "")
	} else if !firstCommitTeardownOwed && d.store.ActiveConfig() != nil {
		slog.Info("configuration loaded from db")
		d.recordBootstrapImport(bootstrapImportLoadedDB, "")
	} else {
		// No committed active config and day-0 import suppressed for a
		// non-error never-committed state (e.g. #12155 durable first-commit
		// rollback teardown still pending cleanup).
		d.recordBootstrapImport(bootstrapImportNoConfig, "")
	}

	// #1922 Item 2: the five-case boot predicate, computed ONCE here after
	// Load + bootstrapFromFile have resolved. Case 4 (corrupt/too-new DB)
	// already exited fatally above (#1917 D1). The remaining cases select
	// bootstrap vs normal. Bootstrap mode suppresses interface/dataplane
	// TAKEOVER actions (but not the management control surfaces or manager
	// construction — C1). Every existing deployment resolves NOT-bootstrap
	// (case 2/3, or case 5 committed-empty) → zero behavior change.
	//
	// #1960/#10297/#11802: a compile-failed DB, absent active DB with recovery
	// markers, or selected rescue fallback forces bootstrap here — no positional
	// claim-all — regardless of the other inputs, including the HA-node guard.
	// #12155 also forces bootstrap while durable FIRST rollback teardown is owed,
	// suppressing day-0 import/takeover until cleanup completes.
	// The rescue case never replaces present or recovery-marked active state.
	nodeIDPresent := hasNodeIDFile()
	failClosedLoad := configCompileFailed || absentActiveWithHistory || rescueFallback || firstCommitTeardownOwed
	bootClass := computeBootClass(d.store.EverCommitted(), nodeIDPresent, failClosedLoad)
	if bootClass == bootClassBootstrap {
		d.bootstrapMode.Store(true)
		detail := "management control plane (gRPC/REST/CLI) runs normally, but interface " +
			"rename/takeover, dataplane arm, and FRR/VRRP takeover are SUPPRESSED until the " +
			"first 'commit confirmed' (+ confirm) or cluster config sync. This keeps a " +
			"foreign/non-appliance host reachable on its existing management NIC."
		if configCompileFailed {
			// #1960: distinct cause — not "no config", but "committed config no
			// longer compiles". The Error log above already named the DB path.
			slog.Warn("xpf daemon entering BOOTSTRAP mode: committed configuration no longer compiles",
				"detail", detail)
		} else if absentActiveWithHistory {
			slog.Warn("xpf daemon entering BOOTSTRAP mode: active configuration DB is absent but "+
				"rollback history survives; explicit recovery is required", "detail", detail)
		} else if rescueFallback {
			rescueConfigFile, rescueFile := d.rescueOfflinePromotionPaths()
			slog.Warn(fmt.Sprintf("xpf daemon entering BOOTSTRAP mode: valid saved rescue config is available "+
				"but not installed; for HA topology, promote offline by copying it to %s, removing %s, "+
				"and restarting; standalone recovery requires explicit load rescue and commit confirmed",
				rescueConfigFile, rescueFile),
				"detail", detail)
		} else if firstCommitTeardownOwed {
			slog.Warn("xpf daemon entering BOOTSTRAP mode: durable FIRST rollback teardown is owed; "+
				"day-0 import and takeover remain suppressed until cleanup converges", "detail", detail)
		} else {
			slog.Warn("xpf daemon entering BOOTSTRAP mode: no committed configuration found",
				"detail", detail)
		}
	} else if nodeIDPresent && d.store.ActiveConfig() == nil {
		// HA-node guard (C2/C8): node-id present but NEITHER a DB nor an
		// importable xpf.conf. Resolved to NOT-bootstrap so takeover is not
		// silently suppressed on a normal deploy, but HA availability is NOT
		// promised — this is an operator misconfiguration. Log loudly.
		//
		// #4179: the nil active config carries no cluster stanza, so boot
		// naming below runs in STANDALONE mode. The one-shot re-naming flag
		// lets an accepted first standalone config apply its interface map and
		// naming settings before reconcile. A clustered config cannot arrive
		// live here: the topology preflight rejects it because d.cluster was
		// not constructed at boot, so the operator must restart xpfd with it.
		d.emptyHANamingPending.Store(true)
		slog.Error(configlessHANodeStartupDiagnostic(), "node_id_file", nodeIDFile)
	}
	return failClosedLoad, nil
}

// setupDataplaneAndInitialConfig builds the runtime dataplane backend (unless
// config-only), seeds the NAT/session-id counters, runs the FIRST applyConfig
// (configures VRFs/interfaces/routing before cluster comms), flips the #1715
// dnsBootDone flag under applySem, and clears stale blackhole routes. Extracted
// verbatim from Run()'s PHASE 3 tail (#4662 Increment 7) — the ordering-
// sensitive dataplane-arming path. The resolver injection in initManagers
// (called before this) precedes the dataplane Start here, and the dataplane is
// loaded before the first applyConfig; order is preserved by calling this in
// the same Run() slot right after initManagers. It has two early returns,
// both propagated unchanged by Run: a fatal dataplane-create failure, and a
// first-commit host-auth replay failure (a corrupt never-committed record, or
// a delete/fsync failure clearing a superseded record on a committed box).
// setupDataplaneAndInitialConfig loads the dataplane and runs the boot config
// apply. The dataplane runtime (dp.Start) binds to d.daemonCtx — the RAW,
// signal-uncancelled daemon-lifetime parent (mirroring the bootstrap-exit
// dp.Start below) — NOT the startup-signal context: the shutdown sequence needs
// the runtime live for logFinalStats (dp.Telemetry) and the HA rg_active clear
// (dp.HA) during teardown, so a startup signal aborts at the phase boundary
// rather than tearing the runtime out from under the teardown (#5807).
func (d *Daemon) setupDataplaneAndInitialConfig() error {
	if err := d.replayFirstCommitHostAuthCloseout12169(); err != nil {
		return fmt.Errorf("replay first-commit host-auth closeout: %w", err)
	}
	// Create dataplane backend (unless in config-only mode)
	if !d.opts.NoDataplane {
		dpType := ""
		if cfg := d.store.ActiveConfig(); cfg != nil {
			dpType = cfg.System.DataplaneType
		}
		buildRuntime := buildRuntimeDataPlane
		if d.buildRuntimeDataPlaneForTest != nil {
			buildRuntime = d.buildRuntimeDataPlaneForTest
		}
		dp, err := buildRuntime(dpType)
		if errors.Is(err, dataplane.ErrDPDKBackendRetired) {
			// #1527 Phase 2 of the DPDK retirement (umbrella
			// #1525): the runtime DPDK backend is gone, but a
			// node may still have "set system dataplane-type
			// dpdk" persisted in the active config from before
			// Chain A (#1526) blocked the commit. Treat this
			// the same way as a Start() failure: log a warning
			// and fall through to config-only mode so the
			// daemon stays up and the operator can fix the
			// config from the CLI / gRPC. The hard fatal-at-
			// startup branch is reserved for genuinely unknown
			// dataplane types (the default branch below).
			//
			// Note: Store.Load() now also rewrites persisted
			// `dataplane-type dpdk` to empty before compile, so
			// the typical path through buildRuntimeDataPlane
			// resolves to userspace and never reaches this
			// branch. The branch stays as defence-in-depth for
			// callers (config sync, REST/gRPC candidate apply)
			// that bypass Store.Load() and pass the retired
			// type through explicitly.
			slog.Warn("the DPDK dataplane backend has been retired; running in config-only mode until config is updated",
				"type", dpType,
				"err", err,
				"remediation", "set system dataplane-type userspace",
			)
			d.setDataplane(nil)
			// #5275: a retired backend never arms, so transit must be
			// closed BEFORE the applyConfig below runs.
			d.markDataplaneArmFailed("boot: dpdk backend retired",
				"set system dataplane-type userspace", err)
		} else if errors.Is(err, dataplane.ErrEBPFBackendRetired) {
			// #1476: mechanical source removal of the legacy
			// eBPF dataplane. Behaviour mirrors the DPDK arm
			// above. Store.Load() / Store.SyncApply() both
			// rewrite persisted `dataplane-type ebpf` to
			// empty before compile, so the typical path
			// never reaches this branch — but a candidate
			// apply through REST/gRPC that explicitly passes
			// the retired type will, and the daemon must stay
			// up so the operator can correct the candidate.
			slog.Warn("the legacy eBPF dataplane backend has been retired; running in config-only mode until config is updated",
				"type", dpType,
				"err", err,
				"remediation", "set system dataplane-type userspace",
			)
			d.setDataplane(nil)
			// #5275: as above — a retired backend never arms.
			d.markDataplaneArmFailed("boot: ebpf backend retired",
				"set system dataplane-type userspace", err)
		} else if err != nil {
			slog.Error("failed to create dataplane", "type", dpType, "err", err)
			return fmt.Errorf("create dataplane: %w", err)
		} else {
			d.setDataplane(dp)
		}
		// #2114: snapshot the just-published dataplane ONCE for the rest
		// of this straight-line boot block (plan §5.3 rule 3) — the
		// nil-check, the cold-path mask stamp, Start, and the seeder all
		// share one coherent view.
		rt := d.dataplane()
		// #1620: stamp the cold-path sample mask onto the userspace
		// Manager so the next buildSnapshot includes it. Mask
		// validation already happened in cmd/xpfd/main.go (two-flag
		// scheme, pow-of-2-1, reject u64::MAX). nil pointer ⇒ no
		// operator setting, userspace-dp defaults to 0xff.
		if rt != nil && d.opts.ColdPathSampleMask != nil {
			if adapter, ok := rt.(interface{ Manager() *dpuserspace.Manager }); ok {
				if mgr := adapter.Manager(); mgr != nil {
					mgr.SetColdPathSampleMask(d.opts.ColdPathSampleMask)
				}
			}
		}
		// #15919: wire the cluster RG-ownership source at construction,
		// before the first apply below. Previously it was wired only
		// inside applyDataplaneAndHACore, so any snapshot built before
		// that point (boot applies, link-refresh / overlay publishes
		// racing the first wiring) ran with a nil provider and the
		// connected-prefix predicate failed closed, suppressing a
		// clustered PRIMARY's own RG>0 prefixes. d.cluster was built in
		// initManagers, which precedes this phase. The apply-time wiring
		// in applyDataplaneAndHACore stays as the refresh (it also
		// clears the provider when the cluster manager is gone).
		if rt != nil && d.cluster != nil {
			if adapter, ok := rt.(interface{ Manager() *dpuserspace.Manager }); ok {
				if mgr := adapter.Manager(); mgr != nil {
					d.wireUserspaceRGRouteHooks(mgr)
				}
			}
		}
		// #1922 Item 2: in bootstrap mode, do NOT arm the dataplane
		// (AF_XDP attach) and do NOT run the boot-time applyConfig
		// (interface/FRR/routing takeover). The backend object stays
		// constructed (rt != nil) so the bootstrap-exit reconcile can
		// arm it on the first confirmed commit (C1: construct always, arm
		// only when not bootstrap). The control plane (gRPC/REST/CLI) is
		// started later regardless.
		if d.inBootstrap() {
			slog.Info("bootstrap mode: dataplane arm and boot-time config apply suppressed")
		} else {
			d.armBootDataplane(rt)
			// Apply current config — needed even in config-only mode so that
			// VRFs, interfaces, and routing are configured before cluster comms.
			//
			// #5275: this runs on the arm-FAILURE path too, which is exactly
			// the fall-through that made an unarmed node an open router. The
			// arm decision above has already driven the transit knobs, so by
			// the time this apply reaches its tail (applyKernelTuning) the
			// gate reads the real arm state instead of re-opening forwarding.
			if cfg := d.store.ActiveConfig(); cfg != nil {
				slog.Info("applying active configuration")
				// #6716: re-reads the active config under applySem rather than
				// applying this pre-semaphore snapshot. The check above stays a
				// cheap "is there anything to apply yet" guard.
				applyErr := d.applyActiveConfigResult()
				d.noteConfigApplyResult(applyErr)
				// #10421: applyActiveConfigResult is synchronous, but networkd
				// may finish foreign-rule cleanup just after Apply returns. Keep a
				// startup-tail reassert in addition to the apply-boundary invariant.
				if d.afterActiveConfigApplyForTest != nil {
					d.afterActiveConfigApplyForTest()
				}
				if d.shouldReassertVRFMissTerminator(cfg) {
					if err := d.routing.ReassertVRFMissTerminator(); err != nil {
						slog.Warn("failed to reassert VRF miss terminator after startup apply", "err", err)
						d.noteRoutingReconcileResult(err)
					}
				}
			}
		}
	}

	// #1715: the boot-time DNS reconcile (inside the apply above) ran
	// before DHCP clients start, so its empty-merge policy was
	// repair-only. From here on, an empty DNS merge means "clear DNS".
	// Set under applySem so reconcileDNSLocked (which reads it) never
	// races: applyConfig has released the lock by now, and every later
	// reader re-acquires it.
	permit, _ := d.acquireApplyForTransaction(applyTxOpts{
		who:        "dnsBootDone",
		nilProceed: true,
	})
	d.dnsBootDone = true
	permit.Release()

	// Remove stale blackhole routes from previous daemon runs before
	// cluster comms start (which may inject new ones).
	if d.cluster != nil {
		d.reconcileBlackholeRoutes()
	}
	return nil
}

// replayFirstCommitHostAuthCloseout12169 resumes a first-commit rollback's
// durable host-auth retirement obligation after a process crash. A pending
// confirm remains authoritative. Otherwise, an ever-committed active config
// supersedes the obligation and clears it before record parsing; only a
// never-committed bootstrap parses and replays the first-commit record.
func (d *Daemon) replayFirstCommitHostAuthCloseout12169() error {
	if d.store == nil {
		return nil
	}
	if d.store.IsConfirmPending() {
		// A crash before PromoteRollback leaves the durable confirm window
		// authoritative; its timer will execute the rollback transaction.
		return nil
	}
	if d.store.EverCommitted() {
		// No first-commit rollback can be pending on a committed box. Clear
		// the superseded record without parsing it: its generation is no
		// longer relevant, and corruption must not block committed startup.
		return d.store.ClearSupersededFirstCommitHostAuthCloseout()
	}

	record, err := d.store.PendingFirstCommitHostAuthCloseout()
	if err != nil {
		return err
	}
	if record == nil {
		return nil
	}

	if err := d.applyBootstrapHostAuthorizationCloseout(nil); err != nil {
		// Keep the record for the next boot: a closeout owner or guard did
		// not converge, so deleting the only crash-recovery intent would
		// turn visible degradation into permanent credential residue.
		slog.Error("bootstrap replay of first-commit host-auth closeout is DEGRADED; retirement will retry on next boot",
			"generation", record.Generation, "err", err)
		return nil
	}
	// The record has no per-owner progress marker. A crash can happen after the
	// drop-in unlink but before sshd reload, so every successful replay must
	// reload sshd before it can clear the only durable obligation. Repeated
	// reloads are idempotent and cover the unlink/reload crash boundary.
	out, reloadErr := sshdReloadCmd()
	d.noteSSHDReloadResult(reloadErr)
	if reloadErr != nil {
		slog.Error("bootstrap replay could not reload sshd; retirement will retry on next boot",
			"generation", record.Generation, "err", reloadErr,
			"output", strings.TrimSpace(string(out)))
		return nil
	}
	if err := d.store.CompleteFirstCommitHostAuthCloseout(record.Generation); err != nil {
		slog.Error("first-commit host-auth closeout replay converged but its durable obligation could not be cleared",
			"generation", record.Generation, "err", err)
	}
	return nil
}

// applyBootTransitPolicy decides, at bring-up, whether the kernel is allowed
// to route transit — the #5275 gate's boot half. Split out of initManagers so
// the decision is drivable in a test against the sysctl seam rather than
// buried behind the manager-construction block.
//
// The not-armed cases close transit only when xpf owns the host's posture:
// appliance marker present or a committed configuration in the store. An
// uncommitted foreign-host package install must preserve OS forwarding state.
// Previously committed bootstrap and appliance factory boots remain closed
// because they have no policy they can currently enforce.
func (d *Daemon) applyBootTransitPolicy() {
	switch {
	case d.opts.NoDataplane:
		d.markDataplaneNotArmed("boot", "--no-dataplane config-only mode")
	case d.inBootstrap():
		d.markDataplaneNotArmed("boot", "bootstrap mode: no committed config to enforce")
	default:
		applyHostForwardingPosture()
		d.closeTransitUntilAttached("boot")
	}
}

// armBootDataplane arms the runtime dataplane on the NORMAL (non-bootstrap)
// boot path: it Starts the constructed backend and, on success, seeds the
// NAT port / session-id counters. On failure the cell is CLEARED so nothing
// can acquire the unarmed backend, mirroring armBootstrapExitDataplane.
//
// Split out of setupDataplaneAndInitialConfig (#5275) for the same reason
// #2114 split armBootstrapExitDataplane: the arm/nil-on-failure writer is
// the security boundary, and it must be drivable in a test without building
// a real backend or running the boot applyConfig. The caller passes the
// ONE dataplane snapshot the surrounding boot block shares (#2114 plan
// §5.3 rule 3) rather than re-reading the cell here.
//
// Both outcomes drive the #5275/#9725 transit gate: a successful arm leaves
// kernel transit closed until the kernel reports a live XDP link, while a
// failed arm closes it before the caller's applyConfig runs.
func (d *Daemon) armBootDataplane(rt dataplane.RuntimeDataPlane) {
	if rt == nil {
		return
	}
	if err := rt.Start(d.daemonCtx); err != nil {
		slog.Warn("failed to start dataplane, running in config-only mode",
			"err", err)
		d.setDataplane(nil)
		// #5275: the AF_XDP shim never attached, so nothing adjudicates
		// transit on this node and there is no nftables `hook forward`
		// substitute. Close the kernel transit path before the caller's
		// applyConfig (and its applyKernelTuning tail) runs.
		d.markDataplaneArmFailed("boot: dataplane start failed",
			"check `journalctl -u xpfd` for the shim/AF_XDP attach error, then "+
				"correct the config and re-commit, or restart xpfd", err)
		return
	}
	d.markDataplaneArmed("boot")
	// natSeeder is satisfied by both *dataplane.Manager
	// (legacy eBPF — SeedNATPortCounters in maps_nat.go,
	// SeedSessionIDCounter in maps_session.go) and the userspace
	// *LegacyDataPlaneAdapter (via embedded bpfShim). The
	// seed methods are no-ops on the userspace fast path
	// but harmless to invoke. The legacyDP() round-trip is
	// no longer required (#1519).
	if seeder, ok := rt.(natSeeder); ok {
		seeder.SeedNATPortCounters()
		nodeID := 0
		if cfg := d.store.ActiveConfig(); cfg != nil && cfg.Chassis.Cluster != nil {
			nodeID = cfg.Chassis.Cluster.NodeID
		}
		seeder.SeedSessionIDCounter(nodeID)
	}
}

// hostForwardingPostureSysctls is the host posture required whether or not
// kernel transit is open. These values do not admit forwarded packets; the
// transit knobs remain exclusively owned by daemon_transit_gate.go.
// Interface-scoped ARP ownership: without arp_ignore, Linux replies for any
// local address on any interface in the same routing instance. The `all`
// values constrain existing links, while `default` seeds links created later.
// arp_announce=2 also prevents kernel ARP probes/replies from selecting a
// local sender address from another interface.
var hostForwardingPostureSysctls = map[string]string{
	"/proc/sys/net/ipv4/conf/all/arp_ignore":       "1",
	"/proc/sys/net/ipv4/conf/default/arp_ignore":   "1",
	"/proc/sys/net/ipv4/conf/all/arp_announce":     "2",
	"/proc/sys/net/ipv4/conf/default/arp_announce": "2",
	"/proc/sys/net/ipv6/conf/all/accept_ra":        "0",
	"/proc/sys/net/ipv6/conf/default/accept_ra":    "0",
	// Disable loose mid-stream TCP pickup. Otherwise a firewall-originated
	// packet can recreate a revoked host-inbound conntrack entry box-oriented,
	// whose peer packets would bypass zone judgement via the reply accept.
	"/proc/sys/net/netfilter/nf_conntrack_tcp_loose": "0",
	// Allow management sockets to be accepted from a VRF context.
	"/proc/sys/net/ipv4/tcp_l3mdev_accept": "1",
	"/proc/sys/net/ipv4/udp_l3mdev_accept": "1",
	// Permit XDP SNAT frames passed to the kernel to retain local sources.
	"/proc/sys/net/ipv4/conf/all/accept_local": "1",
}

// applyHostForwardingPosture asserts the daemon-lifetime host posture.
// It deliberately does NOT register these knobs with the #17068
// lifecycle registry: daemon-lifetime posture is expressed by asserting
// through WriteKernelKnob WITHOUT registering (the registry has no
// keep-forever policy — registering would promise a restore that must
// never happen). The posture is not tied to a config stanza whose
// removal should restore a prior (it is re-asserted at boot/naming and
// nf_conntrack_tcp_loose is separately re-asserted+verified by
// reassertTCPloosePosture, the knob's single lifecycle owner). Writes
// go through fsatomic.WriteKernelKnob so the error policy and
// read-compare are the shared ones, not a fifth hand-rolled convention.
func applyHostForwardingPosture() {
	for path, val := range hostForwardingPostureSysctls {
		if _, err := fsatomic.WriteKernelKnob(path, val); err != nil {
			slog.Warn("failed to set sysctl", "path", path, "err", err)
		}
	}
	slog.Info("host forwarding posture applied; kernel transit remains with the XDP gate")
}

// looseTCPSysctlPath is the nf_conntrack TCP loose-pickup knob (#10752). A
// var (with write/read seams below) so the fault-injected lifecycle test can
// model a modular kernel where conntrack is initially unloaded (path absent)
// and appears after the first nft install triggers the module load.
var looseTCPSysctlPath = "/proc/sys/net/netfilter/nf_conntrack_tcp_loose"

var hostPostureWriteFile = os.WriteFile
var hostPostureReadFile = os.ReadFile

// reassertTCPloosePosture re-establishes nf_conntrack_tcp_loose=0 after a
// successful host-inbound install, which guarantees conntrack is loaded (the
// early boot write may have raced an unloaded module and failed silently).
// It verifies the value after writing: a mismatch counts as a failure and
// clears the disabled latch so the operator-visible gauge reflects reality.
// Self-healing: every successful host-inbound apply re-drives it, so a manual
// revert or transient failure converges on the next commit. The early-boot
// window (kernel default 1 until first posture) is benign: conntrack is empty
// at boot, so no stale entry exists to be picked up before the first install.
func (d *Daemon) reassertTCPloosePosture() {
	if err := hostPostureWriteFile(looseTCPSysctlPath, []byte("0"), 0644); err != nil {
		d.tcpLoosePostureFailures.Add(1)
		d.tcpLooseDisabled.Store(false)
		slog.Warn("failed to disable TCP loose conntrack pickup; stale TCP replies rely on the catalog guard alone", "path", looseTCPSysctlPath, "err", err)
		return
	}
	raw, err := hostPostureReadFile(looseTCPSysctlPath)
	if err != nil || strings.TrimSpace(string(raw)) != "0" {
		d.tcpLoosePostureFailures.Add(1)
		d.tcpLooseDisabled.Store(false)
		slog.Warn("TCP loose conntrack pickup did not verify as disabled", "path", looseTCPSysctlPath, "value", strings.TrimSpace(string(raw)), "err", err)
		return
	}
	d.tcpLooseDisabled.Store(true)
}

// TCPloosePostureFailures reports monotonic loose-posture failures for metrics.
func (d *Daemon) TCPloosePostureFailures() uint64 {
	if d == nil {
		return 0
	}
	return d.tcpLoosePostureFailures.Load()
}

// TCPlooseDisabled reports whether loose pickup last verified as disabled.
func (d *Daemon) TCPlooseDisabled() bool {
	return d != nil && d.tcpLooseDisabled.Load()
}
