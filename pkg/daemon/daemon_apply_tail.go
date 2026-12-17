package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"reflect"
	"slices"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/eventengine"
	"github.com/psaab/xpf/pkg/fabricsegment"
	"github.com/psaab/xpf/pkg/lldp"
	"github.com/psaab/xpf/pkg/vrrp"
)

// applyPhaseErrors carries the deferred (fail-closed-but-complete) commit
// errors produced by the independent phases of applyConfigLocked, one named
// field per phase (#16170). It is the ONLY remnant of the rejected R9
// applyCtx idea: do not build a second context struct later. Named fields make
// a transposition a compile-visible review diff instead of a clean-compiling
// positional swap that mislabels retry debt (the class that forced vrfTermErr
// to be split out of networkdErr — see applyDataplaneAndHACore).
type applyPhaseErrors struct {
	Networkd    error
	Dataplane   error
	DHCPServer  error
	IPsec       error
	Iface       error
	RouteLeak   error
	RoutingRule error
	MgmtRoute   error
	VRF         error
	Fabric      error
	FRR         error
	DHCPRelay   error
}

// join returns one flat errors.Join in exactly the production tail order
// (#1778/#2987/#4433/#5083/#5310/#5679/#5696/#5700/#6790/#6792/#9947/#19524):
// Networkd, Dataplane, DHCPServer, [hostInbound, lo0, dns, sshKnownHosts],
// [login, sudoers, absentUsers, sshConfig, rootAuth, syslogFiles], IPsec,
// Iface, RouteLeak, RoutingRule, MgmtRoute, VRF, Fabric, [vrrp], FRR,
// DHCPRelay. The tail-local errors (hostInboundErr/lo0Err/dnsErr/
// sshKnownHostsErr from steps 9–9.6, the five host-credential errors from
// steps 11–13, syslogFilesErr from step 14, vrrpErr from step 8) are supplied
// by the caller via applyTailLocals so this method is the SINGLE registration
// point:
// adding a phase is a one-field edit to applyPhaseErrors, one operand in
// join(), and its assignment site — the production tail in
// applyTailReconciles calls this method, and
// TestEveryApplyPhaseErrorReachesTheCommit17034 reflects over the struct
// and fails if any field's sentinel does not surface through the
// production tail (so a field added to the struct but not to join()
// turns RED instead of being silently dropped). It deliberately
// constructs a single flat join rather than wrapping subgroup joins:
// errors.Join does not flatten nested joins, so subgroups would add
// intermediate join nodes. Error-string order is observable in commit
// output, so this order MUST NOT change; it is pinned by
// TestApplyPhaseErrorsSentinelPerPhase16170 and
// TestApplyTailProductionInterleaveOrder16170.
type applyTailLocals struct {
	hostInbound   error
	lo0           error
	dns           error
	sshKnownHosts error
	login         error
	sudoers       error
	absentUsers   error
	sshConfig     error
	rootAuth      error
	syslogFiles   error
	vrrp          error
}

func (e applyPhaseErrors) join(locals applyTailLocals) error {
	return errors.Join(
		e.Networkd, e.Dataplane, e.DHCPServer,
		locals.hostInbound, locals.lo0, locals.dns, locals.sshKnownHosts,
		locals.login, locals.sudoers, locals.absentUsers, locals.sshConfig, locals.rootAuth,
		locals.syslogFiles,
		e.IPsec, e.Iface, e.RouteLeak, e.RoutingRule, e.MgmtRoute, e.VRF, e.Fabric,
		locals.vrrp, e.FRR, e.DHCPRelay,
	)
}

// applyCoreResult bundles the values applyDataplaneAndHACore returns to
// applyConfigLocked (#16170). Phase holds the deferred errors the tail joins
// (Networkd/Dataplane from the core itself; VRF holds the #10421 VRF
// miss-terminator error, kept distinct from Networkd so it is joined into the
// VRF commit error and #9693 retry debt without being mislabeled as a
// networkd failure). Terminal is DISTINCT from Phase.Dataplane: a non-nil
// Terminal (a #2926 context abort or a compileErrorMustAbortApply abort)
// bails before the routing/service/tail reconciles, while a Phase.Dataplane
// error is deferred — the OLD policy stays live and the tail MUST still run.
type applyCoreResult struct {
	Overlay               []config.RouteOverlayEntry
	Phase                 applyPhaseErrors
	Terminal              error
	DataplaneRearmBlocked bool
}

// applyTailReconciles runs steps 8–21 of applyConfigLocked — the tail of the
// commit/apply pipeline that dispatches to independent subsystems after the
// ordering-entangled head (VRF/tunnel/IPVLAN/dataplane/RETH-MAC/networkd/FRR,
// steps 0–7). Each step reads only the compiled config (+ nil-guarded
// subsystems); none feeds a later head step, so grouping them here is a
// behavior-preserving mechanical move (#4407 Phase A). The helper runs
// synchronously in the caller's goroutine under d.applySem (the caller holds
// it), so the lock discipline of the inline body is preserved; the few
// intentionally-async callbacks the apply body spawns all live in the head,
// not here.
//
// Error-join contract: the deferred reconcile errors accumulate across the
// whole apply body but are joined only at this tail (fail-closed — every step
// still runs). The head-produced errors arrive in the phase parameter's named
// fields (#16170; phase.Dataplane is the #5679 ordinary non-abort
// dataplane-apply failure that must fail the commit while the OLD policy
// stays live; phase.RouteLeak is the #5696 route-leak snapshot
// republish/FIB-bump failure; phase.VRF is the #5700 VRF-device-setup
// (ReconcileVRFs) failure; phase.FRR is the #9947 F-007 FRR reload
// non-convergence (hard or transient degraded) — never latched as routing
// debt (#9693)); vrrpErr originates in step 8 below when runtime identity
// validation rejects the desired set (#5083); lo0Err/hostInboundErr originate
// in step 9.5, dnsErr in step 9 (#6792), sshKnownHostsErr in step 9.6
// (#19524), the five host-credential errors (loginErr/sudoersErr/
// absentUsersErr/sshConfigErr/rootAuthErr) in steps 11–13 (#6790), and
// syslogFilesErr in step 14 (#19524). The returned errors.Join preserves the
// explicit operand order (#1778/#2987/#4433/#5083/#5310/#5679/#5696/#5700/
// #6790/#6792/#9947/#19524) — see applyPhaseErrors.join.
type peerSyncClusterConfigApplyContextKey struct{}
type dataplaneRearmBlockedContextKey struct{}

func withPeerSyncClusterConfigApply(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, peerSyncClusterConfigApplyContextKey{}, true)
}

func isPeerSyncClusterConfigApply(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	peerSync, _ := ctx.Value(peerSyncClusterConfigApplyContextKey{}).(bool)
	return peerSync
}

func withDataplaneRearmBlocked(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, dataplaneRearmBlockedContextKey{}, true)
}

func isDataplaneRearmBlocked(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	blocked, _ := ctx.Value(dataplaneRearmBlockedContextKey{}).(bool)
	return blocked
}

func (d *Daemon) applyTailReconciles(cfg *config.Config, phase applyPhaseErrors) error {
	return d.applyTailReconcilesWithContext(context.Background(), cfg, phase)
}

func (d *Daemon) applyTailReconcilesWithContext(ctx context.Context, cfg *config.Config, phase applyPhaseErrors) error {
	// 8. Apply VRRP config — merge user VRRP + RETH VRRP instances
	var vrrpErr error
	vrrpInstances := vrrp.CollectInstances(cfg)
	if d.cluster != nil {
		localPri := d.cluster.LocalPriorities()
		vrrpInstances = append(vrrpInstances, vrrp.CollectRethInstances(cfg, localPri)...)
	}
	if d.vrrpMgr == nil {
		// #6739 (work item G, the half that is provable on master TODAY).
		//
		// Store.Load recovers a STILL-LIVE commit-confirmed window by re-arming
		// time.AfterFunc(time.Until(deadline)). An ALREADY-EXPIRED window is
		// handled synchronously in an earlier branch and never reaches that
		// re-arm, so the remaining duration here is strictly positive — but it
		// is bounded below only by how close the boot is to the deadline, and
		// can be arbitrarily small. A box that reboots shortly before its
		// deadline (`commit confirmed 1` and a ~55s boot) arms a timer with
		// seconds on it.
		//
		// That timer is armed in startup PHASE 1 (loadAndBootstrapConfig); the
		// rollback executor is registered before the phase list even starts;
		// and vrrpMgr is not constructed until PHASE 3 (initManagers). Nothing
		// holds applySem across the phases. So when the remaining duration
		// elapses before phase 3 completes, the timer goroutine reaches this
		// line with vrrpMgr still nil and the daemon panics AT BOOT.
		//
		// Measured, not argued — and the first mechanism I wrote here was
		// WRONG: I recorded an unclamped negative duration firing immediately,
		// then found the synchronous expired-window branch that makes that
		// impossible. The panic is real (see
		// TestRecoveredRollbackDoesNotPanicBeforeManagers6739); the route to it
		// is a race against phases 2-3, not an instantaneous fire.
		//
		// Deliberately NOT "skip the update and carry on". This site is already
		// a fail-closed gate one line below for exactly one reason: reporting a
		// successful apply while the manager does not hold the requested
		// instance set claims HA coverage for a family or segment that is not
		// running. A nil manager holds NO instance set at all, which is the
		// strongest form of that same condition, so it fails closed too.
		//
		// This is deliberately NOT work item G's startup-readiness gate. G
		// releases recovery at end-of-phase-5, and #6739 records that landing
		// that without work item H converts this short pre-manager window into
		// a post-manager bootstrap-with-live-cluster hybrid — a worse state.
		// Guarding the dereference moves no dispatch point and creates no such
		// hybrid; it converts a boot panic into a reported apply failure and
		// leaves G/H/H2 entirely to their unresolved convergence.
		vrrpErr = errors.New("update VRRP instances: VRRP manager not initialized " +
			"(apply reached the VRRP reconcile before daemon startup constructed it)")
		slog.Error("VRRP reconcile ran before the VRRP manager exists; failing the apply "+
			"closed rather than claiming HA coverage", "issue", "#6739")
	} else if err := d.vrrpMgr.UpdateInstances(vrrpInstances); err != nil {
		slog.Warn("failed to update VRRP instances", "err", err)
		// Identity/family validation is a fail-closed runtime gate. Returning a
		// successful commit while the manager retained the old instance set
		// would claim HA coverage for a family/segment that is not running.
		vrrpErr = fmt.Errorf("update VRRP instances: %w", err)
	}

	// 9. Apply system DNS and NTP configuration.
	//
	// #1715: a single locked reconcileDNS owns /etc/resolv.conf as a
	// managed plain file (resolved disabled+masked), merging static
	// `system name-server` with live DHCP-learned servers. It replaces
	// the prior applySystemDNS (resolved drop-in + restart) and
	// applyDNSService (disable resolved) pair, whose apply order
	// (write-drop-in-then-disable) was a self-inflicted race that left
	// /etc/resolv.conf a dangling symlink. bootEmptyRepairOnly is set
	// before DHCP clients start so the first apply does not blank a good
	// resolv.conf when no static name-server is configured yet.
	// #6792: joined into the commit result, not swallowed at WARN. Its two
	// siblings in this same function — applyLo0Filter and
	// applyHostInboundFilter — are both captured and joined; reconcileDNS sat
	// between them as a bare statement and was the ONLY reconciler here whose
	// error could not propagate. A failed disable+mask leaves systemd-resolved
	// as a second resolver owner (and xpf's own networkd .network files carry
	// UseDNS=yes, so a surviving resolved is independently fed DHCP
	// nameservers); a failed write leaves /etc/resolv.conf stale AFTER the mask
	// and drop-in removal have already run. Both reported a successful commit.
	// The remaining apply steps still run, matching the lo0/host-inbound
	// pattern: management/SSH reconcile is never skipped by a DNS failure.
	dnsErr := d.reconcileDNSLocked(cfg, !d.dnsBootDone)
	d.applySystemNTP(cfg)

	// 9.5. Apply system hostname, timezone, and kernel tuning
	d.applyHostname(cfg)
	d.applyTimezone(cfg)
	d.applyKernelTuningWithDataplaneOK(cfg, phase.Dataplane == nil && !isDataplaneRearmBlocked(ctx))
	// #14969: this tail is a new host-auth authority — advancing the
	// generation here is what supersedes any abandoned closeout owner
	// from an earlier abort, so its next seam check abstains instead of
	// overwriting this apply's host-auth state.
	beginHostAuthAuthority14969()
	// #3392: the lo0 input filter is host-protection control-plane enforcement,
	// so an apply/teardown failure must fail the commit closed rather than be
	// swallowed at WARN — the same fail-open #3333 fixed for host-inbound. The
	// error is joined into the commit result at the tail (alongside networkdErr /
	// dhcpServerErr / hostInboundErr); the remaining apply steps still run so
	// management/SSH reconcile is never skipped by an lo0 nft failure.
	lo0Err := d.applyLo0Filter(cfg)
	// #3333: host-inbound is the kernel-nftables PRIMARY enforcement of the
	// host-inbound contract, so an apply/teardown failure must fail the commit
	// closed rather than be swallowed at WARN. The error is joined into the
	// commit result at the tail (alongside networkdErr / dhcpServerErr); the
	// remaining apply steps still run so management/SSH reconcile is never
	// skipped by a host-inbound nft failure.
	hostInboundErr := d.applyHostInboundFilter(cfg)
	if hostInboundErr != nil {
		var overlayRace *hostInboundOverlayGenRaceError
		if errors.As(hostInboundErr, &overlayRace) {
			hostInboundErr = &hostInboundTailGenRaceError{err: hostInboundErr}
		}
	}

	// 9.6. Write or remove SSH known hosts file (#5112/#19524). Fail-closed:
	// a failed unlink/rewrite/fsync leaves stale or revoked host keys on disk,
	// so the error is joined into the commit result, latches retry debt, and
	// blocks step 15's config archival from trusting the unconverged file.
	sshKnownHostsErr := d.applySSHKnownHosts(cfg)

	// 10. Apply system syslog forwarding
	d.applySystemSyslog(cfg)

	// Steps 11–13 are the login/credential reconcilers. They return their
	// accumulated failures (#5874) and, since #6790, the NORMAL apply path
	// CAPTURES those returns and joins them into the commit result — exactly
	// like their siblings in this same function (applyLo0Filter #3392,
	// applyHostInboundFilter #3333, reconcileDNSLocked #6792).
	//
	// They were previously discarded as `_ =` on the argument that the next
	// boot re-renders login / sudoers / SSH / root-auth from the active config,
	// so a transient failure converges (the #2926 next-boot contract). That
	// argument does not hold for these five owners:
	//
	//   - It is a REVOCATION window, not a rendering delay. `delete system
	//     login user bob` that fails to lock bob's password or remove his
	//     authorized_keys reported a SUCCESSFUL commit, so the operator
	//     believes bob is deprovisioned NOW. The credential stays live until
	//     the next reboot — unbounded on an appliance that is expected to run
	//     for months — and nothing retries in between: there is no dirty-retry
	//     owner, no ticker, and no metric for these reconcilers.
	//   - The same commit is the one that ADVANCES the durable config, so the
	//     next boot renders from a config that already says bob is gone while
	//     the box still grants him access. A green commit is the operator's
	//     only signal, and it was unconditional.
	//   - The #5874 cancel closeout exists precisely because these five do not
	//     converge on their own; it made them RETURN their failures but only
	//     the daemon-stop path collected them. The normal path — the one an
	//     operator actually uses to revoke access — kept discarding them.
	//
	// Fail-closed, same discipline as lo0/host-inbound/DNS: every step below
	// still RUNS (no early return), so an sshd reload failure never skips
	// root-auth reconciliation; only the commit RESULT changes.
	//
	// Note the asymmetry with the void-returning steps around them
	// (applySystemNTP, applyHostname, applyTimezone, ...): those re-render
	// from the active config on the next apply or boot and hold no revocation
	// semantics. By contrast, applySSHKnownHosts (step 9.6) and
	// applySyslogFiles drop-in reconciliation (step 14) DO carry trust/audit
	// revocation semantics and join filesystem convergence errors (#19524),
	// while transient `systemctl restart rsyslog` failures after clean file
	// convergence remain non-commit-failing via the #6800 retry owner.

	// 11. Apply system login users (create OS accounts, SSH keys)
	loginErr := d.applySystemLogin(cfg)

	// 11b. Reconcile super-user sudo grants against the CURRENT config so a
	// class downgrade or user removal REVOKES the stale NOPASSWD grant
	// (#3889). Runs unconditionally — applySystemLogin returns early when
	// there are no users, which is exactly the "all users removed" case
	// that must still sweep stale grants.
	sudoersErr := d.reconcileSudoers(cfg)

	// 11c. Revoke host credentials for any xpf-provisioned login account that
	// was removed from config (#5128). reconcileSudoers above only revokes the
	// sudo grant; without this a deprovisioned operator keeps their password
	// and authorized_keys and can still SSH in. Like reconcileSudoers it MUST
	// run unconditionally — the "all users removed" case must still revoke.
	absentUsersErr := d.reconcileAbsentLoginUsers(cfg)

	// 12. Apply SSH service configuration (root-login)
	sshConfigErr := d.applySSHConfig(cfg)

	// 13. Apply root authentication (encrypted-password + SSH keys)
	rootAuthErr := d.applyRootAuth(cfg)

	// The bootstrap-import status remains pending until this initial credential
	// set has completed. Only its five host-credential owners affect that
	// status; failures elsewhere in the apply do not rewrite import success.
	d.completeBootstrapCredentialApply(errors.Join(
		loginErr, sudoersErr, absentUsersErr, sshConfigErr, rootAuthErr))

	// 14. Apply syslog file destinations (rsyslog configs). Drop-in file
	// reconcile failures (ReadDir/Remove/WriteFileAtomic) fail closed and
	// latch file-convergence debt (#19524); transient rsyslog restart failures
	// after clean file convergence stay non-commit-failing via #6800 debt.
	syslogFilesErr := d.applySyslogFiles(cfg)

	// 14b. Update security log syslog clients + zone name mapping
	if d.eventReader != nil {
		d.applySyslogConfig(d.eventReader, cfg)
	}

	// 15. Archive config to remote sites if transfer-on-commit is enabled
	d.archiveConfig(cfg)

	// 15b. Configure local archival settings for auto-archive on commit
	if cfg.System.Archival != nil {
		dir := cfg.System.Archival.ArchiveDir
		if dir == "" {
			dir = "/var/lib/xpf/archive"
		}
		max := cfg.System.Archival.MaxArchives
		if max <= 0 {
			max = 10
		}
		d.store.SetArchiveConfig(dir, max)
	} else {
		d.store.SetArchiveConfig("", 0)
	}

	// 15c. Reconcile the periodic configuration-archival timer (#4078). Junos
	// `transfer-interval N` archives the running config to the archive-sites
	// every N minutes, independent of transfer-on-commit. Hash-gated so an
	// unrelated commit never bounces a healthy timer; re-armed on daemon
	// restart via this same boot apply; stopped when the leaf is removed.
	d.reconcileArchiveTimer(cfg)

	// 16. Update flow traceoptions (trace file + filters)
	d.updateFlowTrace(cfg)

	// 16b. Reconcile the NetFlow v9 / IPFIX exporters (#2075). Before
	// this, the exporters were only started at boot and stopped at
	// shutdown, so forwarding-options sampling / flow-monitoring config
	// changes were ignored until a daemon restart (and flow export
	// added in a later commit never started). Hash-gated per family so
	// an unrelated commit never bounces a healthy exporter. Placed
	// below the dataplane-apply abort (consistent with reconcileRPM /
	// applySyslogConfig): an aborting commit defers the exporter change
	// to the next clean commit.
	d.reconcileFlowExporters(cfg)

	// 16c. Reconcile the DHCP relay (#2348). Before this the relay was
	// applied only at boot (daemon_run.go), so a day-2 commit that added,
	// removed, or changed a `forwarding-options dhcp-relay` group was
	// ignored until a daemon restart. Manager.Apply diffs desired-vs-running
	// per interface (start added, stop removed, restart changed, leave
	// unchanged) and a nil relay config stops all relays. Bound to
	// d.daemonCtx so the relay goroutines outlive this apply call.
	phase.DHCPRelay = errors.Join(phase.DHCPRelay, d.reconcileDHCPRelay(cfg))

	// 16d. Reconcile the LLDP service (#2372). Before this, LLDP was applied
	// only at boot (daemon_run.go), so a day-2 commit that enabled, disabled,
	// or changed `protocols lldp` (interface set, transmit-interval,
	// hold-multiplier) was silently ignored until a daemon restart. reconcileLLDP
	// lazily instantiates the manager on the first enable and Apply()s the new
	// config; a disabled/empty stanza stops the running service. Bound to
	// d.daemonCtx so the TX/RX goroutines outlive this apply call.
	d.reconcileLLDP(cfg)
	d.reconcileEVPNMirror(cfg)
	d.reconcileMPLSWatcher(cfg)

	// 17. Reconcile event-options policies (RPM-driven failover). Before
	// #3752 this was a bare `if d.eventEngine != nil { Apply }`, and the
	// engine was constructed at boot ONLY when the boot config already had
	// policies — so committing the FIRST event-options policy on a running
	// daemon (day-2) left d.eventEngine nil and the policy inert until a
	// restart. The engine is now constructed unconditionally at boot
	// (daemon_run.go, mirroring LLDP/dhcpRelay); reconcileEventOptions runs
	// here on every day-2 commit so a first-enable takes effect immediately.
	d.reconcileEventOptions(cfg)

	// 17b. Reconcile RPM probes (#1827 PR-1a). Config-hash-gated: the
	// probe set (and the probe next-hop pin rules) is re-applied only
	// when the rendered RPM stanza actually changed, so unrelated
	// commits never wipe probe state.
	d.reconcileRPM(cfg)

	// 17c. Reconcile the ip-monitoring engine (#1827 PR-1b): install
	// the committed policy set (preserving FAIL state across unrelated
	// commits) and seed it with current probe results.
	d.reconcileIPMon(cfg)
	d.reconcileLB(cfg)

	// 17d. Reconcile GeoIP databases and auto-update schedule (#19584).
	d.reconcileGeoIP(cfg)

	// 17e. Reconcile native Tailscale AF_XDP termination (#19578): align
	// coordination client, HA active/standby gating, peer WG session keys,
	// and background DISCO/STUN punt + map sync loop.
	d.reconcileTailscale(ctx, cfg)

	// 17f. Reconcile owed L2 GARP/unsolicited-NA announcements for newly
	// committed interface addresses, link-up recovery, and new IRB bridge
	// members (#20936).
	d.reconcileOwedL2Announce20936(cfg)

	// 18. Refresh the DISPLAY sample of interface-monitor link state
	// (#17132: display only; election debt is owned by pkg/cluster.Monitor).
	if d.routing != nil && cfg.Chassis.Cluster != nil &&
		len(cfg.Chassis.Cluster.RedundancyGroups) > 0 {
		d.routing.ApplyInterfaceMonitors(cfg.Chassis.Cluster.RedundancyGroups)
	}

	// 19. Update chassis cluster state machine
	if d.cluster != nil && cfg.Chassis.Cluster != nil {
		if isPeerSyncClusterConfigApply(ctx) {
			d.cluster.UpdateConfigFromPeer(cfg.Chassis.Cluster)
		} else {
			d.cluster.UpdateConfig(cfg.Chassis.Cluster)
		}
		d.cluster.SetMonitorConfig(cfg)
		// Re-evaluate immediately after RG creation: UpdateConfig initializes
		// new groups at the non-winning dataplane-ready floor, and the same
		// kernel-truth verdict raises them only once an XDP link is proven.
		d.reassertTransitGate("cluster-config")
		// #7164: UpdateConfig above rewrote the desired heartbeat
		// interval/threshold, but a running heartbeat snapshotted the OLD ones
		// at StartHeartbeat and nothing restarted it for a timing change —
		// RestartHeartbeat's only production caller was the VRF-rebind path. So
		// `set chassis cluster heartbeat-interval` never reached the wire.
		//
		// Placed HERE rather than in step 20 on purpose. Step 20 restarts comms
		// on a transport-key change, which does rebuild the heartbeat as a side
		// effect — but heartbeat timing is not part of clusterTransportKey, so a
		// timing-only commit never reaches that branch. This is a direct
		// consequence of the UpdateConfig on the line above, and belongs with
		// with it. The epoch wrapper serializes any restart with teardown and
		// no-ops if this apply no longer belongs to live comms.
		d.applyCommittedHeartbeatTimingForCurrentCommsEpoch()
		// #17132: NO interface-monitor feed here. pkg/cluster.Monitor is the
		// only producer of interface-monitor debt; UpdateConfig above runs
		// one immediate interface-only dampened poll (Monitor.PollNow —
		// no ICMP sweep on the commit path) so this commit is reflected
		// without a raw per-apply sample that could strand or clear
		// dampened debt. d.routing.ApplyInterfaceMonitors (step 18)
		// remains display-only for `show chassis cluster interfaces`.

		// RETH GARP is handled by native VRRP (VRRP-backed RETH).
		// No manual GARP registration needed.
	}

	// 20. Detect cluster transport changes and restart comms (#87). The same
	// compare-and-restart helper also owns kernel convergence from the
	// management-VRF reassert loop, which never consumes #7901 debt.
	if d.cluster != nil && d.daemonCtx != nil {
		d.reconcileClusterTransportBinding(cfg, d.takeClusterCommsRestartNeeded())
	}

	if d.cluster != nil && d.daemonCtx != nil {
		// #4647 BUG-B: reconcile the #2239 DHCP lease-sync push loop against
		// the just-committed `dhcp-lease-synchronization` knob. Without this a
		// runtime knob-ON commit on a running cluster was a silent no-op (the
		// loop was launched only from the connect-time block) — counters stayed
		// 0/0 until an xpfd restart. ensureDHCPLeaseSyncLoop is idempotent, so a
		// knob-unchanged commit is a no-op, a knob-ON commit (re)launches the
		// loop against the live comms context, and a knob-OFF commit stops it.
		d.ensureDHCPLeaseSyncLoop(d.dhcpLeaseSyncEnabled(cfg))

		// #8967: the same reconcile for the IPsec SA advertisement loop. It
		// was the one comms-scoped loop with no apply-path presence, so a
		// knob-ON commit on a running cluster started nothing.
		d.ensureIPsecSASyncLoop(d.ipsecSASyncEnabled(cfg))

		// #6628: reconcile the AUTHENTICATION posture of any established
		// session-sync connection against the just-committed control-link key.
		//
		// This is the one thing the transport-key comparison above
		// deliberately cannot do. clusterTransportKey EXCLUDES the auth key —
		// pinned by TestAuthKeyChangeDoesNotRestartClusterComms_5078, because
		// the established connection is what carries the key to a read-only
		// secondary — so committing a key never reaches the restart branch and
		// the stream stays unauthenticated indefinitely. ReconcileConnectionAuth
		// upgrades it IN PLACE instead: it only ever promotes, and never closes
		// a connection, so the #5078 rationale is untouched.
		//
		// Level-triggered and called on EVERY commit, not only a key change:
		// the staleness test lives inside (the connection records the PSK it
		// authenticated under), so an unrelated commit costs two pointer reads
		// and a bytes.Equal per connection. An edge test here would have to
		// duplicate that state and could miss the edge that matters — a commit
		// that lands while the connection is mid-reconnect.
		if ss := d.getSessionSync(); ss != nil {
			// #7441: publish the legacy node-local config value before
			// reconciliation. Keyed-node eviction is default (#10717), so the
			// value is retained for configuration/status compatibility but no
			// longer gates the grace enforcement.
			ss.SetStrictSessionAuth(strictSessionAuthEnabled(cfg))
			ss.ReconcileConnectionAuth("config-apply")
		}
	}

	// 21. Re-apply D3 RSS indirection on config change (#797 HIGH #2).
	// Worker count can change via commit (e.g. `set system dataplane
	// workers 6`), and the D3 disable knob can flip; either requires
	// re-running the reshape (or restore) against the current HW state.
	// Idempotent: matching tables skip the write. Non-mlx5 interfaces
	// are skipped at the per-interface guard. The allowlist is
	// recomputed from the *new* compiled config so interface-set
	// changes (added/removed zoned mlx5 interfaces, fabric interface
	// changes) take effect on the same commit.
	if !d.opts.NoDataplane {
		rssEnabled := true
		workers := 0
		var rssAllowed []string
		// #801: mirror the startup site so a commit that changes any
		// of the Step-0 knobs takes effect without a restart.
		var (
			governor          string
			netdevBudget      int
			coalesceEnable    bool
			coalesceRX        int
			coalesceTX        int
			userspaceDP       bool
			coalesceExplicit  bool
			claimHostTunables bool
		)
		if dataplane.EffectiveType(cfg.System.DataplaneType) == dataplane.TypeUserspace &&
			cfg.System.UserspaceDataplane != nil {
			userspaceDP = true
			workers = cfg.System.UserspaceDataplane.Workers
			if cfg.System.UserspaceDataplane.RSSIndirectionDisabled {
				rssEnabled = false
			}
			rssAllowed = dpuserspace.UserspaceBoundLinuxInterfaces(cfg)
			claimHostTunables = cfg.System.UserspaceDataplane.ClaimHostTunables
			governor = cfg.System.UserspaceDataplane.CPUGovernor
			netdevBudget = cfg.System.UserspaceDataplane.NetdevBudget
			coalesceExplicit = cfg.System.UserspaceDataplane.CoalescenceAdaptiveExplicit
			if coalesceExplicit &&
				!cfg.System.UserspaceDataplane.CoalescenceAdaptiveDisabled {
				coalesceEnable = true
			}
			coalesceRX = cfg.System.UserspaceDataplane.CoalescenceRXUsecs
			coalesceTX = cfg.System.UserspaceDataplane.CoalescenceTXUsecs
		}
		reapplyRSSIndirection(rssEnabled, workers, rssAllowed)
		d.reconcileFlowSteering(rssEnabled && userspaceDP && d.dataplane() != nil, workers, rssAllowed)
		// #801 B1 + B2: opt-in gate + restore-on-disable.
		d.applyStep0Tunables(userspaceDP, claimHostTunables, governor, netdevBudget,
			coalesceExplicit, coalesceEnable, coalesceRX, coalesceTX, rssAllowed)
		busyPollMode := userspaceDP && (cfg.System.UserspaceDataplane == nil || cfg.System.UserspaceDataplane.PollMode != "interrupt")
		d.applyBusyPollTunables(userspaceDP, claimHostTunables, busyPollMode)
	}
	// #1778 + #2987 + #4433 + #5083 + #5310 + #5679 + #5696: deferred reconcile failures —
	// every reconcile step above has run; surface the networkd write failure, the
	// ordinary (non-abort) dataplane-apply failure (#5679 — the new policy is
	// NOT on the wire, the old one still is), the Kea restart/stop failure, the
	// IPsec render/reload failure, the interface-reconcile failure
	// (xfrmi/bond/tunnel/legacy-reth create/up/delete — #5310), and the route-leak
	// snapshot republish/FIB-bump failure (#5696 — a stale inter-VRF leak would
	// otherwise survive on a "successful" commit) through the commit so a step
	// that left stale or missing kernel/swanctl/dataplane state fails the commit
	// (fail-closed) instead of reporting success. #6790 adds the five
	// host-credential reconcilers (login / sudoers / absent-user revocation /
	// sshd / root-auth), whose failures were discarded here — a commit that did
	// not actually revoke a removed operator's password or authorized_keys is
	// not a successful commit. All are joined so none masks the other.
	// One flat join via phase.join (the single registration point), exactly
	// the pre-#16170 operand order with the tail-locals interleaved at
	// their named positions. phase.join constructs the single flat
	// errors.Join itself, so no subgroup joins add intermediate nodes.
	return phase.join(applyTailLocals{
		hostInbound: hostInboundErr, lo0: lo0Err, dns: dnsErr, sshKnownHosts: sshKnownHostsErr,
		login: loginErr, sudoers: sudoersErr, absentUsers: absentUsersErr, sshConfig: sshConfigErr, rootAuth: rootAuthErr,
		syslogFiles: syslogFilesErr,
		vrrp:        vrrpErr,
	})
}

// reconcileClusterTransportBinding compares the live transport epoch with
// current kernel/published evidence and restarts it when the binding changed.
// restartOwed is consumed only by step 20; background callers always pass
// false. Callers serialize this with config applies via applySem.
//
// #16842: a live key that differs from the fresh key ONLY by Fab1Debt is
// not a mismatch while fab1 is still unaddressed — restarting would
// rebuild the identical single-fabric epoch (and, via the #11448
// reassert, do so every 30 s indefinitely). The restart fires once
// fab1UpgradeReady reports the address present, so the late upgrade to
// dual still happens exactly once. Every other difference — including
// BindingChanged (off-key binds, primary-address debt) and any config
// field, e.g. fab1 removed from config — restarts unconditionally, as
// before.
//
// #17871: restartOwed overrides the keep above. The flag is consumed
// one-shot by step 20 BEFORE this call, and a teardown that owed it
// (bootstrap rollback, #7901) STOPPED the epoch — the retained key is
// not a working epoch. Keeping it here would discard the only
// recovery request and leave comms down until an unrelated change.
func (d *Daemon) reconcileClusterTransportBinding(cfg *config.Config, restartOwed bool) {
	removingFabric := cfg == nil || cfg.Chassis.Cluster == nil ||
		(cfg.Chassis.Cluster.FabricInterface == "" && cfg.Chassis.Cluster.Fabric1Interface == "")
	if d.cluster == nil || d.daemonCtx == nil {
		if removingFabric {
			active, generation, epochActive := d.clusterCommsStateSnapshot()
			activeHadFabric := active.FabricInterface != "" || active.Fabric1Interface != ""
			// #19156: when daemonCtx is nil we cannot restart cluster comms.
			// Do not tear down a live fabric-less cluster epoch (which stops
			// heartbeat and clears HeartbeatRestartOwed) while cluster config
			// is still present and the active epoch carried no fabric; only
			// clear any stale fabric-segment watcher for this generation.
			if epochActive && (d.cluster == nil || cfg == nil || cfg.Chassis.Cluster == nil || activeHadFabric) {
				d.stopClusterCommsAndClearFabricWatcher()
			} else {
				d.clearFabricSegmentWatcherForGeneration(generation)
			}
		}
		return
	}
	var newTransport clusterTransportKey
	if cfg != nil {
		newTransport = d.clusterTransportForConfig(cfg)
	}
	// #6290: snapshot the transport, epoch generation, and activity together.
	// Boot startup writes these fields without applySem, so clusterCommsMu is
	// the synchronization point for step 20.
	active, generation, epochActive := d.clusterCommsStateSnapshot()
	if active == (clusterTransportKey{}) {
		if removingFabric {
			if epochActive {
				// Startup can publish an epoch before its transport key. Join
				// that old epoch and clear under the same lifecycle claim, or
				// its populate loop could re-arm the watcher after removal.
				stopped := d.stopClusterCommsAndClearFabricWatcher()
				if stopped && newTransport != (clusterTransportKey{}) {
					d.startClusterCommsForCurrentConfig()
				}
			} else {
				d.clearFabricSegmentWatcherForGeneration(generation)
			}
		} else {
			d.reconcileFabricMemberPins(cfg)
		}
		return
	}
	fab1Only := active
	fab1Only.Fab1Debt = false
	fab1DebtShape := newTransport == fab1Only && active.Fab1Debt
	fab1Ready := fab1DebtShape && fab1UpgradeReady(cfg)
	if fab1DebtShape && !fab1Ready && !restartOwed {
		// #16842: fab1-debt epoch, fab1 still unaddressed, nothing owed —
		// keep the working single-fabric epoch; do not churn it.
		if removingFabric {
			d.clearFabricSegmentWatcherForGeneration(generation)
		}
		d.reconcileFabricMemberPins(cfg)
		return
	}
	if newTransport == active && !restartOwed {
		if removingFabric {
			d.clearFabricSegmentWatcherForGeneration(generation)
		}
		d.reconcileFabricMemberPins(cfg)
		return
	}
	fab1Upgrade := fab1DebtShape && fab1Ready
	if fab1Upgrade {
		slog.Info("cluster: fab1 address now available, restarting comms to upgrade to dual fabric (#16842)",
			transportChangeLogArgs(active, newTransport)...)
	} else if newTransport != active && !fab1DebtShape {
		slog.Info("cluster: transport config changed, restarting comms",
			transportChangeLogArgs(active, newTransport)...)
	} else {
		slog.Info("cluster: restarting comms owed by a teardown that did not "+
			"restart them (#7901)", transportChangeLogArgs(active, newTransport)...)
	}
	if removingFabric {
		if !d.stopClusterCommsAndClearFabricWatcher() {
			return
		}
	} else {
		d.stopClusterComms()
	}
	d.startClusterCommsForCurrentConfig()
}

func (d *Daemon) clusterCommsStateSnapshot() (clusterTransportKey, uint64, bool) {
	d.clusterCommsMu.Lock()
	active := d.activeClusterTransport
	generation := d.clusterCommsGen
	epochActive := d.clusterCommsCtx != nil || d.clusterCommsCancel != nil ||
		d.clusterCommsEpoch != nil || d.sessionSync != nil
	d.clusterCommsMu.Unlock()
	return active, generation, epochActive
}

func (d *Daemon) clusterCommsEpochActive() bool {
	_, _, active := d.clusterCommsStateSnapshot()
	return active
}

func (d *Daemon) clearFabricSegmentWatcherForGeneration(generation uint64) bool {
	d.clusterCommsStopMu.Lock()
	defer d.clusterCommsStopMu.Unlock()
	d.clusterCommsLifecycleMu.Lock()
	defer d.clusterCommsLifecycleMu.Unlock()

	d.clusterCommsMu.Lock()
	current := d.clusterCommsGen == generation
	d.clusterCommsMu.Unlock()
	if !current {
		return false
	}
	fabricsegment.Default().Update(nil)
	return true
}

func (d *Daemon) stopClusterCommsAndClearFabricWatcher() bool {
	return d.stopClusterCommsWithFinalizer(func() {
		fabricsegment.Default().Update(nil)
	})
}

func (d *Daemon) startClusterCommsForCurrentConfig() {
	start := d.startClusterCommsFn
	if start == nil {
		start = d.startClusterComms
	}
	start(d.daemonCtx)
}

// reconcileDHCPRelay re-applies the DHCP relay config on every commit (#2348).
// The relay Manager is created at boot (daemon_run.go) regardless of whether a
// relay was configured then, so a relay added on a day-2 commit starts here and
// a relay removed here stops. Manager.Apply diffs desired-vs-running per
// interface (start added / stop removed / restart changed / leave unchanged),
// and a nil relay config stops all relays. The relay goroutines bind to
// d.daemonCtx (the daemon lifetime) — NOT a request-scoped context — so they
// survive past this apply call and are torn down only at daemon stop. Guarded
// on d.dhcpRelay so a daemon constructed without a relay Manager (e.g. a test
// harness or NoDataplane boot that skipped the boot wiring) is a safe no-op.
func (d *Daemon) reconcileDHCPRelay(cfg *config.Config) error {
	if d.dhcpRelayReconcileForTest != nil {
		return d.dhcpRelayReconcileForTest(cfg)
	}
	if d.dhcpRelay == nil {
		return nil
	}
	ctx := d.daemonCtx
	if ctx == nil {
		ctx = context.Background()
	}
	// #9406: the relay's group `interface` list carries the AUTHORED reference
	// (`ge-0/0/0.0`, `reth0.0`). net.InterfaceByName and SO_BINDTODEVICE cannot
	// find a device whose name contains '/' or a Junos unit suffix, so before
	// this the relay bound NOTHING under the canonical spelling — no listener,
	// no giaddr, no relayed packet, on a green commit. Install the resolver for
	// THIS config immediately before Apply so the resolution always matches the
	// group list Apply is about to read.
	//
	// This is the SOLE production Apply site on purpose: the boot path
	// (daemon_run.go) routes through here rather than calling Apply itself, so
	d.dhcpRelay.SetIfNameResolver(cfg.ResolveKernelIfName)
	d.dhcpRelay.SetVRFDeviceResolver(dhcpRelayVRFDeviceResolver(cfg))
	if d.routing != nil {
		d.dhcpRelay.SetVRFMasterMoveSeqResolver(d.routing.VRFMasterMoveSeq)
	} else {
		d.dhcpRelay.SetVRFMasterMoveSeqResolver(nil)
	}
	return d.dhcpRelay.Apply(ctx, cfg.ForwardingOptions.DHCPRelay)
}

// effectiveLLDPConfigChecked is effectiveLLDPConfig plus the #14617
// `interface all { disable; }` rejection: expanding "every interface,
// disabled" silently to silence would invert the wildcard's meaning,
// so the combination is refused instead (warn + no service, not a
// kernel lookup of a device named "all").
func effectiveLLDPConfigChecked(cfg *config.Config) (*lldp.LLDPConfig, bool) {
	if cfg != nil && cfg.Protocols.LLDP != nil {
		for _, iface := range cfg.Protocols.LLDP.Interfaces {
			if lldp.IsAllInterface(iface.Name) && iface.Disable {
				slog.Warn("LLDP: `protocols lldp interface all disable` is not supported; use `protocols lldp disable` or per-interface disable entries — LLDP not started")
				return nil, false
			}
		}
	}
	return effectiveLLDPConfig(cfg), true
}

// effectiveLLDPConfig translates the typed `protocols lldp` stanza into the
// lldp.LLDPConfig the manager consumes, or returns nil when LLDP is disabled,
// empty, or absent (the "stop the service" signal). It is the single mapping
// used by both boot and the day-2 reconcile, so the diff-guard in reconcileLLDP
// compares like-for-like.
func effectiveLLDPConfig(cfg *config.Config) *lldp.LLDPConfig {
	if cfg == nil || cfg.Protocols.LLDP == nil ||
		cfg.Protocols.LLDP.Disable || len(cfg.Protocols.LLDP.Interfaces) == 0 {
		return nil
	}
	lldpIfaces := make([]lldp.LLDPInterface, 0, len(cfg.Protocols.LLDP.Interfaces))
	for _, iface := range cfg.Protocols.LLDP.Interfaces {
		lldpIfaces = append(lldpIfaces, lldp.LLDPInterface{
			Name:    iface.Name,
			Disable: iface.Disable,
		})
	}
	return &lldp.LLDPConfig{
		Interfaces:     lldpIfaces,
		Interval:       cfg.Protocols.LLDP.Interval,
		HoldMultiplier: cfg.Protocols.LLDP.HoldMultiplier,
		SystemName:     cfg.System.HostName,
		ChassisMAC:     systemChassisMAC(),
	}
}

// chassisMACLookup is the lookup seam for systemChassisMAC so the
// daemon wiring is unit-testable without host NICs.
var chassisMACLookup = func(name string) (net.HardwareAddr, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	return iface.HardwareAddr, nil
}

// systemChassisMAC derives the one system-wide LLDP Chassis ID
// (#14618): the management interface's (fxp0, then em0) MAC when it
// resolves to a usable address, else nil — pkg/lldp then derives the
// deterministic smallest MAC among the LLDP-enabled interfaces. The
// management MAC is preferred because it identifies the box rather
// than any data port and does not change when the LLDP interface set
// changes. Short/zero results are treated as absent.
func systemChassisMAC() net.HardwareAddr {
	for _, name := range []string{"fxp0", "em0"} {
		mac, err := chassisMACLookup(name)
		if err != nil || len(mac) < 6 {
			continue
		}
		zero := true
		for _, b := range mac[:6] {
			if b != 0 {
				zero = false
				break
			}
		}
		if !zero {
			return append(net.HardwareAddr(nil), mac[:6]...)
		}
	}
	return nil
}

// reconcileLLDP re-applies the LLDP service config on every commit (#2372). It
// is the single source of truth for LLDP lifecycle — daemon_run.go calls it at
// boot, and applyConfigLocked calls it on every day-2 commit, so a change to
// `protocols lldp` takes effect without a daemon restart.
//
// The manager itself is constructed exactly once at boot (daemon_run.go),
// mirroring d.dhcpRelay. reconcileLLDP NEVER reassigns the d.lldpMgr pointer —
// it only calls Apply()/Stop() on the already-constructed manager. This keeps
// the lock-free d.lldpMgr reads on the `show lldp neighbors` handler goroutines
// race-free against a concurrent commit (finding 3): the pointer is written
// once, before any handler can run.
//
// Change-guarded (finding 6): lldp.Manager.Apply unconditionally Stop()s the
// current generation — closing every per-interface socket, joining goroutines,
// AND wiping the neighbor table — before rebuilding. Calling it on every commit
// would blank `show lldp neighbors` and churn sockets on any unrelated day-2
// commit (e.g. a firewall-policy change) while neighbors re-learn. So Apply (or
// Stop) is invoked only when the effective LLDP config actually changed from the
// last-applied one, matching the diff discipline of the adjacent
// reconcileDHCPRelay (#2348). The first call (boot) always applies.
//
// The manager is bound to d.daemonCtx (the daemon lifetime) — NOT a
// request-scoped context — so the TX/RX/expiry goroutines survive past this
// apply call and are torn down only at daemon stop (or the next reconcile that
// disables LLDP).
func (d *Daemon) reconcileLLDP(cfg *config.Config) {
	if d.lldpMgr == nil {
		// Defensive: a test harness or a boot path that skipped the construct-
		// once wiring leaves the manager nil. Nothing to reconcile.
		return
	}

	want, wantOK := effectiveLLDPConfigChecked(cfg)

	// Skip when the effective config is unchanged since the last reconcile, so
	// an unrelated commit never bounces a healthy LLDP generation (sockets +
	// neighbor table). The first reconcile (boot) always runs.
	//
	// #6794: "unchanged config" is not sufficient on its own. Manager.Apply is
	// PARTIAL — it brings each interface up independently and skips the ones it
	// cannot resolve — so a generation can be live for some interfaces and dark
	// for others while the config is entirely unchanged. The desired config used
	// to be recorded as applied BEFORE Apply ran, so an incomplete generation
	// was indistinguishable from a healthy one and every later reconcile took
	// this early return. Recovery then required a change to `protocols lldp` or
	// a daemon restart — on a box where the only thing wrong was that a NIC
	// showed up a moment after boot.
	//
	// lldpRecoveryDue re-tests exactly the interfaces the last Apply could not
	// resolve. It gates on the WORLD having changed in a way that could fix
	// them, not on time or on a retry counter, so a permanently-absent
	// interface (a typo in the config) never resolves, never triggers a retry,
	// and cannot churn the generation on every commit — which is the #2372
	// finding-6 regression this guard exists to prevent.
	if d.lldpApplyInit && wantOK && lldpConfigEqual(d.lldpApplied, want) && !d.lldpRecoveryDue() {
		return
	}

	if want == nil {
		// Disabled / empty (or rejected `all disable`): stop the running
		// service. Stop cannot partially fail, so record convergence.
		d.lldpMgr.Stop()
		d.lldpApplyInit = true
		d.lldpApplied = want
		d.lldpUnresolved = nil
		d.lldpManagedNames = nil
		return
	}

	ctx := d.daemonCtx
	if ctx == nil {
		ctx = context.Background()
	}
	unresolved := d.lldpMgr.Apply(ctx, want)
	d.lldpApplyInit = true
	d.lldpApplied = want
	d.lldpUnresolved = unresolved
	if lldp.ExpandsAllInterfaces(want) {
		// #19957: record the exact expansion inventory captured inside Apply
		// instead of resampling host interfaces after Apply returns.
		d.lldpManagedNames = d.lldpMgr.WildcardInventory()
	} else {
		d.lldpManagedNames = nil
	}
	if len(unresolved) > 0 {
		slog.Warn("LLDP: generation is INCOMPLETE — these configured interfaces could not be "+
			"resolved and are dark; they will be retried automatically as soon as they appear, "+
			"without needing a config change",
			"interfaces", unresolved)
	}
}

// lldpRecoveryDue reports whether any interface the last Apply could not
// RESOLVE now resolves, i.e. whether re-applying could bring a dark interface
// up (#6794).
//
// This is the whole reason the unchanged-config guard is safe to keep. It gates
// the retry on an observable change in the world rather than on time or a
// counter, so:
//
//   - a NIC that showed up after boot (renamed by a .link file, created as a
//     VLAN/tunnel, brought up late) resolves on the next reconcile and the
//     generation is rebuilt — recovery on an UNCHANGED config, which is what
//     #6794 is about; and
//   - an interface that is permanently absent (a typo, a NIC that was removed)
//     never resolves, so this never fires and an unrelated commit never bounces
//     a generation that is as complete as it can be.
//
// It deliberately re-tests only the previously-UNRESOLVED names. Testing the
// whole desired set would fire on nothing, and testing the interfaces that
// failed at the SOCKET layer would retry a condition that does not self-heal
// (see Manager.Apply).
func (d *Daemon) lldpRecoveryDue() bool {
	for _, name := range d.lldpUnresolved {
		if lldp.InterfaceResolvable(name) {
			return true
		}
	}
	// #14617/#19957: under `interface all`, a NIC that appears after a
	// converged apply is not in lldpUnresolved (it was never configured by
	// name), so compare the live inventory (with the same disabled exclusions)
	// against the exact inventory the last apply expanded over. An
	// inconclusive enumeration error does not churn a healthy generation.
	if lldp.ExpandsAllInterfaces(d.lldpApplied) {
		if cur, ok := lldp.ManagedInterfaceNamesForConfig(d.lldpApplied); ok && !slices.Equal(cur, d.lldpManagedNames) {
			if len(cur) > 0 || len(d.lldpManagedNames) > 0 {
				return true
			}
		}
	}
	// #19958: active LLDP sockets bind to the numeric ifindex resolved when
	// the generation started. Reconcile if a same-name interface was replaced
	// with a confirmed different ifindex in named or wildcard mode.
	if d.lldpMgr != nil && d.lldpMgr.HasReplacedSessionInterface() {
		return true
	}
	return false
}

// lldpNeighborSnapshot returns the live LLDP running status and sorted
// neighbor snapshot shared by both the console CLI and gRPC server (#19959).
func (d *Daemon) lldpNeighborSnapshot() lldp.NeighborSnapshot {
	if d.lldpMgr != nil {
		return d.lldpMgr.Snapshot()
	}
	return lldp.NeighborSnapshot{}
}

// initEventEngine constructs the event-options engine and registers the RPM
// event callback (#3752). Like the LLDP manager and the DHCP relay manager, it
// is created UNCONDITIONALLY at boot — not gated on the boot config already
// carrying an event-options policy — so:
//
//   - the d.eventEngine pointer is written exactly ONCE at boot and read-only
//     thereafter, keeping the lock-free reads on the `Stats()` metric/CLI
//     handler goroutines race-free (the same pointer-race discipline #2372
//     established for d.lldpMgr); and
//   - a day-2 commit enabling the FIRST event-options policy takes effect
//     immediately via reconcileEventOptions, instead of being inert until a
//     daemon restart (the #3752 defect).
//
// The engine routes its remediation commit through d.commitAndApply so it
// serializes with HTTP/gRPC commits under d.applySem (#846). Event-options
// changes do not sync to the peer — the engine fires independently on each
// node from that node's local RPM events. Idempotent: a second call is a no-op.
func (d *Daemon) initEventEngine() {
	if d.eventEngine != nil {
		return
	}
	d.eventEngine = eventengine.NewWithAuthority(d.store, func(ctx context.Context, authority configstore.CommitAuthority, comment string) (*config.Config, error) {
		// #19108: refuse autonomous event-engine commits once daemon shutdown
		// has fenced background applies, so Tier 2's own VIP/FRR/dataplane
		// teardown cannot trigger a mid-shutdown commitAndApply.
		if d.applyFencedForBackground() {
			return nil, context.Canceled
		}
		// #19262: carry the holder-bound, epoch-bound, candidate-generation-
		// pinned CommitAuthority minted by eventengine under its exclusive
		// system:event-engine:<id> config lock (journal principal
		// "system:event-engine") so a lock turnover or foreign edit can never
		// be promoted under system:event-engine.
		return d.commitAndApply(ctx, authority, comment, peerSyncNever)
	})
	if d.store != nil {
		d.eventEngine.SetPublishEnabled(!d.store.ClusterReadOnly())
	}
	if d.rpm != nil {
		d.rpm.SetEventCallback(d.eventEngine.HandleEvent)
	}
	slog.Info("event-options engine constructed")
}

// reconcileEventOptions applies the committed event-options policy set to the
// engine on every commit (#3752). The engine is constructed once at boot
// (initEventEngine); this only ever calls ApplyWithConfig, which RECONCILES
// per-policy runtime state (carrying cooldown/window memory forward for
// unchanged policies, #2140) and refreshes the login-class snapshot. A nil cfg
// (or empty policy set) applies zero policies — a no-op that also clears a
// removed set.
func (d *Daemon) reconcileEventOptions(cfg *config.Config) {
	if d.eventEngine == nil {
		// Defensive: boot wiring constructs the engine before any reconcile.
		return
	}
	var policies []*config.EventPolicy
	if cfg != nil {
		policies = cfg.EventOptions
	}
	d.eventEngine.ApplyWithConfig(policies, cfg)
}

// lldpConfigEqual reports whether two effective LLDP configs are equivalent for
// reconcile purposes (both nil, or deeply equal). nil means "service stopped".
func lldpConfigEqual(a, b *lldp.LLDPConfig) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return reflect.DeepEqual(a, b)
}

func (d *Daemon) publishInitialPolicySchedulerStateLocked(cfg *config.Config, activeState map[string]bool, applyResult *dataplane.ApplyResult) {
	rt := d.dataplane()
	if rt == nil || activeState == nil {
		return
	}
	if _, isUserspace := rt.(userspaceRuntimeModeReporter); isUserspace {
		return
	}
	// #3780: initial publication rides the apply transaction. Keep its retry
	// latch in the scheduler too; otherwise a failed or skipped initial publish
	// has no later state transition to trigger autonomous recovery.
	if applyResult == nil {
		d.recordPolicySchedulerInitialPublishResult(errors.New("initial policy schedule publication skipped because dataplane apply returned no result"))
		return
	}
	d.recordPolicySchedulerInitialPublishResult(d.updatePolicyScheduleStateLocked(cfg, activeState))
}

// strictSessionAuthEnabled reads the legacy #7441 node-local setting from a
// compiled config. It is retained for configuration compatibility; keyed-node
// pre-key connection eviction no longer depends on its value.
func strictSessionAuthEnabled(cfg *config.Config) bool {
	return cfg != nil && cfg.Chassis.Cluster != nil && cfg.Chassis.Cluster.StrictSessionAuth
}
