package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net"
	"sort"
	"strconv"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/ra"
)

// reconcileClusterRAServices converges the cluster RA senders to the union of
// buildRAConfigs filtered to the RGs this node is the CURRENT active owner for
// (#5861). It is the single authoritative cluster RA applier: every RA-affecting
// cluster event — a day-2 config commit, a VRRP MASTER/BACKUP transition, and
// the periodic dropped-event safety pass in reconcileRGState — funnels through
// it. Standalone (non-cluster) mode is a no-op here; that path applies RA
// directly in applyServicesReconcile.
//
// The pre-#5861 bug: a config commit in cluster mode SKIPPED ra.Apply (RA was
// managed only by ownership events) and the reconcile loop re-applied RA only
// on an rg_active transition (`if tr.Changed`). So a day-2 RA edit (add/remove
// prefix, change DNS/MTU/lifetime) on an RG that stayed MASTER never reached
// ra.Apply and the primary kept advertising the OLD set until failover/restart.
//
// Owner gating + demotion-race guard: the desired set is built from
// snapshotRethMasterState() — an RG's interfaces are included ONLY while this
// node is its active owner. The ownership snapshot and the ra.Apply run under
// raReconcileMu. Inactive interfaces using the shared stable RETH source are
// silently stopped before Apply, because their router identity may already be
// live on the peer; unique-source withdrawals keep the graceful goodbye. The
// VRRP demote path updates rg-state before it calls this function, so a config
// apply racing demotion either snapshots the RG inactive and silently stops it,
// or snapshots it active and the serialized demote pass stops it immediately
// afterward.
//
// Idempotence: a stable digest of the desired set (lastRAReconcileHash) gates
// the actual ra.Apply, so the periodic safety pass is free when nothing moved.
// The digest is updated only on a successful apply, so a transient apply error
// is retried on the next pass rather than being latched as converged.
func (d *Daemon) reconcileClusterRAServices(reason string) {
	d.reconcileClusterRAServicesLocked(reason)
	// #20001: rebuild xpf_hostinbound OUTSIDE raReconcileMu/pdAddrReconcileMu
	// (obeying lock order applySem -> raReconcileMu -> pdAddrReconcileMu)
	// whenever PD LAN addresses changed on promotion/demotion or a prior
	// rebuild failed and left debt pending.
	if d.pdHostInboundNeedsRefresh() {
		d.reconcilePDHostInbound(reason)
	}
	// #20144: replicate active RG-owned PD PIOs to the HA peer (deduplicated by
	// session-sync instance and digest) so failover to a node with a distinct
	// delegation deprecates this node's predecessor prefix.
	if d.store != nil {
		if cfg := d.store.ActiveConfig(); cfg != nil && cfg.Chassis.Cluster != nil {
			d.publishActiveRGPDPIOs(cfg)
		}
	}
}

func (d *Daemon) reconcileClusterRAServicesLocked(reason string) {
	d.raReconcileMu.Lock()
	defer d.raReconcileMu.Unlock()
	// #17693: a retained refused rollback target is not authorized to publish
	// RA while the daemon is in bootstrap. Entry sets this gate before taking
	// the same mutex to withdraw, so an in-flight reconcile finishes before
	// the final withdrawal and no later periodic pass can recreate its senders.
	// #19357: likewise refuse once shutdown has latched directVIPShuttingDown
	// so an in-flight watcher cannot recreate RA senders across ra-stop.
	if d.inBootstrap() || d.directVIPShuttingDown.Load() {
		return
	}

	if d.store == nil {
		return
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil || cfg.Chassis.Cluster == nil {
		// Standalone mode owns RA directly in applyServicesReconcile.
		return
	}

	apply := d.raApplyFn
	if apply == nil {
		if d.ra == nil {
			return
		}
		apply = d.ra.Apply
	}

	desired, silentStop := d.clusterRAConfigSets(cfg)
	if err := d.clearInactiveSharedRASenders(silentStop); err != nil {
		slog.Warn("ra: shared-identity silent stop failed; will retry",
			"reason", reason, "err", err)
		return
	}
	newHash := raDesiredHash(desired)
	// #6793: a DEAD sender (its asynchronous conn open failed, so it will never
	// emit an RA) does not move the desired-set digest, so the idempotence gate
	// below skipped the very apply that would rebuild it. That made this
	// function's own "a transient apply error is retried on the next pass"
	// promise false for the one failure it cannot see in the digest: the
	// interface stayed silent until an unrelated config change moved the hash.
	// Re-drive the apply while any sender is dead; ra.Apply's #2865 branch does
	// the rebuild and is a no-op for every healthy sender in the same set.
	pdDirty := d.pdAddrDirty.Load()
	owedGoodbyes := d.raHasOwedGoodbyes()
	if newHash == d.lastRAReconcileHash && !d.raHasDeadSenders() && !pdDirty && !owedGoodbyes {
		return
	}

	if d.directVIPShuttingDown.Load() {
		return
	}
	// #19359/#19761/#20350: converge RG-owned PD LAN IPv6 addresses on
	// promotion/demotion, refresh kernel lifetimes on PD renewal before applying
	// RA, and retry any outstanding PD address debt (pdAddrDirty) even when the
	// RA digest is unchanged. pdAddrDirty owns PD retry independently of
	// lastRAReconcileHash so persistent PD debt does not re-drive unchanged RA
	// applies or repeat the Info log every 2s.
	if newHash != d.lastRAReconcileHash || pdDirty {
		d.reconcileDHCPv6PDAddresses(cfg)
	}
	if newHash == d.lastRAReconcileHash && !d.raHasDeadSenders() && !owedGoodbyes {
		return
	}
	if err := apply(desired); err != nil {
		slog.Warn("ra: cluster RA reconcile failed; will retry",
			"reason", reason, "err", err)
		return
	}
	if len(desired) > 0 {
		slog.Info("ra: cluster RA reconciled to current active owners",
			"reason", reason, "interfaces", len(desired))
	} else if d.lastRAReconcileHash != "" {
		slog.Info("ra: cluster RA withdrawn (no active owner)", "reason", reason)
	}
	if !d.raHasOwedGoodbyes() {
		d.lastRAReconcileHash = newHash
	}
}

// clearStandaloneRAHash clears the cached standalone RA desired-set digest
// under raReconcileMu so the standalone renew/retry loop will re-reconcile
// even when the desired RA config is unchanged (#19761).
func (d *Daemon) clearStandaloneRAHash() {
	d.raReconcileMu.Lock()
	d.lastStandaloneRAHash = ""
	d.raReconcileMu.Unlock()
}

// syncStandaloneRAHash records the digest of a standalone desired set that
// applyServicesReconcile just applied successfully (#16773), so the renew
// reconcile's gate compares against the state the sender actually holds.
// The input is cloned before sorting: buildRAConfigs returns fresh configs,
// but the caller keeps using the slice after this call (ra.Apply already
// consumed it), and sortRAPrefixes mutates prefix order in place.
func (d *Daemon) syncStandaloneRAHash(desired []*config.RAInterfaceConfig) {
	// #19761: if DHCPv6-PD LAN address reconciliation has outstanding debt on
	// this standalone apply, refuse to latch lastStandaloneRAHash (clearing any
	// stale equal digest) and wake standaloneRARenewLoop so the missing/stale
	// router address is retried automatically without waiting for another
	// config commit or PD renewal.
	if d.pdAddrDirty.Load() || d.raHasOwedGoodbyes() {
		d.clearStandaloneRAHash()
		d.nudgeStandaloneRARenew()
		return
	}
	cloned := make([]*config.RAInterfaceConfig, 0, len(desired))
	for _, c := range desired {
		if c == nil {
			continue
		}
		cp := *c
		cp.Prefixes = append([]*config.RAPrefix(nil), c.Prefixes...)
		cloned = append(cloned, &cp)
	}
	sort.Slice(cloned, func(i, j int) bool { return cloned[i].Interface < cloned[j].Interface })
	for _, c := range cloned {
		sortRAPrefixes(c.Prefixes)
	}
	d.raReconcileMu.Lock()
	d.lastStandaloneRAHash = raDesiredHash(cloned)
	d.raReconcileMu.Unlock()
}

// #16773: standalone RA reconcile for a PD renewal that moved the absolute
// expiry. On a fixed-lifetime server a Renew Reply stores Obtained=T1 with
// identical granted lifetimes, so delegatedPrefixesChanged stays false and
// commitLease fires only the unchanged-lease hook — no full recompile, and
// therefore no standalone RA applier runs. The live sender keeps
// ValidExpiresAt=T0+valid and omits the PIO at that instant while the
// delegation is still held. The unchanged-lease callback therefore nudges
// this RA-scoped reconcile (never an inline apply: that hook runs on the
// DHCP client goroutine and parking on applySem there deadlocks, #16559).
// This reconcile owns ONLY the standalone branch; cluster mode keeps using
// reconcileClusterRAServices (whose 2s digest already moves on renewal).
// The standalone hash is kept separate so a standalone apply never poisons
// the cluster digest (and vice versa) across a mode transition.
// lastStandaloneRAHash is guarded by raReconcileMu, like lastRAReconcileHash.
// The bool is scoped to this standalone renewal retry owner: true means it
// owes no further work, including a cluster-mode no-op. It is not a live-sender
// health report; a digest match can coexist with an asynchronous sender failure,
// which raDeadSenderReassertLoop owns (#6793).
func (d *Daemon) reconcileStandaloneRAServices(reason string) bool {
	converged := d.reconcileStandaloneRAServicesLocked(reason)
	// #20001: rebuild xpf_hostinbound outside raReconcileMu whenever a
	// standalone PD renew/reconcile added or removed a PD LAN address.
	if d.pdHostInboundNeedsRefresh() {
		if !d.reconcilePDHostInbound(reason) {
			return false
		}
	}
	return converged
}

func (d *Daemon) reconcileStandaloneRAServicesLocked(reason string) bool {
	d.raReconcileMu.Lock()
	defer d.raReconcileMu.Unlock()
	if d.store == nil {
		return false
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil {
		return false
	}
	if cfg.Chassis.Cluster != nil {
		return true
	}
	apply := d.raApplyFn
	if apply == nil {
		if d.ra == nil {
			return false
		}
		apply = d.ra.Apply
	}
	desired := d.buildRAConfigs(cfg)
	// Sort prefixes so map-iteration order in DelegatedPrefixesForRA cannot
	// flap the digest (same discipline as desiredClusterRA, #6036).
	sort.Slice(desired, func(i, j int) bool { return desired[i].Interface < desired[j].Interface })
	for _, c := range desired {
		if c != nil {
			sortRAPrefixes(c.Prefixes)
		}
	}
	newHash := raDesiredHash(desired)
	pdDirty := d.pdAddrDirty.Load()
	owedGoodbyes := d.raHasOwedGoodbyes()
	if newHash == d.lastStandaloneRAHash && !d.raHasDeadSenders() && !pdDirty && !owedGoodbyes {
		return true
	}
	// #19359/#19761: refresh kernel ValidLft/PreferedLft on PD-derived LAN
	// addresses when a standalone PD renewal moves the absolute expiry or when
	// an earlier full apply left PD address debt (pdAddrDirty). If PD address
	// reconciliation fails transiently, leave lastStandaloneRAHash unlatched
	// and return false so standaloneRARenewLoop retries on its timer.
	pdConverged := true
	if newHash != d.lastStandaloneRAHash || pdDirty {
		pdConverged = d.reconcileDHCPv6PDAddresses(cfg)
	}
	if newHash == d.lastStandaloneRAHash && !d.raHasDeadSenders() && !owedGoodbyes {
		return pdConverged
	}
	if len(desired) == 0 {
		// No RA desired: withdraw through the applier seam so a test spy
		// sees the same shape as the cluster empty case. ra.Apply(nil)
		// retires every sender with a goodbye (#5092) and retries any
		// retained final-goodbye debt (#19903).
		if err := apply(nil); err != nil {
			slog.Warn("ra: standalone RA renew reconcile failed; retrying periodically",
				"reason", reason, "err", err)
			return false
		}
		if !pdConverged || d.raHasOwedGoodbyes() {
			return false
		}
		d.lastStandaloneRAHash = newHash
		return true
	}
	if err := apply(desired); err != nil {
		slog.Warn("ra: standalone RA renew reconcile failed; retrying periodically",
			"reason", reason, "err", err)
		return false
	}
	slog.Info("ra: standalone RA reconciled after PD renewal",
		"reason", reason, "interfaces", len(desired))
	if !pdConverged || d.raHasOwedGoodbyes() {
		return false
	}
	d.lastStandaloneRAHash = newHash
	return true
}

// raHasDeadSenders reports whether the RA manager holds a sender whose
// asynchronous conn open failed (#6793). Routed through a daemon method rather
// than touching d.ra directly at the call sites so the nil-manager case (no RA
// configured, or a test daemon) is handled once.
func (d *Daemon) raHasDeadSenders() bool {
	if d.raHasDeadSendersFn != nil {
		return d.raHasDeadSendersFn()
	}
	return d.ra != nil && d.ra.HasDeadSenders()
}

// raHasOwedGoodbyes reports whether the RA manager retains outstanding
// final-goodbye retry debt (#19903, #19904), including asynchronous late
// failures recorded by the join-timeout reclaimer after Apply returned nil.
func (d *Daemon) raHasOwedGoodbyes() bool {
	return d.ra != nil && d.ra.HasOwedGoodbyes()
}

// raDeadSenderReassertInterval is the cadence of the always-on dead-sender
// re-drive (#6793). A dead sender means an interface is advertising nothing, so
// the recovery wants to be prompt; but the repair is a full RA apply, so it must
// not run at the 2s cadence of the cluster reconcile. 30s matches
// proxyARPReassertInterval, the other always-on self-heal loop, and bounds the
// silent window to well inside a Router Lifetime.
var raDeadSenderReassertInterval = 30 * time.Second

// raDeadSenderReassertLoop is the retry owner a dead RA sender did not have
// (#6793). It covers the STANDALONE gap specifically: standalone applies RA
// from applyServicesReconcile, which runs only on a config apply, and
// reconcileRGStateLoop is cluster-only — so before this loop a boot-time bind
// failure left the interface with no router advertisements until an operator
// happened to commit. Hosts on that segment got no default route, on a node
// that had reported a successful commit.
//
// Always-on and mode-agnostic, mirroring proxyARPReassertLoop: it re-reads the
// active config each tick rather than capturing one at start, and it is free on
// the common path because the gate is a map walk over live senders. Cluster mode
// is additionally covered at its own 2s reconcile (the digest bypass above); this
// loop is harmless there — a pass with no dead sender does nothing at all.
func (d *Daemon) raDeadSenderReassertLoop(ctx context.Context) {
	t := time.NewTicker(raDeadSenderReassertInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			d.reassertDeadRASendersOnce(ctx)
		}
	}
}

// reassertDeadRASendersOnce re-drives one RA apply if — and only if — a sender
// is dead.
//
// It takes applySem before reading ActiveConfig, for the reason #4001 gave the
// proxy-ARP loop: reading the config outside the semaphore lets a tick capture a
// PRE-commit snapshot and re-assert state a concurrent commit has just removed.
// Here that would re-arm RA on an interface the operator had just deleted it
// from. Taking the semaphore makes the tick block behind any in-flight commit
// and always reconcile the post-commit config.
//
// The dead-sender check is deliberately re-run INSIDE the semaphore. The
// pre-check outside it is only an optimisation to avoid queueing behind a
// commit for nothing; a commit that lands in between may already have rebuilt
// the sender, and re-applying then would be a gratuitous RA restart.
func (d *Daemon) reassertDeadRASendersOnce(ctx context.Context) {
	// The applier seam, not d.ra.Apply directly: reconcileClusterRAServices
	// already selects through raApplyFn, and two RA appliers in one daemon is
	// the divergence this file exists to avoid. It also makes the re-drive
	// OBSERVABLE — without it the standalone half of the retry owner has no
	// assertion point that does not require a genuinely failing ndp.Listen.
	apply := d.raApplyFn
	if apply == nil {
		if d.ra == nil {
			return
		}
		apply = d.ra.Apply
	}
	if !d.raHasDeadSenders() && !d.raHasOwedGoodbyes() {
		return
	}
	permit, ok := d.acquireApplyForBackground(ctx, applyBgOpts{who: "reassertDeadRASendersOnce"})
	if !ok {
		return
	}
	defer permit.Release()
	if !d.raHasDeadSenders() && !d.raHasOwedGoodbyes() {
		return
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil {
		return
	}
	var dead []string
	if d.ra != nil {
		dead = d.ra.DeadSenderInterfaces()
	}
	if cfg.Chassis.Cluster != nil {
		// Cluster mode owns RA through the digest-gated reconcile; drive THAT
		// rather than applying a standalone desired set here, or the two owners
		// would disagree about which RGs this node advertises for.
		// Caller already holds applySem: invoke the locked helper and
		// reconcilePDHostInboundHeld directly so we never re-acquire applySem (#20001).
		slog.Info("ra: re-driving the cluster reconcile for a dead sender",
			"interfaces", dead)
		d.reconcileClusterRAServicesLocked("dead-sender-reassert")
		if d.pdHostInboundNeedsRefresh() {
			d.reconcilePDHostInboundHeld(cfg, "dead-sender-reassert")
		}
		d.publishActiveRGPDPIOs(cfg)
		return
	}
	raConfigs := d.buildRAConfigs(cfg)
	if len(raConfigs) == 0 {
		if !d.raHasOwedGoodbyes() {
			return
		}
		slog.Info("ra: retrying owed final goodbye after standalone removal")
		if err := apply(nil); err != nil {
			slog.Warn("ra: owed goodbye retry failed; will retry", "err", err)
		}
		return
	}
	slog.Info("ra: rebuilding a sender whose conn open failed",
		"interfaces", dead)
	if err := apply(raConfigs); err != nil {
		slog.Warn("ra: dead-sender rebuild failed; will retry",
			"interfaces", dead, "err", err)
	}
}

// standaloneRARenewRetryInterval is the cadence for retrying an unconverged
// standalone PD-renew reconcile. The loop arms this ticker only while a retry
// is owed and stops it as soon as a later reconcile converges.
const standaloneRARenewRetryInterval = 30 * time.Second

// standaloneRARenewLoop is the #16773 owner for the standalone PD-renewal
// RA refresh. It wakes promptly on nudgeStandaloneRARenew (fired by every
// content-identical lease renewal) and otherwise does no periodic work while
// converged: a renewal is the only event that moves Obtained without a
// recompile. After an apply failure or an unavailable prerequisite, a periodic
// retry is armed until the desired set converges. Joined by Run's WaitGroup on
// shutdown.
func (d *Daemon) standaloneRARenewLoop(ctx context.Context) {
	d.standaloneRARenewLoopWithRetryInterval(ctx, standaloneRARenewRetryInterval, nil)
}

// standaloneRARenewLoopWithRetryInterval is the retry loop with an injected
// cadence and optional retry-armed signal for deterministic owner tests.
func (d *Daemon) standaloneRARenewLoopWithRetryInterval(ctx context.Context, retryInterval time.Duration, retryArmed chan<- struct{}) {
	var retryTicker *time.Ticker
	var retryC <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			if retryTicker != nil {
				retryTicker.Stop()
			}
			return
		case <-d.raRenewWakeCh:
		case <-retryC:
		}
		if !d.reconcileStandaloneRAOnce(ctx) {
			if retryTicker == nil {
				retryTicker = time.NewTicker(retryInterval)
				retryC = retryTicker.C
			}
			if retryArmed != nil {
				select {
				case retryArmed <- struct{}{}:
				default:
				}
			}
		} else if retryTicker != nil {
			retryTicker.Stop()
			retryTicker = nil
			retryC = nil
		}
	}
}

// reconcileStandaloneRAOnce re-drives the standalone RA desired set once,
// under applySem. It mirrors reassertDeadRASendersOnce's semaphore
// discipline (#4001): reading ActiveConfig outside the semaphore could
// capture a pre-commit snapshot and re-assert state a concurrent commit
// just removed; the digest is therefore computed inside the hold. A commit
// landing while this pass waits already applied the fresh RA state via
// applyServicesReconcile and synced lastStandaloneRAHash, so the pass then
// finds a matching digest and does nothing (no gratuitous restart).
// The return value is scoped to this retry owner: a cluster-mode no-op or
// matching digest is settled here, not an assertion that an asynchronous
// sender remains alive (#6793's dead-sender loop owns that independent retry).
func (d *Daemon) reconcileStandaloneRAOnce(ctx context.Context) bool {
	if !d.hasApplyLock() {
		return false
	}
	permit, ok := d.acquireApplyForBackground(ctx, applyBgOpts{who: "reconcileStandaloneRAOnce"})
	if !ok {
		return ctx.Err() != nil
	}
	defer permit.Release()
	// Caller already holds applySem: invoke reconcileStandaloneRAServicesLocked
	// and reconcilePDHostInboundHeld directly so we never self-deadlock on
	// applySem (#20001).
	converged := d.reconcileStandaloneRAServicesLocked("pd-renewal")
	if d.pdHostInboundNeedsRefresh() && d.store != nil {
		if cfg := d.store.ActiveConfig(); cfg != nil && !d.reconcilePDHostInboundHeld(cfg, "pd-renewal") {
			return false
		}
	}
	return converged
}

// desiredClusterRA returns the desired cluster RA set: buildRAConfigs entries
// on RGs this node currently owns, plus node-local interfaces with no
// redundancy group (kept on every node, #6520's rule applied to RA). The set
// is sorted by interface name so the digest is stable across map-iteration
// order (snapshotRethMasterState and rethInterfacesForRG both iterate maps).
// Callers must hold raReconcileMu.
func (d *Daemon) desiredClusterRA(cfg *config.Config) []*config.RAInterfaceConfig {
	desired, _ := d.clusterRAConfigSets(cfg)
	return desired
}

// clusterRAConfigSets derives the active desired set and the inactive shared-
// identity interfaces that must be stopped silently. A stable RETH link-local
// is the cluster's router identity, not a node's: sending a demotion goodbye
// would also withdraw the peer's live default route. A configured RETH-unit
// link-local installed as an RG VIP (e.g. a shared-section fe80::1/64 on
// reth0.50) is the same shared identity even though it does not match the
// auto fe80::…bf72… pattern (#16624, residual of #14978). If both nodes are
// BACKUP, the stale route may persist until Router Lifetime expiry; a later
// MASTER's RA refresh repairs it. The shared-identity check runs on the
// CONFIGURED source of every active sender (Status reports an empty source
// until the conn opens), and on configured senders with no live sender at
// all, so an unopened shared-identity sender cannot fall through to Apply's
// graceful goodbye (D34-01).
// clusterRAOwnershipWalkFn performs the single RETH ownership + physical
// member projection for clusterRAConfigSets (#19907). Overridable in tests to
// assert one ownership walk independent of RG cardinality.
var clusterRAOwnershipWalkFn = func(cfg *config.Config) (map[string]int, map[string]string) {
	if cfg == nil {
		return nil, nil
	}
	rethToPhys := cfg.RethToPhysical()
	return cfg.RethRGOwnersWith(rethToPhys), rethToPhys
}

func (d *Daemon) clusterRAConfigSets(cfg *config.Config) ([]*config.RAInterfaceConfig, []string) {
	masters := d.snapshotRethMasterState()
	ownedIfaces := make(map[string]bool)
	inactiveIfaces := make(map[string]bool)
	rgScopedIfaces := make(map[string]bool)
	rgByIface := make(map[string]int)
	// #19907: derive active, inactive, RG-scoped, and iface->RG membership
	// from ONE resolved RETH ownership pass instead of 3+G full scans.
	rgOwners, rethToPhys := clusterRAOwnershipWalkFn(cfg)
	for name, rgID := range rgOwners {
		ifc := cfg.Interfaces.Interfaces[name]
		if ifc == nil {
			continue
		}
		resolved := config.LinuxIfName(config.ResolveRethWith(name, rethToPhys))
		isMaster := masters[rgID]
		for _, unit := range ifc.Units {
			if unit == nil {
				continue
			}
			linuxName := resolved
			if unit.VlanID > 0 {
				linuxName = resolved + "." + strconv.Itoa(unit.VlanID)
			}
			rgScopedIfaces[linuxName] = true
			if isMaster {
				ownedIfaces[linuxName] = true
			} else {
				inactiveIfaces[linuxName] = true
			}
			if rgID > 0 && rgID > rgByIface[linuxName] {
				rgByIface[linuxName] = rgID
			}
		}
	}

	// Node-local RA interfaces (no redundancy group) are kept on every node,
	// mirroring the #6520 DHCP rule: mastership says which node answers for a
	// REDUNDANT interface; it says nothing about an interface with no redundant
	// peer. Shared-stable RETH senders on inactive RGs are silently stopped
	// below. Sender-state checks use the configured source on every active
	// sender, because Status reports an empty source until its conn opens and
	// would otherwise miss an unopened shared-identity sender and let Apply
	// withdraw the peer's router with a goodbye.
	peerCfgOnce16624, _ := d.peerRAConfig(cfg)
	sharedCheck := func(rgID int, iface, source string) bool {
		return isSharedRASourceBothViews(cfg, peerCfgOnce16624, rgID, iface, source)
	}
	allRA := d.buildRAConfigs(cfg)
	byIface := make(map[string]*config.RAInterfaceConfig, len(allRA))
	for _, cfgRA := range allRA {
		if cfgRA != nil {
			byIface[cfgRA.Interface] = cfgRA
		}
	}

	// #16685: the RA sibling of the DHCP peer-slot rule. A node-local RA
	// interface on the PEER's FPC slot does not exist on this node; keeping
	// it makes the RA sender fail to bind (ndp.Listen) on every reconcile.
	// Only interfaces that exist here may be served locally. RG-scoped
	// interfaces are resolved to the local member, so this is inert for them.
	localNodeID := -1
	if cfg.Chassis.Cluster != nil {
		localNodeID = cfg.Chassis.Cluster.NodeID
	}
	var desired []*config.RAInterfaceConfig
	for _, cfgRA := range allRA {
		if cfgRA == nil {
			continue
		}
		if !rgScopedIfaces[cfgRA.Interface] && isPeerSlotInterface16685(stripUntaggedUnitSuffix(cfgRA.Interface), localNodeID) {
			continue
		}
		if ownedIfaces[cfgRA.Interface] || !rgScopedIfaces[cfgRA.Interface] {
			desired = append(desired, cfgRA)
		}
	}

	var silentStop []string
	statusSeen := make(map[string]bool)
	for _, sender := range d.raSenderStatuses() {
		if sender.State != "active" ||
			!inactiveIfaces[sender.Interface] ||
			ownedIfaces[sender.Interface] {
			continue
		}
		statusSeen[sender.Interface] = true
		source := sender.SrcAddr
		if cfgRA := byIface[sender.Interface]; cfgRA != nil && cfgRA.SourceLinkLocal != "" {
			source = cfgRA.SourceLinkLocal
		}
		if sharedCheck(rgByIface[sender.Interface], sender.Interface, source) {
			silentStop = append(silentStop, sender.Interface)
		}
	}
	// A configured shared-stable sender with no live Status entry (conn not
	// yet opened, or already removed from the sender map) must not reach
	// Apply's graceful-withdraw path, which would emit a goodbye for an
	// identity the peer may already advertise.
	for _, cfgRA := range allRA {
		if cfgRA == nil || statusSeen[cfgRA.Interface] {
			continue
		}
		if inactiveIfaces[cfgRA.Interface] &&
			!ownedIfaces[cfgRA.Interface] &&
			sharedCheck(rgByIface[cfgRA.Interface], cfgRA.Interface, cfgRA.SourceLinkLocal) {
			silentStop = append(silentStop, cfgRA.Interface)
		}
	}
	sort.Slice(desired, func(i, j int) bool {
		return desired[i].Interface < desired[j].Interface
	})
	for _, cfgRA := range desired {
		sortRAPrefixes(cfgRA.Prefixes)
	}
	sort.Strings(silentStop)
	return desired, silentStop
}

func (d *Daemon) clearInactiveSharedRASenders(names []string) error {
	if len(names) == 0 {
		return nil
	}
	clear := d.raClearInterfacesFn
	if clear == nil {
		if d.ra == nil {
			return nil
		}
		clear = d.ra.ClearInterfacesWithoutGoodbye
	}
	return clear(names)
}

func (d *Daemon) raSenderStatuses() []ra.SenderInfo {
	if d.raStatusFn != nil {
		return d.raStatusFn()
	}
	if d.ra == nil {
		return nil
	}
	return d.ra.Status()
}

func isSharedStableRASource(source net.IP) bool {
	return cluster.IsStableRethLinkLocal(source)
}

func ipInVIPSet(cidrs []string, srcIP net.IP) bool {
	for _, cidr := range cidrs {
		ip, _, err := net.ParseCIDR(cidr)
		if err != nil {
			ip = net.ParseIP(cidr)
		}
		if ip != nil && ip.Equal(srcIP) {
			return true
		}
	}
	return false
}

// isSharedRASource reports whether source is a shared router identity for
// the given RG on iface in cfg's effective view: either the auto stable
// pattern, or an address installed as an RG VIP on that same Linux
// interface (cfg.RethVIPsForRG). Link-local identity is (link, address):
// an address installed on a different VLAN does not make this link's
// source shared. VIPs are compared as canonical IPs (CIDR-stripped). A
// source with no RG or interface can only match the stable pattern.
func isSharedRASource(cfg *config.Config, rgID int, iface, source string) bool {
	return isSharedRASourceIP(cfg, rgID, iface, net.ParseIP(source))
}

func isSharedRASourceIP(cfg *config.Config, rgID int, iface string, source net.IP) bool {
	if isSharedStableRASource(source) {
		return true
	}
	if cfg == nil || rgID <= 0 || iface == "" || source == nil {
		return false
	}
	return ipInVIPSet(cfg.RethVIPsForRG(rgID)[iface], source)
}

// peerHasRethVIPOnSameLink maps a local Linux member interface back to its
// logical RETH unit, then checks the corresponding peer-node member. RETH
// VIP maps are keyed by node-local Linux names, so comparing their raw keys
// would reject a shared identity simply because the nodes use different
// physical member names.
func peerHasRethVIPOnSameLink(local, peer *config.Config, rgID int, localIface string, source net.IP) bool {
	if local == nil || peer == nil || rgID <= 0 || localIface == "" || source == nil {
		return false
	}
	peerVIPs := peer.RethVIPsForRG(rgID)
	for reth, owner := range local.RethRGOwners() {
		if owner != rgID {
			continue
		}
		ifc := local.Interfaces.Interfaces[reth]
		if ifc == nil || ifc.Disable {
			continue
		}
		for unitID, unit := range ifc.Units {
			if unit == nil || unit.Disable {
				continue
			}
			ref := reth
			if ifc.TaggingEnabled() && unit.VlanID > 0 {
				ref += "." + strconv.Itoa(unitID)
			}
			if local.ResolveKernelIfName(ref) != localIface {
				continue
			}
			peerIface := peer.ResolveKernelIfName(ref)
			if ipInVIPSet(peerVIPs[peerIface], source) {
				return true
			}
		}
	}
	return false
}

// isSharedRASourceBothViews is the production predicate. local must
// classify the source as shared on iface; when peer is non-nil the peer's
// effective view must also install the same address on the corresponding
// logical RETH-unit link. A nil peer (view unavailable) keeps the local
// verdict — fail-safe toward silent clear for a locally VIP-managed
// source, preserving #16624 when no tree is at hand (the
// clearRethRASendersWithoutGoodbye synthetic-config tests).
func isSharedRASourceBothViews(local, peer *config.Config, rgID int, iface, source string) bool {
	sourceIP := net.ParseIP(source)
	if !isSharedRASourceIP(local, rgID, iface, sourceIP) {
		return false
	}
	if isSharedStableRASource(sourceIP) || peer == nil {
		return true
	}
	return peerHasRethVIPOnSameLink(local, peer, rgID, iface, sourceIP)
}

// peerRAConfig derives the peer node's effective compiled config from
// the local store's active tree (a deep copy). ok=false when the local
// config is not a two-node cluster config, the store/tree is
// unavailable, or the peer view fails to compile.
func (d *Daemon) peerRAConfig(localCfg *config.Config) (*config.Config, bool) {
	if localCfg == nil || localCfg.Chassis.Cluster == nil || d == nil || d.store == nil {
		return nil, false
	}
	peerID, ok := config.PeerNodeID(localCfg.Chassis.Cluster.NodeID)
	if !ok {
		return nil, false
	}
	tree := d.store.ActiveTree()
	if tree == nil {
		return nil, false
	}
	peerCfg, err := config.CompileConfigForNodeLenient(tree, peerID)
	if err != nil || peerCfg == nil {
		return nil, false
	}
	return peerCfg, true
}

// sortRAPrefixes orders an RA interface's advertised prefixes by a stable, total
// key so the desired-set digest and ra.configEqual observe a deterministic order
// regardless of the source (map-iteration) order. nil entries sort last so a
// slice carrying a nil placeholder still has a total order. Callers must own the
// slice (see desiredClusterRA's in-place-sort safety note).
func sortRAPrefixes(prefixes []*config.RAPrefix) {
	sort.SliceStable(prefixes, func(i, j int) bool {
		a, b := prefixes[i], prefixes[j]
		if a == nil || b == nil {
			// Non-nil before nil; two nils compare equal (stable keeps order).
			return a != nil && b == nil
		}
		if a.Prefix != b.Prefix {
			return a.Prefix < b.Prefix
		}
		if a.ValidLifetime != b.ValidLifetime {
			return a.ValidLifetime < b.ValidLifetime
		}
		if a.PreferredLife != b.PreferredLife {
			return a.PreferredLife < b.PreferredLife
		}
		if a.PreferredLifeSet != b.PreferredLifeSet {
			return !a.PreferredLifeSet && b.PreferredLifeSet
		}
		if a.ValidExpiresAt != b.ValidExpiresAt {
			return a.ValidExpiresAt < b.ValidExpiresAt
		}
		if a.PreferredExpiresAt != b.PreferredExpiresAt {
			return a.PreferredExpiresAt < b.PreferredExpiresAt
		}
		if a.ValidExpiresAtMonoSet != b.ValidExpiresAtMonoSet {
			return !a.ValidExpiresAtMonoSet && b.ValidExpiresAtMonoSet
		}
		if a.ValidExpiresAtMonoSet && a.ValidExpiresAtMono != b.ValidExpiresAtMono {
			return a.ValidExpiresAtMono < b.ValidExpiresAtMono
		}
		if a.PreferredExpiresAtMonoSet != b.PreferredExpiresAtMonoSet {
			return !a.PreferredExpiresAtMonoSet && b.PreferredExpiresAtMonoSet
		}
		if a.PreferredExpiresAtMonoSet && a.PreferredExpiresAtMono != b.PreferredExpiresAtMono {
			return a.PreferredExpiresAtMono < b.PreferredExpiresAtMono
		}
		if a.OnLink != b.OnLink {
			return !a.OnLink // false sorts before true
		}
		return !a.Autonomous && b.Autonomous
	})
}

// raDesiredHash returns a stable digest of the desired RA set. An empty set
// hashes to "" so a pure-backup node (no active owner) matches the zero-value
// lastRAReconcileHash and never issues a spurious withdraw. A non-empty set
// hashes to a 64-char hex digest, which can never collide with "".
func raDesiredHash(desired []*config.RAInterfaceConfig) string {
	if len(desired) == 0 {
		return ""
	}
	b, err := json.Marshal(desired)
	if err != nil {
		// Marshal of exported-field structs cannot fail in practice; fall back
		// to a value that forces an apply rather than a false cache hit.
		return "unhashable"
	}
	h := sha256.New()
	_, _ = h.Write(b)
	// #19523: the monotonic expiry fields carry json:"-" so config JSON
	// snapshots stay unchanged, but they are wire-affecting — mix them into
	// the desired-set digest so a renewal after a backward wall-clock step
	// (same wall UnixNano, later monotonic deadline) still moves the digest
	// and triggers ra.Apply.
	var buf [18]byte
	var sep = [1]byte{0xff}
	for _, c := range desired {
		_, _ = h.Write(sep[:])
		if c == nil {
			continue
		}
		for _, p := range c.Prefixes {
			buf = [18]byte{}
			if p != nil {
				if p.ValidExpiresAtMonoSet {
					buf[0] = 1
					binary.LittleEndian.PutUint64(buf[1:9], uint64(p.ValidExpiresAtMono))
				}
				if p.PreferredExpiresAtMonoSet {
					buf[9] = 1
					binary.LittleEndian.PutUint64(buf[10:18], uint64(p.PreferredExpiresAtMono))
				}
			}
			_, _ = h.Write(buf[:])
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}
