package daemon

import (
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type userspaceRuntimeModeReporter interface {
	Mode() dpuserspace.DataplaneMode
}

type userspaceTakeoverReadiness interface {
	TakeoverReady() (bool, []string)
}

// userspacePeerAwareTakeoverReadiness is the #16844 peer-liveness-aware
// form of the userspace readiness query. Backends that only implement
// userspaceTakeoverReadiness keep the peer-alive (fail-closed) form.
type userspacePeerAwareTakeoverReadiness interface {
	TakeoverReadyForPeer(peerAlive bool) (bool, []string)
}

// userspacePeerRGAwareTakeoverReadiness is the #19176 per-RG,
// peer-liveness-aware form of the userspace readiness query. Per-RETH-member
// reasons (missing/unverified XDP shim and unintended generic XDP) apply only
// to the RG(s) that the affected member serves, while truly node-global
// reasons continue to apply to every RG. Backends implementing only the
// coarser interfaces keep their node-global behavior.
type userspacePeerRGAwareTakeoverReadiness interface {
	TakeoverReadyForPeerRG(peerAlive bool, rgID int) (bool, []string)
}

func (d *Daemon) tryPrepareUserspaceRGDemotion(rgID int) {
	if d.tryPrepareDemotionFn != nil {
		d.tryPrepareDemotionFn(rgID)
		return
	}
	if err := d.prepareUserspaceRGDemotionWithTimeout(rgID, 5*time.Second); err != nil {
		slog.Warn("userspace: prepare rg demotion failed", "rg", rgID, "err", err)
	}
}

func (d *Daemon) acquireUserspaceRGDemotionPrep(rgID int, hold time.Duration) bool {
	d.userspaceDemotionPrepMu.Lock()
	defer d.userspaceDemotionPrepMu.Unlock()
	now := time.Now()
	if until, ok := d.userspaceDemotionPrepUntil[rgID]; ok && now.Before(until) {
		return false
	}
	if hold < 10*time.Second {
		hold = 10 * time.Second
	}
	d.userspaceDemotionPrepUntil[rgID] = now.Add(hold)
	return true
}

// releaseUserspaceRGDemotionPrep clears the suppression window so retries
// (e.g. manual failover admission) can re-attempt demotion prep immediately.
func (d *Daemon) releaseUserspaceRGDemotionPrep(rgID int) {
	d.userspaceDemotionPrepMu.Lock()
	defer d.userspaceDemotionPrepMu.Unlock()
	delete(d.userspaceDemotionPrepUntil, rgID)
}

func (d *Daemon) prepareUserspaceRGDemotion(rgID int) error {
	return d.prepareUserspaceRGDemotionWithTimeout(rgID, 30*time.Second)
}

func wrapUserspaceManualFailoverPrepareError(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if strings.Contains(msg, "previous demotion barrier still pending") ||
		strings.Contains(msg, "session sync not ready before demotion") ||
		strings.Contains(msg, "session sync peer not quiescent before demotion") ||
		strings.Contains(msg, "demotion peer barrier failed") ||
		strings.Contains(msg, "session sync not connected") ||
		strings.Contains(msg, "session sync disconnected") {
		return &cluster.RetryablePreFailoverError{Err: err}
	}
	return err
}

func userspaceManualFailoverTransferReadinessError(state cluster.TransferReadinessSnapshot) error {
	if state.ReadyForManualFailover() {
		return nil
	}
	if reason := state.Reason(); reason != "" {
		return fmt.Errorf("session sync transfer not ready before demotion: %s", reason)
	}
	return nil
}

type userspaceTransferReadinessProvider interface {
	IsConnected() bool
	PeerHealthy() bool
	TransferReadiness() cluster.TransferReadinessSnapshot
}

type userspaceHAProtocolMismatchProvider interface {
	HAProtocolVersionMismatch() (bool, uint16, uint16)
}

func userspaceHAProtocolMismatchReason(provider userspaceHAProtocolMismatchProvider) []string {
	if provider == nil {
		return nil
	}
	if mismatch, local, peer := provider.HAProtocolVersionMismatch(); mismatch {
		return []string{fmt.Sprintf("ha protocol mismatch local=%d peer=%d", local, peer)}
	}
	return nil
}

func computeUserspaceTransferReadiness(sync userspaceTransferReadinessProvider, syncPeerConnected bool) (bool, []string) {
	if !sync.IsConnected() || !sync.PeerHealthy() || !syncPeerConnected {
		return false, []string{"session sync disconnected"}
	}
	state := sync.TransferReadiness()
	if state.ReadyForManualFailover() {
		return true, nil
	}
	if reason := state.Reason(); reason != "" {
		return false, []string{reason}
	}
	return true, nil
}

func (d *Daemon) userspaceTransferReadiness(rgID int) (bool, []string) {
	if d.cluster != nil {
		if reasons := userspaceHAProtocolMismatchReason(d.cluster); len(reasons) > 0 {
			return false, reasons
		}
	}
	ss := d.getSessionSync()
	if ss == nil {
		return false, []string{"session sync disconnected"}
	}
	ready, reasons := computeUserspaceTransferReadiness(ss, d.syncPeerConnected.Load())
	if !ready {
		return false, reasons
	}
	routingReady, routingReasons := d.haRoutingTransferReadiness(rgID)
	if !routingReady {
		return false, routingReasons
	}
	shimReady, shimReasons := d.memberShimTransferReadiness(rgID)
	if !shimReady {
		return false, shimReasons
	}
	return true, nil
}

// memberShimTransferReadiness checks the lock-free #19140/#19110 data-member
// XDP shim verdict for rgID's configured local RETH members so a requester
// whose own member shim failed within the 2 s reconcileRGState window is
// rejected live at reservation without contending on userspace.Manager.mu.
func (d *Daemon) memberShimTransferReadiness(rgID int) (bool, []string) {
	if d == nil || rgID <= 0 {
		return true, nil
	}
	src, ok := d.dataplane().(memberShimVerdictSource)
	if !ok {
		return true, nil
	}
	v, ok := src.DataMemberShimVerdict()
	if !ok || !v.Checked {
		return true, nil
	}
	var activeCfg *config.Config
	if d.store != nil {
		activeCfg = d.store.ActiveConfig()
	}
	if activeCfg != nil && v.Config != activeCfg {
		if len(memberShimMembersForRG(activeCfg, rgID)) > 0 {
			return false, []string{fmt.Sprintf(
				"userspace RETH member XDP shim verdict not yet observed against current config for RG %d", rgID)}
		}
		return true, nil
	}
	var rgMembers []string
	if v.Config != nil {
		rgMembers = memberShimMembersForRG(v.Config, rgID)
	} else {
		for _, mem := range v.Members {
			if mem.AppliesToRG(rgID) {
				rgMembers = append(rgMembers, mem.LinuxName)
			}
		}
		sort.Strings(rgMembers)
	}
	if len(rgMembers) == 0 {
		return true, nil
	}
	byName := make(map[string]dpuserspace.DataMemberShimState, len(v.Members))
	for _, mem := range v.Members {
		byName[mem.LinuxName] = mem
	}
	now := memberShimNow()
	stale := v.At.IsZero() || now.Sub(v.At) > memberShimVerdictMaxAge
	var reasons []string
	for _, name := range rgMembers {
		st, found := byName[name]
		if found && st.Status == dpuserspace.DataMemberShimNotRequired {
			continue
		}
		if stale {
			reasons = append(reasons, fmt.Sprintf(
				"userspace data interface %s XDP shim verdict stale (age > %s)", name, memberShimVerdictMaxAge))
			continue
		}
		if !found {
			reasons = append(reasons, fmt.Sprintf(
				"userspace data interface %s XDP shim unverified (not observed yet)", name))
			continue
		}
		switch st.Status {
		case dpuserspace.DataMemberShimAttached:
		case dpuserspace.DataMemberShimMissing:
			reasons = append(reasons, fmt.Sprintf(
				"userspace data interface %s has no XDP shim attached (%s)", name, st.Detail))
		default:
			reasons = append(reasons, fmt.Sprintf(
				"userspace data interface %s XDP shim unverified (%s)", name, st.Detail))
		}
	}
	if len(reasons) > 0 {
		return false, reasons
	}
	return true, nil
}

func (d *Daemon) prepareUserspaceManualFailover(rgID int) error {
	return wrapUserspaceManualFailoverPrepareError(
		d.prepareUserspaceRGDemotionWithTimeoutStrict(rgID, 60*time.Second, true),
	)
}

func (d *Daemon) prepareUserspaceRGDemotionWithTimeout(rgID int, barrierTimeout time.Duration) error {
	return d.prepareUserspaceRGDemotionWithTimeoutStrict(rgID, barrierTimeout, false)
}

// prepareUserspaceRGDemotionWithTimeoutStrict performs the session-sync
// demotion barrier. Automatic reconciliation keeps the historical best-effort
// behavior when sync is absent; an explicit ManualFailover/ISSU request must
// fail closed instead, because it is about to hand ownership to the peer.
func (d *Daemon) prepareUserspaceRGDemotionWithTimeoutStrict(rgID int, barrierTimeout time.Duration, requireConnected bool) error {
	// Explicit demotion always attempts a fresh barrier, even if automatic
	// reconciliation already owns the suppression lease. Track lease ownership
	// separately so a failed strict attempt cannot delete another path's lease.
	leaseOwned := d.acquireUserspaceRGDemotionPrep(rgID, barrierTimeout)
	if !requireConnected && !leaseOwned {
		slog.Info("userspace: skipping duplicate rg demotion prepare", "rg", rgID)
		return nil
	}
	success := false
	defer func() {
		if !success && leaseOwned {
			d.releaseUserspaceRGDemotionPrep(rgID)
		}
	}()
	// Snapshot the session-sync object once for this demotion attempt (#4958)
	// so the nil/connection checks, the retry-restart defer, and the barrier
	// wait all operate on the same instance instead of re-reading the field a
	// concurrent stopClusterComms could nil mid-flight.
	ss := d.getSessionSync()
	if ss == nil || !ss.IsConnected() {
		if requireConnected {
			return fmt.Errorf("session sync not connected before demotion")
		}
		// Release suppression window so a reconnect + retry can re-run
		// the barrier check before the actual demotion proceeds.
		d.releaseUserspaceRGDemotionPrep(rgID)
		success = true
		return nil
	}
	// The demotion gate is intentionally checked before the ordered barrier:
	// a source failure with no queued bulk leaves a vacuous marker. The gated
	// barrier path repeats this predicate while holding its admission lock, so
	// a replacement bulk cannot race between this readiness check and marker
	// admission.

	// Stop the bulk sync retry loop — it floods the sync TCP connection
	// with session data, delaying the barrier write/ack by 30+ seconds.
	// Advancing the retry generation causes the goroutine to exit.
	retryGen := d.syncPrimeRetryGen.Add(1)

	// If the barrier fails, restart the retry loop so the peer can still
	// receive its cold-start bootstrap. Only suppress the restart when
	// the barrier succeeds and the demotion completes (success=true).
	defer func() {
		if success {
			return
		}
		if d.syncPeerBulkPrimed.Load() {
			return // peer already primed, no retry needed
		}
		if ss == nil || !ss.IsConnected() {
			return // peer disconnected, retry would be pointless
		}
		if d.syncPrimeRetryGen.Load() != retryGen {
			return // a newer retry generation is already active
		}
		slog.Info("cluster: restarting bulk-prime retry loop after failed demotion prep",
			"retry_gen", retryGen, "rg", rgID)
		d.startSessionSyncPrimeRetry(retryGen)
	}()

	// Single barrier — peer ack means it has processed all queued deltas.
	// The cold-prime-specific wrapper rechecks its gate atomically with marker
	// admission; generic ordered barriers remain policy-neutral.
	if ss.ColdPrimeOwedWithoutPendingBulk() {
		// #18752: name how long the debt has been owed and why the re-drives
		// keep failing; the operator sees this on every refused failover.
		return fmt.Errorf("demotion peer barrier failed: cold prime owed without pending outbound bulk (%s)",
			ss.ColdPrimeDebtDetail())
	}
	if err := ss.WaitForPeerBarrierAfterColdPrimeGate(barrierTimeout); err != nil {
		return fmt.Errorf("demotion peer barrier failed: %w", err)
	}

	success = true
	slog.Info("userspace: peer barrier ready for rg demotion", "rg", rgID)
	return nil
}

// takeoverReadinessForRG evaluates the per-RG takeover gate against rt,
// the caller's per-pass dataplane snapshot (#2114: one publication read
// per reconcile pass, Codex PR #6743 r2-1).
func (d *Daemon) takeoverReadinessForRG(rt dataplane.RuntimeDataPlane, rgID int, ifReady bool, ifReasons []string, fabricReady, noRethVRRP bool) (bool, []string) {
	var takeoverGateReady bool
	var takeoverGateReasons []string
	if noRethVRRP {
		// This reduces the no-RETH VRRP/takeover gate component to
		// whether VIP ownership can be established on the local node.
		takeoverGateReady, takeoverGateReasons = d.checkNoRethTakeoverReadiness(rgID)
	} else if d.vrrpMgr != nil {
		hasRETH := rgHasRETH(d.store.ActiveConfig(), rgID)
		takeoverGateReady, takeoverGateReasons = d.vrrpMgr.RGVRRPReady(rgID, hasRETH)
		// #14406: the RETH sibling of the #7162 NoRETH hold term.
		// RGVRRPReady is built-ness only; without this term a boot-fresh
		// node with a healthy peer primary and higher priority/preempt
		// was takeover-ready during sync-hold, cluster election promoted
		// it, and handleClusterEvent forced VRRP MASTER before bulk
		// session sync. Bounded like the NoRETH hold: SetSyncHold arms
		// once at bringup and releases on bulk sync or its own 30s
		// timer, never on a continuous IsSyncReady() conjunct (#110).
		if d.vrrpMgr.InSyncHold() {
			takeoverGateReady = false
			takeoverGateReasons = append(takeoverGateReasons,
				"session sync startup hold: bulk sync not yet complete")
		}
	} else {
		takeoverGateReady = true // no VRRP = always ready
	}

	userspaceReady, userspaceReasons := d.checkUserspaceTakeoverReadinessFor(rt, rgID, d.peerAliveForReadiness())
	ready := ifReady && takeoverGateReady && fabricReady && userspaceReady

	var reasons []string
	reasons = append(reasons, ifReasons...)
	reasons = append(reasons, takeoverGateReasons...)
	if !fabricReady {
		reasons = append(reasons, "fabric forwarding path not ready")
	}
	reasons = append(reasons, userspaceReasons...)
	return ready, reasons
}

// userspaceDataplaneActive returns true when the userspace dataplane is
// running in a mode that handles forwarding (not eBPF-only). Callers use
// this to skip eBPF-specific workarounds (blackhole routes) that the
// userspace pipeline doesn't need. It takes ONE fresh cell load per call;
// multi-RG loops (the reconcile pass) must hoist a per-pass snapshot and
// use userspaceDataplaneActiveFor instead (#2114, Codex PR #6743 r2-1).
func (d *Daemon) userspaceDataplaneActive() bool {
	return d.userspaceDataplaneActiveFor(d.dataplane())
}

// userspaceDataplaneActiveFor is userspaceDataplaneActive against a
// caller-supplied snapshot, so a reconcile pass evaluates every RG against
// ONE published dataplane instead of reloading per RG.
func (d *Daemon) userspaceDataplaneActiveFor(rt dataplane.RuntimeDataPlane) bool {
	if runtime, ok := rt.(userspaceRuntimeModeReporter); ok {
		return runtime.Mode() != dpuserspace.ModeEBPFOnly
	}
	return false
}

func userspaceRGConfigured(cfg *config.Config, rgID int) bool {
	if cfg == nil || dataplane.EffectiveType(cfg.System.DataplaneType) != dataplane.TypeUserspace || rgID <= 0 {
		return false
	}
	// #17086 SSOT: membership in RethRGOwners, not a raw field scan —
	// a stray group on a non-RETH interface does not configure the RG.
	for _, ownerRG := range cfg.RethRGOwners() {
		if ownerRG == rgID {
			return true
		}
	}
	return false
}

// peerAliveForReadiness is the HA peer-liveness input to the userspace
// readiness query (#16844). A nil cluster means no peer liveness can be
// proven down, so it reports alive and the query stays fail-closed.
func (d *Daemon) peerAliveForReadiness() bool {
	if d.cluster == nil {
		return true
	}
	return d.cluster.PeerAlive()
}

// checkUserspaceTakeoverReadiness returns whether the userspace dataplane
// is ready to take over forwarding for the given RG. Returns (true, nil)
// for non-userspace RGs or when the dataplane is healthy. It takes ONE
// fresh cell load per call; the reconcile pass must use
// checkUserspaceTakeoverReadinessFor with its per-pass snapshot (#2114,
// Codex PR #6743 r2-1).
func (d *Daemon) checkUserspaceTakeoverReadiness(rgID int) (bool, []string) {
	return d.checkUserspaceTakeoverReadinessFor(d.dataplane(), rgID, d.peerAliveForReadiness())
}

// checkUserspaceTakeoverReadinessFor is checkUserspaceTakeoverReadiness
// against a caller-supplied snapshot (one evaluation per reconcile pass).
// peerAlive carries the HA peer's liveness (#16844): the #15918
// fabric-installability clause inside the userspace query applies only
// while the peer is alive, mirroring the daemon's fabricReady exemption.
func (d *Daemon) checkUserspaceTakeoverReadinessFor(rt dataplane.RuntimeDataPlane, rgID int, peerAlive bool) (bool, []string) {
	cfg := d.store.ActiveConfig()
	if !userspaceRGConfigured(cfg, rgID) {
		return true, nil
	}
	// Fail closed: when the config says userspace but no dataplane is
	// published (or it is not the userspace adapter), the dataplane is
	// not ready — never report takeover-ready for an absent backend.
	if rt == nil {
		return false, []string{fmt.Sprintf("userspace dataplane not initialized for RG %d", rgID)}
	}
	if rgAware, ok := rt.(userspacePeerRGAwareTakeoverReadiness); ok {
		return rgAware.TakeoverReadyForPeerRG(peerAlive, rgID)
	}
	if peerAware, ok := rt.(userspacePeerAwareTakeoverReadiness); ok {
		return peerAware.TakeoverReadyForPeer(peerAlive)
	}
	ready, ok := rt.(userspaceTakeoverReadiness)
	if !ok {
		return false, []string{fmt.Sprintf("userspace dataplane readiness provider not available for RG %d", rgID)}
	}
	return ready.TakeoverReady()
}
