package vrrp

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/config"
)

// vipRemoveReconcileMax bounds the async retry that clears a stale VIP left on a
// now-BACKUP node when the synchronous removeVIPs failed (#5482).
const vipRemoveReconcileMax = 5

// defaultVIPReconcileBackoff spaces the stale-VIP remove retries in production:
// a transient netlink failure clears within ~1s without hammering the kernel.
// Per-instance override via vipReconcileBackoff (tests shorten it).
const defaultVIPReconcileBackoff = 200 * time.Millisecond

// surfaceStaleVIP records and self-heals a failed VIP removal on a BACKUP-side
// transition (#5482). It is a no-op on nil err (a clean removal clears the
// divergence flag). On a real failure it bumps the monotonic vipRemoveFailures
// counter, sets vipDiverged, logs at Error, and launches a bounded async retry so
// the stale VIP is cleared without leaving a silent duplicate-address hazard. The
// caller MUST have already published the BACKUP state (setState) so the retry's
// state guard sees BACKUP. `where` identifies the call site in logs.
func (vi *vrrpInstance) surfaceStaleVIP(err error, where string) {
	if err == nil {
		vi.vipDiverged.Store(false)
		return
	}
	vi.vipRemoveFailures.Add(1)
	vi.vipDiverged.Store(true)
	slog.Error("vrrp: VIP remove failed on BACKUP transition; a stale VIP may "+
		"remain on this now-BACKUP node — scheduling reconcile",
		"key", vi.key(), "where", where, "err", err)
	vi.scheduleVIPRemoveReconcile()
}

// errReconcileSuperseded signals that the stale-VIP reconcile observed a
// re-promotion — state != BACKUP or the ownership generation advanced past the
// tenure that scheduled it — while holding vipMu, so it aborted the delete
// rather than stripping a VIP a concurrent becomeMaster just re-added (#5482
// re-promotion TOCTOU). It is a control signal, not a failure: the goroutine
// returns and does NOT bump vipRemoveFailures.
var errReconcileSuperseded = errors.New("vrrp: stale-VIP reconcile superseded by re-promotion")

// removeVIPsIfBackup atomically re-validates, UNDER vipMu, that this instance is
// still the same BACKUP tenure identified by wantGen before removing the VIP set
// (#5482 re-promotion TOCTOU fix). It mirrors reconcileVIP's capture+recheck-
// under-lock: becomeMaster runs setState(MASTER) — which bumps ownerGen — BEFORE
// it takes vipMu to add the VIP, so a state+generation recheck under the SAME
// vipMu hold that would perform the delete reliably detects a racing re-promotion.
// Without it the reconcile's bare removeVIPs (state checked OUTSIDE the lock)
// could interleave between the check and the lock acquisition and delete the VIP
// becomeMaster just added — a MASTER self-blackhole until the next ReconcileVIPs.
//
// Returns errReconcileSuperseded (no delete performed) when state != BACKUP or
// ownerGen advanced past wantGen; otherwise returns the removeVIPsLocked outcome.
func (vi *vrrpInstance) removeVIPsIfBackup(wantGen uint64) error {
	vi.vipMu.Lock()
	defer vi.vipMu.Unlock()
	// #20697: abort once retirement has begun so a retired BACKUP instance can
	// never issue AddrDel after a replacement group takes over the VIP.
	select {
	case <-vi.stopCh:
		return errReconcileSuperseded
	default:
	}
	// Recheck under the lock: setState bumps ownerGen independently of vipMu, so
	// a demotion/re-promotion that raced in is observed here even though it
	// happened while we held vipMu (identical to reconcileVIP's revalidation).
	if vi.getState() != StateBackup || vi.ownerGen.Load() != wantGen {
		return errReconcileSuperseded
	}
	return vi.removeVIPsLocked(nil)
}

// scheduleVIPRemoveReconcile launches a bounded background retry that re-attempts
// the VIP removal that failed during a BACKUP transition (#5482). The BACKUP role
// is already published (we ARE a backup); this goroutine drives the kernel VIP
// state back into agreement with that role WITHOUT blocking the run-loop, and
// clears vipDiverged on success. It stops early if the node is re-promoted to
// MASTER (it then WANTS the VIP) or the instance shuts down. Per-attempt failures
// are logged but do NOT bump vipRemoveFailures — that counter stays a clean count
// of BACKUP transitions whose synchronous removal failed.
//
// Re-promotion TOCTOU (#5482): the removal runs through removeVIPsIfBackup, which
// re-validates state + ownerGen UNDER vipMu before deleting. Capturing the tenure
// generation here (right after the failing BACKUP transition, which already ran
// setState(StateBackup)) lets the retry abort if a later becomeMaster re-owns the
// VIP — otherwise the reconcile could strip a re-promoted MASTER's VIP.
func (vi *vrrpInstance) scheduleVIPRemoveReconcile() {
	backoff := vi.vipReconcileBackoff
	if backoff <= 0 {
		backoff = defaultVIPReconcileBackoff
	}
	// Identity of the BACKUP tenure that failed its synchronous removal. The
	// reconcile deletes VIPs on behalf of THIS tenure only.
	gen := vi.ownerGen.Load()
	vi.reconcileWG.Add(1)
	go func() {
		defer vi.reconcileWG.Done()
		for attempt := 1; attempt <= vipRemoveReconcileMax; attempt++ {
			select {
			case <-vi.stopCh:
				return
			case <-time.After(backoff):
			}
			// The state/gen recheck and the delete are atomic under vipMu inside
			// removeVIPsIfBackup, so a concurrent becomeMaster (setState(MASTER)
			// → vipMu → addVIPsLocked) cannot interleave between the recheck and
			// the delete and lose the re-added VIP.
			err := vi.removeVIPsIfBackup(gen)
			if errors.Is(err, errReconcileSuperseded) {
				// Re-promoted to MASTER (or a newer tenure began) → we now WANT
				// the VIP; the new tenure owns the divergence decision. Stop.
				return
			}
			if err != nil {
				slog.Warn("vrrp: stale-VIP remove reconcile attempt failed",
					"key", vi.key(), "attempt", attempt, "err", err)
				continue
			}
			vi.vipDiverged.Store(false)
			slog.Info("vrrp: stale-VIP remove reconcile succeeded",
				"key", vi.key(), "attempt", attempt)
			return
		}
		slog.Error("vrrp: stale-VIP remove reconcile exhausted retries; a VIP may "+
			"remain on this BACKUP node until the next transition",
			"key", vi.key())
	}()
}

// addVIPs adds virtual IP addresses to the interface via netlink.
// vipActuationResult reports the outcome of an attempt to add the instance's
// virtual IP set on the interface (#5082). It lets becomeMaster/ReconcileVIPs
// gate ownership publication on the ACTUAL kernel state instead of assuming the
// add succeeded (the old void addVIPs swallowed every failure).
type vipActuationResult struct {
	// applied lists the VIPs confirmed present after the op — freshly added
	// OR already present (EEXIST). These are the addresses to roll back if the
	// tenure turns out to be stale/degraded.
	applied []string
	// failed lists VIPs that could not be actuated: an unresolvable interface
	// (linkErr set — every VIP fails), a parse error, or a netlink AddrAdd
	// error other than EEXIST.
	failed []string
	// linkErr is non-nil if the interface itself could not be resolved via
	// netlink; in that case no VIP could be actuated at all.
	linkErr error
}

// ok reports whether the FULL required VIP set actuated: the interface
// resolved and no VIP failed. becomeMaster claims ownership only when ok().
func (r vipActuationResult) ok() bool {
	return r.linkErr == nil && len(r.failed) == 0
}

// nlLinkByName resolves an interface, via the test seam when set.
func (vi *vrrpInstance) nlLinkByName(name string) (netlink.Link, error) {
	if vi.linkByNameFn != nil {
		return vi.linkByNameFn(name)
	}
	return netlink.LinkByName(name)
}

// nlAddrAdd adds an address, via the test seam when set.
func (vi *vrrpInstance) nlAddrAdd(link netlink.Link, addr *netlink.Addr) error {
	if vi.addrAddFn != nil {
		return vi.addrAddFn(link, addr)
	}
	return netlink.AddrAdd(link, addr)
}

// nlAddrDel deletes an address, via the test seam when set.
func (vi *vrrpInstance) nlAddrDel(link netlink.Link, addr *netlink.Addr) error {
	if vi.addrDelFn != nil {
		return vi.addrDelFn(link, addr)
	}
	return netlink.AddrDel(link, addr)
}

// addVIPsLocked adds the instance's current configured VIP set to the interface
// and returns which VIPs actuated and which failed. The caller MUST hold vipMu.
func (vi *vrrpInstance) addVIPsLocked() vipActuationResult {
	return vi.addVIPsListLocked(vi.vipsSnapshot())
}

// addVIPsListLocked adds a specific VIP subset. The caller MUST hold vipMu.
// EEXIST counts as applied (the address is present regardless).
func (vi *vrrpInstance) addVIPsListLocked(vips []string) vipActuationResult {
	var res vipActuationResult
	link, err := vi.nlLinkByName(vi.cfg.Interface)
	if err != nil {
		slog.Warn("vrrp: failed to find interface for VIP add",
			"key", vi.key(), "err", err)
		res.linkErr = err
		res.failed = append(res.failed, vips...)
		return res
	}
	for _, vip := range vips {
		addr, err := netlink.ParseAddr(vip)
		if err != nil {
			slog.Warn("vrrp: failed to parse VIP",
				"key", vi.key(), "vip", vip, "err", err)
			res.failed = append(res.failed, vip)
			continue
		}
		// Skip DAD for IPv6 VIPs — VRRP handles ownership; DAD would
		// fail because the secondary may still have the address briefly.
		if addr.IP.To4() == nil {
			addr.Flags |= unix.IFA_F_NODAD
		}
		if err := vi.nlAddrAdd(link, addr); err != nil {
			// EEXIST is fine — address already present, so it IS actuated.
			// errors.Is unwraps the netlink errno even when it is annotated with
			// NLMSGERR_ATTR TLV text; the string check is a belt-and-suspenders
			// match for wrappers that only expose Error().
			if errors.Is(err, unix.EEXIST) ||
				strings.Contains(err.Error(), "file exists") {
				res.applied = append(res.applied, vip)
			} else {
				slog.Warn("vrrp: failed to add VIP",
					"key", vi.key(), "vip", vip, "err", err)
				res.failed = append(res.failed, vip)
			}
		} else {
			slog.Info("vrrp: added VIP", "key", vi.key(), "vip", vip)
			res.applied = append(res.applied, vip)
		}
	}
	return res
}

// removeVIPs removes ALL configured virtual IP addresses from the interface.
// It acquires vipMu so it is safe to call from the run-loop (becomeBackup, run
// startup/shutdown) without interleaving a concurrent ReconcileVIPs add (#5082).
// It returns the first genuine netlink removal failure (nil on success) so a
// BACKUP-side caller can surface a stale VIP instead of swallowing it (#5482).
func (vi *vrrpInstance) removeVIPs() error {
	vi.vipMu.Lock()
	defer vi.vipMu.Unlock()
	return vi.removeVIPsLocked(nil)
}

// removeVIPsLocked removes the given VIPs (nil ⇒ all configured VIPs) from the
// interface via netlink. The caller MUST hold vipMu. Passing a subset
// (res.applied) lets a failed/superseded actuation roll back exactly the
// addresses it added.
//
// It returns the first genuine removal failure so becomeBackup can detect a VIP
// that is still on the wire (#5482). A benign case is NOT an error: an
// unresolvable interface means the address is gone with the link (best-effort
// teardown cleanup), and an already-absent AddrDel — ENODEV/ENOENT
// ("not found"/"no such") OR EADDRNOTAVAIL ("cannot assign requested address",
// the common already-absent errno on a clean boot) — means the address was never
// on the interface. Neither leaves a stale VIP answering ARP, so neither is a
// divergence. Only an AddrDel that fails for another reason against a resolvable
// interface is a real divergence.
func (vi *vrrpInstance) removeVIPsLocked(vips []string) error {
	_, err := vi.removeVIPsResultLocked(vips)
	return err
}

// isVIPDiverged reports whether any VIP kernel-truth divergence is currently
// active on this instance: BACKUP-side stale VIP (#5482), in-place update
// divergence (#10780), or MASTER reconcile re-add repair debt (#19896).
func (vi *vrrpInstance) isVIPDiverged() bool {
	return vi.vipDiverged.Load() || vi.vipUpdateDiverged.Load() || vi.vipReconcileDiverged.Load()
}

// hasReconcileRepairDebt reports whether a prior reconcileVIP left failed
// MASTER VIP additions awaiting retry (#19896).
func (vi *vrrpInstance) hasReconcileRepairDebt() bool {
	return vi.vipReconcileDiverged.Load()
}

// setReconcileRepairDebtLocked records failed MASTER VIP additions as explicit
// repair debt under vipMu (#19896).
func (vi *vrrpInstance) setReconcileRepairDebtLocked(failed []string) {
	if len(failed) == 0 {
		vi.vipReconcileFailed = nil
		vi.vipReconcileDiverged.Store(false)
		return
	}
	next := make(map[string]struct{}, len(failed))
	for _, vip := range failed {
		next[config.VRRPVIPIdentity(vip)] = struct{}{}
	}
	vi.vipReconcileFailed = next
	vi.vipReconcileDiverged.Store(true)
}

// clearReconcileRepairDebtLocked clears any outstanding reconcileVIP repair
// debt under vipMu and reports whether debt had been active (#19896).
func (vi *vrrpInstance) clearReconcileRepairDebtLocked() bool {
	vi.vipReconcileFailed = nil
	return vi.vipReconcileDiverged.Swap(false)
}

// pruneReconcileRepairDebtLocked drops reconcile repair entries that are no
// longer in the current VIP set or were just confirmed added (#19896).
// Caller MUST hold vipMu.
func (vi *vrrpInstance) pruneReconcileRepairDebtLocked(current, addedOK []string) {
	if len(vi.vipReconcileFailed) == 0 {
		vi.vipReconcileFailed = nil
		vi.vipReconcileDiverged.Store(false)
		return
	}
	addedSet := make(map[string]struct{}, len(addedOK))
	for _, vip := range addedOK {
		addedSet[config.VRRPVIPIdentity(vip)] = struct{}{}
	}
	next := make(map[string]struct{}, len(vi.vipReconcileFailed))
	for _, vip := range current {
		id := config.VRRPVIPIdentity(vip)
		if _, failed := vi.vipReconcileFailed[id]; !failed {
			continue
		}
		if _, restored := addedSet[id]; restored {
			continue
		}
		next[id] = struct{}{}
	}
	if len(next) == 0 {
		vi.vipReconcileFailed = nil
		vi.vipReconcileDiverged.Store(false)
		return
	}
	vi.vipReconcileFailed = next
	vi.vipReconcileDiverged.Store(true)
}

// dropPendingGARPVIPsLocked removes failed VIPs from pendingGARPVIPs so no
// later burst can announce an address whose kernel actuation failed (#19896).
// Caller MUST hold vipMu.
func (vi *vrrpInstance) dropPendingGARPVIPsLocked(vips []string) {
	if len(vi.pendingGARPVIPs) == 0 || len(vips) == 0 {
		return
	}
	for _, vip := range vips {
		delete(vi.pendingGARPVIPs, config.VRRPVIPIdentity(vip))
	}
	if len(vi.pendingGARPVIPs) == 0 {
		vi.pendingGARPVIPs = nil
	}
}

// reconcileRepairDebtVIPsLocked renders current configured VIPs that still
// carry reconcileVIP repair debt in configured order (#19896).
// Caller MUST hold vipMu.
func (vi *vrrpInstance) reconcileRepairDebtVIPsLocked() []string {
	if len(vi.vipReconcileFailed) == 0 {
		return nil
	}
	current := vi.vipsSnapshot()
	debt := make([]string, 0, len(vi.vipReconcileFailed))
	seen := make(map[string]struct{}, len(vi.vipReconcileFailed))
	for _, vip := range current {
		id := config.VRRPVIPIdentity(vip)
		if _, failed := vi.vipReconcileFailed[id]; !failed {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		debt = append(debt, vip)
	}
	return debt
}

// isConfirmedLinkAbsent reports whether a netlink LinkByName error proves the
// interface itself is absent (LinkNotFoundError, ENODEV, or ENOENT), as opposed
// to a transient/uncertain lookup failure (timeout, ENOBUFS, EPERM, etc.) on a
// link that may still exist and hold live VIPs (#19894).
func isConfirmedLinkAbsent(err error) bool {
	if err == nil {
		return false
	}
	var notFound netlink.LinkNotFoundError
	var notFoundPtr *netlink.LinkNotFoundError
	return errors.As(err, &notFound) ||
		errors.As(err, &notFoundPtr) ||
		errors.Is(err, unix.ENODEV) ||
		errors.Is(err, unix.ENOENT)
}

// removeVIPsResultLocked is the subset-removal counterpart to addVIPsListLocked.
// It returns every VIP whose removal failed, plus the first error. The in-place
// config update keeps a failed removal in its published snapshot so subsequent
// advertisement and reconcile reflect the address still present in the kernel.
//
// Confirmed interface absence (LinkNotFoundError/ENODEV/ENOENT) remains benign
// best-effort cleanup because a vanished link cannot retain an address. Any
// other lookup error is uncertain: the interface and its VIPs may still be
// live, so every parseable VIP is returned as failed with the lookup error
// (#19894).
func (vi *vrrpInstance) removeVIPsResultLocked(vips []string) ([]string, error) {
	if vips == nil {
		vips = vi.vipsSnapshot()
	}
	if len(vips) == 0 {
		return nil, nil
	}
	link, err := vi.nlLinkByName(vi.cfg.Interface)
	if err != nil {
		if isConfirmedLinkAbsent(err) {
			// Confirmed interface absence → no live address can strand; best-effort.
			slog.Debug("vrrp: interface absent during VIP remove",
				"key", vi.key(), "err", err)
			return nil, nil
		}
		slog.Warn("vrrp: interface lookup failed during VIP remove; cannot confirm VIPs absent",
			"key", vi.key(), "err", err)
		failed := make([]string, 0, len(vips))
		for _, vip := range vips {
			if _, parseErr := netlink.ParseAddr(vip); parseErr != nil {
				// A malformed VIP was never actuated, so it is not on the wire.
				continue
			}
			failed = append(failed, vip)
		}
		if len(failed) == 0 {
			return nil, nil
		}
		return failed, fmt.Errorf("lookup interface %q for VIP remove: %w", vi.cfg.Interface, err)
	}
	var firstErr error
	var failed []string
	for _, vip := range vips {
		addr, err := netlink.ParseAddr(vip)
		if err != nil {
			// A malformed VIP was never actuated, so it is not on the wire.
			continue
		}
		if err := vi.nlAddrDel(link, addr); err != nil {
			// Benign already-absent cases: the address is not on the interface,
			// so there is no stale VIP left answering ARP. The kernel signals an
			// absent address several ways on AddrDel:
			//   - ENODEV/ENOENT → "not found"/"no such" (the original checks)
			//   - EADDRNOTAVAIL → "cannot assign requested address" — the MOST
			//     common already-absent errno. A fresh boot / restart-as-backup
			//     runs the run-startup BACKUP removal (and becomeBackup) against
			//     VIPs that were NEVER on the interface, so every AddrDel returns
			//     EADDRNOTAVAIL. Treating that as a real failure would flag
			//     vipDiverged on EVERY clean boot and the reconcile would retry
			//     the still-absent address to exhaustion, leaving the operator-
			//     facing divergence flag stuck TRUE for the daemon's life —
			//     cry-wolfing the exact diagnostic #5482 exists to provide.
			// errors.Is unwraps the netlink errno even when it is annotated with
			// NLMSGERR_ATTR TLV text; the string check is a belt-and-suspenders
			// match for wrappers that only expose Error().
			if errors.Is(err, unix.EADDRNOTAVAIL) ||
				strings.Contains(err.Error(), "cannot assign requested address") ||
				strings.Contains(err.Error(), "not found") ||
				strings.Contains(err.Error(), "no such") {
				continue
			}
			slog.Debug("vrrp: failed to remove VIP",
				"key", vi.key(), "vip", vip, "err", err)
			failed = append(failed, vip)
			if firstErr == nil {
				firstErr = fmt.Errorf("del vip %q: %w", vip, err)
			}
		}
	}
	return failed, firstErr
}

// reconcileVIP re-adds this instance's VIPs if it is currently MASTER, then
// forces a GARP burst — but only if the instance is STILL the current-generation
// MASTER after the netlink add completes (#5082). ReconcileVIPs runs on the
// manager goroutine while becomeMaster/becomeBackup run on the run-loop, so the
// old `if getState()==StateMaster { addVIPs() }` was a check-then-act TOCTOU: a
// superior advert transitioning us to BACKUP could interleave between the state
// check and the netlink add, re-adding VIPs and forcing GARP while BACKUP
// (duplicate address, ARP/ND, split routing).
//
// The fix holds vipMu across "state check + generation capture + netlink add +
// revalidation". becomeBackup's removeVIPs also takes vipMu, so it cannot
// interleave the add; and setState bumps ownerGen independently of vipMu, so the
// post-add revalidation observes a racing demotion even though it happened while
// we held vipMu. On a superseding transition we roll back exactly the VIPs we
// re-added and suppress the forced GARP — a BACKUP never announces VIPs.
func (vi *vrrpInstance) reconcileVIP() {
	vi.vipMu.Lock()
	if vi.getState() != StateMaster {
		vi.clearReconcileRepairDebtLocked()
		vi.vipMu.Unlock()
		return
	}
	gen := vi.ownerGen.Load()
	vips := vi.vipsSnapshot()
	if len(vips) == 0 {
		hadDebt := vi.clearReconcileRepairDebtLocked()
		epoch := vi.garpEpoch.Add(1)
		suppress := vi.suppressGARP.Load()
		vi.vipMu.Unlock()
		if hadDebt {
			vi.emitEvent()
		}
		if !suppress {
			vi.sendGARPFor(nil, epoch, gen, true)
		}
		return
	}
	res := vi.addVIPsListLocked(vips)
	// Revalidate under vipMu: a becomeBackup that raced in bumped ownerGen (and
	// flipped state). If superseded, undo the re-added VIPs and do NOT GARP —
	// announcing a VIP we no longer own is the split-routing hazard this closes.
	if vi.getState() != StateMaster || vi.ownerGen.Load() != gen {
		vi.clearReconcileRepairDebtLocked()
		// #9509: a failed rollback HERE is not stranded, so it is logged, not
		// surfaced. The only transition that can supersede a reconcile holding
		// vipMu is becomeBackup: every state write goes through setState, and
		// becomeMaster's own state changes cannot interleave. becomeBackup blocks
		// on vipMu behind this rollback, then removes ALL configured VIPs and
		// surfaces that result. Pinned by
		// TestSupersededReconcileRollbackIsCoveredByBecomeBackup_9509.
		rollbackErr := vi.removeVIPsLocked(res.applied)
		vi.vipMu.Unlock()
		slog.Warn("vrrp: ReconcileVIPs superseded by demotion; rolled back re-added VIPs, GARP suppressed",
			"key", vi.key(), "rolled_back", res.applied, "rollback_err", rollbackErr)
		return
	}
	if !res.ok() {
		// #19896: retain failed re-adds as explicit repair debt, surface
		// divergence, bump garpEpoch unconditionally to fence any in-flight
		// becomeMaster/follow-up bursts for the now-failed VIPs, and announce
		// ONLY confirmed-present VIPs via the subset sender.
		vi.setReconcileRepairDebtLocked(res.failed)
		vi.dropPendingGARPVIPsLocked(res.failed)
		applied := append([]string(nil), res.applied...)
		epoch := vi.garpEpoch.Add(1)
		suppress := vi.suppressGARP.Load()
		vi.vipMu.Unlock()
		slog.Warn("vrrp: ReconcileVIPs failed to re-add VIPs; retaining repair debt and suppressing missing announcements",
			"key", vi.key(), "applied", applied, "failed", res.failed, "link_err", res.linkErr)
		vi.emitEvent()
		if len(applied) > 0 && !suppress {
			vi.sendGARPFor(applied, epoch, gen, true)
		}
		return
	}
	hadDebt := vi.clearReconcileRepairDebtLocked()
	// Bump garpEpoch so the epoch-dedup in sendGARPFor() doesn't block this send.
	// ReconcileVIPs is called after programRethMAC (link DOWN/UP) which changes
	// the MAC — GARP is critical here.
	epoch := vi.garpEpoch.Add(1)
	suppress := vi.suppressGARP.Load()
	applied := append([]string(nil), res.applied...)
	vi.vipMu.Unlock()
	if hadDebt {
		vi.emitEvent()
	}
	if !suppress {
		// force=true: bypass the 500ms time dampener. The epoch bump above
		// defeats the epoch-dedup, but the dampener would STILL suppress this
		// burst if any routine GARP was emitted in the prior 500ms — leaving
		// peers with a stale ARP entry for the just-changed RETH virtual MAC
		// until it ages out (#2081).
		vi.sendGARPFor(applied, epoch, gen, true)
	}
}

// retryReconcileVIPRepair retries failed MASTER VIP re-adds recorded by
// reconcileVIP (#19896). Called from UpdateInstances on periodic reconcile so
// an unchanged config still drives missing VIPs back onto the wire, clears
// divergence on recovery, and announces only restored addresses.
func (vi *vrrpInstance) retryReconcileVIPRepair() error {
	vi.vipMu.Lock()
	if vi.getState() != StateMaster {
		hadDebt := vi.clearReconcileRepairDebtLocked()
		vi.vipMu.Unlock()
		if hadDebt {
			vi.emitEvent()
		}
		return nil
	}
	debt := vi.reconcileRepairDebtVIPsLocked()
	if len(debt) == 0 {
		hadDebt := vi.clearReconcileRepairDebtLocked()
		vi.vipMu.Unlock()
		if hadDebt {
			vi.emitEvent()
		}
		return nil
	}
	gen := vi.ownerGen.Load()
	res := vi.addVIPsListLocked(debt)
	if vi.getState() != StateMaster || vi.ownerGen.Load() != gen {
		vi.clearReconcileRepairDebtLocked()
		rollbackErr := vi.removeVIPsLocked(res.applied)
		vi.vipMu.Unlock()
		slog.Warn("vrrp: reconcile VIP repair superseded by demotion; rolled back re-added VIPs, GARP suppressed",
			"key", vi.key(), "rolled_back", res.applied, "rollback_err", rollbackErr)
		return nil
	}
	if !res.ok() {
		vi.setReconcileRepairDebtLocked(res.failed)
		vi.dropPendingGARPVIPsLocked(res.failed)
		applied := append([]string(nil), res.applied...)
		epoch := vi.garpEpoch.Add(1)
		suppress := vi.suppressGARP.Load()
		vi.vipMu.Unlock()
		if len(applied) > 0 && !suppress {
			vi.sendGARPFor(applied, epoch, gen, true)
		}
		return fmt.Errorf("reconcile VIP repair incomplete on %s: %d/%d adds failed (link_err=%v)",
			vi.key(), len(res.failed), len(debt), res.linkErr)
	}
	vi.clearReconcileRepairDebtLocked()
	epoch := vi.garpEpoch.Add(1)
	suppress := vi.suppressGARP.Load()
	applied := append([]string(nil), res.applied...)
	vi.vipMu.Unlock()
	vi.emitEvent()
	if !suppress && len(applied) > 0 {
		vi.sendGARPFor(applied, epoch, gen, true)
	}
	return nil
}
