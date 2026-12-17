package daemon

import (
	"context"
	"errors"
	"fmt"
	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"log/slog"
	"strings"
	"time"
)

// bootstrapFromFile reads the text Junos config file and imports it as the
// initial active configuration. This is called on first start when the DB
// has no active config yet.
func (d *Daemon) bootstrapFromFile() error {
	// #10769 d05-F6 R1: refuse day-0 bootstrap promotion while the reset
	// handoff flag demands a reboot or reports residue — the same gate
	// the ordinary commit paths enforce. Without this, a new medium
	// promotes N+1 over a dirty post-reset box (the factory-reset
	// pending marker is gone on a completed wipe; only this flag
	// remains). Checked before any read or promotion.
	if err := configstore.CheckResetHandoff(); err != nil {
		return err
	}
	// #11828: read under the same MaxConfigSize ceiling every other ingress
	// enforces. The pre-fix os.ReadFile materialised the whole file and only
	// then hit checkConfigSize inside LoadOverride — the unbounded-alloc shape
	// #6753 fixed on the CLI load paths. ReadBoundedConfigFile refuses an
	// over-cap file while allocating at most MaxConfigSize+1 bytes, and wraps
	// ErrExceedsLimit for structural caller checks.
	data, err := configstore.ReadBoundedConfigFile(d.opts.ConfigFile)
	if err != nil {
		return fmt.Errorf("read config file: %w", err)
	}
	// A zero-length file is not a meaningful configuration. In particular,
	// do not let a torn day-0 install commit an empty tree and mark the store
	// as ever committed.
	if len(data) == 0 {
		return fmt.Errorf("config file %q is empty", d.opts.ConfigFile)
	}

	// Import into the store: enter exclusive config mode under a reserved
	// bootstrap holder (#19262), load, commit, and release on every exit path.
	// Commit() handles compilation (including ${node} variable expansion
	// when nodeID is set on the store for cluster mode).
	holder, err := d.store.EnterConfigureSystem(configstore.BootstrapHolder)
	if err != nil {
		return fmt.Errorf("enter configure: %w", err)
	}
	defer d.store.ExitConfigureSession(holder)
	if err := d.store.LoadOverrideAs(holder, string(data)); err != nil {
		return fmt.Errorf("load override: %w", err)
	}
	// #4183: run the SAME device-map strand-management preflight an
	// interactive commit runs, so a day-0/bootstrap config that would strand
	// management on next boot (a device-map losing the mgmt NIC, #1956) is
	// caught BEFORE it is committed and takes over interfaces. Without this,
	// the day-0 import committed unchecked and the box could come up
	// console-only from the very first boot. Refusing to commit here leaves
	// the daemon in the lifeline-safe bootstrap state instead.
	// #5848: snapshot the candidate generation with the compile so the promotion
	// below is bound to the EXACT candidate this pre-flight examined. Bootstrap
	// runs single-threaded before the gRPC/HTTP servers start, so no concurrent
	// candidate edit can occur and the generation always matches — this is
	// belt-and-suspenders that keeps the examined-equals-promoted invariant
	// uniform with the operator commit paths (commitWithGenBinding).
	//
	// #18744: compile and commit as the bootstrap authority, so the pre-flight
	// sees the same placeholder decision as the commit below.
	bootstrap := configstore.InternalCommitterAs(configstore.BootstrapPrincipal)
	cand, gen, cerr := d.store.CompileCandidateGenAs(bootstrap)
	if cerr == nil {
		if perr := d.deviceMapCommitPreflight(cand, nil); perr != nil {
			slog.Error("bootstrap config REJECTED: its device-map would strand management on next "+
				"boot; NOT committing — staying in lifeline-safe bootstrap mode. Fix the device-map "+
				"and re-import.", "err", perr, "file", d.opts.ConfigFile)
			return fmt.Errorf("bootstrap device-map preflight: %w", perr)
		}
	}
	if _, err := d.store.CommitWithDescriptionGenAs(bootstrap, "", gen); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	// Bootstrap does not present compiler reminders to an operator. Do not let
	// this unattended promotion hide them from the first operator commit.
	d.store.InvalidateScopedAdvisoryBaseline()
	slog.Info("configuration bootstrapped from file", "file", d.opts.ConfigFile)
	return nil
}

// maxCommitPreflightRetries bounds how many times commitWithGenBinding
// re-snapshots + re-pre-flights + re-attempts a promotion when a concurrent
// candidate edit invalidates the examined generation (#5848). A handful of
// retries absorbs an operator/automation edit racing a commit; if the candidate
// keeps changing under us we surface the conflict rather than spin forever, so
// the REST/gRPC caller can retry the whole commit.
const maxCommitPreflightRetries = 3

// errCommitPreflightGenerationConflict marks a stale sample from a preflight
// that can be re-examined on a fresh candidate. Other preflight conflicts (for
// example, a DNS refresh fence) are fail-fast because retrying cannot refresh
// the resource they depend on.
var errCommitPreflightGenerationConflict = errors.New("commit preflight sampled a stale candidate generation")

type commitReceiptSlotKey struct{}

func withCommitReceiptSlot(ctx context.Context, etag *string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, commitReceiptSlotKey{}, etag)
}

func hasCommitReceiptSlot(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	slot, ok := ctx.Value(commitReceiptSlotKey{}).(*string)
	return ok && slot != nil
}

func recordCommitReceiptETag(ctx context.Context, etag string) {
	if ctx == nil || etag == "" {
		return
	}
	if slot, ok := ctx.Value(commitReceiptSlotKey{}).(*string); ok && slot != nil {
		*slot = etag
	}
}

func (d *Daemon) promoteCommitWithOptionalReceipt(
	ctx context.Context,
	authority configstore.CommitAuthority,
	comment string,
	gen uint64,
) (configstore.CommitReceipt, error) {
	if hasCommitReceiptSlot(ctx) {
		return d.store.CommitWithDescriptionGenReceiptAs(authority, comment, gen)
	}
	compiled, err := d.store.CommitWithDescriptionGenAs(authority, comment, gen)
	if err != nil {
		return configstore.CommitReceipt{}, err
	}
	return configstore.CommitReceipt{Compiled: compiled}, nil
}

func (d *Daemon) promoteCommitConfirmedWithOptionalReceipt(
	ctx context.Context,
	authority configstore.CommitAuthority,
	minutes int,
	gen, rollbackConfirmGen uint64,
) (configstore.CommitReceipt, error) {
	if hasCommitReceiptSlot(ctx) {
		return d.store.CommitConfirmedGenAndConfirmReceiptAs(authority, minutes, gen, rollbackConfirmGen)
	}
	compiled, err := d.store.CommitConfirmedGenAndConfirmAs(authority, minutes, gen, rollbackConfirmGen)
	if err != nil {
		return configstore.CommitReceipt{}, err
	}
	return configstore.CommitReceipt{Compiled: compiled}, nil
}

// commitWithGenBinding runs the #5848 generation-bound commit transaction so
// the candidate examined by the external #1956 device-map hardware pre-flight is
// EXACTLY the candidate the store promotes — never a different one substituted
// by a concurrent REST/CLI candidate edit (set/delete/load/rollback), which do
// NOT take the apply semaphore.
//
// Each attempt: snapshot+compile the candidate and read its generation token
// atomically (CompileCandidateGen); run the caller's preflight on that immutable
// compiled snapshot OUTSIDE the store lock (s.mu is NOT held across netlink /
// hardware probing). The preflight receives the same generation token so any
// companion tree sample can prove it examined this candidate. Then commit bound
// to the snapshot generation. Only a preflight that marks its stale generation
// sample with errCommitPreflightGenerationConflict is retried; unrelated
// preflight conflicts (for example, the DNS refresh fence) fail immediately.
// A generation-checked commit conflict retries the entire transaction.
// commitFn performs the generation-checked promotion (CommitWithDescriptionGen /
// CommitConfirmedGen).
//
// A snapshot that fails to compile (not in configuration mode / commit-check
// error) skips the pre-flight — there is nothing to examine — but STILL
// gen-binds the commit: a concurrent edit that turns a non-compiling candidate
// into a valid, management-stranding one cannot be promoted unexamined; the
// bound commit conflicts and the retry re-pre-flights it. When the candidate is
// unchanged, the bound commit recompiles under the lock and surfaces the SAME
// compile/mode error the pre-#5848 path did.
//
// Caller holds d.applySem. Returns the pre-commit active config (for the #4234
// deletion-clear diff) and the compiled promoted config.
// discardGen is the #16719 rollback-discard token sampled by the
// caller BEFORE it waited on applySem. commitWithGenBinding re-checks
// it against the store's current token before every promotion attempt:
// a mismatch proves a commit-confirmed rollback that discarded the
// dirty candidate won applySem while this commit was parked, so the
// candidate examined here no longer exists and binding its (reset)
// generation would promote the rollback target and report success.
// Sampled out here, not inside, because commitWithGenBinding runs
// with applySem already held — sampling inside would read the
// post-rollback value and fence nothing. InternalCommitter
// authorities carry no mint epoch, so this semaphore-level fence is
// what covers the shell / event-engine paths; store-minted
// authorities are additionally refused at promotion by
// verifyRollbackDiscardLocked.
func (d *Daemon) commitWithGenBinding(
	discardGen uint64,
	preflight func(gen uint64, cand *config.Config) error,
	commitFn func(expectedGen uint64) (*config.Config, error),
) (oldActive, compiled *config.Config, err error) {
	oldActive, receipt, err := d.commitWithGenBindingReceipt(
		discardGen,
		preflight,
		func(expectedGen uint64) (configstore.CommitReceipt, error) {
			cfg, err := commitFn(expectedGen)
			return configstore.CommitReceipt{Compiled: cfg}, err
		},
	)
	return oldActive, receipt.Compiled, err
}

func (d *Daemon) commitWithGenBindingReceipt(
	discardGen uint64,
	preflight func(gen uint64, cand *config.Config) error,
	commitFn func(expectedGen uint64) (configstore.CommitReceipt, error),
) (oldActive *config.Config, receipt configstore.CommitReceipt, err error) {
	for attempt := 0; ; attempt++ {
		// #16719: refuse a commit whose examined candidate was
		// discarded by a commit-confirmed rollback while it waited
		// on applySem. Checked before the snapshot so the retry loop
		// below can never re-bind the reset generation and adopt it.
		if d.store.PromotionStale(discardGen) {
			return nil, configstore.CommitReceipt{}, configstore.ErrCommitConfirmedRolledBack
		}
		cand, gen, cerr := d.store.CompileCandidateGen()
		if cerr == nil {
			// Run the hardware pre-flight on the exact compiled snapshot,
			// OUTSIDE the store lock (CompileCandidateGen already released it).
			if perr := preflight(gen, cand); perr != nil {
				if errors.Is(perr, errCommitPreflightGenerationConflict) && attempt < maxCommitPreflightRetries {
					slog.Warn("commit: candidate configuration changed during pre-flight; re-validating on the new generation",
						"attempt", attempt+1)
					continue
				}
				return nil, configstore.CommitReceipt{}, perr
			}
		}
		// Capture the pre-commit active config right before the promotion so
		// applyAndSyncCommittedWithPeerSnapshotAuthorization can diff
		// deleted policies (#4234). Active only changes under d.applySem
		// (held here), so it is stable across the
		// transaction.
		oldActive = d.store.ActiveConfig()
		d.pendingRenameMu.Lock()
		receipt, err = commitFn(gen)
		if err == nil {
			activeGen, _ := d.store.ActiveSnapshot()
			descriptors := d.store.PendingRenameAncestryForGeneration(gen)
			if d.pendingRenameApplies == nil {
				d.pendingRenameApplies = make(map[uint64]pendingRenameApply)
			}
			for pendingGen := range d.pendingRenameApplies {
				if pendingGen != activeGen {
					delete(d.pendingRenameApplies, pendingGen)
				}
			}
			if activeGen != 0 && len(descriptors) > 0 {
				d.pendingRenameApplies[activeGen] = pendingRenameApply{
					descriptors: descriptors,
				}
				// Ownership transfers to the daemon copy here: retire the
				// consumed store generation now, in ALL outcomes. Promotion
				// already advanced the candidate past it, and the mutation
				// carry moves only the current generation's entry, so no
				// future commit can read it again — retaining it past this
				// point (even on a failed apply) leaks one dead entry per
				// rename commit with no possible reader (#10511 MIN-14).
				d.store.ClearPendingRenameAncestryForGeneration(gen)
			}
			d.pendingRenameMu.Unlock()
			return oldActive, receipt, nil
		}
		d.pendingRenameMu.Unlock()
		if errors.Is(err, configstore.ErrCommitCandidateChanged) {
			// #16611: the candidate moved after the transport gate
			// priced it for the committing class. Retrying would
			// adopt the changed candidate unpriced — refuse.
			return nil, configstore.CommitReceipt{}, err
		}
		if errors.Is(err, configstore.ErrCandidateGenerationConflict) && attempt < maxCommitPreflightRetries {
			slog.Warn("commit: candidate configuration changed during pre-flight; re-validating on the new generation",
				"attempt", attempt+1)
			continue
		}
		return nil, configstore.CommitReceipt{}, err
	}
}

// commitAndApply atomically promotes the candidate config and
// applies it. Holds applySem across configstore.Commit and
// applyConfigLocked so two concurrent committers can't interleave
// their commit→apply pairs (which would let kernel state lag store
// state). Optionally syncs to the cluster peer inside the lock.
//
// If ctx is canceled before the semaphore is acquired, returns
// ctx.Err() and NEITHER commit nor apply runs — no divergence.
//
// Once the semaphore is held, store.Commit() promotes the config and the
// apply runs. The apply itself (applyConfigLocked) is cancellable at coarse
// boundaries via the DAEMON-LIFETIME context (applyCancelCtx), NOT this
// request ctx (#2926): a daemon stop aborts an in-flight apply so termination
// is not blocked behind netlink + FRR reload + Rust sync, while a request
// cancellation after store.Commit is deliberately ignored (aborting a
// promoted commit on a still-running daemon would diverge the store from the
// dataplane). See applyCancelCtx for the full rationale.
func (d *Daemon) commitAndApply(ctx context.Context, authority configstore.CommitAuthority, comment string, syncPeer peerSyncPolicy) (*config.Config, error) {
	// #1922 Item 2 first-takeover gate (OQ-B, blunt resolution). In
	// bootstrap mode a plain `commit` is refused: the first commit on a
	// foreign/non-appliance host claims interfaces and can cut off
	// management, so it MUST go through `commit confirmed <minutes>` (the
	// system rolls back automatically unless the operator confirms it from
	// a still-reachable session). The gate is blunt (any first commit, not
	// just interface-claiming ones) — the simplest safe rule, matching the
	// #1879 §5 recommendation; the confirmed-commit path is the escape
	// hatch (no separate `commit no-confirm` foot-gun is introduced). Once
	// the first confirmed commit is confirmed (bootstrap exits one-way),
	// plain commits work normally. The day-0 image path never hits this —
	// it resolves NOT-bootstrap before any interactive session.
	// #16665: bootstrap entered from the #9615 refused-target branch is
	// exempt. There the refused target is already the persisted committed
	// active config, so a plain commit is a correction to an already-
	// committed box, not a first takeover; and `commit confirmed` cannot
	// be the exit because its #6707 gate refuses to arm over that same
	// refused active target. Generic bootstrap keeps the refusal below.
	if d.inBootstrap() && !d.bootstrapFromRefusedRollback.Load() {
		// The daemon is in bootstrap mode (no interface takeover has been
		// confirmed yet). A plain commit is refused regardless of whether
		// this is literally the first commit — bootstrap only exits on a
		// CONFIRMED non-empty (interface-claiming) commit, so until then any
		// takeover must go through commit-confirmed (Copilot: message worded
		// for the mode, not "first commit", since a confirmed-but-empty
		// commit leaves the daemon in bootstrap).
		return nil, fmt.Errorf("system is in bootstrap mode: commit the takeover config with " +
			"'commit confirmed <minutes>' (the interface takeover can cut off management, so the " +
			"system rolls back automatically unless you confirm it from a still-reachable session)")
	}

	// #18330: reject reset work before sampling the configstore generation.
	// factoryReset enters a terminal generation before wiping, so this is
	// safe to check lock-free here; the under-applySem check below still
	// catches a reset that starts after this sample.
	if d.isResetting() {
		return nil, errDaemonResetting
	}
	// #16719: sample the rollback-discard token BEFORE waiting on
	// applySem. A commit-confirmed rollback that discards the dirty
	// candidate while this commit is parked must be visible to the
	// fence inside commitWithGenBinding; sampling after Acquire
	// would read the post-rollback value and fence nothing.
	discardGen := d.store.RollbackDiscardGen()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// #17782: warm the candidate's DNS cache before applySem. The exact
	// candidate generation is checked again by the preflight below so a
	// concurrent edit cannot promote DNS names this pass did not refresh.
	dnsRefreshGen := d.resolveCandidateDNSBeforeApply()
	permit, err := d.acquireApplyForRequest(ctx, false)
	if err != nil {
		return nil, err
	}
	defer permit.Release()

	// #15055 (A32-02): re-test the bootstrap gate under applySem. The
	// pre-Acquire check above is a TOCTOU: a commit that passed it while a
	// first commit-confirmed rollback was mid-flight parks here, and the
	// rollback executor (holding applySem across PromoteRollback +
	// enterBootstrapMode) resets the candidate to the empty rollback tree,
	// clears everCommitted, and enters bootstrap before this commit
	// acquires. Without the recheck the commit binds the RESET generation
	// in commitWithGenBinding and promotes the empty candidate, reporting
	// success and persisting committed=1-empty — the state #1922 Item 1b /
	// #7291 exist to prevent. beginBackgroundApply (#9884) already
	// re-tests inBootstrap after Acquire for the same reason.
	if d.inBootstrap() && !d.bootstrapFromRefusedRollback.Load() {
		return nil, fmt.Errorf("system is in bootstrap mode: commit the takeover config with " +
			"'commit confirmed <minutes>' (the interface takeover can cut off management, so the " +
			"system rolls back automatically unless you confirm it from a still-reachable session)")
	}

	// #5281: reject the commit if a factory reset is in progress. Checked under
	// applySem and BEFORE store.Commit persists the candidate — a commit that
	// promoted after the zeroize wipe would re-create the just-erased .configdb
	// SSOT on disk and re-render secrets on apply.
	if d.isResetting() {
		return nil, errDaemonResetting
	}

	// #10769 d05-F6: refuse N+1 provisioning while the reset handoff flag
	// demands a reboot (volatile tenant state clears on reboot) or reports
	// residue (only another factory reset clears it). Checked under
	// applySem, before any persistence — same placement as the reset
	// generation above.
	if err := configstore.CheckResetHandoff(); err != nil {
		return nil, err
	}

	// #5848 generation-bound commit transaction. The #1956 R-8 device-map
	// pre-flight (reject a candidate whose device-map would strand management on
	// next boot, while the operator is still connected) and the store promotion
	// used to be two separately-locked ops, so a concurrent REST/CLI candidate
	// edit could land between them and the daemon would promote a candidate it
	// never pre-flighted. commitWithGenBinding binds the examined generation to
	// the promoted generation: the pre-flighted candidate is the one promoted, or
	// the commit conflicts and re-validates. Plain commit has no auto-rollback
	// target, so the pre-flight passes nil.
	var peerSnapshotAuth *peerSnapshotProtocolAuthorization
	oldActive, receipt, err := d.commitWithGenBindingReceipt(
		discardGen,
		func(gen uint64, cand *config.Config) error {
			if config.HasDNSNames(cand) && d.store.CandidateGeneration() != dnsRefreshGen {
				return fmt.Errorf("candidate changed after DNS refresh: %w", configstore.ErrCandidateGenerationConflict)
			}
			// #5840: reject a standalone<->cluster topology change BEFORE store
			// promotion + any dataplane mutation — the boot-only cluster runtime
			// cannot be constructed/torn down live. Runs first (no hardware probe)
			// so a doomed transition fails cheaply. The gate keys on the ACTUAL
			// HA runtime (d.cluster != nil, boot-only and stable under the held
			// applySem), not the old config — so a #4179 config-less node (nil
			// active, nil runtime) adding cluster is REJECTED, not silently
			// half-applied.
			if terr := clusterTopologyCommitPreflight(d.cluster != nil, cand); terr != nil {
				return terr
			}
			// #6192: reject a day-2 node-id / cluster-id change on a running
			// clustered node BEFORE promotion — the boot-constructed HA manager
			// cannot be re-keyed live (its identity feeds heartbeat, RETH MAC,
			// election). The topology gate above already handled the
			// standalone<->cluster flip; this covers the same-mode identity edit.
			if ierr := clusterIdentityCommitPreflight(d.cluster, cand); ierr != nil {
				return ierr
			}
			// #8965: and refuse a LIVE control-endpoint move, which would restart
			// comms on the new address before the peer can be told about it.
			if eerr := clusterControlEndpointCommitPreflight(d.cluster, cand); eerr != nil {
				return eerr
			}
			// #8987: and the INTERFACE half of the same tuple, which strands the
			// peer identically. Wired at all three apply paths beside its
			// sibling — a gate at one is the partial-fix shape on a row whose
			// remaining half is silent.
			if ierr := clusterControlInterfaceCommitPreflight(d.cluster, cand); ierr != nil {
				return ierr
			}
			// #18606: and the LOCAL end of the control link — this node's own
			// address, which #8965 (the peer address) cannot see.
			if lerr := clusterControlLocalAddressCommitPreflight(d.cluster, d.store.ActiveConfig(), cand); lerr != nil {
				return lerr
			}
			// #18630: compile the exact candidate tree for the peer and make sure
			// it still renders the control address this running heartbeat dials.
			// The config registry cannot see that runtime bind.
			if perr := clusterPeerControlAddressCommitPreflight(d.store, d.cluster, gen); perr != nil {
				return perr
			}
			// #9121: and the CONFIG-SYNC endpoint, which is the field set the
			// two gates above should have been keyed on. They read the
			// HEARTBEAT pair, an exact proxy in control-link mode and no proxy
			// at all in fabric-transport mode, where the heartbeat never starts
			// and both of them no-op on the commit that partitions the pair.
			if serr := clusterSyncEndpointCommitPreflight(d.activeTransport(), cand); serr != nil {
				return serr
			}
			// #19348: refuse a commit whose accepted control-link key set drops
			// the key the live peer is still signing with (premature finalize or
			// step-3 without re-staging the old key).
			if kerr := clusterControlKeyAcceptCommitPreflight(d.cluster, cand); kerr != nil {
				return kerr
			}
			// #6650: refuse a config the cluster PEER cannot represent, before
			// the store promotes anything. Ordered last among the cluster
			// preflights: the topology/identity gates above decide whether this
			// node may be clustered at all, and this one only has meaning once
			// that is settled.
			auth, perr := d.peerSnapshotProtocolCommitPreflight(cand)
			if perr != nil {
				return perr
			}
			peerSnapshotAuth = auth
			return d.deviceMapCommitPreflight(cand, nil)
		},
		func(gen uint64) (configstore.CommitReceipt, error) {
			return d.promoteCommitWithOptionalReceipt(ctx, authority, comment, gen)
		},
	)
	if err != nil {
		return nil, err
	}
	compiled := receipt.Compiled
	recordCommitReceiptETag(ctx, receipt.ETag)
	d.failClosedBootstrapConfirmGen.Store(0)
	var promotedGen uint64
	var appliedDigest string
	if d.store != nil {
		promotedGen, _ = d.store.ActiveSnapshot()
		appliedDigest = d.store.ActiveDigest()
	}
	applied, applyErr := d.applyAndSyncCommittedWithPeerSnapshotAuthorization(oldActive, compiled, syncPeer, peerSnapshotAuth)
	otherLocalErrs := d.commitLocalHadOtherErrs18758
	redriveCfg := d.commitAppliedCfg18758
	if redriveCfg == nil {
		redriveCfg = compiled
	}
	publishLanded := d.policyInvalidationPublishLanded
	applySeq := d.applyConfigSeq
	// The event engine promotes configuration autonomously and has no caller
	// to present its warnings. Also preserve reminders after any promoted
	// apply error: response handlers may return before presenting warnings,
	// and the next commit can start as soon as this semaphore is released.
	if compiled != nil && (applyErr != nil ||
		(authority.IsInternal() && authority.JournalPrincipal() == configstore.EventEnginePrincipal)) {
		d.store.InvalidateScopedAdvisoryBaseline()
	}
	// #18758: release the commit's applySem hold BEFORE any one-shot
	// host-inbound generation-race re-drive so a queued HA transfer
	// pre-activation acquires applySem FIFO in between. applied already
	// carries any #9841/#10752 response warning projection from hold #1.
	permit.Release()
	if redriveCfg != nil && publishLanded && applyErr != nil &&
		!errors.Is(applyErr, configstore.ErrCommittedNotApplied) &&
		hasHostInboundTailGenRaceErr(applyErr) {
		applyErr = d.redriveHostInboundAfterGenRace(redriveCfg, promotedGen, applySeq, appliedDigest, publishLanded, otherLocalErrs, applyErr, false)
	}
	return applied, applyErr
}

// applyAndSyncCommittedWithPeerSnapshotAuthorization runs the reconcile
// pipeline for a config the store has ALREADY promoted+persisted
// (committed + active), then pushes it to the cluster peer unless the
// apply failed in a way that must not propagate. This is the production
// entry shared by commitAndApply and commitConfirmedAndApply (both call
// it directly); tests reach it via applyAndSyncCommittedForTest, which
// passes a nil peerSnapshotAuth. Caller holds d.applySem.
//
// Return contract (#16828): every non-nil error from this function is a
// POST-promotion error — the config is the store's active config regardless
// of the outcome. On a non-fatal tail error the committed config is returned
// alongside the error (dataplane armed, only a subsystem step failed). On a
// fatal applyErrSkipsPeerSync abort the promoted config is ALSO returned,
// with the error wrapped in configstore.ErrCommittedNotApplied, so the
// REST/gRPC classifiers can report "committed, not applied" rather than a
// pre-promotion reject. Pre-promotion rejects never reach this function;
// they return (nil, err) from commitWithGenBinding and stay rejects.
//
// #4034: the peer config-sync used to sit AFTER an unconditional
// `if applyErr != nil { return nil, err }`, so ANY applyConfigLocked error —
// including the NON-FATAL best-effort tail errors it joins (networkd write /
// Kea restart / host-inbound + lo0 nft, daemon_apply.go tail) — skipped the
// sync. But those errors leave the config committed + active AND the dataplane
// armed and forwarding; the standby then never received the new config and the
// nodes DIVERGED, so a failover served stale config. The sync was skipped
// precisely when the local apply had a recoverable hiccup — the worst time to
// skip it.
//
// applyErrSkipsPeerSync distinguishes the three error classes that MUST still
// suppress the sync (a disarmed dataplane, daemon-stop context abort, or
// unknown policy-session READ authority) from a non-fatal subsystem error that
// must NOT. On a non-fatal error the committed config is returned alongside
// the error so the operator sees the failure while the standby still converges.
func (d *Daemon) applyAndSyncCommittedWithPeerSnapshotAuthorization(
	oldActive, compiled *config.Config,
	syncPeer peerSyncPolicy,
	peerSnapshotAuth *peerSnapshotProtocolAuthorization,
) (*config.Config, error) {
	var activeGen uint64
	if d.store != nil {
		activeGen, _ = d.store.ActiveSnapshot()
	}
	d.pendingRenameMu.Lock()
	renameApply, hasRenameApply := d.pendingRenameApplies[activeGen]
	d.pendingRenameMu.Unlock()
	var renameApplyPtr *pendingRenameApply
	if hasRenameApply {
		renameApplyPtr = &renameApply
	}
	// #9841/#10752: clear this attempt's kept-suspicious evidence
	// before the apply; the flush sweep inside repopulates it, and
	// the projection below reads it alongside the old-vs-new
	// full-admit comparison. (The arm/apply/surface/classify/
	// discharge/push/stamp sequence itself is
	// finalizePromotedApplyLocked — see apply_finalize.go, #17025.)
	d.clearKeptSuspicious10752()
	out := d.finalizePromotedApplyLocked(promotedApply{
		kind:             promotedApplyCommit,
		oldActive:        oldActive,
		newCfg:           compiled,
		armKind:          promotedArmWithRename,
		renameApply:      renameApplyPtr,
		applyCtx:         d.applyCancelCtx(),
		commitOnly:       true,
		syncPeer:         syncPeer,
		peerSnapshotAuth: peerSnapshotAuth,
		pushPeer:         true,
	})
	compiled = out.newCfg
	d.commitAppliedCfg18758 = compiled
	respCfg := out.respCfg
	applyErr := out.applyErr
	if out.fatal {
		d.commitLocalHadOtherErrs18758 = true
		// Fatal (required-protocol-gate: dataplane disarmed/fail-closed), a
		// daemon-stop context abort (#2926 boundary), or a policy READ
		// authority refusal that blocked local publication: the finalize
		// step did NOT push and did NOT discharge — the peer stays on its
		// prior snapshot. The shutdown case converges on next boot +
		// reverse-sync.
		// #16828: the store has ALREADY promoted+persisted this config
		// (see the function doc), so returning (nil, applyErr) here made
		// the #5742/#15281 classifiers report a persisted config as a
		// pre-promotion reject (REST 400 / gRPC InvalidArgument). Return
		// the promoted config with the error wrapped in
		// configstore.ErrCommittedNotApplied so the classifiers report
		// "committed, not applied" instead. The wrap is additive:
		// errors.Is against the underlying gate/authority/context
		// sentinels still matches. The returned config is the applied
		// pointer (compiled, after DNS resolution) — the same pointer
		// the non-fatal path returns via resp; respCfg is a commit-only
		// warning projection and carries no committed-state meaning here.
		return compiled, fmt.Errorf("%w: %w", configstore.ErrCommittedNotApplied, applyErr)
	}
	// The finalize step has discharged (when publication landed),
	// pushed (per syncPeer) and stamped (gated on the local outcome).
	// The store-side candidate lineage was already retired at bind
	// time in commitWithGenBinding, which transferred ownership to
	// the daemon-side descriptor copy keyed by activeGen. That copy
	// is retained here in every outcome for peer retry/reconnect and
	// pruned by the next commit's bind.
	otherLocal, _ := replaceHostInboundTailGenRaceErr(out.localErr, nil)
	d.commitLocalHadOtherErrs18758 = otherLocal != nil
	joined := out.joined
	resp := compiled
	if respCfg != nil {
		resp = respCfg
	}
	// #10752 round 4: project the tightening warning (response-only copy on
	// fire, else identity) — the dangerous any-service→named order with
	// stranded box-oriented customs shows in commit output, not just the
	// journal. Failed applies project nothing (respCfg nil on fatal paths).
	if respCfg != nil {
		resp = d.withTighteningWarningsForResponse10752(resp, oldActive, compiled)
	}
	return resp, joined
}

// applyErrSkipsPeerSync reports whether an applyConfigLocked error means the
// just-committed config must NOT be pushed to the cluster peer (#4034). Three
// classes skip the sync; every OTHER (non-fatal, best-effort subsystem) error
// still syncs because the config is committed + active and the dataplane armed:
//   - A required-protocol-gate error (compileErrorMustAbortApply): the
//     dataplane is DISARMED (fail-closed, #2138). The commit is reported failed;
//     pushing a config that would disarm the standby's dataplane too is strictly
//     worse than letting the operator fix it and re-commit.
//   - A context CANCELLATION (#2926 boundary abort): the apply was aborted
//     mid-pipeline by a daemon stop. The local node is tearing down; the next
//     boot re-applies in full and the reverse-sync-on-reconnect converges the
//     peer, so a push racing the transport teardown is avoided.
//   - A policy-session READ authority refusal: the C2 apply boundary aborts
//     before local publication, so the promoted config remains local-only;
//     pushing it would diverge the peer. The refusal means the positional IDs
//     this capture requires could not be read under the named authority.
//
// #7618: context.DeadlineExceeded was in that second class and is NOT any
// more, because it never had a true positive there.
//
// The apply context cannot expire. It is cancel-only end to end —
// cmd/xpfd/main.go passes context.Background(), Run wraps it in
// signal.NotifyContext (SIGTERM/SIGINT), and daemon_run.go derives
// applyCancelContext with context.WithCancel — and BOTH callers reach the
// pipeline as applyConfigLocked(d.applyCancelCtx(), ...), so no caller can
// inject a deadline (syncAndApplyWithAncestry's own ctx parameter is not used for the
// apply). A #2926 abort therefore always surfaces as context.Canceled.
//
// Every DeadlineExceeded that reaches here is instead a PER-COMMAND budget
// from a runner rooted at context.Background(), fully detached from the apply
// context: nftApplyPayload's 5s (lo0Err, hostInboundErr — joined since
// #3392/#3333), daemon_dns.go's systemctl calls (dnsErr, #6792), and
// runCommandStdinTimeout's 15s (the #6790 credential operands). exec has two
// error shapes at a deadline: a process that STARTED and was killed yields
// *exec.ExitError ("signal: killed") and was always classified correctly,
// while a context that expired BEFORE fork/exec completed yields a bare
// context.DeadlineExceeded. Which one you get is decided by whether fork/exec
// wins the race — i.e. by machine load, which is why this was observed only
// under a loaded full-package run.
//
// "My useradd took 15s" is not "the daemon is stopping", and treating it as
// such made the commit apply skip the push to the standby and
// syncAndApplyWithAncestry DISCARD a peer-promoted config. Both recover — the #5863
// (epoch x generation) marker is never claimed on the skip path so the 30s
// configSyncReconcileLoop re-pushes, and a discard drives the #7328
// nack/re-arm — so the exposure is bounded rather than permanent. It is still
// a window in which a failover serves stale config, for a reason unrelated to
// the config.
//
// Deleting the clause rather than giving the command deadline its own sentinel
// is deliberate. A sentinel threaded through three runners would add wire
// surface to make a distinction that the Canceled/DeadlineExceeded split
// already draws, and the deletion's worst case is bounded: it can only stop
// suppressing the sync for a deadline-shaped abort, and no such abort exists
// on this path. TestApplyCancelContextIsCancelOnly7618 binds that premise so
// it is checked rather than asserted here.
func applyErrSkipsPeerSync(err error) bool {
	if err == nil {
		return false
	}
	if compileErrorMustAbortApply(err) {
		return true
	}
	return errors.Is(err, context.Canceled) ||
		errors.Is(err, dpuserspace.ErrPolicyReadAuthority)
}

// pushCommittedConfigToPeer pushes the current active config to the cluster
// peer, honoring the syncPeerForTest seam. Shared by the commit-apply path
// (applyAndSyncCommittedWithPeerSnapshotAuthorization, #4034) and the
// commit-confirmed rollback re-sync (resyncRolledBackConfigToPeer, #3868)
// so both route through one observable
// point. Caller holds d.applySem and has already promoted the active config.
func (d *Daemon) pushCommittedConfigToPeer(
	peerSnapshotAuth *peerSnapshotProtocolAuthorization,
) error {
	var activeCfg *config.Config
	var configText string
	if d.store != nil {
		activeCfg, configText, _ = d.activeConfigSnapshotForPeer()
	}
	if peerSnapshotAuth == nil {
		var err error
		peerSnapshotAuth, err = d.peerSnapshotProtocolAuthorizationForConfig(activeCfg)
		if err != nil {
			epoch, state := d.currentPeerSnapshotObservation()
			if peerSnapshotAuth != nil {
				epoch, state = peerSnapshotAuth.peerConnEpoch, peerSnapshotAuth.state
			}
			d.reportPeerSnapshotConfigSyncDeferred(configText, epoch, state, err.Error())
			return err
		}
	}
	if peerSnapshotAuth != nil {
		allowed, err := d.revalidatePeerSnapshotAuthorization(peerSnapshotAuth, configText)
		if err != nil {
			return err
		}
		if !allowed {
			return nil
		}
	}
	if d.syncPeerForTest != nil {
		d.syncPeerForTest()
		return nil
	}
	return d.syncConfigToPeerWithAuthorization(peerSnapshotAuth)
}

// syncAndApplyWithAncestry is the cluster-sync-recv analogue of
// commitAndApply. This is the production entry (called by
// handleConfigSync in daemon_ha_sync.go); tests reach it via
// syncAndApplyForTest, which passes a nil ancestry. Holds applySem
// across configstore.SyncApplyGated (peer-driven active promotion, guarded
// by pre-promotion checks) + applyConfigLocked, so a peer-sync can't
// interleave between a local committer's Commit and applyConfig (which
// would briefly leave store=peer-config but kernel=local-config).
func (d *Daemon) syncAndApplyWithAncestry(
	ctx context.Context,
	configText string,
	chassisPreserve func(*config.ConfigTree),
	ancestry []configstore.RenameDescriptor,
) (compiled *config.Config, retErr error) {
	// #16601/#17782: refresh DNS outside applySem/s.mu without touching
	// the store. Compile the parsed tree for this node (matching SyncApply's
	// ${node} expansion), then refresh its private snapshot with the bounded
	// pool so the real SyncApply compile under s.mu and finalizer under
	// applySem only read the warmed cache. Parse or compile failures fall
	// through — the real call reports them.
	if d.store != nil && strings.Contains(configText, "dns-name") {
		if tree, perrs := config.NewParser(configText).Parse(); len(perrs) == 0 && tree != nil {
			if peekCfg, cerr := compileDNSRefreshTree(tree, d.store.NodeID()); cerr == nil {
				config.RefreshDNSAddressBooks(peekCfg)
			}
		}
	}
	if d.testBeforeSyncApplySemAcquire != nil {
		d.testBeforeSyncApplySemAcquire()
	}
	// nilProceed=true preserves bare &Daemon{} unit fixtures (config_sync_test.go)
	// that omit applySem to assert authority-guard passthrough into the store check;
	// production Daemons always initialize applySem in New().
	permit, err := d.acquireApplyForRequest(ctx, true)
	if err != nil {
		return nil, err
	}
	defer permit.Release()

	// #5281: reject a peer-driven sync-apply while a factory reset is in
	// progress. SyncApply persists the peer config as active before the
	// reconcile, so an HA sync landing after the zeroize wipe would re-create
	// the erased SSOT and re-render secrets. Checked under applySem, before
	// SyncApply.
	if d.isResetting() {
		return nil, errDaemonResetting
	}

	// #10769 d05-F6: refuse N+1 provisioning while the reset handoff flag
	// demands a reboot or reports residue (same placement as the reset
	// generation above).
	if err := configstore.CheckResetHandoff(); err != nil {
		return nil, err
	}

	// Pre-sync active config for the #4234 deletion-clear (see commitAndApply).
	// A peer-pushed config that deletes a policy must drop that policy's synced
	// sessions on THIS node too; the standby is not primary, so its own clear
	// deletes locally without re-propagating (belt-and-suspenders alongside the
	// primary's delete-sync).
	d.pendingRenameMu.Lock()
	oldActive := d.store.ActiveConfig()
	if err := d.recheckConfigSyncAuthorityAtApply(ctx); err != nil {
		d.pendingRenameMu.Unlock()
		return nil, err
	}
	var syncErr error
	// #18606: the local control-address gate runs INSIDE SyncApplyGated, on the
	// compiled peer text and BEFORE anything is promoted. Refusing after
	// promotion leaves the refused text active: the identical re-push after
	// the nack, any later push, a later local commit (whose running-config
	// arm then abstains) and every background applier (DHCP callback, feeds,
	// config poll, apply-debt retry) would apply it with no preflight, and
	// the partition arrives silently within one reconcile cadence. Refused
	// here, the standby keeps its config, nacks, and every re-push is refused
	// the same way.
	//
	// #18622: the #8965 (peer address), #8987 (control interface) and #9121
	// (config-sync endpoint) checks now run here too, in this order, BEFORE
	// anything is promoted. They used to run after SyncApply had promoted the
	// refused text; a refusal now promotes NOTHING.
	//
	// #6720 CONTRACT CHANGE, reviewed for #18622: the three moved checks no
	// longer call reconcileManagementAfterPromotion. That call existed only
	// because promotion had already happened — the refused text was active,
	// so its authorization was live policy and the listener had to honour
	// it. Pre-promotion the refused text never becomes active, so an
	// authorization change it carries (e.g. a web-management credential
	// revocation) is NOT live policy: the listener keeps honouring the
	// still-active config's credential until a later ACCEPTED push (or
	// local commit) promotes a config carrying that change, at which point
	// the ordinary apply reconciles it. That is correct because the refused
	// text is precisely the one this node refused to converge on — treating
	// its auth as live while refusing its topology would split authorization
	// from the config it rides in, and the peer (which nacks on this
	// refusal) does not consider the pair converged on it either. The
	// #5840/#6192 backstops below KEEP their reconciles: they still run
	// after promotion by design.
	var localAddrRefused error
	var endpointRefused error
	var interfaceRefused error
	var syncEndpointRefused error
	activeTransport := d.activeTransport()
	compiled, syncErr = d.store.SyncApplyGated(ctx, configText, chassisPreserve,
		func(gateCtx context.Context, c *config.Config) error {
			localAddrRefused = clusterControlLocalAddressCommitPreflight(d.cluster, oldActive, c)
			if localAddrRefused != nil {
				return localAddrRefused
			}
			// #8965: refuse a LIVE control-endpoint move, which would
			// restart comms on the new address before the peer can be
			// told about it.
			endpointRefused = clusterControlEndpointCommitPreflight(d.cluster, c)
			if endpointRefused != nil {
				return endpointRefused
			}
			// #8987: the INTERFACE half of the same tuple. Safe on the
			// synced path for a MEASURED reason, not an inherited one:
			// #8965 is safe because PeerAddress is per-node, so a synced
			// text compiles to this node's own value and the gate
			// no-ops. control-interface is not per-node at all — in the
			// shipped cluster config peer-address sits inside
			// groups node0/node1 while control-interface sits outside
			// them, one shared value — so a synced text carries the
			// identical string and the comparison is trivially equal.
			interfaceRefused = clusterControlInterfaceCommitPreflight(d.cluster, c)
			if interfaceRefused != nil {
				return interfaceRefused
			}
			// #9121: the CONFIG-SYNC endpoint half. Safe for measured
			// reasons, as its siblings: the fabric arm is safe for
			// #8965's reason (fabric-peer-address sits inside
			// groups node0/node1 beside the per-node peer-address, so a
			// synced text compiles to this node's own value and the
			// comparison is equal); the interface arm is safe for
			// #8987's reason (fabric-interface is auto-derived from the
			// LOCAL fabric member, so both nodes carry the identical
			// name).
			syncEndpointRefused = clusterSyncEndpointCommitPreflight(activeTransport, c)
			if syncEndpointRefused != nil {
				return syncEndpointRefused
			}
			if d.testBeforeConfigSyncPromotion != nil {
				d.testBeforeConfigSyncPromotion()
			}
			return d.recheckConfigSyncAuthorityAtApply(gateCtx)
		})
	d.pendingRenameMu.Unlock()
	if localAddrRefused != nil {
		slog.Error("cluster: refusing a peer-synced change of this node's control-link address; "+
			"nothing was promoted and this node keeps its running config. The pair cannot be "+
			"renumbered live: change the address on BOTH nodes offline (stop xpfd on both, or take "+
			"the cluster down) and start them on the new config",
			"err", localAddrRefused)
		return nil, localAddrRefused
	}
	if endpointRefused != nil {
		slog.Error("cluster: refusing to apply a peer-synced control-endpoint "+
			"move live; nothing was promoted and this node keeps its running config. "+
			"Applying it would restart cluster comms on the control-link "+
			"peer address before the config can be pushed to the peer — configure "+
			"the new control-link peer address on BOTH nodes and restart xpfd on "+
			"both, or take the cluster down before the move",
			"err", endpointRefused)
		return nil, endpointRefused
	}
	if interfaceRefused != nil {
		slog.Error("cluster: refusing to apply a peer-synced control-INTERFACE "+
			"move live; nothing was promoted and this node keeps its running config. "+
			"Applying it would restart cluster comms on an interface "+
			"the peer is not reachable over and durably partition the pair",
			"err", interfaceRefused)
		return nil, interfaceRefused
	}
	if syncEndpointRefused != nil {
		slog.Error("cluster: refusing to apply a peer-synced config-sync endpoint "+
			"move live; nothing was promoted and this node keeps its running config. "+
			"Applying it would restart cluster comms on an endpoint the "+
			"peer is not reachable over and durably partition the pair",
			"err", syncEndpointRefused)
		return nil, syncEndpointRefused
	}
	if syncErr != nil {
		return nil, syncErr
	}
	if compiled == nil {
		// No config to reconcile (e.g. a no-op sync): nothing was promoted, so
		// there is no active-config session state to invalidate.
		return compiled, nil
	}
	d.failClosedBootstrapConfirmGen.Store(0)
	// #5840: fail closed on a peer-synced standalone<->cluster transition.
	// SyncApplyGated above has already promoted the accepted peer config to
	// active (the store converges with the peer — no divergence, matching the
	// device-map passive-admission philosophy below), but the boot-only cluster
	// runtime cannot be constructed/torn down live (see
	// clusterTopologyCommitPreflight). Arming the dataplane under the
	// transitioned config would publish clustered forwarding semantics
	// (clusterHA=true) with no election/watchdog runtime — a persistent transit
	// drop — or tear HA down live. Return BEFORE applyConfigLocked so the live
	// dataplane is never mutated; a restart re-applies the now-active config
	// correctly through the boot path. armedActive is never set, so no session
	// invalidation runs. Keyed on the ACTUAL HA runtime (d.cluster != nil): a
	// node with no HA runtime (nil d.cluster — a divergent/config-less replay
	// target) receiving a clustered config is rejected, not armed with
	// clusterHA=true against a nil runtime. (Unreachable in a healthy cluster —
	// both members are already clustered and a node with no HA runtime has no
	// session-sync receiver — but a defense-in-depth backstop.)
	if terr := clusterTopologyCommitPreflight(d.cluster != nil, compiled); terr != nil {
		slog.Error("cluster: refusing to apply a peer-synced standalone<->cluster "+
			"topology transition live; a restart is required to (de)construct the "+
			"HA runtime", "err", terr)
		// #6720: SyncApplyGated has already promoted this config, so the AUTHORIZATION
		// it carries is live policy even though the dataplane must not be armed
		// under it. The backstop's constraint is boot-only HA runtime
		// construction; reconcileWebManagement has no such constraint, and
		// skipping it leaves the listener honouring a credential the now-active
		// config revoked.
		d.reconcileManagementAfterPromotion(compiled, "peer-synced topology transition refused")
		return nil, terr
	}

	// #6192: fail closed on a peer-synced node-id / cluster-id identity change,
	// mirroring the topology backstop above. SyncApplyGated has already promoted the
	// peer config to active, but the boot-constructed HA manager cannot be
	// re-keyed live (heartbeat/RETH-MAC/election identity is boot-only). Return
	// BEFORE applyConfigLocked so the live dataplane is never armed under a
	// mismatched identity; a restart re-applies the now-active config through the
	// boot path. In a healthy cluster this is unreachable — the synced text
	// compiles for the LOCAL node, so node-id resolves to this node's running id
	// and cluster-id is the shared value — but it is a defense-in-depth backstop
	// against a divergent replay.
	if ierr := clusterIdentityCommitPreflight(d.cluster, compiled); ierr != nil {
		slog.Error("cluster: refusing to apply a peer-synced node-id/cluster-id "+
			"identity change live; a restart is required to re-key the HA manager",
			"err", ierr)
		// #6720: same reasoning as the topology backstop above — the promoted
		// config's authorization is live policy regardless of the HA re-key
		// constraint that stops the apply.
		d.reconcileManagementAfterPromotion(compiled, "peer-synced identity change refused")
		return nil, ierr
	}
	// #5564: SyncApplyGated above has ALREADY promoted the peer config to active,
	// and once applyConfigLocked arms the dataplane snapshot this node is
	// forwarding under it. The three session invalidators
	// (clearSessionsForPolicyChanges: the #4234 deletion-clear, the
	// modified-policy re-eval, and the #4342 default-policy change) MUST
	// therefore run to bring surviving established sessions' authorization in
	// line with the now-active config. Skipping them is a security fail-open: a
	// session a peer-tightened/deleted policy should now DENY keeps forwarding
	// under its stale authorization — and because the store already holds the
	// incoming text, the next equal-active-text re-push takes handleConfigSync's
	// fast path and never re-enters here to correct it, making the omission
	// PERMANENT (and visible at failover).
	//
	// The invalidation runs from ONE deferred, guarded place (armedActive) so it
	// ALWAYS fires once the config reached active+armed — EVEN on a NON-FATAL
	// best-effort tail failure (host-inbound/lo0 nft, networkd, ...) that
	// applyConfigLocked joins and returns — and so a future early-return added
	// between the apply and here cannot re-introduce the skip. It does NOT run on
	// a genuinely-fatal apply (see below), where the config is not live-forwarding
	// and there is no session state to invalidate.

	// #6296: capture the convergence digest of the tree SyncApplyGated just promoted,
	// while applySem is still held and BEFORE applyConfigLocked. The applied
	// marker is stamped from this captured value in the deferred below (only on
	// full success), so it records the config THIS sync actually applied — not a
	// re-read of s.active at stamp time. Before #6296 handleConfigSync stamped
	// MarkActiveApplied() AFTER syncAndApplyWithAncestry released applySem, keyed to whatever
	// s.active was then: a concurrent secondary-side promoter (a local commit /
	// commit-confirmed rollback) landing in that post-release window, whose own
	// apply then failed non-fatally, could make the stamp key the WRONG
	// (unapplied) active digest, and a later re-push of that text would be falsely
	// treated as converged (TOCTOU). ActiveDigest keys the same space
	// ActiveApplied() reads (configTextDigest(s.active.Format())).
	appliedDigest := d.store.ActiveDigest()
	promotedGen, _ := d.store.ActiveSnapshot()

	var armedActive bool
	var discharged bool
	var finalizeOut promotedApplyOutcome
	runDischarge := func() {
		if !armedActive || discharged {
			return
		}
		discharged = true
		// #5578: surface a PARTIAL session invalidation to handleConfigSync
		// (which logs it and returns it up the sync-recv path) so a peer-pushed
		// policy deletion/tightening that could not fully drop this node's synced
		// sessions is not silently swallowed. A non-fatal partial clear does not
		// abort the (already-promoted) sync — it is joined into the return only.
		// #5858/#7212: the ONE commit-time entry point (see the commit path
		// above). Policy clear only since #7212 moved the interface-input-filter
		// half into the dataplane.
		// #17025: the discharge + device-map alarm + captured-digest
		// stamp live in dischargeAndStampSyncLocked (apply_finalize.go);
		// the stamp still gates on the JOINED (apply + discharge)
		// outcome, keyed to the digest captured above (#6296), and
		// still runs here — inside syncAndApplyWithAncestry while
		// applySem is held (this defer runs before the applySem.Release
		// defer registered above).
		clearErr := d.dischargeAndStampSyncLocked(oldActive, finalizeOut.newCfg, appliedDigest, retErr)
		finalizeOut.clearErr = clearErr
		retErr = errors.Join(retErr, clearErr)
	}
	defer runDischarge()

	// #5564: capture the apply error instead of returning early on ANY error.
	// applyErrSkipsPeerSync (shared with the commit apply) classifies
	// the two FATAL classes — a required-protocol-gate error (dataplane
	// DISARMED, #2138) or a daemon-stop context abort (#2926) — that mean the
	// config is NOT live-forwarding. On those, discard the config and return
	// the error WITHOUT invalidating (armedActive stays false; no spurious
	// clear), exactly as the pre-#5564 early-return and the commit apply's
	// fatal branch did. Every OTHER (non-fatal, best-effort tail) error leaves
	// the config active + the snapshot armed, so the invalidators still run and
	// the tail error is surfaced (joined with any partial-invalidation error),
	// not swallowed.
	// #17025: arm/apply/surface/classify is finalizePromotedApplyLocked
	// (apply_finalize.go) — the #6948 arm comment lives there, once.
	armKind := promotedArmPlain
	var renameApply *pendingRenameApply
	if len(ancestry) > 0 {
		armKind = promotedArmWithRename
		renameApply = &pendingRenameApply{
			descriptors: append([]configstore.RenameDescriptor(nil), ancestry...),
		}
	}
	finalizeOut = d.finalizePromotedApplyLocked(promotedApply{
		kind:          promotedApplySync,
		oldActive:     oldActive,
		newCfg:        compiled,
		armKind:       armKind,
		renameApply:   renameApply,
		applyCtx:      d.applyCancelCtx(),
		appliedDigest: appliedDigest,
	})
	compiled = finalizeOut.newCfg
	applyErr := finalizeOut.applyErr
	if finalizeOut.fatal {
		return nil, applyErr
	}
	if finalizeOut.deferredNoCompletion {
		// #1956: pre-consolidation armedActive was set BEFORE the
		// no-completion check, so this return still ran the deferred
		// discharge+stamp block — whose device-map passive-admission
		// alarm is documented never-silent. Arm here too: publication
		// did not land, so the discharge itself is a no-op
		// (dischargePromotedLocked gates on PublishLanded) and the
		// stamp still gates on the joined (non-nil) error, but the
		// alarm fires.
		armedActive = true
		return compiled, applyErr
	}
	armedActive = true
	if finalizeOut.deferredPending {
		return compiled, &cluster.ConfigApplyPendingError{Completion: finalizeOut.deferredCompletion}
	}
	retErr = applyErr
	runDischarge()
	otherLocal, _ := replaceHostInboundTailGenRaceErr(retErr, nil)
	otherLocalErrs := otherLocal != nil
	publishLanded := d.policyInvalidationPublishLanded
	applySeq := d.applyConfigSeq
	// #18758: release hold #1 before any one-shot host-inbound generation-race
	// re-drive so queued HA transfer pre-activation acquires applySem FIFO.
	permit.Release()
	if compiled != nil && publishLanded && retErr != nil && hasHostInboundTailGenRaceErr(retErr) {
		retErr = d.redriveHostInboundAfterGenRace(compiled, promotedGen, applySeq, appliedDigest, publishLanded, otherLocalErrs, retErr, false)
	}
	return compiled, retErr
}

// deviceMapPassiveAdmissionAlarm raises a loud, never-silent HA-health alarm
// when a peer-synced config's LOCAL device-map would strand this node's
// management on next boot. Stores are NOT modified (no divergence loop) — the
// alarm + the #1922 lifeline are the safety net. See syncAndApplyWithAncestry.
func (d *Daemon) deviceMapPassiveAdmissionAlarm(synced *config.Config) {
	if synced == nil || !synced.Chassis.DeviceMap.Active() {
		return
	}
	nics, err := enumeratePresentNICsFn()
	if err != nil {
		// AGY MINOR-5: do not let a transient hardware-lookup failure
		// silently bypass the admission gate — log loudly so the operator
		// knows the peer map was applied unchecked.
		slog.Warn("HA CONFIG-SYNC: could not enumerate NICs to check the peer-pushed device-map "+
			"for a management-lockout; the config is applied UNCHECKED. Re-verify the device-map "+
			"on this node.", "err", err)
		return
	}
	lifelineName, _ := resolveLifelineCurrentName()
	if reason := deviceMapStrandsManagement(synced, nics, protectedForConfig(synced), lifelineName); reason != "" {
		slog.Error("HA CONFIG-SYNC ALARM: the peer-pushed device-map would STRAND this node's "+
			"management on next boot. The config is applied (stores stay consistent) and the "+
			"management lifeline keeps the box reachable now, but a reboot would lock this node "+
			"out. Fix the device-map on the primary and re-sync BEFORE rebooting this node.",
			"reason", reason)
	}
}

// commitConfirmedAndApply is the commit-confirmed analogue of
// commitAndApply. Same atomicity guarantees.
func (d *Daemon) commitConfirmedAndApply(ctx context.Context, authority configstore.CommitAuthority, minutes int, syncPeer peerSyncPolicy) (*config.Config, error) {
	// #18330: match commitAndApply's reset guard before sampling the
	// configstore token. The generation is terminal; the under-semaphore
	// check below catches a reset that starts after this lock-free check.
	if d.isResetting() {
		return nil, errDaemonResetting
	}
	// #16719: sample before Acquire, as in commitAndApply — a
	// dirty-discarding rollback that wins applySem while this
	// commit-confirmed is parked must refuse it, not let it re-arm
	// a window over the rollback-reset candidate.
	discardGen := d.store.RollbackDiscardGen()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// #17782: resolve before applySem, preserving the rollback-discard
	// sample above so a rollback during DNS work still fences this commit.
	dnsRefreshGen := d.resolveCandidateDNSBeforeApply()
	permit, err := d.acquireApplyForRequest(ctx, false)
	if err != nil {
		return nil, err
	}
	defer permit.Release()

	// #5281: reject a commit-confirmed while a factory reset is in progress
	// (same rationale as commitAndApply — CommitConfirmed persists the candidate
	// and arms a rollback timer that would re-apply after the wipe).
	if d.isResetting() {
		return nil, errDaemonResetting
	}

	// #10769 d05-F6: refuse N+1 provisioning while the reset handoff flag
	// demands a reboot or reports residue (same placement as the reset
	// generation above).
	if err := configstore.CheckResetHandoff(); err != nil {
		return nil, err
	}

	// #5848 generation-bound commit transaction (commit-confirmed variant).
	// #1956 R-8/V-3 device-map pre-flight: validate BOTH the candidate AND the
	// rollback target (the config restored on a confirmed-commit timeout)
	// against present hardware. If EITHER would strand management on next
	// boot, reject while the operator is still connected — so when a timeout fires
	// the target is KNOWN-safe and is applied UNCONDITIONALLY (OQ-15.2, no
	// rollback-time abort). The pre-flight and the promotion are now bound to one
	// candidate generation, so a concurrent candidate edit cannot slip a different
	// candidate into the promotion after the pre-flight cleared the examined one.
	// Active config mutations are serialized by d.applySem, but the pending
	// confirmation window can also be cleared by ConfirmCommit outside that
	// semaphore. Carry the rollback-window generation captured atomically with
	// the target and bind it at promotion, refusing a stale pre-flight.
	// #16668: on a NESTED arm (a window already pending) the store retains
	// the ORIGINAL rollback target, not the unconfirmed active config, so
	// the gates below resolve the target via RollbackTargetForArm rather
	// than ActiveConfig — pre-flighting the unconfirmed config falsely
	// refuses an extension whose unconfirmed config is not yet appliable
	// and falsely clears one whose true target is unappliable.
	var peerSnapshotAuth *peerSnapshotProtocolAuthorization
	var rollbackConfirmGen uint64
	var armedFromFailClosedBootstrapNilTarget bool
	oldActive, receipt, err := d.commitWithGenBindingReceipt(
		discardGen,
		func(gen uint64, cand *config.Config) error {
			if config.HasDNSNames(cand) && d.store.CandidateGeneration() != dnsRefreshGen {
				return fmt.Errorf("candidate changed after DNS refresh: %w", configstore.ErrCandidateGenerationConflict)
			}
			// #5840: same standalone<->cluster topology guard as commitAndApply,
			// keyed on the ACTUAL HA runtime (d.cluster != nil), not the old
			// config. The rollback target on a confirm timeout is the current
			// active config, so a rejected transition is not confirmable either —
			// reject it up front while the operator is still connected.
			if terr := clusterTopologyCommitPreflight(d.cluster != nil, cand); terr != nil {
				return terr
			}
			// #6192: same node-id / cluster-id restart boundary as commitAndApply.
			// The rollback target on a confirm timeout is the current active
			// config, so a rejected identity change is not confirmable either —
			// reject it up front while the operator is still connected.
			if ierr := clusterIdentityCommitPreflight(d.cluster, cand); ierr != nil {
				return ierr
			}
			// #8965: and refuse a LIVE control-endpoint move, which would restart
			// comms on the new address before the peer can be told about it.
			if eerr := clusterControlEndpointCommitPreflight(d.cluster, cand); eerr != nil {
				return eerr
			}
			// #8987: and the INTERFACE half of the same tuple, which strands the
			// peer identically. Wired at all three apply paths beside its
			// sibling — a gate at one is the partial-fix shape on a row whose
			// remaining half is silent.
			if ierr := clusterControlInterfaceCommitPreflight(d.cluster, cand); ierr != nil {
				return ierr
			}
			// #18606: and the LOCAL end of the control link — this node's own
			// address, which #8965 (the peer address) cannot see.
			if lerr := clusterControlLocalAddressCommitPreflight(d.cluster, d.store.ActiveConfig(), cand); lerr != nil {
				return lerr
			}
			// #18630: the peer's rendered control address must retain the address
			// this running heartbeat dials, before a confirmed commit can promote.
			if perr := clusterPeerControlAddressCommitPreflight(d.store, d.cluster, gen); perr != nil {
				return perr
			}
			// #9121: and the CONFIG-SYNC endpoint, which is the field set the
			// two gates above should have been keyed on. They read the
			// HEARTBEAT pair, an exact proxy in control-link mode and no proxy
			// at all in fabric-transport mode, where the heartbeat never starts
			// and both of them no-op on the commit that partitions the pair.
			if serr := clusterSyncEndpointCommitPreflight(d.activeTransport(), cand); serr != nil {
				return serr
			}
			// #19348: same live-peer accepted-key interlock as commitAndApply.
			if kerr := clusterControlKeyAcceptCommitPreflight(d.cluster, cand); kerr != nil {
				return kerr
			}
			// #10782: commit-confirmed must enforce the same #6650 peer
			// representability gate as a plain commit. Otherwise the candidate
			// is promoted and pushed to a pre-v4 peer that lenient-compiles a
			// multi-zone scope to first-zone-only.
			auth, perr := d.peerSnapshotProtocolCommitPreflight(cand)
			if perr != nil {
				return perr
			}
			peerSnapshotAuth = auth
			// #6707: the rollback target must be APPLIABLE, not merely
			// device-map safe. The timeout path applies it unconditionally
			// (OQ-15.2, see the rollback callback), so a target the dataplane
			// is guaranteed to refuse turns the safety net into a store-only
			// revert: the store says the target, forwarding stays on the
			// unconfirmed candidate, and the rollback is ANNOUNCED as done.
			// Decide it here, while the operator is still connected and
			// nothing has been promoted.
			// #9588: the Go refusal mirror decides, with the LIVE feed overlay
			// for this target (representability is feed-aware).
			rollbackTarget, rollbackPending, rollbackFirst, confirmGen := d.store.RollbackTargetForArm()
			rollbackConfirmGen = confirmGen
			// #19261: fail-closed bootstrap after a compile-failed present DB
			// (#1960 / #6538) or an absent DB with surviving history (#10297)
			// leaves everCommitted=true and compiled=nil while plain `commit`
			// is refused for bootstrap. There is no compiled prior active
			// config to pre-flight or restore; if the recovery window times
			// out, executeConfirmedRollback handles prevCfg==nil with
			// firstCommitRollback=false by returning to bootstrap without
			// clearing everCommitted. Allow that exact provenance — and a
			// nested extension of the same armed window generation — while
			// keeping #17695's nil non-first target refusal fail-closed for
			// every other non-bootstrap arm.
			failClosedBootstrapNilTarget := !rollbackFirst && rollbackTarget == nil &&
				((!rollbackPending && d.inBootstrap()) ||
					(rollbackPending && confirmGen != 0 && confirmGen == d.failClosedBootstrapConfirmGen.Load()))
			armedFromFailClosedBootstrapNilTarget = failClosedBootstrapNilTarget
			if !rollbackFirst && rollbackTarget == nil && !failClosedBootstrapNilTarget {
				switch {
				case rollbackPending:
					return fmt.Errorf("commit confirmed rollback target invariant: pending non-first window has no retained target")
				default:
					return fmt.Errorf("commit confirmed rollback target invariant: active non-first config is absent")
				}
			}
			// A first-commit rollback returns to bootstrap, even when Store.Load
			// compiled the empty never-committed tree into a non-nil config
			// (#7291). Target-specific gates have no policy snapshot to validate
			// in that case; the candidate's device-map gate still runs below.
			targetForPreflight := rollbackTarget
			if rollbackFirst {
				targetForPreflight = nil
			}
			// #16665: while in the #9615 refused-target bootstrap safe
			// state the active config IS the refused target, so this gate
			// would refuse every `commit confirmed` and leave no commit
			// exit. Skip it in that provenance: a timeout would return
			// to the same safe state (re-checked at fire by #9615), not
			// create a new store/dataplane split. The plain-commit exit
			// above is primary; this keeps the confirmed route usable
			// too. Outside that provenance the gate is unchanged. On a
			// nested arm the #16668 target resolution above stands: the
			// refused target is the retained one, not the active config.
			if !rollbackFirst && !failClosedBootstrapNilTarget && !(d.inBootstrap() && d.bootstrapFromRefusedRollback.Load()) {
				if rerr := rollbackTargetAppliablePreflight(rollbackTarget, d.feedSnapshotsForConfig(rollbackTarget)); rerr != nil {
					return rerr
				}
				// #19348: a confirmed-commit timeout restores rollbackTarget
				// unconditionally; refuse arming (including nested arms whose
				// retained rollbackTarget predates a peer key rotation) if
				// rollbackTarget drops the live peer's current signing key.
				if rkerr := clusterControlKeyAcceptCommitPreflight(d.cluster, rollbackTarget); rkerr != nil {
					return fmt.Errorf("commit confirmed rollback target rejected: %w", rkerr)
				}
			}
			return d.deviceMapCommitPreflight(cand, targetForPreflight)
		},
		func(gen uint64) (configstore.CommitReceipt, error) {
			if d.beforeCommitConfirmedPromotionForTest != nil {
				d.beforeCommitConfirmedPromotionForTest()
			}
			return d.promoteCommitConfirmedWithOptionalReceipt(ctx, authority, minutes, gen, rollbackConfirmGen)
		},
	)
	if err != nil {
		return nil, err
	}
	compiled := receipt.Compiled
	recordCommitReceiptETag(ctx, receipt.ETag)
	if armedFromFailClosedBootstrapNilTarget {
		newTarget, stillPending, newFirst, armedConfirmGen := d.store.RollbackTargetForArm()
		if stillPending && !newFirst && newTarget == nil {
			d.failClosedBootstrapConfirmGen.Store(armedConfirmGen)
		} else {
			d.failClosedBootstrapConfirmGen.Store(0)
		}
	} else {
		d.failClosedBootstrapConfirmGen.Store(0)
	}
	var promotedGen uint64
	var appliedDigest string
	if d.store != nil {
		promotedGen, _ = d.store.ActiveSnapshot()
		appliedDigest = d.store.ActiveDigest()
	}
	applied, applyErr := d.applyAndSyncCommittedWithPeerSnapshotAuthorization(oldActive, compiled, syncPeer, peerSnapshotAuth)
	otherLocalErrs := d.commitLocalHadOtherErrs18758
	redriveCfg := d.commitAppliedCfg18758
	if redriveCfg == nil {
		redriveCfg = compiled
	}
	publishLanded := d.policyInvalidationPublishLanded
	applySeq := d.applyConfigSeq
	if compiled != nil && applyErr != nil {
		// A promoted commit-confirmed apply error is returned to callers
		// before warning presentation. Re-open scoped reminders before
		// releasing applySem so a queued commit cannot consume them.
		d.store.InvalidateScopedAdvisoryBaseline()
	}
	// #18758: release the commit-confirmed applySem hold BEFORE any one-shot
	// host-inbound generation-race re-drive so a queued HA transfer
	// pre-activation acquires applySem FIFO in between. applied already
	// carries any #9841/#10752 response warning projection from hold #1.
	permit.Release()
	if redriveCfg != nil && publishLanded && applyErr != nil &&
		!errors.Is(applyErr, configstore.ErrCommittedNotApplied) &&
		hasHostInboundTailGenRaceErr(applyErr) {
		applyErr = d.redriveHostInboundAfterGenRace(redriveCfg, promotedGen, applySeq, appliedDigest, publishLanded, otherLocalErrs, applyErr, false)
	}
	return applied, applyErr
}

// commitAndApplyOperator is the peer-sync-aware entry point for an
// OPERATOR-initiated plain commit. The gRPC, REST, and local interactive-shell
// commit handlers ALL route through it (#5054), so the peer-sync decision is
// made in one place and no longer depends on which management transport
// delivered the commit. It derives the decision from RG0 ownership
// (rg0ConfigSyncAuthority) — the same rule the push site (syncConfigToPeer)
// applies — so a commit that changes the shared firewall intent converges on
// the cluster peer regardless of the transport.
//
// Before #5054 only the gRPC handler passed syncPeer=true; REST and the local
// shell passed false, so a REST/shell commit on a healthy cluster left the
// standby on the PRIOR config until an unrelated transport-disconnect
// reverse-sync — an RG failover could then silently restore config the operator
// believed changed. Because the RG0-ownership gate makes the push a no-op on a
// standalone / non-owner node (identical to syncConfigToPeer's gate), the only
// behavior change is that REST and shell commits now converge the peer exactly
// as gRPC always did.
//
// The autonomous event-options engine deliberately does NOT use this wrapper: it
// commits with peerSyncNever (commitAndApply directly, see initEventEngine)
// because each node fires its remediation independently from that node's local
// RPM events and must not push node-local state to the peer.
func (d *Daemon) commitAndApplyOperator(ctx context.Context, authority configstore.CommitAuthority, comment string) (*config.Config, error) {
	return d.commitAndApply(ctx, authority, comment, peerSyncIfRG0Authority)
}

func (d *Daemon) commitAndApplyOperatorReceipt(ctx context.Context, authority configstore.CommitAuthority, comment string) (configstore.CommitReceipt, error) {
	var etag string
	compiled, err := d.commitAndApplyOperator(withCommitReceiptSlot(ctx, &etag), authority, comment)
	return configstore.CommitReceipt{Compiled: compiled, ETag: etag}, err
}

// commitConfirmedAndApplyOperator is the commit-confirmed analogue of
// commitAndApplyOperator: the same transport-independent RG0-ownership peer-sync
// policy for an operator-initiated `commit confirmed` (#5054).
func (d *Daemon) commitConfirmedAndApplyOperator(ctx context.Context, authority configstore.CommitAuthority, minutes int) (*config.Config, error) {
	return d.commitConfirmedAndApply(ctx, authority, minutes, peerSyncIfRG0Authority)
}

func (d *Daemon) commitConfirmedAndApplyOperatorReceipt(ctx context.Context, authority configstore.CommitAuthority, minutes int) (configstore.CommitReceipt, error) {
	var etag string
	compiled, err := d.commitConfirmedAndApplyOperator(withCommitReceiptSlot(ctx, &etag), authority, minutes)
	return configstore.CommitReceipt{Compiled: compiled, ETag: etag}, err
}

// executeConfirmedRollback is the daemon-owned commit-confirmed timeout
// rollback transaction (#1922 Item 1a). The configstore confirm timer
// fires this (via SetRollbackExecutor) on its own goroutine, NOT under
// the store lock. It resolves the sampled rollback target before acquiring
// d.applySem, then atomically rechecks the window, promotes the store state
// (PromoteRollback), and re-applies the rolled-back config inside that single
// critical section, so a concurrent commit cannot interleave between store
// promotion and dataplane re-apply.
//
// DNS refresh is deliberately outside applySem: a blocked resolver must not
// hold up another transaction's apply admission. Lock order for the promotion
// and apply remains applySem -> s.mu; every store call made under applySem
// takes and releases s.mu internally, so there is no inversion.
func (d *Daemon) executeConfirmedRollback(gen uint64) {
	sampledTarget, _, pending := d.store.PendingRollbackTarget(gen)
	var refreshedTarget *config.Config
	if pending && config.HasDNSNames(sampledTarget) {
		refreshedTarget = config.RefreshDNSForPreflight(sampledTarget)
	}
	// #15054/#6788 and #5281: acquireApplyForTransaction re-tests the shutdown
	// fence before/after Acquire and checks isResetting under the permit before
	// PromoteRollback can persist or re-apply.
	permit, ok := d.acquireApplyForTransaction(applyTxOpts{
		who:         "executeConfirmedRollback",
		retestFence: true,
		retestReset: true,
		nilProceed:  false,
	})
	if !ok {
		return
	}
	defer permit.Release()
	// Pre-rollback active config (the abandoned unconfirmed config, C2) for the
	// #4234 deletion-clear: a rollback that removes a policy the abandoned commit
	// added must drop that policy's sessions, same as any commit.
	oldActive := d.store.ActiveConfig()

	// #9615: a window recovered across a restart, possibly by a newer build,
	// was never pre-flighted here, and a feed-bound target may simply not be
	// ready yet. Decide before PromoteRollback, while nothing is promoted.
	if d.confirmRollbackTargetHandledAtFire(gen, sampledTarget, refreshedTarget) {
		return
	}
	// #12169: capture the rollback origin and pending-window flag before
	// PromoteRollback consumes them; nil compiled targets also arise from
	// recovered non-first windows whose rollback config no longer compiles
	// (#6538).
	_, firstCommitRollback, firstCommitPending := d.store.PendingRollbackTarget(gen)

	closeoutIntentDurable := false
	if firstCommitRollback {
		written, err := d.store.BeginFirstCommitHostAuthCloseout(gen)
		if err != nil {
			// Without a durable intent, promoting would make a process crash
			// indistinguishable from a completed retirement on next boot.
			// Leave the confirmed window pending and retry the rollback
			// transaction after storage has had a chance to recover.
			slog.Error("could not persist first-commit host-auth closeout intent before rollback promotion; rollback will retry",
				"err", err)
			// #19089: retry through the store's registered executor, the
			// same dispatch the confirm timer uses (in production that
			// executor is this function), never by calling this function
			// directly: whatever owns rollback executions must own the
			// retry too.
			time.AfterFunc(time.Second, func() { d.store.RetryConfirmedRollback(gen) })
			return
		}
		if !written {
			// The confirm window was superseded between the pre-flight and
			// this durable-intent gate; do not promote or retire stale state.
			return
		}
		closeoutIntentDurable = true
	}

	d.pendingRenameMu.Lock()
	prevCfg, ok := d.store.PromoteRollback(gen)
	d.pendingRenameMu.Unlock()
	if !ok {
		// Superseded (nested CommitConfirmed / ConfirmCommit) or no
		// pending rollback target — nothing happened, nothing to apply.
		return
	}
	d.failClosedBootstrapConfirmGen.Store(0)
	applyTarget := prevCfg
	if prevCfg != nil && prevCfg == sampledTarget && refreshedTarget != nil {
		applyTarget = refreshedTarget
	}
	// #12154 MAJOR-1: a genuine first-commit rollback takes the bootstrap
	// path whether or not the compiled target is nil. After an Item-1b
	// rollback + restart, Load compiles the committed=0 empty tree into a
	// NON-nil config, so the next first-commit arm records a non-nil
	// confirmPrevCfg with confirmPrevFirst=true; routing on prevCfg==nil
	// alone sent that retry down the normal apply path and left the
	// abandoned addressing live. firstCommitPending gates the recorded
	// flag: PromoteRollback consumed the window above, so a stale or
	// superseded generation must not take the bootstrap path on a leftover
	// flag.
	firstCommitRollback = firstCommitPending && firstCommitRollback
	if prevCfg == nil || firstCommitRollback {
		// A first commit can have either a nil target (fresh Store) or a
		// compiled empty target (a never-committed Store loaded after an
		// earlier first-commit rollback). Both must return to bootstrap; a
		// nil target with firstCommitRollback=false is the #6538 recovery
		// case and enters the same safe state without first-commit cleanup.
		// #12154: stop every abandoned DHCP client on this first-commit rollback.
		// The config-derived set is empty after promotion; Reconcile(nil) stops
		// renewals and removes leases before bootstrap teardown returns.
		if firstCommitRollback && d.dhcp != nil {
			d.dhcp.Reconcile(nil)
		}
		if firstCommitRollback {
			slog.Warn("first commit confirmed timed out; returning to BOOTSTRAP mode " +
				"(retiring takeover state and restoring the captured lifeline when available)")
		} else {
			slog.Warn("commit confirmed timed out with no compiled rollback target; entering " +
				"the bootstrap/lifeline safe state without changing first-commit persistence")
		}
		// #6538: a nil prevCfg has a SECOND provenance — a window recovered by
		// recoverPendingConfirmLocked whose rollback target failed even the
		// lenient compile (so confirmPrevCfg was nil at re-arm time). The
		// runtime action is deliberately the SAME, and not branched: with no
		// compiled config to apply, the bootstrap/lifeline safe state is
		// exactly what #1960 prescribes for a present-but-uncompilable
		// committed config, and the next boot re-derives it from disk through
		// the main Load path. What DOES differ is the persistence, and the
		// store now decides that from the recorded confirmPrevFirst flag
		// rather than from this nil: the second provenance persists the target
		// as COMMITTED, so the box is not durably re-classified into
		// bootstrap. The log below therefore names both cases.
		// #5868: enterBootstrapMode now attempts every teardown step best-effort
		// but returns an aggregated error (and has already logged each failed
		// step + the DEGRADED summary at ERROR) if any step did not converge.
		// This is a fire-and-forget rollback-timer callback with no downstream
		// success action to gate, so we do not swallow the outcome silently:
		// re-surface it once at the rollback-decision layer so the DEGRADED
		// state is attributable to THIS first-commit-timeout event and an
		// operator scraping for the timeout sees the box did not come back clean.
		rollbackErr := d.enterBootstrapModeWithLifeline(firstCommitRollback)
		if rollbackErr != nil {
			slog.Error("commit-confirmed first-commit rollback to bootstrap mode is DEGRADED: "+
				"teardown did not fully converge (see the teardown step errors above); "+
				"config-driven takeover state may remain partially live", "err", rollbackErr)
		} else if firstCommitRollback {
			// The live rollback has fully retired the abandoned takeover;
			// release its generation-bound rename sidecar. Recovered FIRST
			// debt retains the sidecar until completeRecovered... clears it.
			d.clearBootstrapLifelineRenameForCurrentGeneration()
		}
		// #6718: the store has promoted the empty tree to active, but this
		// branch returns without ever entering applyConfigLocked — the only
		// caller of reconcileWebManagement. Without this the listener stays
		// bound where the ABANDONED commit put it and its api-auth credential
		// keeps authenticating, authorised by a config the box has formally
		// abandoned. The empty active resolves to the --api-addr flag default
		// (loopback, no credential), which is exactly the endpoint the reverted
		// config implies.
		activeCfg := d.store.ActiveConfig()
		// #12169: retire host authorization only for the recorded first-
		// commit rollback. The store flag, not prevCfg nilness, distinguishes
		// that case from a recovered non-first target that failed compilation.
		if firstCommitRollback {
			closeoutErr := d.applyBootstrapHostAuthorizationCloseout(activeCfg)
			if closeoutErr != nil {
				slog.Error("commit-confirmed first-commit rollback to bootstrap mode is DEGRADED: "+
					"host-authorization owners did not fully converge; xpf-owned host-auth state may remain live",
					"err", closeoutErr)
			} else if closeoutIntentDurable {
				if err := d.store.CompleteFirstCommitHostAuthCloseout(gen); err != nil {
					slog.Error("first-commit host-auth closeout converged but its durable replay obligation could not be cleared",
						"err", err)
				}
			}
		}
		d.reconcileManagementAfterPromotion(activeCfg,
			"first commit-confirmed timeout reverted to bootstrap")
		// #3868: no peer re-sync here. This branch reverts a FIRST commit on a
		// fresh store to the empty tree + bootstrap mode; the reverted active
		// carries no chassis-cluster/config-sync stanza, so syncConfigToPeer ->
		// pushConfigToPeer would no-op anyway (and a bootstrap node is not the
		// RG0 config authority). The divergence #3868 fixes is the NON-nil
		// rollback target below, where the standby holds a real abandoned
		// config (C2) as permanent active.
		return
	}
	// #1956 V-3/OQ-15.2: the non-nil rollback target is applied
	// UNCONDITIONALLY here — never aborted for device-map safety. Its
	// device-map safety was validated at commit-confirmed time (the R-8
	// pre-flight checks BOTH candidate and rollback target) for a window armed
	// in THIS process. A window Store.Load recovered was never pre-flighted
	// here, so #9615 re-runs the appliability check above, before promotion;
	// by the time control reaches this apply the target has passed it. Aborting here would diverge the
	// already-promoted store from the running dataplane (split-brain), which
	// is strictly worse than applying a validated target.
	//
	// The rollback re-apply is driven with a non-cancellable context (#2926):
	// the store has already been promoted to the rollback target, so the
	// dataplane MUST be brought into agreement unconditionally — aborting here
	// would re-open the split-brain this transaction exists to close. #15054
	// fences this path BEFORE promotion (see the applyFenced check at entry),
	// so a shutdown that has already fenced never reaches here; a fence that
	// lands after promotion is joined by the shutdown drain like any other
	// in-flight unconditional apply, and the #9811 debt owner (now gated by
	// beginBackgroundApply + applyCancelCtx) owns any retry.
	// #17025: arm/apply/surface/classify/discharge is
	// finalizePromotedApplyLocked (apply_finalize.go) — the #6948 arm
	// comment lives there, once. Two rollback specifics stay explicit
	// here:
	//
	//  (1) The apply runs with context.Background() (non-cancellable,
	//      #2926): the store has already been promoted to the rollback
	//      target, so the dataplane MUST be brought into agreement
	//      unconditionally. #15054 fences this path BEFORE promotion
	//      (see the applyFenced check at entry), so a shutdown that
	//      has already fenced never reaches here.
	//
	//  (2) RESYNC DECISION (#17025, explicit): the resync below does
	//      NOT honour applyErrSkipsPeerSync — it runs even when the
	//      local re-apply was fatal. Rationale: the store has already
	//      promoted C1 on THIS node; withholding the push would leave
	//      the standby permanently on the abandoned C2 (the #3868
	//      divergence) with only the reverse-sync-on-reconnect as a
	//      backstop, while pushing C1 lets the peer converge its
	//      STORE on C1 and re-attempt its own apply (its #4957 marker
	//      stays unstamped until that apply lands, and its
	//      handleConfigSync re-push fast path stays closed). The
	//      commit driver's fatal-skip rationale does not transfer: a
	//      commit can be re-issued by the operator who sees the
	//      error, but this timer callback has no caller, and the
	//      config being pushed is the previously-confirmed rollback
	//      target, not a new candidate whose dataplane effect is
	//      untested on either node. Pinned by
	//      TestPromotedApplyDrivers17025/rollback_fatalApply_stillResyncs.
	promotedGen, _ := d.store.ActiveSnapshot()
	appliedDigest := d.store.ActiveDigest()
	out := d.finalizePromotedApplyLocked(promotedApply{
		kind:            promotedApplyRollback,
		oldActive:       oldActive,
		newCfg:          applyTarget,
		armKind:         promotedArmRollback,
		applyCtx:        context.Background(),
		logDischargeErr: true,
	})
	_ = out.newCfg // the store already holds the promoted target; nothing to re-read
	// #3868: RE-SYNC the rolled-back config (C1) to the cluster peer. The
	// standby already received the unconfirmed config (C2) via config-sync
	// SyncApply, which arms NO confirm timer, so it holds C2 as its PERMANENT
	// active. PromoteRollback above reverted only THIS node's store to C1;
	// without this push the nodes DIVERGE (primary=C1, standby=C2) and a
	// failover would serve the abandoned C2. syncConfigToPeer reads the
	// now-promoted active (C1) via ShowActive and queues it, exactly like a
	// normal commit's sync. It self-guards the peer-absent/disconnected case
	// (nil cluster/sessionSync, not RG0 primary, config-sync disabled, or no
	// active TCP conn all no-op); the existing reverse-sync-on-reconnect
	// retries when the peer comes back. Runs under d.applySem (held above),
	// after PromoteRollback, so the pushed text is always the rollback target.
	// Runs UNCONDITIONALLY on the local apply outcome — see decision (2) above.
	d.resyncRolledBackConfigToPeer()
	slog.Warn("commit confirmed timed out, configuration rolled back")
	otherLocal, _ := replaceHostInboundTailGenRaceErr(out.localErr, nil)
	otherLocalErrs := otherLocal != nil
	publishLanded := d.policyInvalidationPublishLanded
	applySeq := d.applyConfigSeq
	redriveCfg := out.newCfg
	if redriveCfg == nil {
		redriveCfg = applyTarget
	}
	// #18758: release the rollback's applySem hold BEFORE any one-shot
	// host-inbound generation-race re-drive.
	permit.Release()
	if !out.fatal && publishLanded && redriveCfg != nil && hasHostInboundTailGenRaceErr(out.localErr) {
		_ = d.redriveHostInboundAfterGenRace(redriveCfg, promotedGen, applySeq, appliedDigest, publishLanded, otherLocalErrs, out.localErr, true)
	}
}

// resyncRolledBackConfigToPeer pushes the just-promoted rollback-target config
// to the cluster peer after a commit-confirmed timeout (#3868). Delegates to
// pushCommittedConfigToPeer so the confirm-timeout rollback path is unit-testable
// without a live cluster transport: rollback_resync_test.go injects
// d.syncPeerForTest to observe the call; production leaves it nil and the real
// syncConfigToPeerWithAuthorization re-reads the active rollback target and
// obtains a fresh peer-snapshot authorization before the guarded queue write.
// rather than the abandoned unconfirmed candidate.
func (d *Daemon) resyncRolledBackConfigToPeer() {
	_ = d.pushCommittedConfigToPeer(nil)
}
