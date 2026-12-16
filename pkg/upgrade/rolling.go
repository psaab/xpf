package upgrade

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
)

// targetWireVerdict judges a TARGET binary's protocol constants (from its
// `protocol-versions` probe) against the still-running peer (#14991). It is
// a thin adapter over GateProtocolCompat (the single Go rule, #17091)
// passing PermitUnknownWire: an unknown peer wire (0, pre-#7990) permits,
// mirroring cluster.SessionSyncWireCompatible, because refusing would
// block every roll from a pre-#7990 release; an unknown peer HA (0/absent)
// refuses. A target that cannot prove its own constants is an ERROR (the
// check cannot run), never a refusal about the peer.
func targetWireVerdict(target *ImageVersions, peerWire uint16, peerHA uint16) (bool, string, error) {
	v := GateProtocolCompat(target, peerHA, peerWire, PermitUnknownWire)
	return v.Compatible, v.Reason, v.Err
}

// checkTargetCompatible probes targetBin and refuses (pre-demotion) when
// it cannot interoperate with the peer. op prefixes the operator message
// ("rolling" / "rolling rollback").
func checkTargetCompatible(r *Runner, cl RollingCluster, targetBin string, op string) error {
	target, err := r.cfg.Sys.ProtocolVersions(targetBin)
	if err != nil {
		return fmt.Errorf("%s: probe staged target binary: %w", op, err)
	}
	_, peerHA, peerWire, peerPresent, err := cl.PeerProtocolVersions()
	if err != nil {
		return fmt.Errorf("%s: read peer protocol versions for staged target check: %w", op, err)
	}
	if !peerPresent {
		return fmt.Errorf("%s: peer protocol versions not present in cluster status — the staged target check cannot run, and an unreadable instrument is not evidence of compatibility", op)
	}
	ok, reason, err := targetWireVerdict(target, peerWire, peerHA)
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	if !ok {
		return fmt.Errorf("%s: staged target is NOT protocol-compatible with the peer (%s); use image-replace", op, reason)
	}
	return nil
}

// checkStagedTargetCompatible resolves the pinned staged generation the
// forward cut will copy from and judges its xpfd against the peer.
func checkStagedTargetCompatible(r *Runner, cl RollingCluster) error {
	j, err := r.loadJournal()
	if err != nil {
		return fmt.Errorf("rolling: load journal for staged target check: %w", err)
	}
	_, srcDir, err := r.resolveSource(j)
	if err != nil {
		return fmt.Errorf("rolling: resolve staged target for compatibility check: %w", err)
	}
	return checkTargetCompatible(r, cl, filepath.Join(srcDir, "xpfd"), "rolling")
}

// alreadyAtStagedVersion reports whether the staged version is already the
// live, committed version with byte-identical managed binaries (#15186).
// (true,nil) = nothing to do; (false,nil) = a real cut is pending;
// (false,err) = same-version but bytes/stamp cannot prove identity — refuse
// before any demotion. An in-flight journal (non-INIT) is never a no-op:
// the inner Run must resume it.
func (r *Runner) alreadyAtStagedVersion() (bool, error) {
	j, err := r.loadJournal()
	if err != nil {
		return false, fmt.Errorf("rolling: load journal for already-live check: %w", err)
	}
	if j.State != StateInit {
		return false, nil
	}
	srcGen, srcDir, err := r.resolveSource(j)
	if err != nil {
		return false, fmt.Errorf("rolling: resolve staged target for already-live check: %w", err)
	}
	stagedVer, err := r.cfg.Sys.BinaryVersion(filepath.Join(srcDir, "xpfd"))
	if err != nil {
		return false, fmt.Errorf("rolling: read staged version for already-live check: %w", err)
	}
	if verr := ValidateVersionSegment(stagedVer); verr != nil {
		return false, fmt.Errorf("rolling: staged version is not a safe path segment: %w", verr)
	}
	prev, err := r.readCurrentVersion()
	if err != nil {
		return false, fmt.Errorf("rolling: read current version for already-live check: %w", err)
	}
	if stagedVer != prev {
		return false, nil
	}
	existingGen, gerr := r.readSrcGen(stagedVer)
	if gerr != nil {
		return false, fmt.Errorf("refuse-before-PREFLIGHT: cannot prove the live version dir %s matches this cut (read source-generation stamp: %v); re-stage under a DISTINCT version tag", r.versionDir(stagedVer), gerr)
	}
	if existingGen == srcGen {
		if stamp, present, stampErr := r.readCommittedStamp(stagedVer); stampErr == nil && present && stamp != nil && stamp.Committed {
			if srcGen == "" {
				return true, nil
			}
			if mismatch, merr := r.mismatchedManagedBinary(stagedVer, srcDir); merr == nil && mismatch == "" {
				return true, nil
			} else if merr != nil {
				r.logf("upgrade: same-version live dir %s cannot be proven identical to pinned generation %q: %v", r.versionDir(stagedVer), srcGen, merr)
			}
		}
	}
	return false, fmt.Errorf("refuse-before-PREFLIGHT: cannot replace the live/rollback "+
		"version dir %s (its bytes come from source generation %q but this cut pins "+
		"%q); re-stage under a DISTINCT version tag", r.versionDir(stagedVer), existingGen, srcGen)
}

// RollingCluster is the cluster-control surface the rolling driver needs.
// It is satisfied by a CLI/gRPC-backed implementation in production
// (cluster_cli.go) and a fake in tests. Every method acts on the LOCAL
// node's running daemon unless noted.
type RollingCluster interface {
	// PeerAlive reports whether the cluster peer is alive and reachable.
	PeerAlive() (bool, error)
	// SyncEstablished reports whether session-sync is established/clean.
	SyncEstablished() (bool, error)
	// SessionSyncBulkPrimed reports whether this daemon has completed the
	// inbound bulk session snapshot for its current sync epoch. It is distinct
	// from SyncEstablished: the transport can be up while a restarted node is
	// still missing the peer's session table (#10261).
	SessionSyncBulkPrimed() (bool, error)
	// HAProtocolCompatible reports whether the local and peer HA protocol
	// versions are mutually compatible (else the release is not
	// rolling-upgradable; the driver aborts to Path C image-replace).
	//
	// #7990: this used to say "HA/session-sync protocol versions". It does not
	// and never did look at the session-sync wire version — haProtocolVerdictFromStatus
	// reads only the two "HA protocol version" lines — and since #7925 the two
	// are separate counters, so the claim was not merely loose but wrong. The
	// session-sync half is SessionSyncWireCompatible below.
	HAProtocolCompatible() (bool, error)
	// PeerProtocolVersions reports the LOCAL and PEER HA protocol versions
	// and the PEER session-sync wire version exactly as rendered in the
	// status topic (#14991), so the rolling drivers can judge the TARGET
	// binary against the peer that will still be running after the cut.
	// peerHA/peerWire are 0 with present=false when the peer line is absent;
	// a present-but-malformed value is an ERROR (fail closed), never 0.
	PeerProtocolVersions() (localHA uint16, peerHA uint16, peerWire uint16, peerPresent bool, err error)
	// SessionSyncWireCompatible reports whether the peer's session-sync WIRE
	// version is known to be compatible with this node's, plus a reason for
	// the log (#7990). An UNKNOWN peer version permits — see
	// cluster.SessionSyncWireCompatible for why refusing there would fire on
	// every roll from a pre-#7990 release and on no real skew.
	SessionSyncWireCompatible() (bool, string, error)
	// PeerTakeoverReady reports whether the PEER is ready to take over
	// (peer healthy, peer per-RG takeover-ready and above arm-debt floor,
	// no local or peer monitor failures, local transfer ready) — checked
	// BEFORE demoting the local node so VIPs are never stranded and an
	// unready peer is never pushed into a #9452 DEGRADED promotion (#19396).
	PeerTakeoverReady() (bool, error)
	// KernelUpgradeHeld reports whether the local node is currently held
	// SECONDARY by the node-global kernel-upgrade election hold (#1930 INC-2 /
	// #5682 / #19519), along with its operator-facing reason when held.
	KernelUpgradeHeld() (bool, string, error)
	// ForceSecondary demotes the local node (ISSU drain start).
	ForceSecondary() error
	// DrainComplete reports whether the STRONG drain predicate holds:
	// (a) peer owns every enabled RG as PRIMARY and is NOT a #9452 DEGRADED
	// unready promotion (#19396), (b) local is SECONDARY with no VIPs,
	// (c) local rg_active is false, (d) sync clean.
	DrainComplete() (bool, error)
	// ResetFailover clears manual failover on every configured redundancy
	// group WITHOUT clearing any node-global kernel-upgrade election hold
	// (#19519). Used by binary rolling failbacks/rejoin and drain-timeout
	// abort so they never silently un-hold an unverified candidate kernel or
	// fail-closed unreadable-journal hold.
	ResetFailover() error
	// KernelRejoin resets manual failover on every configured redundancy group
	// AND synchronously clears the node-global kernel-upgrade election hold
	// (`cluster-rejoin` -> Manager.ResetAllFailover, #15239 / #19519). Used
	// ONLY by `xpfd upgrade kernel rejoin` (RejoinAndConfirm).
	KernelRejoin() error
	// LocalPrimary reports whether the local node currently owns the RGs
	// (used by the controlled-promotion forward-verify).
	LocalPrimary() (bool, error)
	// LocalAllSecondary reports whether the peer is alive, at least one RG is
	// configured, and every configured RG is explicitly non-forwarding
	// (DISABLED, or local SECONDARY/SECONDARY_HOLD with peer PRIMARY). Fails
	// closed on empty RG lists, dead peer, or any PRIMARY/UNKNOWN/LOST RG,
	// without requiring SyncEstablished (#19289).
	LocalAllSecondary() (bool, error)
	// LocalRejoinComplete reports whether the local node has actually
	// resumed takeover-ready election eligibility for EVERY enabled redundancy
	// group after ResetFailover — i.e. every enabled RG is in PRIMARY or
	// SECONDARY local state (rejecting SECONDARY_HOLD, LOST, UNKNOWN, and
	// unknown future enum values), is above the ForceSecondary drain (weight 0)
	// and DataplaneArmMonitorCost floor (weight 1), has TakeoverReady == true
	// with no local monitor failures, and no node-global kernel-upgrade hold
	// is active (#5138, #19519, #19396). RejoinAndConfirm gates the "never
	// both down" advance on this per-RG check so a rejoin can never confirm
	// while some RG stays held, demoted, or unready. FAILS CLOSED: an
	// enumeration error or empty/all-disabled RG set reads as not-yet-rejoined.
	LocalRejoinComplete() (bool, error)
}

// PeerBulkPrimeRetryWindow is when the session-sync bulk-prime retry loop
// (startSessionSyncPrimeRetry, pkg/daemon/daemon_ha_sync.go) makes its last
// attempt: after 10s, 20s, then 30s four more times, so at +150s. A test in
// pkg/daemon pins this mirror against the daemon's schedule.
//
// The loop re-pushes a node's OUTBOUND bulk until its peer acks it. The node
// being rolled is primed by the PEER's bulk, so the schedule that bounds this
// wait is the peer's. In a forward roll that is the OLD binary's schedule; in a
// rollback it is the newer one's.
const PeerBulkPrimeRetryWindow = 150 * time.Second

// rejoinTransferGrace is the transfer-and-ack time allowed for the last bulk
// after it is re-driven: a few hundred sessions take a few seconds on the lab
// clusters (#18415's timelines).
const rejoinTransferGrace = 5 * time.Second

// DefaultRejoinDeadline bounds each post-cut wait (session-sync re-establish,
// then the held-secondary rejoin including the inbound bulk prime) when the
// operator does not override it. It is a conservative margin, not the latest
// possible prime: the peer's retry loop ends at +PeerBulkPrimeRetryWindow
// (150s), although its last real send can be earlier, because a send is
// deferred while an ack has been pending under cluster.BulkAckPendingRetryAfter
// (35s). The sweep also keeps re-driving an owed cold prime after the loop
// whenever the pending ack is that old, so there is no single "last" re-push.
// The default allows the loop's end, one more re-drive (35s) and
// rejoinTransferGrace (5s) for that bulk's transfer and ack. Total: 190s.
//
// The pre-#18415 60s default aborted rolls whose prime completed a few seconds
// later. That observed cause, the first inbound bulk being discarded on a
// zone-map generation move, was removed by #18547 (under #18374), so a healthy
// roll primes on the first bulk. This default is margin for a lost ack or a
// reconnect, and it is still a hard, fail-closed bound.
const DefaultRejoinDeadline = PeerBulkPrimeRetryWindow + cluster.BulkAckPendingRetryAfter + rejoinTransferGrace

// MinRejoinDeadline is the smallest --rejoin-deadline the CLI accepts. A
// smaller bound cannot cover even the daemon restart plus the first
// bulk-prime retry (+10s on the peer), so it would make the roll fail AFTER
// the irreversible cut and leave the node held secondary.
const MinRejoinDeadline = 30 * time.Second

// DefaultRejoinProgressInterval is how often the post-cut waits log a progress
// line. Each wait can run for RejoinDeadline, and a signal is deferred until
// the run finishes, so without these lines the CLI is silent for up to
// 2 x RejoinDeadline.
const DefaultRejoinProgressInterval = 15 * time.Second

// newRollingCluster builds the cluster-control surface for RunRolling and
// RunRollingRollback. It is a package var so tests can drive those real entry
// points (and the Config -> RollingConfig threading they own) against a fake
// cluster.
var newRollingCluster = NewCLICluster

// RollingConfig tunes the rolling driver timing.
type RollingConfig struct {
	// DrainDeadline bounds the wait for the strong drain predicate.
	DrainDeadline time.Duration
	// RejoinDeadline bounds the wait for session-sync to re-establish
	// after the cut. Zero selects DefaultRejoinDeadline; an explicit
	// value (including a short test override) is honored exactly.
	RejoinDeadline time.Duration
	// PollInterval is the predicate poll cadence.
	PollInterval time.Duration
	// ProgressInterval is the cadence of the post-cut progress lines. Zero
	// selects DefaultRejoinProgressInterval.
	ProgressInterval time.Duration
	// progress, when set, reports waitPredicate's state at ProgressInterval.
	// Only the post-cut session-sync wait sets it.
	progress *waitProgress
	// SignalGuard is the #16796 interrupt capture forwarded to the
	// inner cut/rollback (may be nil). Pre-STOP it aborts (the rolling
	// driver then fails back); at/after STOP it defers to completion.
	SignalGuard *SignalGuard
}

func (c *RollingConfig) withDefaults() {
	if c.DrainDeadline == 0 {
		c.DrainDeadline = 30 * time.Second
	}
	if c.RejoinDeadline == 0 {
		c.RejoinDeadline = DefaultRejoinDeadline
	}
	if c.PollInterval == 0 {
		c.PollInterval = 500 * time.Millisecond
	}
	if c.ProgressInterval == 0 {
		c.ProgressInterval = DefaultRejoinProgressInterval
	}
}

// checkRejoinDeadline refuses a negative RejoinDeadline before anything is
// demoted. The CLI already rejects one (and anything under MinRejoinDeadline)
// at parse time. This guards a programmatic caller, for which a negative bound
// would mean an immediate timeout after the cut.
func (c RollingConfig) checkRejoinDeadline(what string) error {
	if c.RejoinDeadline < 0 {
		return fmt.Errorf("%s: rejoin deadline %s is negative; refusing before any drain", what, c.RejoinDeadline)
	}
	return nil
}

// waitProgress emits the operator progress line for one post-cut wait. It is
// polled once per predicate iteration (at PollInterval, 500ms by default) and
// prints at most once per interval, so it adds no work to a hot loop.
type waitProgress struct {
	logf      func(format string, args ...any)
	phase     string
	predicate string // waitPredicate's state label, e.g. "sync-established"
	deadline  time.Duration
	every     time.Duration
	start     time.Time
	next      time.Time
	lines     int
}

func newWaitProgress(logf func(format string, args ...any), phase, predicate string, deadline, every time.Duration) *waitProgress {
	if logf == nil || every <= 0 {
		return nil
	}
	now := time.Now()
	return &waitProgress{logf: logf, phase: phase, predicate: predicate, deadline: deadline,
		every: every, start: now, next: now.Add(every)}
}

// observePredicate is observe for a single-predicate waitPredicate loop.
func (p *waitProgress) observePredicate(ok bool, lastErr error) {
	if p == nil {
		return
	}
	p.observe(fmt.Sprintf("%s=%v", p.predicate, ok), lastErr)
}

// observe logs the current state when an interval has passed since the wait
// started or since the last line. The first line also says why Ctrl-C does
// nothing: after STOP the signal guard defers it until the run finishes.
func (p *waitProgress) observe(state string, lastErr error) {
	if p == nil {
		return
	}
	now := time.Now()
	if now.Before(p.next) {
		return
	}
	p.next = now.Add(p.every)
	p.lines++
	errText := "none"
	if lastErr != nil {
		// errors.Join separates with newlines; keep the progress line one line.
		errText = strings.ReplaceAll(lastErr.Error(), "\n", "; ")
	}
	note := ""
	if p.lines == 1 {
		note = "; Ctrl-C is deferred until the run finishes"
	}
	p.logf("rolling: still waiting: %s: %s elapsed of %s deadline (%s; last error seen: %s)%s",
		p.phase, now.Sub(p.start).Round(time.Second), p.deadline, state, errText, note)
}

// RunRolling cuts over the LOCAL clustered node with a controlled drain so
// the cluster keeps forwarding (plan §6.2 B1). Run it on each node in turn
// (the external driver / cluster-setup.sh sequences both); each invocation:
//
//  1. assert peer alive + sync established + HA proto compatible (else
//     ABORT — fall back to image-replace, never drop connections).
//  2. PEER-TAKEOVER-READY precheck BEFORE demoting (else VIP stranding).
//  3. ForceSecondary() to start the drain.
//  4. wait for the STRONG drain predicate (peer PRIMARY, local VRRP
//     BACKUP/no-VIPs, rg_active false, sync clean) — NOT merely weight-0.
//  5. single-node STOP->FLIP->START cut on the now-fully-drained node
//     (auto-rollback DISABLED: HA rollback is operator-driven).
//  6. wait for sync to re-establish.
//  7. ResetFailover() to rejoin normal election (the natural failback is
//     the controlled-promotion forward-verify — the upgraded node forwards
//     only once promoted; the external driver runs the iperf3 forward
//     check post-promotion via make test-failover, never while passive).
//
// If the drain predicate cannot be met within the deadline, ABORT WITHOUT
// cutting — the node is still forwarding, so no harm.
func RunRolling(r *Runner, cfg Config) error {
	r.resetCommittedCut()
	// Acquire the host-wide upgrade lock at the rolling-driver ENTRY and
	// hold it through rejoin (#1965, plan §5). This covers the whole
	// window — peer-check + ForceSecondary + the drain wait + the cut +
	// the rejoin — not just the inner r.Run(). The inner r.Run() is
	// invoked with LockAlreadyHeld so it does NOT re-flock the same file
	// (a second flock on a fresh fd of the same path returns EWOULDBLOCK
	// and would abort the rolling upgrade). Release on every exit path.
	h, err := acquireUpgradeLock("upgrade --rolling", "")
	if err != nil {
		return fmt.Errorf("upgrade --rolling: %w", err)
	}
	defer func() { _ = h.Release() }()

	cl, err := newRollingCluster(cfg.Unit)
	if err != nil {
		return fmt.Errorf("upgrade --rolling: %w", err)
	}
	return RunWithSignalGuard(r.logf, func(g *SignalGuard) error {
		return runRollingWith(r, cl, RollingConfig{RejoinDeadline: cfg.RejoinDeadline, SignalGuard: g})
	})
}

// RunRollingRollback performs the HA per-node rollback with the same
// host-wide lock and cluster-control surface as RunRolling.
func RunRollingRollback(r *Runner, cfg Config, target string) error {
	r.resetCommittedCut()
	h, err := acquireUpgradeLock("upgrade --rollback --rolling", target)
	if err != nil {
		return fmt.Errorf("upgrade --rollback --rolling: %w", err)
	}
	defer func() { _ = h.Release() }()

	cl, err := newRollingCluster(cfg.Unit)
	if err != nil {
		return fmt.Errorf("upgrade --rollback --rolling: %w", err)
	}
	return RunWithSignalGuard(r.logf, func(g *SignalGuard) error {
		return runRollingRollbackWith(r, cl, RollingConfig{RejoinDeadline: cfg.RejoinDeadline, SignalGuard: g}, target)
	})
}

// exeMatchesVersion reports whether exe resolves to versions/<ver>/xpfd.
func (r *Runner) exeMatchesVersion(exe, ver string) bool {
	if exe == "" || ver == "" {
		return false
	}
	want := filepath.Clean(filepath.Join(r.versionDir(ver), "xpfd"))
	if filepath.Clean(exe) == want {
		return true
	}
	if evalExe, err := filepath.EvalSymlinks(exe); err == nil {
		if evalWant, werr := filepath.EvalSymlinks(want); werr == nil {
			return evalExe == evalWant
		}
	}
	return false
}

// rollingRollbackNeedsDrain reports whether runRollingRollbackWith must run the
// pre-demotion cluster preflight and ForceSecondary drain before invoking
// RollbackTo (#19289).
//
//   - Fresh rollback (StateInit): ALWAYS drain — the local node is live and
//     may own primary RGs.
//   - Parked HA forward cut (StateStopped / StateFlipped) or resumed rollback
//     (StateRollingBack):
//     1. When the unit is stopped (RunningUnitExe empty / ENOENT), local gRPC
//     is unreachable and the node is not forwarding, so skip pre-demotion
//     cluster RPCs and drain.
//     2. When the unit IS running:
//   - If StateStopped and the running binary is PreviousVersion (operator
//     or reboot restarted the known-good daemon), run the full pre-demotion
//     preflight and drain.
//   - Otherwise, query the fail-closed LocalAllSecondary() predicate. Any
//     local gRPC error FAILS CLOSED (never stop an uninspected running
//     daemon that could be forwarding primary traffic; direct the operator
//     to inspect and explicitly `systemctl stop <unit>.service` first).
//   - Only when LocalAllSecondary() explicitly confirms the peer is alive
//     and owns every non-disabled RG while local is SECONDARY/SECONDARY_HOLD
//     (or DISABLED) may we skip pre-demotion SyncEstablished/ForceSecondary
//     drain; any PRIMARY, UNKNOWN, LOST, empty-RG, or dead-peer state runs
//     the full pre-demotion preflight and drain.
func rollingRollbackNeedsDrain(r *Runner, cl RollingCluster, j *Journal) (bool, error) {
	if j == nil || j.State == StateInit {
		return true, nil
	}
	if !isParkedForwardRollbackState(j.State) && j.State != StateRollingBack {
		return true, nil
	}
	exe, err := r.cfg.Sys.RunningUnitExe(r.cfg.Unit)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// MainPID exited between systemctl show and /proc/<pid>/exe
			// readlink: the unit is not running.
			r.logf("rolling rollback: %s journal (%s -> %s); unit process exited while inspecting state, skipping pre-demotion cluster drain",
				j.State, j.TargetVersion, j.PreviousVersion)
			return false, nil
		}
		return false, fmt.Errorf("inspect unit state before %s rollback recovery: %w", j.State, err)
	}
	if exe == "" {
		r.logf("rolling rollback: %s journal (%s -> %s); unit is stopped, skipping pre-demotion cluster drain",
			j.State, j.TargetVersion, j.PreviousVersion)
		return false, nil
	}
	if j.State == StateStopped && r.exeMatchesVersion(exe, j.PreviousVersion) {
		r.logf("rolling rollback: parked %s forward journal (%s -> %s); unit is running previous version %s, running pre-demotion cluster drain first",
			j.State, j.TargetVersion, j.PreviousVersion, j.PreviousVersion)
		return true, nil
	}
	passive, perr := cl.LocalAllSecondary()
	if perr != nil {
		return false, fmt.Errorf("cannot verify HA state of running daemon (%s) while recovering %s journal (%s -> %s): %w; refusing to stop an uninspected running daemon that may be forwarding primary traffic — verify the peer owns all redundancy groups, stop the wedged unit (`systemctl stop %s.service`), and re-run `xpfd upgrade --rollback --rolling`",
			exe, j.State, j.TargetVersion, j.PreviousVersion, perr, r.cfg.Unit)
	}
	if passive {
		if err := checkNotKernelUpgradeHeld("", cl); err != nil {
			return false, err
		}
		r.logf("rolling rollback: %s journal (%s -> %s); local node is explicitly confirmed secondary with peer primary on every RG, skipping pre-demotion cluster drain",
			j.State, j.TargetVersion, j.PreviousVersion)
		return false, nil
	}
	r.logf("rolling rollback: %s journal (%s -> %s); running daemon is not confirmed secondary on every RG, running pre-demotion cluster drain first",
		j.State, j.TargetVersion, j.PreviousVersion)
	return true, nil
}

// runRollingRollbackWith is the testable HA rollback core. It performs the
// rollback-specific restorable/snapshot/envelope gate before demoting the
// local node, then mirrors the forward rolling sequence around the destructive
// rollback cut. When adopting a parked post-STOP HA forward journal
// (StateStopped / StateFlipped) or resuming a stopped StateRollingBack
// journal (#19289), pre-demotion cluster RPCs and drain are skipped unless a
// running daemon still owns primary RGs.
func runRollingRollbackWith(r *Runner, cl RollingCluster, rc RollingConfig, target string) error {
	r.resetCommittedCut()
	rc.withDefaults()
	if err := r.cfg.checkStartHealthDeadline("rolling rollback"); err != nil {
		return err
	}
	if err := rc.checkRejoinDeadline("rolling rollback"); err != nil {
		return err
	}

	// The pre-demote refusal gates run here, before ForceSecondary: the
	// rollback plan gate plus the peer/sync/compat/readiness gates below.
	// (RollbackTo re-runs the plan/envelope gate after the drain; fresh-plan
	// refusals there fail back via the sentinel — see the post-drain call.)
	plan, j, err := r.rollbackInvocationPlan(target, true)
	if err != nil {
		return fmt.Errorf("rolling rollback: %w", err)
	}

	needsDrain, err := rollingRollbackNeedsDrain(r, cl, j)
	if err != nil {
		return fmt.Errorf("rolling rollback: %w", err)
	}
	if needsDrain {
		alive, err := cl.PeerAlive()
		if err != nil {
			return fmt.Errorf("rolling rollback: check peer alive: %w", err)
		}
		if !alive {
			return fmt.Errorf("rolling rollback: peer is not alive — refusing to drain the only forwarding node; bring the peer up first")
		}
		synced, err := cl.SyncEstablished()
		if err != nil {
			return fmt.Errorf("rolling rollback: check session sync: %w", err)
		}
		if !synced {
			return fmt.Errorf("rolling rollback: session sync not established — draining now would drop connections; aborting")
		}
		if err := checkNotKernelUpgradeHeld("rolling rollback", cl); err != nil {
			return err
		}
		// #14991: the rollback TARGET binary (versions/<to>/xpfd) is the build
		// that must interoperate with the still-running peer after the cut —
		// not the currently running local daemon the legacy checks below
		// describe. Refuse before demotion when the target cannot prove
		// compatibility, or when the peer's versions cannot be read cleanly.
		if err := checkTargetCompatible(r, cl, filepath.Join(r.versionDir(plan.toVersion), "xpfd"), "rolling rollback"); err != nil {
			return err
		}
		compat, err := cl.HAProtocolCompatible()
		if err != nil {
			return fmt.Errorf("rolling rollback: check HA protocol compatibility: %w", err)
		}
		if !compat {
			return fmt.Errorf("rolling rollback: HA protocol is NOT compatible across the running pair; use image-replace")
		}
		syncOK, syncWhy, err := cl.SessionSyncWireCompatible()
		if err != nil {
			return fmt.Errorf("rolling rollback: check session-sync wire compatibility: %w", err)
		}
		if !syncOK {
			return fmt.Errorf("rolling rollback: session-sync WIRE version is NOT compatible with the peer (%s); use image-replace", syncWhy)
		}
		ready, err := cl.PeerTakeoverReady()
		if err != nil {
			return fmt.Errorf("rolling rollback: check peer takeover readiness: %w", err)
		}
		if !ready {
			return fmt.Errorf("rolling rollback: peer is NOT takeover-ready; aborting without draining")
		}

		r.logf("rolling: peer ready; forcing local secondary (rollback drain start)")
		setClusterDrainDeadline(cl, rc.DrainDeadline)
		if err := cl.ForceSecondary(); err != nil {
			return fmt.Errorf("rolling rollback: force secondary: %w", err)
		}
		if err := waitPredicate(rc, false, cl.DrainComplete); err != nil {
			r.logf("rolling: rollback drain predicate not met within %s; resetting failover and aborting", rc.DrainDeadline)
			if resetErr := cl.ResetFailover(); resetErr != nil {
				return fmt.Errorf("rolling rollback: strong drain predicate not satisfied AND failback failed: %w", errors.Join(err, resetErr))
			}
			rejoined, rerr := cl.LocalRejoinComplete()
			if rerr != nil || !rejoined {
				note := ""
				if rerr == nil {
					note = kernelHoldNote(cl)
				}
				return fmt.Errorf("rolling rollback: strong drain predicate not satisfied; failback acknowledged but local rejoin is not confirmed%s: %w", note, err)
			}
			return fmt.Errorf("rolling rollback: strong drain predicate not satisfied; aborted WITHOUT cutting: %w", err)
		}
		r.logf("rolling: rollback drain complete (peer owns RGs, local backup, rg_active=false, sync clean)")
	}

	// RollbackTo re-runs the envelope gate AFTER the drain above (the target
	// binary's --capability-check executes inside validateRollbackPlan), so
	// a transient exec failure refuses here on a healthy drained daemon.
	// Fresh (StateInit) pre-STOP refusals, pre-STOP #16796 signal aborts,
	// and pre-STOP uncommitted saveJournal failures all wrap
	// errRollbackRefusedBeforeStop so the driver fails back (#12175, #19397);
	// genuine failures at/after STOP or during a ROLLINGBACK/parked-forward
	// resume stay passive for inspection (MINOR-3). A committed-then-deferred
	// signal is the exception: RollbackTo proved the target is running, so
	// complete sync/rejoin before surfacing it.
	var committedDeferred *rollbackCommittedDeferredError
	if err := r.RollbackTo(plan.toVersion, RollbackOptions{
		ClusterCoordinated: true,
		LockAlreadyHeld:    true,
		SignalGuard:        rc.SignalGuard,
	}); err != nil {
		if needsDrain && errors.Is(err, errRollbackRefusedBeforeStop) {
			r.logf("rolling rollback: refused before STOP; resetting failover and aborting")
			return failbackAfterRollbackRefusal(cl, err)
		}
		if errors.As(err, &committedDeferred) {
			r.logf("rolling rollback: single-node rollback committed before deferred signal; completing rejoin before honouring it")
		} else {
			return fmt.Errorf("rolling rollback: single-node rollback failed (inspect the drained node): %w", err)
		}
	}

	if err := waitPredicate(RollingConfig{
		DrainDeadline: rc.RejoinDeadline,
		PollInterval:  rc.PollInterval,
		progress: newWaitProgress(r.logf, "rolled-back node re-establishing session sync",
			"sync-established", rc.RejoinDeadline, rc.ProgressInterval),
	}, true, cl.SyncEstablished); err != nil {
		return fmt.Errorf("rolling rollback: rolled-back node did not re-establish session sync within %s: %w", rc.RejoinDeadline, err)
	}
	r.logf("rolling: rolled-back node re-synced")
	if err := rejoinAndConfirm(cl, rc.RejoinDeadline, rc.PollInterval, r.logf, rc.ProgressInterval); err != nil {
		return fmt.Errorf("rolling rollback: local node did not rejoin election after rollback within %s: %w", rc.RejoinDeadline, err)
	}
	r.logf("rolling: local node rejoined election, confirmed for every configured RG; rollback complete for this node")
	if committedDeferred != nil {
		return committedDeferred
	}
	return nil
}

// failbackAfterPreStopRefusal releases the rolling drain when Runner.Run
// rejects a cut before attempting STOP. ResetFailover is only an
// acknowledgement; read the per-RG rejoin predicate back before reporting
// the node recovered. Errors after STOP deliberately do not use this path:
// those leave the node secondary for operator inspection.
func failbackAfterPreStopRefusal(cl RollingCluster, cause error) error {
	return failbackAfterRefusal(cl, cause, "single-node cut")
}

// failbackAfterRollbackRefusal is the twin of failbackAfterPreStopRefusal
// with rollback wording: the shared helper says "cut", which mislabels a
// rollback refusal in the operator text.
func failbackAfterRollbackRefusal(cl RollingCluster, cause error) error {
	return failbackAfterRefusal(cl, cause, "single-node rollback")
}

// checkNotKernelUpgradeHeld refuses a drain/cut before ForceSecondary when the
// local node is under the node-global kernel-upgrade election hold (#19519).
// Fails closed on transport/read errors.
func checkNotKernelUpgradeHeld(op string, cl RollingCluster) error {
	prefix := ""
	if op != "" {
		prefix = op + ": "
	}
	held, reason, err := cl.KernelUpgradeHeld()
	if err != nil {
		return fmt.Errorf("%scheck kernel-upgrade election hold: %w", prefix, err)
	}
	if held {
		if reason == "" {
			reason = "kernel-upgrade election hold active"
		}
		return fmt.Errorf("%slocal node is held secondary by kernel-upgrade election hold (%s) — refusing to proceed while kernel promotion/recovery is unresolved", prefix, reason)
	}
	return nil
}

// kernelHoldNote returns a diagnostic suffix when a failed LocalRejoinComplete
// readback is explained by an active (preserved) kernel-upgrade election hold.
func kernelHoldNote(cl RollingCluster) string {
	held, reason, err := cl.KernelUpgradeHeld()
	if err != nil || !held {
		return ""
	}
	if reason == "" {
		reason = "kernel-upgrade election hold active"
	}
	return fmt.Sprintf(" (kernel-upgrade election hold active and preserved: %s)", reason)
}

func failbackAfterRefusal(cl RollingCluster, cause error, what string) error {
	if resetErr := cl.ResetFailover(); resetErr != nil {
		return fmt.Errorf("rolling: %s refused before STOP AND "+
			"failback (ResetFailover) FAILED — node may remain held secondary: %w",
			what, errors.Join(cause, resetErr))
	}
	rejoined, readbackErr := cl.LocalRejoinComplete()
	if readbackErr != nil || !rejoined {
		joined := cause
		if readbackErr != nil {
			joined = errors.Join(cause, readbackErr)
		}
		note := ""
		if readbackErr == nil {
			note = kernelHoldNote(cl)
		}
		return fmt.Errorf("rolling: %s refused before STOP; failback "+
			"acknowledged but local rejoin is not confirmed (local-rejoined=%v "+
			"readback-error=%v)%s: %w", what, rejoined, readbackErr, note, joined)
	}
	return fmt.Errorf("rolling: %s refused before STOP; failback "+
		"confirmed by per-RG readback: %w", what, cause)
}

// runRollingWith is the testable core (cluster + timing injected). It does
// NOT acquire the upgrade lock — its only caller, RunRolling, holds it for
// the whole rolling window, and the inner r.Run() it invokes runs with
// LockAlreadyHeld so it does not re-flock (#1965).
func runRollingWith(r *Runner, cl RollingCluster, rc RollingConfig) (err error) {
	r.resetCommittedCut()
	var committedDeferred *cutCommittedDeferredError
	rejoinConfirmed := false
	defer func() {
		if err != nil && !rejoinConfirmed {
			r.resetCommittedCut()
		}
	}()
	rc.withDefaults()
	logf := r.logf
	if err := r.cfg.checkStartHealthDeadline("rolling"); err != nil {
		return err
	}
	if err := rc.checkRejoinDeadline("rolling"); err != nil {
		return err
	}

	// 1. Preconditions. Any failure aborts WITHOUT touching the dataplane.
	alive, err := cl.PeerAlive()
	if err != nil {
		return fmt.Errorf("rolling: check peer alive: %w", err)
	}
	if !alive {
		return fmt.Errorf("rolling: peer is not alive — refusing to drain the only " +
			"forwarding node; upgrade via image-replace or bring the peer up first")
	}
	synced, err := cl.SyncEstablished()
	if err != nil {
		return fmt.Errorf("rolling: check session sync: %w", err)
	}
	if !synced {
		return fmt.Errorf("rolling: session sync not established — draining now would " +
			"drop connections; aborting (resolve sync or use image-replace)")
	}
	// #19519 (residual of #15239): refuse a binary rolling upgrade while the
	// local node is under the node-global kernel-upgrade election hold
	// (unpromoted candidate trial or #5682 fail-closed unreadable journal).
	if err := checkNotKernelUpgradeHeld("rolling", cl); err != nil {
		return err
	}
	// #14991: judge the STAGED target binary against the still-running
	// peer, not the running local daemon/CLI pair. Resolve the same pinned
	// staged generation Runner.Run will copy from; an unresolvable source
	// or an unprovable target fails closed before any demotion.
	if err := checkStagedTargetCompatible(r, cl); err != nil {
		return err
	}
	compat, err := cl.HAProtocolCompatible()
	if err != nil {
		return fmt.Errorf("rolling: check HA protocol compatibility: %w", err)
	}
	if !compat {
		return fmt.Errorf("rolling: HA protocol is NOT compatible across " +
			"the running pair — this release is not rolling-upgradable; use " +
			"image-replace (Path C) with documented connection loss")
	}

	// #9037: the session-sync half of the compatibility check. The interface
	// has DECLARED this method since #7990 and the comment above says the
	// session-sync half "is SessionSyncWireCompatible below" — but nothing in
	// this function ever called it. Only the kernel-drain sibling
	// (kernel_drain.go) gated on it, so binary rolling drained into a peer
	// that may be unable to decode this node's session frames.
	//
	// A drain hands the RGs to the peer. If the peer cannot decode the
	// sessions, that handover drops every established flow while heartbeat,
	// election and failover all keep working — the cluster looks healthy and
	// the loss is discovered at the failover, not here.
	//
	// It MUST run before ForceSecondary below: a gate that fires after the
	// demotion has already cut the connections it exists to protect.
	syncOK, syncWhy, err := cl.SessionSyncWireCompatible()
	if err != nil {
		return fmt.Errorf("rolling: check session-sync wire compatibility: %w", err)
	}
	if !syncOK {
		return fmt.Errorf("rolling: session-sync WIRE version is NOT compatible with "+
			"the peer (%s) — draining would hand the RGs to a node that cannot "+
			"receive this node's sessions, dropping every established flow while "+
			"the cluster still looks healthy; use image-replace (Path C) with "+
			"documented connection loss", syncWhy)
	}

	// #15186 (D05-01): if the staged version is already live and committed
	// with byte-identical binaries, there is no cut to drain for. Check
	// BEFORE ForceSecondary so a bare rolling re-run does not fail the node
	// over for nothing. A non-nil error here is a refusal (different bytes
	// / unprovable identity) and likewise precedes any demotion.
	if done, err := r.alreadyAtStagedVersion(); err != nil {
		return err
	} else if done {
		logf("rolling: already at staged version; nothing to do")
		return nil
	}

	// 2. Peer-takeover-ready precheck BEFORE demoting (else VIP stranding).
	ready, err := cl.PeerTakeoverReady()
	if err != nil {
		return fmt.Errorf("rolling: check peer takeover readiness: %w", err)
	}
	if !ready {
		return fmt.Errorf("rolling: peer is NOT takeover-ready (health / interface " +
			"monitors / hold) — demoting now would strand VIPs; aborting without " +
			"draining (local node still forwarding)")
	}
	// 3. Start the drain.
	logf("rolling: peer ready; forcing local secondary (drain start)")
	setClusterDrainDeadline(cl, rc.DrainDeadline)
	if err := cl.ForceSecondary(); err != nil {
		return fmt.Errorf("rolling: force secondary: %w", err)
	}

	// 4. Wait for the STRONG drain predicate. The local daemon is still up
	//    here, so a predicate error is NOT expected — fail fast (the abort
	//    direction below is safe: we have not cut yet, node still forwards).
	if err := waitPredicate(rc, false, cl.DrainComplete); err != nil {
		// Drain incomplete: fail back so we don't leave the node half-drained,
		// then abort. #5845: the ResetFailover (failback) error MUST NOT be
		// discarded. ForceSecondary above already DEMOTED the local node; if the
		// failback FAILS, the node may remain FORCE-DEMOTED with peer takeover
		// unproven — it is NOT "still forwarding", and claiming so hides a
		// possible both-nodes-secondary outage. Report BOTH failures and warn the
		// node may be STRANDED DEMOTED so an operator investigates, mirroring the
		// kernel-roll drain path (kernel_drain.go). Only when the failback
		// SUCCEEDS is the "aborted without cutting, node still forwarding" claim
		// true — keep it for that case.
		logf("rolling: drain predicate not met within %s; resetting failover and aborting", rc.DrainDeadline)
		if resetErr := cl.ResetFailover(); resetErr != nil {
			return fmt.Errorf("rolling: strong drain predicate not satisfied within %s "+
				"(peer-primary / local-VRRP-backup / rg_active-false / sync-clean) AND "+
				"failback (ResetFailover) FAILED — node may be STRANDED DEMOTED "+
				"(force-secondary not undone, peer takeover unproven); operator attention "+
				"needed: %w", rc.DrainDeadline, errors.Join(err, resetErr))
		}
		// #9038: a nil ResetFailover is an ACKNOWLEDGEMENT, not an observation.
		// The reset clears ManualFailover and re-runs the election; whether this
		// node reclaims the RG depends on the peer's position, so with a healthy
		// peer legitimately holding it the reset returns nil and the node stays
		// SECONDARY. Measured on the real cluster.Manager: peer alive, peer
		// owning the RG at the stronger position -> ResetFailover()==nil and
		// IsLocalPrimary()==false. Claiming "node still forwarding" there tells
		// the operator the opposite of the truth, and RejoinAndConfirm in this
		// same package already says a nil reset is not that proof.
		//
		// Read it back with the SAME predicate the rejoin path trusts, once and
		// without polling: this is an abort, and adding a deadline here would
		// make a failing path slower and able to hang.
		rejoined, rerr := cl.LocalRejoinComplete()
		if rerr != nil || !rejoined {
			note := ""
			if rerr == nil {
				note = kernelHoldNote(cl)
			}
			return fmt.Errorf("rolling: strong drain predicate not satisfied within %s "+
				"(peer-primary / local-VRRP-backup / rg_active-false / sync-clean); "+
				"failback was ACKNOWLEDGED but this node has NOT resumed ownership of "+
				"every redundancy group (local-rejoined=%v readback-error=%v)%s — it is "+
				"NOT forwarding for at least one RG and operator attention is needed: %w",
				rc.DrainDeadline, rejoined, rerr, note, err)
		}
		return fmt.Errorf("rolling: strong drain predicate not satisfied within %s "+
			"(peer-primary / local-VRRP-backup / rg_active-false / sync-clean); "+
			"aborted WITHOUT cutting (node still forwarding, CONFIRMED by per-RG "+
			"readback): %w", rc.DrainDeadline, err)
	}
	logf("rolling: drain complete (peer owns RGs, local backup, rg_active=false, sync clean)")

	// 5. Single-node cut on the fully-drained node. Auto-rollback is
	//    DISABLED: HA rollback is operator-driven (plan §8 inv. 8).
	//    LockAlreadyHeld: RunRolling holds the host-wide upgrade lock for
	//    the whole rolling window, so the inner cut must NOT re-flock the
	//    same file (it would EWOULDBLOCK and abort) — #1965.
	//    ClusterCoordinated: this node was just drained to its peer (steps
	//    3-4 above), so the per-node cut is sanctioned even on a clustered
	//    node — it bypasses the #5284 pre-STOP cluster gate that refuses a
	//    BARE standalone cut on a member with /etc/xpf/node-id present.
	if cutErr := r.Run(Options{SkipStartHealthRollback: true, LockAlreadyHeld: true, ClusterCoordinated: true, SignalGuard: rc.SignalGuard}); cutErr != nil {
		if errors.As(cutErr, &committedDeferred) {
			logf("rolling: single-node cut committed before deferred signal; completing rejoin before honouring it")
		} else {
			var beforeStop *cutBeforeStopError
			if errors.As(cutErr, &beforeStop) {
				logf("rolling: single-node cut refused before STOP; resetting failover and aborting")
				return failbackAfterPreStopRefusal(cl, cutErr)
			}
			return fmt.Errorf("rolling: single-node cut failed (HA rollback is "+
				"operator-driven — inspect the node, or run `xpfd upgrade --rollback --rolling` to roll back): %w", cutErr)
		}
	}

	// 6. Wait for sync to re-establish on the upgraded node. The cut just
	//    restarted xpfd, so the local gRPC socket is unavailable for the
	//    first few seconds (connection refused) — that is the EXPECTED
	//    transient, not a failure. Tolerate predicate errors and keep
	//    polling until RejoinDeadline; only the deadline (with the last
	//    observed error) aborts. Without this, the first dial failure
	//    short-circuits the wait and the RejoinDeadline tolerance is never
	//    used (false-negative abort while the daemon is healthily starting).
	if err := waitPredicate(RollingConfig{
		DrainDeadline: rc.RejoinDeadline,
		PollInterval:  rc.PollInterval,
		progress: newWaitProgress(logf, "upgraded node re-establishing session sync",
			"sync-established", rc.RejoinDeadline, rc.ProgressInterval),
	}, true, cl.SyncEstablished); err != nil {
		return fmt.Errorf("rolling: upgraded node did not re-establish session sync "+
			"within %s — leaving it secondary; operator should verify, then recover "+
			"with `xpfd upgrade kernel rejoin` once it is primed: %w", rc.RejoinDeadline, err)
	}
	logf("rolling: upgraded node re-synced")

	// 7. Rejoin election (failback) and CONFIRM it before reporting the cut
	//    complete (#6557). ResetFailover only REQUESTS the reset, per RG; a
	//    call that returned nil is not proof any RG left the ForceSecondary
	//    drain, and a client that could not enumerate an RG never issued its
	//    reset at all. Step 6's SyncEstablished does not close that gap:
	//    PeerAlive and SyncEstablished are GLOBAL predicates that hold while
	//    an individual RG is still held at weight 0.
	//
	//    Left unconfirmed, a reset that is ACKed but not effected (e.g. a
	//    post-upgrade interface monitor pinning an RG at weight 0) leaves this
	//    node silently ineligible; the external driver advances to the peer,
	//    whose ForceSecondary then leaves that RG with NO PRIMARY ON EITHER
	//    NODE until the peer's DrainDeadline expires.
	//
	//    The shared rejoinAndConfirm state machine supplies the #5138
	//    readback; the exported RejoinAndConfirm used by the LANE-1 kernel
	//    roll wraps the same core with its drain polling cadence. This path
	//    supplies RollingConfig.PollInterval, keeping both rolling waits
	//    on one definition of "rejoined", which the external driver's
	//    never-both-down gate depends on.
	//
	//    The forward-verify is the natural post-promotion check the external
	//    driver runs (controlled promotion, never while passive).
	if err := rejoinAndConfirm(cl, rc.RejoinDeadline, rc.PollInterval, logf, rc.ProgressInterval); err != nil {
		if errors.Is(err, errKernelUpgradeHoldPreserved) {
			return fmt.Errorf("rolling: local node did not rejoin election after the cut "+
				"within %s — leaving it secondary with the kernel-upgrade election hold "+
				"preserved; the driver MUST NOT advance to the peer; inspect "+
				"`show chassis cluster status` and complete or abort the active "+
				"kernel-upgrade hold before rejoining: %w",
				rc.RejoinDeadline, err)
		}
		return fmt.Errorf("rolling: local node did not rejoin election after the cut "+
			"within %s — leaving it secondary; the driver MUST NOT advance to the peer "+
			"(draining it would leave a redundancy group with no primary on either "+
			"node); recover with `xpfd upgrade kernel rejoin` once it is primed: %w",
			rc.RejoinDeadline, err)
	}
	rejoinConfirmed = true
	logf("rolling: local node rejoined election, confirmed for every configured RG; " +
		"cut complete for this node")
	if committedDeferred != nil {
		return committedDeferred
	}
	return nil
}

// waitPredicate polls pred until it returns true or the deadline elapses.
//
// When tolerateTransientErr is false, the first predicate error aborts
// immediately (fail-fast). When true, a predicate error is treated as
// "not ready yet" — the poll continues until the deadline, and the last
// observed error is surfaced if the deadline elapses without success.
// The tolerant mode is for waits where an error is the EXPECTED transient
// (e.g. polling a gRPC socket that is briefly unavailable while the daemon
// restarts after a cut); the deadline is the backstop that still bounds it.
func waitPredicate(rc RollingConfig, tolerateTransientErr bool, pred func() (bool, error)) error {
	rc.withDefaults()
	end := time.Now().Add(rc.DrainDeadline)
	var lastErr error
	for {
		ok, err := pred()
		switch {
		case err != nil && !tolerateTransientErr:
			return err
		case err != nil:
			lastErr = err // keep polling; treat as not-ready
		case ok:
			return nil
		default:
			// Clean poll, just not ready yet — drop any stale earlier
			// error so a timeout reports the most recent state, not a
			// transient that has since cleared.
			lastErr = nil
		}
		rc.progress.observePredicate(ok, lastErr)
		if time.Now().After(end) {
			if lastErr != nil {
				return fmt.Errorf("predicate not satisfied within %s (last error: %w)", rc.DrainDeadline, lastErr)
			}
			return fmt.Errorf("predicate not satisfied within %s", rc.DrainDeadline)
		}
		// #7424: bound the sleep by the deadline. A raw Sleep(PollInterval)
		// here overshoots `end` by up to one interval, and the deadline check
		// above sits BEFORE the sleep — so a predicate that first becomes true
		// AFTER the deadline was accepted as satisfied within it, and a genuine
		// timeout was reported up to one interval late. This is the third
		// caller of the helper kernel_drain.go already used for the same bug in
		// this package (HelperHealthProbe, #5808).
		sleepBounded(end, rc.PollInterval)
	}
}
