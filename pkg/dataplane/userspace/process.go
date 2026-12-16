package userspace

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/psaab/xpf/pkg/config"
	"golang.org/x/sys/unix"
)

// helperEventSocketPath resolves the event-socket path for a helper config: the
// explicit `event-socket` when the operator set one, else the conventional name
// beside the control socket. Single-sourced in config.UserspaceEventSocketPath
// (#5839, #19556).
func helperEventSocketPath(cfg config.UserspaceConfig) string {
	return config.UserspaceEventSocketPath(cfg.ControlSocket, cfg.EventSocket)
}

func helperReinjectSocketPaths(cfg config.UserspaceConfig) (string, string) {
	return config.UserspaceReinjectSocketPaths(cfg.ControlSocket)
}

// preflightHelperPaths rejects a helper path set that bring-up would have to
// refuse anyway, while the RUNNING generation can still be spared (#5839,
// #19556).
//
// ensureProcessLocked stops generation N before it prepares generation N+1, so
// without a preflight every path fault is paid for with forwarding: the healthy
// helper is killed, socket preparation then fails, and the node is left with no
// dataplane at all. The checks here are exactly the DETERMINISTIC faults —
// reserved state-file, aliased paths across all helper sockets (control,
// session, event, reinject-submit, reinject-complete) and state-file, AF_UNIX
// sun_path length overflow on any bound/connected socket, and a path that
// exists as something other than a Unix socket — none of which stopping the
// helper can change. Everything conditional on the running helper is
// deliberately left to removeStaleUnixSocket after the stop; above all the
// liveness check, since the control socket is live PRECISELY UNTIL we stop the
// helper that owns it.
//
// It fails only on a certain fault. An Lstat error other than "does not exist"
// is inconclusive here and is left to the post-stop path rather than turned into
// a new bring-up failure on a code path that used to have none.
func preflightHelperPaths(cfg config.UserspaceConfig) error {
	// Deterministic fault first: a reserved state-file would have the
	// helper overwrite a gate or identity file on save. Refusing here
	// spares the running generation (see stopForNewGenerationLocked).
	if err := refuseReservedHelperStateFile(cfg.StateFile); err != nil {
		return err
	}
	sessionPath := sessionSocketPathFor(cfg.ControlSocket)
	evtPath := helperEventSocketPath(cfg)
	derivedEvtPath := config.UserspaceEventSocketPath(cfg.ControlSocket, "")
	reinjectSubmit, reinjectComplete := helperReinjectSocketPaths(cfg)
	named := []struct{ name, path string }{
		{"control-socket", cfg.ControlSocket},
		{"session socket", sessionPath},
		{"event socket", evtPath},
		{"reinject submit socket", reinjectSubmit},
		{"reinject complete socket", reinjectComplete},
		{"state-file", cfg.StateFile},
	}
	// When an explicit EventSocket differs from the conventional derived
	// userspace-dp-events.sock beside control-socket, check the derived path too
	// so Go preflight stays aligned with Rust validate_socket_paths (which
	// always derives userspace-dp-events.sock from control-socket).
	extraDerivedEvt := derivedEvtPath != "" && (evtPath == "" || filepath.Clean(evtPath) != filepath.Clean(derivedEvtPath))
	if extraDerivedEvt {
		named = append(named, struct{ name, path string }{"derived event socket", derivedEvtPath})
	}
	for i := 0; i < len(named); i++ {
		if named[i].path == "" {
			continue
		}
		a := filepath.Clean(named[i].path)
		for j := i + 1; j < len(named); j++ {
			if named[j].path == "" {
				continue
			}
			if a == filepath.Clean(named[j].path) {
				return fmt.Errorf("userspace dataplane %s and %s must name distinct paths (both are %s)",
					named[i].name, named[j].name, a)
			}
		}
	}
	// #19556: validate AF_UNIX sun_path lengths for control-socket and every
	// derived companion socket (including Rust's raw rsplit_once spelling) plus
	// any explicit EventSocket override BEFORE tearing down generation N.
	if err := config.ValidateUserspaceDerivedSockets(cfg.ControlSocket); err != nil {
		return fmt.Errorf("userspace dataplane %w", err)
	}
	if cfg.EventSocket != "" {
		if err := config.ValidateUserspaceSocketPathLength("event socket", cfg.EventSocket); err != nil {
			return fmt.Errorf("userspace dataplane %w", err)
		}
	}
	socks := []struct{ kind, path string }{
		{socketKindControl, cfg.ControlSocket},
		{socketKindSession, sessionPath},
		{socketKindEventStream, evtPath},
		{socketKindReinjectSubmit, reinjectSubmit},
		{socketKindReinjectComplete, reinjectComplete},
	}
	if extraDerivedEvt {
		socks = append(socks, struct{ kind, path string }{socketKindEventStream, derivedEvtPath})
	}
	for _, sock := range socks {
		if sock.path == "" {
			continue
		}
		info, err := os.Lstat(sock.path)
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("userspace dataplane %s %s is a %s, not a Unix socket",
				sock.kind, sock.path, describeFileMode(info.Mode()))
		}
	}
	return nil
}

// refuseReservedHelperStateFile rejects a helper state-file that aliases
// reserved reset-gate/identity state (#10769 d05-F6): the helper saves its
// snapshot to this path unconditionally (including on loop exit), so a
// tolerant-smuggled reserved value would overwrite a gate or identity
// file during NORMAL operation, before any wipe runs. Enforced at spawn
// (preflight, so a restart spares the running generation, plus the top
// of the spawn funnel for first bring-up) rather than at config
// resolution: the reset sweeps must still resolve the smuggled path to
// sweep the temps beside it. Empty means "default beside the control
// socket", which is never reserved. Accepted residual (config-only
// model): an intermediate-symlink swap between this check and the
// Rust helper's pathname-based saves defeats it; that needs filesystem
// write, same class as bind-mount/#9013.
func refuseReservedHelperStateFile(stateFile string) error {
	if stateFile == "" || !config.HelperStatePathTouchesReserved(stateFile) {
		return nil
	}
	return fmt.Errorf("userspace dataplane state-file %s aliases reserved reset-gate/identity state; "+
		"the helper would overwrite it on save: fix system dataplane state-file to a non-reserved path", stateFile)
}

// stopForNewGenerationLocked preflights the incoming path set and tears the
// running helper down only once that preflight passes, so a config that cannot
// bring up a new generation leaves the previous one — and its forwarding —
// running (#5839).
// defaultPollMode is the `--poll-mode` value used when none is configured.
// SINGLE SOURCE: both the spawn path and configEqual read it through
// effectivePollMode, so the comparison cannot drift from the argv (#8899).
const defaultPollMode = "busy-poll"

func (m *Manager) stopForNewGenerationLocked(cfg config.UserspaceConfig) error {
	if err := preflightHelperPaths(cfg); err != nil {
		return fmt.Errorf("refusing to restart userspace dataplane helper, "+
			"previous generation left running: %w", err)
	}
	m.stopForRestartLocked()
	return nil
}

// clearStaleSteeringRows deletes every row in the pinned userspace_sessions map.
//
// #9770: the first-enable flush used to do this after the helper had already published
// live sessions, deleting their steering rows. At helper-spawn time no row can be live —
// the previous generation is reaped (crash: supervisor Wait; stop: done-wait; plus the
// live-listener refusal above the call site) and the new one does not exist yet (the call
// precedes cmd.Start) — so every row is previous-incarnation stale. TRUE ORDERING
// REQUIREMENT: before the first apply_snapshot reaches the helper; before-cmd.Start is the
// enforced stronger form. The same function serves the post-stop closer
// (drainAndClearSteeringRowsLocked), whose fence proof lives there.
//
// A nil map (test-only: production Load precedes every spawn) logs at debug and returns 0.
// Best-effort like the loop it replaces: the count is deletion ATTEMPTS, not verified
// deletions. Returns rows deleted.
//
// #18696: the walk is walkDeleteBPFKeys, which reads the next key before deleting the
// current one. The loop it replaces deleted and then asked for the key after the deleted
// key, which restarts the kernel's walk from bucket 0 of this 8,388,608-bucket map on
// every row: 225 s for 50,002 rows at a helper respawn, with transit dead throughout.
func clearStaleSteeringRows(usMap *ebpf.Map) (deleted int) {
	if usMap == nil {
		slog.Debug("userspace: no steering map handle; nothing to clear")
		return 0
	}
	deleted, _ = walkDeleteBPFKeys(usMap, nil)
	return deleted
}

// drainAndClearSteeringRowsLocked reclaims steering rows orphaned by a proven full stop,
// but ONLY before this helper generation ever enabled (see below). Callers: every Go
// emitter of set_forwarding_state armed=false — SetForwardingArmed, PrepareLinkCycle's
// stop_workers, disarmBeforeUnsupportedPublishLocked, syncDesiredForwardingStateLocked
// (disarm arm only), disarmSnapshotProtocolFailureLocked — each immediately after its
// RPC succeeds (on any stop failure the caller skips this: the stop is uncertain and
// rows may be live). A future sixth emitter must call this too; see the census note.
//
// Why gated on never-enabled (#9770 PR review): post-enable, disarm-orphaned REDIRECT
// rows are load-bearing for recovery — the re-armed helper has no authority for them,
// so a lingering row forces the next packet into re-adjudication (policy runs, session
// reinstalls), while a deleted one misses to the kernel with no filter and no reinstall.
// Clearing post-enable would trade today's lingering-row recovery for permanent bypass
// on dead-session host-bound flows — the original defect in a new form. Pre-enable there
// is no recovery role (nothing ever forwarded in this generation) and the removed
// enable-time flush used to reclaim exactly these rows, so the closer preserves today's
// pre-enable behavior while fixing live-row deletion. Post-enable it is a no-op by
// design (parity: today's consumed gate covers post-enable disarms no better).
// Fence: m.mu is held (all callers); this takes m.sessionMu, draining every session
// send (all production sends serialize on it), and then pings the session socket — the
// helper serves that socket synchronously in accept order over a FIFO backlog, so the
// ping's ack proves every prior-sent request completed before the clear. Post-clear sends
// resolve defaulted maps and no-op their publishes (entries they insert are live authority
// the next bringup replays). Re-arm/rebind take m.mu and cannot publish concurrently.
// Lock order m.mu -> sessionMu is safe: every sessionMu holder releases it before taking
// m.mu. The disarm/stop RPC itself runs BEFORE sessionMu is taken, so session sync never
// stalls across worker joins; this hold is a ping RTT plus a map walk.
// Failure semantics: a drain (ping) failure or nil map skips the clear with a warning and
// returns nil — best-effort reclamation that never deletes on uncertainty and never fails
// the primary operation. Orphans from a failed stop linger until the next successful
// disarm/stop or spawn, which clears them under a re-established fence.
//
// Census note: the five call sites above are, as of this writing, every Go emitter of a
// full stop (set_forwarding_state armed=false, stop_workers). A new emitter that stops
// workers and clears authority must call this after its RPC succeeds, or pre-enable
// orphans from its path linger until the next spawn. There is no textual census test —
// the set_forwarding_state emitters are already enumerated (with lease gating) in the
// #6871 comment at syncDesiredForwardingStateLocked; keep the two lists in sync.
func (m *Manager) drainAndClearSteeringRowsLocked(reason string) {
	if m.initialCtrlCleanupDone {
		slog.Debug("userspace: helper generation already enabled; keeping disarm-orphaned rows for failback recovery",
			"reason", reason)
		return
	}
	usMap := m.bpfShim.Map(mapNameUserspaceSessions)
	if usMap == nil {
		slog.Debug("userspace: no steering map handle; nothing to clear", "reason", reason)
		return
	}
	if m.sessionSocketPath() != "" {
		m.sessionMu.Lock()
		defer m.sessionMu.Unlock()
		// #9629: this ping is served off-lock (the session allowlist serves
		// ping without ServerState), so the fence holds even mid-apply — no
		// 10s wedge stalling the session thread behind snapshot application.
		ping := ControlRequest{Type: "ping", SuppressStatus: true}
		if err := m.requestSessionSyncLocked(ping); err != nil {
			slog.Warn("userspace: session drain failed; keeping possibly-orphaned steering rows",
				"reason", reason, "err", err)
			return
		}
	}
	if deleted := clearStaleSteeringRows(usMap); deleted > 0 {
		slog.Info("userspace: reclaimed orphaned steering rows after full stop",
			"reason", reason, "deleted", deleted)
	}
}

// ensureXSKBoundNAPIBootstrapLocked runs the load-bearing NAPI fill-ring
// bootstrap (bootstrapNAPIQueuesLocked, see process_napi.go) for the current
// helper generation the first time that generation's status reports every
// registered binding bound (#18707). The status path calls it; it fires at
// most once per generation, so a new spawn re-arms it simply by allocating a
// new procGen.
//
// It replaces a timer that fired a fixed 3s after spawn. The probes exist to
// give each bound queue one hardware RX event, so NAPI consumes the fill ring
// the helper primed BEFORE bind and posts its zero-copy WQEs (mlx5). A probe
// that lands before its queue is bound is wasted, and one that lands long
// after it buys nothing but outage. "Every binding bound" is the earliest
// moment at which all of them are useful, which a fixed delay could only
// approximate: on a crash restart the 3s timer expired well after the
// sockets were bound, and on a slow bind it could fire before them.
//
// Not rate-limited, unlike bootstrapNAPIQueuesAsyncLocked: the 2s debounce
// there could swallow this one when the ctrl-enable prewarm fired a moment
// earlier, while some bindings were still unbound — leaving exactly the
// late-bound queues unprobed. The prewarm skips its own bootstrap in a pass
// that triggers this one, so the two do not double up.
//
// Arming it retires this generation's partial-bind floor
// (ensurePartialBindNAPIBootstrapFloorLocked): once every binding is bound
// there is nothing left for the floor to cover.
//
// The returned channel closes when the callback finishes; production ignores
// it.
func (m *Manager) ensureXSKBoundNAPIBootstrapLocked() <-chan struct{} {
	m.napiFloorBootstrapGen = m.procGen
	return m.armNAPIBootstrapOnceLocked(&m.napiBoundBootstrapGen, "xsk-bound")
}

// napiPartialBindFloor is how long a generation that has bound SOME of its
// bindings waits for the rest before its bound queues get their probe anyway.
const napiPartialBindFloor = 2 * time.Second

// ensurePartialBindNAPIBootstrapFloorLocked restores the floor the old 3s
// spawn timer gave (#18707 review): a post-bind probe for every generation
// that binds anything, even one that never binds EVERY binding. Without it a
// binding stuck registered-but-unbound (an EBUSY fail-closed shared-owner
// group, a queue that never binds) means the all-bound bootstrap never fires;
// the one-shot ctrl-enable prewarm usually lands before the healthy queues
// bind; and ctrl still enables, because it gates on registered+armed, not
// bound. A bound queue whose fill ring NAPI never consumed is then a silent
// per-queue black hole that the box-wide RX liveness check cannot see among
// live queues.
//
// The status path calls it on every pass in which some but not all bindings
// are bound. The first such pass of a generation stamps napiFirstBoundAt; the
// first pass at least napiPartialBindFloor later arms the probe, once per
// generation. That is no later than the old timer for the bound queues (spawn
// + 3s; the first bind lands within a second of spawn), and the healthy path
// never reaches it: all-bound arms its own bootstrap and retires this one. If
// the stuck binding binds later, the all-bound bootstrap still fires for it.
//
// Probing per interface as each interface finishes binding would let a stuck
// binding never delay the healthy interfaces' probe at all, but the probe
// path selects configured interface names (RETH and VLAN units) that it does
// not map to a binding's physical ifindex; the floor keeps the guarantee
// without adding that mapping.
func (m *Manager) ensurePartialBindNAPIBootstrapFloorLocked(anyBound bool, now time.Time) <-chan struct{} {
	if !anyBound || m.proc == nil || m.procGen == 0 {
		done := make(chan struct{})
		close(done)
		return done
	}
	if m.napiFirstBoundGen != m.procGen {
		m.napiFirstBoundGen = m.procGen
		m.napiFirstBoundAt = now
	}
	if now.Sub(m.napiFirstBoundAt) < napiPartialBindFloor {
		done := make(chan struct{})
		close(done)
		return done
	}
	return m.armNAPIBootstrapOnceLocked(&m.napiFloorBootstrapGen, "partial-bind-floor")
}

// armNAPIBootstrapOnceLocked arms one generation-fenced NAPI bootstrap and
// records it in *firedGen, so each caller's bootstrap fires at most once per
// generation.
//
// The callback captures the generation fence (procGen + proc/procSup
// identity) while m.mu is held and re-checks it under the same lock before
// submitting any probe, so a callback for a generation that exited in between
// is a no-op even when a replacement helper already owns m.proc (#10436).
// procGen 0 is the never-spawned value (startHelperSupervisorLocked allocates
// >= 1 for every spawn), so there is no generation to bind it to. The returned
// channel closes when the callback finishes.
func (m *Manager) armNAPIBootstrapOnceLocked(firedGen *uint64, reason string) <-chan struct{} {
	done := make(chan struct{})
	if m.proc == nil || m.procGen == 0 || *firedGen == m.procGen {
		close(done)
		return done
	}
	*firedGen = m.procGen
	procGen, proc, procSup := m.procGen, m.proc, m.procSup
	go func() {
		defer close(done)
		m.mu.Lock()
		defer m.mu.Unlock()
		if !m.napiBootstrapGenerationCurrentLocked(procGen, proc, procSup) {
			return
		}
		m.lastNAPIBootstrap = time.Now()
		if m.lastSnapshot == nil || m.lastSnapshot.Config == nil {
			return
		}
		slog.Info("userspace: bootstrapping NAPI queues", "reason", reason)
		m.bootstrapNAPIQueuesLocked()
	}()
	return done
}

func (m *Manager) napiBootstrapGenerationCurrentLocked(
	procGen uint64,
	proc *exec.Cmd,
	procSup *helperGeneration,
) bool {
	return m.proc != nil &&
		m.procGen == procGen &&
		m.proc == proc &&
		m.procSup == procSup
}

func (m *Manager) ensureProcessLocked(cfg config.UserspaceConfig) (retErr error) {
	pendingCrashRetry := m.helperCrash.LastExitWasCrash && m.proc == nil &&
		m.procGen == m.helperCrash.restartGen
	pendingBringUpRetry := m.bringUpRetry.active && m.proc == nil &&
		m.procGen == m.bringUpRetry.gen
	restartAttempt := m.restartAttemptInProgress
	stoppedRunningForRestart := false
	prevCfg := m.cfg
	cfgAssigned := false
	entryGen := m.procGen
	defer func() {
		if retErr != nil {
			// Restore m.cfg if this failed attempt overwrote it after
			// cmd.Start() and tore the unready child down (#19267), so a
			// rejected Compile never poisons an active retry's config.
			if cfgAssigned && m.proc == nil {
				m.cfg = prevCfg
			}
			// Clear the in-progress marker on every failure return so a
			// failed supervisor retry cannot leave bringUpGen naming a
			// generation that is no longer being brought up (#18242
			// stale-marker hazard).
			m.bringUpGen = 0
			if restartAttempt && pendingCrashRetry && m.proc == nil {
				// A failed retry is a new crash-loop data point (NM-1):
				// unless its published child exit was already routed
				// through the crash handler by stopLocked (marked via
				// retryChildExitCountedLocked), charge it here so
				// a helper that never starts keeps escalating and the
				// operator is notified. If the child was already
				// counted, its schedule emitted exactly one timer and
				// charging again would double-count the attempt.
				if !m.retryChildExitCountedLocked {
					m.helperCrashLastAt = time.Now()
					m.scheduleHelperRestartLocked(m.procGen)
					m.notifyHelperSupervisorLocked()
				} else {
					m.retryChildExitCountedLocked = false
				}
				return
			}
			if pendingCrashRetry && m.proc == nil {
				if m.procGen != m.helperCrash.restartGen {
					m.rearmHelperRestartLocked()
				}
				return
			}
			if pendingBringUpRetry && m.proc == nil && !m.bringUpRetry.inProgress {
				if m.procGen != m.bringUpRetry.gen {
					m.rearmBringUpRetryLocked(retErr)
				}
				return
			}
			if stoppedRunningForRestart && m.proc == nil && !m.bringUpRetry.inProgress {
				m.armBringUpRetryLocked(retErr)
			}
			return
		}
		// A supervisor retry proves READY, not STABLE; it preserves the
		// current attempt count until the quiet window expires. An ordinary
		// Compile bring-up that ADVANCES the generation (operator commit, peer
		// sync — a genuinely new helper proven ready) DOES end the episode
		// (MAJOR-3b).
		if restartAttempt {
			return
		}
		if m.procGen != entryGen {
			m.completeHelperCrashRecoveryLocked(time.Now())
		}
	}()
	// Fail fast on a reserved state-file before tuneSocketBuffers or live
	// helper probes (#10769); full deterministic path preflight runs below via
	// stopForNewGenerationLocked (sparing generation N) or the first-bring-up
	// branch (#19556).
	if err := refuseReservedHelperStateFile(cfg.StateFile); err != nil {
		return err
	}
	tuneSocketBuffers()
	if m.proc != nil && m.proc.Process != nil && configEqual(m.cfg, cfg) {
		var status ProcessStatus
		if err := m.requestLocked(ControlRequest{Type: "ping"}, &status); err == nil {
			if status.PID != 0 || status.ConfigSnapshotProtocolVersion != 0 {
				m.cosSojournWindow.observe(m.nowTime(), &status)
				m.stampManagerStatusFieldsLocked(&status)
				m.setLastStatusLocked(status)
			}
			return nil
		}
		slog.Warn("userspace dataplane helper unhealthy, restarting")
		if err := m.stopForNewGenerationLocked(cfg); err != nil {
			return err
		}
		stoppedRunningForRestart = true
	}
	if m.proc != nil {
		if err := m.stopForNewGenerationLocked(cfg); err != nil {
			return err
		}
		stoppedRunningForRestart = true
	} else if !stoppedRunningForRestart {
		// #19556: first bring-up skips stopForNewGenerationLocked above, so run
		// the same deterministic preflight before creating runtime dirs,
		// clearing BPF maps, or spawning a helper doomed to fail bind.
		if err := preflightHelperPaths(cfg); err != nil {
			return err
		}
	}
	m.clearLastStatusLocked()
	binary, err := openValidatedBinary(cfg.Binary)
	if err != nil {
		return err
	}
	defer binary.Close()
	// #9003: create-and-PROVE, not create-and-assume. os.MkdirAll returns nil
	// for a directory that already exists and never looks at its owner or mode,
	// so the previous `os.MkdirAll(dir, 0755)` adopted whatever was there —
	// including a directory an unprivileged local user created first, inside
	// which they can unlink the socket the root helper binds and substitute
	// their own. ensureTrustedRuntimeDir refuses a directory this daemon cannot
	// vouch for, BEFORE the helper is spawned, so the failure costs nothing
	// beyond the generation that was already stopped.
	if err := ensureTrustedRuntimeDir("control socket", filepath.Dir(cfg.ControlSocket)); err != nil {
		return err
	}
	if err := ensureTrustedRuntimeDir("state file", filepath.Dir(cfg.StateFile)); err != nil {
		return err
	}
	// The control socket is named by operator configuration and xpfd runs as
	// root, so the stale-socket unlink is guarded rather than fire-and-forget:
	// it refuses a path that is not a Unix socket, refuses one a live listener
	// still holds, and surfaces a removal failure instead of discarding it
	// (#5839). The helper has not been spawned yet, so failing here costs
	// nothing beyond the generation that was already stopped.
	if err := removeStaleUnixSocket(socketKindControl, cfg.ControlSocket); err != nil {
		return err
	}
	// Start the event stream listener before spawning the helper so it
	// can connect immediately.
	evtPath := helperEventSocketPath(cfg)
	es := NewEventStream(evtPath)
	esCtx, esCancel := context.WithCancel(context.Background())
	// The event socket is the primary push path for post-bootstrap session
	// deltas from the local helper to the daemon. If its listener fails to bind,
	// fail the whole bring-up here — BEFORE spawning the helper — rather than
	// silently starting in the slower DrainSessionDeltas polling fallback with a
	// non-nil-but-dead stream that takeoverReadyLocked would wave through as
	// healthy (#5273).
	if err := es.Start(esCtx); err != nil {
		esCancel()
		es.Close()
		return fmt.Errorf("start userspace dataplane event stream listener: %w", err)
	}
	m.eventStream = es
	m.eventStreamCancel = esCancel
	// Clear stale XSKMAP entries from previous helper instance.
	// Old entries point to dead socket fds; new helper will repopulate.
	if xskMap := m.bpfShim.Map(mapNameUserspaceXSK); xskMap != nil {
		for i := uint32(0); i < 4096; i++ {
			_ = xskMap.Delete(i)
		}
		slog.Debug("userspace: cleared stale XSKMAP entries")
	}
	// #9770: clear the previous incarnation's steering rows here — before the new
	// helper exists — instead of at the first ctrl enable, where live rows already
	// exist. See clearStaleSteeringRows for the quiescence proof.
	if deleted := clearStaleSteeringRows(m.bpfShim.Map(mapNameUserspaceSessions)); deleted > 0 {
		slog.Info("userspace: flushed stale BPF session entries at helper spawn",
			"deleted", deleted)
	}
	pollMode := effectivePollMode(cfg)
	cmd, cleanupExecLink := prepareHelperBinaryCommand(binary, filepath.Dir(cfg.ControlSocket),
		"--control-socket", cfg.ControlSocket,
		"--state-file", cfg.StateFile,
		"--workers", fmt.Sprintf("%d", cfg.Workers),
		"--ring-entries", fmt.Sprintf("%d", cfg.RingEntries),
		"--poll-mode", pollMode,
	)
	defer cleanupExecLink()
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		m.stopEventStreamLocked()
		return fmt.Errorf("start userspace dataplane helper: %w", err)
	}
	// The child inherited the validated descriptor at fd 3. Drop the
	// parent's copy as soon as Start has handed it to the child.
	_ = binary.Close()
	m.cfg = cfg
	cfgAssigned = true
	m.proc = cmd
	m.publishXSKLivenessProvenLocked()
	// #5838: one waiter per generation, started here and nowhere else. Until
	// this existed a helper that died AFTER reporting ready was never reaped,
	// never noticed, and left every `m.proc == nil` liveness test reading TRUE.
	m.startHelperSupervisorLocked(cmd)
	m.publishHAWatchdogSnapshotLocked()
	// The XSK fill-ring NAPI bootstrap for this generation is NOT armed here:
	// the status path fires it once every binding reports bound
	// (ensureXSKBoundNAPIBootstrapLocked, #18707). Until then ctrl is
	// disabled; the shim only passes proven local/control traffic and drops
	// transit.
	m.bringUpGen = m.procGen
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(cfg.ControlSocket); err == nil {
			var status ProcessStatus
			if err := m.requestLocked(ControlRequest{Type: "ping"}, &status); err == nil {
				if status.PID != 0 || status.ConfigSnapshotProtocolVersion != 0 {
					m.cosSojournWindow.observe(m.nowTime(), &status)
					m.stampManagerStatusFieldsLocked(&status)
					m.setLastStatusLocked(status)
				}
				slog.Info("userspace dataplane helper started", "pid", cmd.Process.Pid, "socket", cfg.ControlSocket)
				m.bringUpGen = 0
				m.clearBringUpRetryTimerLocked()
				m.notifyHelperSupervisorLocked()
				if m.lastLBSync != nil {
					m.lbSyncPending = true
					m.replayCachedLBLocked()
				}
				m.replayTailscaleStateLocked()
				if m.pbaSyncHasSnapshot {
					m.pbaSyncPending = true
				}
				// Arm deferred EVPN replay on helper restart (#20165): do NOT replay
				// before apply_snapshot installs L2 bridge domains, or sync_evpn_fdb
				// skips every unknown domain, stores an empty live map, and clears
				// evpnSyncPending.
				if len(m.lastEvpnDomains) > 0 {
					m.evpnSyncPending = true
				}
				// Arm deferred MPLS replay on helper restart (#19810): do NOT replay
				// before apply_snapshot populates self.forwarding.egress, or swap/php
				// routes would resolve against empty egress and clear mplsSyncPending.
				if m.mplsDynamicSynced {
					m.mplsSyncPending = true
				}
				if m.lastPktIOSync != nil {
					m.pktioSyncPending = true
					m.replayCachedPktIOLocked()
				}
				m.resetForwardingGroupsHelperAckLocked()
				m.resetGeoIPHelperAckLocked()
				m.notifyHelperGenChangedLocked(m.procGen)
				return nil
			}
		}
		// #5838: ask the generation's WAITER whether the child is gone, not
		// cmd.ProcessState. ProcessState is written by cmd.Wait(), which now
		// runs on the supervisor goroutine, so reading it here would be a data
		// race — and before a waiter existed it was simply always nil, which is
		// why this early-out could never fire. The closed channel is the
		// race-free happens-before edge for the same question.
		if m.procSup != nil {
			select {
			case <-m.procSup.exited:
				// Read the disposition BEFORE the teardown: stopLocked clears
				// procSup, so reporting it afterwards would dereference nil.
				disposition := m.procSup.describeExit()
				slog.Error("userspace dataplane helper exited before becoming ready",
					"disposition", disposition)
				m.stopLocked()
				return fmt.Errorf("userspace dataplane helper exited before becoming ready at %s: %s",
					cfg.ControlSocket, disposition)
			default:
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	m.stopLocked()
	return fmt.Errorf("userspace dataplane helper did not become ready at %s", cfg.ControlSocket)
}

// tuneSocketBuffers raises the kernel socket buffer limits so AF_XDP copy-mode
// sockets can receive at line rate.  The default rmem_default (212992 = 208KB)
// is far too small — copy-mode XSK pushes each packet through the socket
// receive buffer and silently drops when it fills, causing throughput to stall
// after an initial burst.
func tuneSocketBuffers() {
	const desired = 67108864 // 64 MB
	paths := []string{
		"/proc/sys/net/core/rmem_default",
		"/proc/sys/net/core/rmem_max",
		"/proc/sys/net/core/wmem_default",
		"/proc/sys/net/core/wmem_max",
	}
	for _, path := range paths {
		cur, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var curVal int
		if _, err := fmt.Sscanf(strings.TrimSpace(string(cur)), "%d", &curVal); err != nil {
			continue
		}
		if curVal >= desired {
			continue
		}
		val := fmt.Sprintf("%d", desired)
		if err := os.WriteFile(path, []byte(val), 0644); err != nil {
			slog.Warn("failed to tune socket buffer", "path", path, "err", err)
		} else {
			slog.Info("tuned socket buffer for AF_XDP", "path", path, "from", curVal, "to", desired)
		}
	}
}

// findBinary returns the absolute, symlink-resolved path of the helper that
// passed validation. Spawn uses openValidatedBinary to retain the validated
// inode and helperBinaryCommand to execute that descriptor instead of
// resolving this pathname again at Start time (#17881).
//
// When the daemon runs as root, the resolved helper file and every symlink
// or containing-directory component on either spelling must be
// non-replaceable by a less-privileged user. This remains an admission
// policy; descriptor-based exec independently binds the validation result
// to the inode executed even if a trusted directory entry changes later.
func findBinary(explicit string) (string, error) {
	if explicit != "" {
		resolved, err := validatedHelperPath(explicit)
		if err != nil {
			// #12196: keep the informative explicit-path errors stable.
			info, statErr := os.Stat(explicit)
			switch {
			case statErr != nil:
				return "", fmt.Errorf("userspace dataplane binary not found: %s", explicit)
			case info.IsDir():
				return "", fmt.Errorf("userspace dataplane binary is a directory, not executable: %s", explicit)
			case info.Mode().Perm()&0o111 == 0:
				return "", fmt.Errorf("userspace dataplane binary is not executable: %s (mode %s)", explicit, info.Mode())
			default:
				// #16054: an explicit path is operator intent, so an
				// untrusted one is a hard error (never a silent
				// PATH fallback).
				return "", fmt.Errorf("userspace dataplane binary is not trusted: %s (%s)", explicit, err)
			}
		}
		return resolved, nil
	}
	candidates := []string{
		"./xpf-userspace-dp",
		filepath.Join("userspace-dp", "target", "release", "xpf-userspace-dp"),
		filepath.Join(filepath.Dir(os.Args[0]), "xpf-userspace-dp"),
	}
	var skipped []string
	for i, c := range candidates {
		if c == "" || i > 0 && filepath.Clean(c) == filepath.Clean(candidates[0]) {
			continue
		}
		resolved, reason := validatedBinaryCandidate(c)
		if resolved != "" {
			return resolved, nil
		}
		if reason != "" {
			slog.Warn("userspace: skipping dataplane helper candidate", "candidate", c, "reason", reason)
			skipped = append(skipped, fmt.Sprintf("%s: %s", c, reason))
		}
	}
	if p, err := exec.LookPath("xpf-userspace-dp"); err == nil {
		if resolved, reason := validatedBinaryCandidate(p); resolved != "" {
			return resolved, nil
		} else if reason != "" {
			slog.Warn("userspace: skipping dataplane helper candidate", "candidate", p, "reason", reason)
			skipped = append(skipped, fmt.Sprintf("%s: %s", p, reason))
		}
	}
	const notFound = "userspace dataplane helper binary not found; build make build-userspace-dp or configure system dataplane binary"
	if len(skipped) != 0 {
		return "", fmt.Errorf("%s; skipped candidates: %s", notFound, strings.Join(skipped, "; "))
	}
	return "", errors.New(notFound)
}

// openValidatedBinary opens the selected helper before spawn preparation and
// verifies that the opened inode is still the one named by the validated
// path. From then on, helperBinaryCommand passes the descriptor to the child,
// eliminating pathname re-resolution between validation and exec (#17881).
func openValidatedBinary(explicit string) (*os.File, error) {
	resolved, err := findBinary(explicit)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Open(resolved, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open userspace dataplane helper %s: %w", resolved, err)
	}
	binary := os.NewFile(uintptr(fd), resolved)
	info, err := binary.Stat()
	if err != nil {
		binary.Close()
		return nil, fmt.Errorf("stat opened userspace dataplane helper %s: %w", resolved, err)
	}
	if info.IsDir() {
		binary.Close()
		return nil, fmt.Errorf("userspace dataplane binary is a directory, not executable: %s", resolved)
	}
	if info.Mode().Perm()&0o111 == 0 {
		binary.Close()
		return nil, fmt.Errorf("userspace dataplane binary is not executable: %s (mode %s)", resolved, info.Mode())
	}
	if reason := helperBinaryTrustReason(info); reason != "" {
		binary.Close()
		return nil, fmt.Errorf("userspace dataplane binary is not trusted: %s (%s)", resolved, reason)
	}
	current, err := validatedHelperPath(resolved)
	if err != nil {
		binary.Close()
		return nil, fmt.Errorf("revalidate userspace dataplane helper %s: %w", resolved, err)
	}
	currentInfo, err := os.Stat(current)
	if err != nil {
		binary.Close()
		return nil, fmt.Errorf("stat revalidated userspace dataplane helper %s: %w", current, err)
	}
	if !os.SameFile(info, currentInfo) {
		binary.Close()
		return nil, fmt.Errorf("userspace dataplane helper changed while opening validated binary: %s", resolved)
	}
	return binary, nil
}

// helperBinaryCommand executes the file held open by openValidatedBinary.
// ExtraFiles maps it to fd 3 in the child; Linux resolves the named symlink to
// /proc/self/fd/3 directly to that inode while setting /proc/<pid>/comm from
// the helper's basename instead of "3" (#17881, #20570).
func helperBinaryCommand(binary *os.File, args ...string) *exec.Cmd {
	cmd := exec.Command(sharedHelperExecLink(binary.Name()), args...)
	cmd.Args[0] = binary.Name()
	cmd.ExtraFiles = []*os.File{binary}
	return cmd
}

// resolveHelperPath canonicalizes candidate: an absolute path with
// every symlink component resolved. ok=false means the candidate is
// absent (silent skip, as before #16846), not that it is untrusted.
func resolveHelperPath(candidate string) (resolved string, ok bool, err error) {
	abs, err := filepath.Abs(candidate)
	if err != nil {
		return "", false, err
	}
	resolved, err = filepath.EvalSymlinks(abs)
	if err != nil {
		if os.IsNotExist(err) {
			return "", false, nil
		}
		return "", false, err
	}
	return resolved, true, nil
}

// lstatTrustReason validates one NOT-followed path component under the
// root-daemon invariant: no less-privileged user may replace what it
// names. A symlink LINK is replaceable exactly when a non-owner can
// remove it from its PARENT directory, which the caller proves for
// every directory, so the link itself is judged only on ownership: a
// root-owned link (every packaged live link) cannot be repointed
// without write access to its trusted parent, and refusing lrwxrwxrwx
// would refuse every packaged symlink on Debian. A DIRECTORY is
// replaceable when it is not root-owned (its owner controls its
// entries), when a non-root group can write it, or when anyone can
// write it without the sticky bit; a root-owned sticky world-writable
// directory (/tmp, /var/worktrees) lets no non-owner remove another's
// entry, so it does not make the chain replaceable. Root-group write
// is root-equivalent and trusted, mirroring runtimeDirTrustError. The
// owner comes from the raw Lstat, not the helperFileOwnerUID seam
// (which presents fixture FILES as root-owned); components are real
// even under test.
// helperDirTrustUID maps a directory owner's uid for the CHAIN check.
// Production is identity; the #12196 user-namespace child presents
// host ancestors as root-owned (they map to the overflow uid there).
var helperDirTrustUID = func(uid uint32) uint32 { return uid }

func lstatTrustReason(kind, component string, info os.FileInfo) string {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Sprintf("cannot verify owner of %s %s; refusing to execute it as root", kind, component)
	}
	if helperDirTrustUID(stat.Uid) != 0 {
		return fmt.Sprintf("%s %s is owned by uid %d, not root; refusing to execute it as root", kind, component, stat.Uid)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return ""
	}
	mode := info.Mode().Perm()
	if mode&0o002 != 0 && info.Mode()&os.ModeSticky == 0 {
		return fmt.Sprintf("%s %s is world-writable without the sticky bit (mode %s); refusing to execute it as root", kind, component, info.Mode())
	}
	if mode&0o020 != 0 && stat.Gid != 0 && info.Mode()&os.ModeSticky == 0 {
		return fmt.Sprintf("%s %s is group-writable (mode %s, group %d); refusing to execute it as root", kind, component, info.Mode(), stat.Gid)
	}
	return ""
}

// untrustedPathChainReason walks the UNRESOLVED candidate and refuses
// any symlink or containing-directory component a less-privileged user
// could replace. It runs first (#16846): a planted
// ./xpf-userspace-dp -> /bin/true must be refused for the plant itself,
// never admitted on the strength of its target. filepath.Walk does not
// descend into a symlinked directory, so intermediate symlinked
// directories (the /usr/local/sbin live links the packaged install
// uses, /run/xpf/versions/current) are checked here as links and their
// resolved chains below.
func untrustedPathChainReason(abs string) string {
	dir := filepath.Dir(abs)
	for {
		info, err := os.Lstat(dir)
		if err != nil {
			return fmt.Sprintf("cannot inspect helper directory %s: %v; refusing to execute it as root", dir, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if reason := lstatTrustReason("helper directory symlink", dir, info); reason != "" {
				return reason
			}
		} else if reason := lstatTrustReason("helper directory", dir, info); reason != "" {
			return reason
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	if linkInfo, err := os.Lstat(abs); err != nil {
		return fmt.Sprintf("cannot inspect helper path %s: %v; refusing to execute it as root", abs, err)
	} else if linkInfo.Mode()&os.ModeSymlink != 0 {
		if reason := lstatTrustReason("helper symlink", abs, linkInfo); reason != "" {
			return reason
		}
	}
	return ""
}

// resolvedPathChainReason applies the same walk to the symlink-resolved
// path: EvalSymlinks resolves every intermediate directory symlink, so
// this covers chains such as /usr/local/sbin/xpf-userspace-dp ->
// versions/current/xpf-userspace-dp -> versions/<ver>/xpf-userspace-dp.
func resolvedPathChainReason(resolved string) string {
	dir := filepath.Dir(resolved)
	for {
		info, err := os.Lstat(dir)
		if err != nil {
			return fmt.Sprintf("cannot inspect helper directory %s: %v; refusing to execute it as root", dir, err)
		}
		if reason := lstatTrustReason("helper directory", dir, info); reason != "" {
			return reason
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return ""
}

// validatedHelperPath is the shared validation behind findBinary: it
// resolves symlinks, validates the resolved file (executable, plus the
// root-daemon trust check), and — as root — refuses any replaceable
// symlink or directory component on either spelling of the path. The
// returned path is the canonical spelling observed during validation;
// openValidatedBinary checks that its held descriptor names the same
// inode before spawn. A returned error is a human reason, never a verdict
// on existence: a dangling symlink reports a chain reason, not "not found".
func validatedHelperPath(candidate string) (string, error) {
	resolved, ok, err := resolveHelperPath(candidate)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", errors.New("does not exist")
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		return "", errors.New("is a directory")
	}
	if info.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("not executable (mode %s)", info.Mode())
	}
	if reason := helperBinaryTrustReason(info); reason != "" {
		return "", errors.New(reason)
	}
	if helperProcessEuid() == 0 {
		abs, err := filepath.Abs(candidate)
		if err != nil {
			return "", err
		}
		if reason := untrustedPathChainReason(abs); reason != "" {
			return "", errors.New(reason)
		}
		if reason := resolvedPathChainReason(resolved); reason != "" {
			return "", errors.New(reason)
		}
	}
	return resolved, nil
}

// validatedBinaryCandidate returns the resolved path of an admitted
// implicit candidate, or a skip reason. An empty reason means the
// candidate does not exist.
func validatedBinaryCandidate(path string) (resolved string, reason string) {
	resolved, err := validatedHelperPath(path)
	if err != nil {
		if err.Error() == "does not exist" {
			return "", ""
		}
		return "", err.Error()
	}
	if err := checkExecutableAccess(path, resolved); err != nil {
		return "", err.Error()
	}
	return resolved, ""
}

// checkExecutableAccess mirrors exec.LookPath's effective-access check
// (#12196). It probes the resolved spelling so admission follows the
// symlink target findBinary selected. openValidatedBinary later binds the
// admitted pathname to its opened inode before helperBinaryCommand execs
// it (#17881).
func checkExecutableAccess(candidate, resolved string) error {
	if !strings.Contains(candidate, string(filepath.Separator)) {
		return nil
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return err
	}
	err = unix.Faccessat(unix.AT_FDCWD, resolved, unix.X_OK, unix.AT_EACCESS)
	if err == nil {
		return nil
	}
	// Go's exec.LookPath uses this same permission-bit fallback when
	// effective-access checks are unavailable or blocked by seccomp.
	if err != unix.ENOSYS && err != unix.EPERM {
		return fmt.Errorf("not executable (access check: %v; mode %s)", err, info.Mode())
	}
	return nil
}

// helperProcessEuid is a seam so tests can simulate a root daemon
// without running as root (#16054).
var helperProcessEuid = os.Geteuid

// helperFileOwnerUID is a seam so tests can present a fixture as
// root-owned without running as root (#16054); production reads the
// real owner from the file's stat.
var helperFileOwnerUID = func(info os.FileInfo) (uint32, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return stat.Uid, true
}

// helperBinaryTrustReason reports why a helper binary must not be
// executed, or "" when it is trusted (#16054). A root daemon must only
// execute a root-owned helper that no group/other user can replace or
// modify; anything else found via CWD, the build tree, argv[0]'s
// directory, or PATH could have been planted by a less-privileged user
// and would then be trusted via its uid-0 peer credentials. A non-root
// daemon gains no privilege by executing its own helper, so the check
// does not apply (and the developer workflow of running a freshly
// built, user-owned helper from the build tree keeps working).
func helperBinaryTrustReason(info os.FileInfo) string {
	if helperProcessEuid() != 0 {
		return ""
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Sprintf("group/world-writable (mode %s); refusing to execute it as root", info.Mode())
	}
	uid, ok := helperFileOwnerUID(info)
	if !ok {
		return "cannot verify owner; refusing to execute it as root"
	}
	if uid != 0 {
		return fmt.Sprintf("owned by uid %d, not root; refusing to execute it as root", uid)
	}
	return ""
}

func (m *Manager) stopLocked() {
	m.stopInternalLocked(false)
}

// stopForRestartLocked tears down the running helper ahead of an immediate
// replacement bring-up (stopForNewGenerationLocked, syncSnapshotLocked). Unlike
// terminal stopLocked (Close / Teardown / StopHelperForReset), it preserves an
// open failed-bring-up election-debt episode across the stop-to-respawn so an
// unarmed replacement restarted again cannot prematurely drop HA debt (#19267).
func (m *Manager) stopForRestartLocked() {
	m.stopInternalLocked(true)
}

// stopInternalLocked tears down the running helper and retires its process
// generation. Caller holds m.mu.
func (m *Manager) stopInternalLocked(forRestart bool) {
	// #5838 follow-up: retire this process generation FIRST — before the
	// `m.proc == nil` early return below, which is exactly the branch an
	// intentional stop takes when the helper has already crashed (the crash
	// path nils `m.proc` itself, so a stop after a crash reached NONE of the
	// teardown under that return).
	//
	// `restartHelperAfterCrash` fences its attempt on `m.procGen != gen`, and
	// before this bump a stop satisfied none of its three fences: it cleared
	// `m.proc` and `m.procSup` but left `m.procGen` and `m.helperCrash`
	// untouched. A crash whose backoff was still pending when the daemon shut
	// down therefore spawned a helper for a Manager that had been torn down —
	// after `Close()` that child outlives xpfd holding the NIC queues, the
	// EBUSY-on-zero-copy-queues collision the next start then hits — and the
	// restart chain kept re-arming afterwards.
	//
	// Only the GENERATION is retired here. `m.helperCrash` is deliberately NOT
	// cleared: `ensureProcessLocked` calls this same function when a spawn
	// fails its readiness wait, and the crash record is the retry debt that
	// path depends on (attempt count and backoff). Clearing it here would make
	// a failed restart forget it was retrying — see
	// TestRestartUsesTheCurrentConfigNotTheDeadGeneration5838, which pins that
	// debt. The bump is compatible with that path by construction: it already
	// re-fences its next attempt on whatever `m.procGen` reads after the failed
	// spawn.
	// #18213: retire this generation before any helper shutdown request or
	// signal below. The supervisor's generation fence then recognizes the
	// resulting exit as part of this planned stop. xpfd.service uses
	// KillMode=mixed so systemd's initial stop signal lets xpfd reach this
	// fence before it signals the helper.
	// Account an exit already published by the active generation's waiter
	// before retiring its fence. For a planned stop, the generation bump below
	// cancels the crash handler's timer. During a failed supervisor retry,
	// however, the helper is already gone and the handler's same-generation
	// timer must remain live; its one schedule also owns this failed attempt's
	// crash-loop accounting.
	preRetirementCrash := false
	if m.proc != nil {
		if g := m.procSup; g != nil && g.gen == m.procGen {
			select {
			case <-g.exited:
				if g.gen == m.bringUpGen && !m.restartAttemptInProgress {
					// #18394: this child was spawned by the in-progress
					// ordinary (non-retry) bring-up and never proved
					// ready, so its exit is that bring-up's own failure —
					// not a fresh unexpected exit of a helper that
					// reached readiness. Do not crash-charge it here;
					// the deferred failure path preserves any older
					// pending retry (MAJOR-3a). Supervisor retries are
					// excluded: their pre-ready published exit IS a real
					// crash-loop data point and stays counted.
				} else {
					m.handleUnexpectedHelperExitLocked(g)
					if g.gen == m.bringUpGen {
						m.retryChildExitCountedLocked = true
					}
					preRetirementCrash = true
				}
			default:
			}
		}
	}
	// Capture this before the generation bump: a live child that misses the
	// readiness deadline is retired as a planned stop, but its inherited
	// crash-retry or bring-up-retry verdict must survive for the next retry.
	// Likewise, an internal stop-for-restart while a recovered replacement has
	// not yet proved forwarding-ready must retain the bring-up debt (#19267).
	failedCrashRetryBringUp := m.restartAttemptInProgress &&
		m.helperCrash.LastExitWasCrash && m.bringUpGen != 0 &&
		m.bringUpGen == m.procGen
	failedBringUpRetry := m.bringUpGen != 0 && m.bringUpGen == m.procGen &&
		(m.bringUpRetry.inProgress || m.helperDownBringUpFailed.Load())
	preserveBringUpRestart := forRestart && m.helperDownBringUpFailed.Load()
	if !preRetirementCrash || !m.restartAttemptInProgress {
		m.procGen++
	}
	// #18704 review: the liveness tracker's generation ends here too, so
	// silence recorded against the stopped helper cannot accrue into a wedge
	// verdict while a planned stop-to-respawn runs.
	if failedCrashRetryBringUp || failedBringUpRetry || preserveBringUpRestart {
		if m.liveTrack.retireAfterFailedCrashRetry() {
			// The episode is still unarmed. Re-latch its lock-free half as
			// well, so the following generation inherits the same verdict.
			if failedCrashRetryBringUp {
				m.helperDownUnexpected.Store(true)
			}
			if failedBringUpRetry || preserveBringUpRestart {
				m.helperDownBringUpFailed.Store(true)
			}
		}
	} else {
		m.cancelBringUpRetryLocked()
		m.liveTrack.retire()
	}
	// #18794: this retires the tracker's generation-local evidence, but the
	// unexpected-exit flag is intentionally retained until an armed status is
	// successfully applied with ctrl.Enabled=1. A spawned child that never
	// answers and is stopped after its readiness timeout must not erase the debt.
	// This record bit describes a currently running supervisor retry, not
	// durable episode history; an intentional stop makes that claim stale.
	m.helperCrash.RecoveredSinceCrash = false
	m.helperCrash.RecoveredAt = time.Time{}
	// Retire the helper-session epoch before teardown so a watchdog sender that
	// passed its snapshot check cannot reach this generation after the stop.
	// Do not wait on sessionMu here: explicit fail-closed disarm must happen
	// before any potentially slow session drain.
	m.haWatchdogProcessGen.Add(1)
	m.stopEventStreamLocked()
	if m.syncCancel != nil {
		m.syncCancel()
		m.syncCancel = nil
	}
	if m.proc == nil {
		m.sessionMu.Lock()
		m.sessionMu.Unlock()
		m.clearLastStatusLocked()
		m.bindingsBusySince = time.Time{}
		m.lastBindingsAutoRebind = time.Time{}
		m.consecutiveFailedAutoRebinds = 0
		m.sessionMirrorFailed = false
		m.sessionMirrorErr = ""
		m.helperHAStatePublished = false
		m.haWatchdogHelperInventory = nil
		clear(m.haWatchdogIPCSynced)
		m.haDegradedMu.Lock()
		clear(m.haDegradedCurrent)
		clear(m.haDegradedLastSent)
		m.haDegradedLastSentAt = 0
		m.haDegradedHaveLastSent = false
		m.haDegradedMu.Unlock()
		m.publishHAWatchdogSnapshotLocked()
		// The process is already absent here. Do not publish this before a live
		// child has actually exited: control unavailability can fence demotion.
		if control := m.helperControlGeneration.Load(); control != nil {
			control.departed.Store(true)
		}
		m.notifyHelperSupervisorLocked()
		return
	}
	// Disable userspace forwarding BEFORE stopping the helper. Without this,
	// the XDP shim continues redirecting to XSK after the helper exits,
	// sending packets to dead socket fds. Setting ctrl.enabled=0 makes the
	// shim pass only proven local/control traffic and drop transit. If the
	// disable cannot be verified, the wrapper clears all bindings fail-closed
	// before the helper shutdown below (#5486).
	_ = m.disableCtrlBeforeTeardownLocked()
	m.sessionMu.Lock()
	m.sessionMu.Unlock()
	_ = m.requestLocked(ControlRequest{Type: "shutdown"}, nil)
	// The waiter started at spawn owns this child's Wait. Waiting on ITS
	// completion — rather than launching a second cmd.Wait() here, which is
	// what this code used to do — is what makes "exactly one Wait per
	// generation" true; two waiters race and one of them gets ECHILD.
	//
	// Blocking on it while holding m.mu is safe because superviseHelper closes
	// exited BEFORE it acquires m.mu.
	done := m.helperExitedChanLocked()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		if m.proc.Process != nil {
			_ = m.proc.Process.Signal(syscall.SIGTERM)
		}
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			if m.proc.Process != nil {
				_ = m.proc.Process.Kill()
			}
			<-done
		}
	}
	m.proc = nil
	m.procSup = nil
	m.publishXSKLivenessProvenLocked()
	// The child has now exited and been reaped, so its control channel is
	// unavailable. Publishing earlier could acknowledge a failed demotion write
	// while this generation is still alive.
	if control := m.helperControlGeneration.Load(); control != nil {
		control.departed.Store(true)
	}
	m.resetAfterHelperGoneLocked()
	m.notifyHelperSupervisorLocked()
}

// helperExitedChanLocked returns the channel the current generation's waiter
// closes when the child is reaped. A generation with no supervisor record
// cannot happen for a running helper (startHelperSupervisorLocked runs under
// the same lock as the m.proc assignment), but returning an already-closed
// channel keeps a teardown from blocking forever if it ever did.
func (m *Manager) helperExitedChanLocked() chan struct{} {
	if m.procSup != nil {
		return m.procSup.exited
	}
	ch := make(chan struct{})
	close(ch)
	return ch
}

// resetAfterHelperGoneLocked clears every piece of manager state that describes
// a helper which is no longer running.
//
// It is shared by the intentional teardown (stopLocked) and the crash path
// (handleUnexpectedHelperExitLocked) precisely so the two cannot drift about
// WHICH state a departed helper invalidates. A crash that cleared less than a
// stop would leave exactly the stale readiness the issue is about; before this
// existed the crash path cleared nothing at all.
func (m *Manager) resetAfterHelperGoneLocked() {
	// #19167: the routes a pre-activation published went to the helper that
	// is gone. Move the epoch, so neither a publish still in flight for the
	// old helper nor readiness reached under it can open the RG on the next.
	m.dropTransferPreActivationRoutesLocked()
	m.stopEventStreamLocked()
	if m.syncCancel != nil {
		m.syncCancel()
		m.syncCancel = nil
	}
	m.clearLastStatusLocked()
	m.notifyHelperGenChangedLocked(0)
	m.markCtrlDisabledLocked()
	m.neighborsPrewarmed = false
	m.ctrlEnableAt = time.Time{}
	m.xskLivenessProven = false
	m.xskLivenessFailed = false
	m.initialCtrlCleanupDone = false
	m.xskProbeStart = time.Time{}
	m.lastXSKRX = 0
	m.lastNAPIBootstrap = time.Time{}
	m.lastStandbyNeighResolve = time.Time{}
	m.bindingsBusySince = time.Time{}
	m.lastBindingsAutoRebind = time.Time{}
	m.consecutiveFailedAutoRebinds = 0
	// The replacement helper has no inherited session table. Do NOT predict
	// its generation here (procGen+1 desyncs when StopHelperForReset bumps
	// again before the spawn): mark owed and let the spawn bind the debt to
	// the allocated generation (Opus F1).
	m.sessionInventoryDebtGen = 0
	m.sessionInventoryDebtOwed = m.clusterHA
	m.sessionInventoryRequestAt = time.Time{}
	m.sessionInventoryRequestToken = 0
	m.sessionInventoryReplayWindow = 0
	m.sessionRepairOverflowReplayGen = 0
	m.sessionRepairOverflowReplayToken = 0
	m.sessionRepairOverflowReplayOverflow = false

	m.publishedSnapshot = 0
	m.resetGeoIPHelperAckLocked()
	m.resetForwardingGroupsHelperAckLocked()
	m.publishXSKLivenessProvenLocked()
	// #19167 fold 2: the dedup hash describes what the GONE helper acknowledged.
	// Kept, a rebuilt snapshot equal to it would be skipped as "unchanged" for
	// a replacement helper that never received it. The restart replay records
	// the hash again for the new helper.
	m.lastSnapshotHash = [32]byte{}
	// #7465: a new helper starts with an EMPTY HA inventory, so the fact that the
	// previous process had been told says nothing about this one. Without this
	// clear the arm gate would pass on a restarted helper that has never been
	// sent an inventory — the exact state it exists to refuse.
	m.helperHAStatePublished = false
	m.haWatchdogHelperInventory = nil
	// #19354: discard the departed helper's watchdog IPC throttle baseline so
	// the first heartbeat to the replacement helper is not suppressed for up to
	// haWatchdogIPCBackstopSecs while the replacement still has an empty HA map.
	clear(m.haWatchdogIPCSynced)
	// A restarted helper has a new empty inventory; discard the degraded
	// watchdog throttle baseline so the next published capability cannot inherit
	// the old process's receipt.
	m.haDegradedMu.Lock()
	clear(m.haDegradedCurrent)
	clear(m.haDegradedLastSent)
	m.haDegradedLastSentAt = 0
	m.haDegradedHaveLastSent = false
	m.haDegradedMu.Unlock()
	m.publishedPlanKey = ""
	// #2079: forget the applied snapshot when the helper stops so a
	// restarted helper does not expose a stale applied config before its
	// first apply lands (AppliedNATView also guards on m.proc == nil).
	m.appliedSnapshot = appliedSnapshot{}
	m.sessionMirrorFailed = false
	m.sessionMirrorErr = ""
	m.publishHAWatchdogSnapshotLocked()
}

// processRestartRequiredDuringStartup reports whether a config applied during
// the pending-XSK-startup window changes the helper's PROCESS IDENTITY and
// therefore needs a restart that the binding-plan key cannot ask for (#8899).
//
// It exists as a named function rather than an inline `&&` so the production
// path and its guard call the SAME predicate. A cell that re-derives this
// expression would verify the arithmetic and not the wiring.
func processRestartRequiredDuringStartup(
	pendingXSKStartup bool,
	running config.UserspaceConfig,
	desired config.UserspaceConfig,
) bool {
	return pendingXSKStartup && !configEqual(running, desired)
}

// effectivePollMode is the value that actually reaches the helper's argv.
// `--poll-mode` is passed unconditionally and an empty configured value is
// defaulted at spawn (see ensureProcessLocked), so "" and "busy-poll" produce
// the IDENTICAL child process.
//
// #8899: comparing the raw strings therefore reports a difference where none
// exists on the wire — an operator explicitly writing the default they were
// already running would be told the process identity changed. That was
// harmless while the comparison only guarded the normal apply path, which
// re-execs anyway; the startup-window trigger makes it a spurious RESTART, so
// the two spellings are normalised at the one place both paths consult.
func effectivePollMode(c config.UserspaceConfig) string {
	if c.PollMode == "" {
		return defaultPollMode
	}
	return c.PollMode
}

// helperSpawnIdentity is what the helper process IS: the exact set of values
// `ensureProcessLocked` puts on its command line and binds its sockets to,
// AFTER every default has been resolved.
//
// #8899: two of these fields have resolvers and the comparison used the RAW
// value for both, so writing a default down explicitly compared unequal while
// producing an identical child. `PollMode` was found by review and fixed;
// `EventSocket` was the same defect one field over and the fix did not
// generalise to it, because nothing tied the comparison to the resolution.
//
// This type is that tie. `configEqual` is defined AS identity equality, so a
// field can no longer be compared by a different rule than the one the spawn
// path applies — the two cannot drift, rather than being checked for drift.
// A new argv field is added here once and both sides follow.
type helperSpawnIdentity struct {
	binary        string
	controlSocket string
	eventSocket   string
	stateFile     string
	pollMode      string
	workers       int
	ringEntries   int
}

// helperSpawnIdentityOf resolves a config to the process it would spawn.
// Every field here is read from the same helper the spawn path uses.
func helperSpawnIdentityOf(c config.UserspaceConfig) helperSpawnIdentity {
	return helperSpawnIdentity{
		binary:        c.Binary,
		controlSocket: c.ControlSocket,
		eventSocket:   helperEventSocketPath(c),
		stateFile:     c.StateFile,
		pollMode:      effectivePollMode(c),
		workers:       c.Workers,
		ringEntries:   c.RingEntries,
	}
}

func configEqual(a, b config.UserspaceConfig) bool {
	return helperSpawnIdentityOf(a) == helperSpawnIdentityOf(b)
}

func (m *Manager) StartFIBSync(ctx context.Context) {
	m.bpfShim.StartFIBSync(ctx)
}
