package routing

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// KeepaliveState tracks the status of a GRE tunnel keepalive probe.
type KeepaliveState struct {
	mu                sync.Mutex
	Up                bool // true if tunnel is considered up
	Failures          int  // consecutive probe failures
	LastSuccess       time.Time
	LastFailure       time.Time
	RemoteAddr        string // underlay remote endpoint being probed
	SourceAddr        string // tunnel local endpoint IP bound for the probe (§5c)
	transportInstance string // underlay routing instance for the outer probe path
	Interval          int    // probe interval in seconds
	MaxRetries        int    // failures before declaring down

	// #1918 hold-on-unknown bookkeeping. When the prober cannot perform a
	// probe (ProbeUnsupported), the loop holds the prior Up value and
	// reports the link liveness as unknown (KeepaliveUp == nil) rather
	// than tearing the link down for a self-inflicted reason.
	//   Unknown       — last tick could not probe (status renders "unknown").
	//   UnknownKind   — structural (hold indefinitely) vs transient.
	//   UnknownErrno  — human errno string for the escalated status.
	//   unknownStreak — consecutive unknown ticks; gates transient
	//                   escalation after MaxRetries consecutive ticks.
	//   warnedUnknown — one-shot guard for the structural slog.Warn.
	Unknown       bool
	UnknownKind   UnsupportedKind
	UnknownErrno  string
	unknownStreak int
	warnedUnknown bool

	// seq is the monotonic 16-bit ICMP echo sequence counter (§5a). Each
	// probe increments it; the reply must match Seq AND the per-probe
	// Data-nonce.
	seq int

	// #19367 post-recovery address reconciliation belt. Protected by mu so
	// keepaliveTick never takes t.mu (AGY r5 deadlock invariant):
	//   configuredAddrs  — latest configured tunnel CIDRs from Apply.
	//   addrGen          — bumped whenever configuredAddrs changes so an
	//                      in-flight recovery restore drops stale CIDRs.
	//   addrsNeedRestore — armed if a recovery AddrAdd failed transiently
	//                      so the next alive tick retries without re-flapping
	//                      LinkSetUp.
	configuredAddrs  []string
	addrGen          uint64
	addrsNeedRestore bool
}

// setConfiguredAddrs updates the tunnel's configured addresses on a retained
// keepalive runner (#19367). It bumps addrGen only when the slice actually
// changed so an unrelated commit with identical tunnel addresses does not
// spuriously abort an in-flight recovery restore. A pending addrsNeedRestore
// is cleared only when the new address set is empty so a queued recovery
// retry is not lost across an address update.
func (s *KeepaliveState) setConfiguredAddrs(addrs []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.Equal(s.configuredAddrs, addrs) {
		return
	}
	s.configuredAddrs = append([]string(nil), addrs...)
	s.addrGen++
	if len(addrs) == 0 {
		s.addrsNeedRestore = false
	}
}

// addrGenChanged reports whether configuredAddrs changed since snap was
// captured under s.mu.
func (s *KeepaliveState) addrGenChanged(snap uint64) bool {
	s.mu.Lock()
	changed := s.addrGen != snap
	s.mu.Unlock()
	return changed
}

// keepaliveRunner manages the goroutine for a single tunnel's keepalive.
//
// #848: `done` is closed by keepaliveLoop just before it returns.
// Close() / stopAll drain on this channel so the netlink handle is not
// closed while a keepalive goroutine is still in flight (use-after-close
// on the shared netlink handle).
type keepaliveRunner struct {
	cancel context.CancelFunc
	state  *KeepaliveState
	done   chan struct{}

	// Config identity at start time (#1884 A.7): the reconcile keeps an
	// unchanged runner alive across applies instead of restarting it
	// (which would reset probe state every commit).
	remote            string
	source            string // tunnel local endpoint IP probed-from (#1918 §5c)
	transportInstance string // transport VRF used by the underlay keepalive probe
	interval          int
	maxRetries        int // normalized: <=0 config value stored as 3
	// linkGen is the per-tunnel generation token captured at start
	// (#1918 §6 Axis D, defense-in-depth). The runner reads it LOCK-FREE
	// (.Load()) before each netlink op and drops the action if it no
	// longer matches the manager's current generation — so a stale runner
	// cannot down/up a recreated link. The runner NEVER takes t.mu (AGY
	// r5 deadlock note: a tick blocked on t.mu while Apply blocks on the
	// drain would deadlock).
	linkGen  *atomic.Uint64
	startGen uint64
}

// matches reports whether the runner's identity equals the config's
// NORMALIZED keepalive parameters. KeepaliveRetry <= 0 normalizes to 3
// BEFORE comparison (#1884 r1 Codex F5: comparing a raw config 0
// against the stored default 3 would restart the runner every apply).
// The tunnel SOURCE and effective transport instance are part of the
// identity: either change restarts the runner so the probe follows the
// new endpoint/path. The effective instance is
// keepaliveTransportInstance(tc) — the single encoding of that rule
// (#17039) — so a runner started by either apply path compares equal
// here iff it would be started with the same instance today.
func (r *keepaliveRunner) matches(tc *config.TunnelConfig) bool {
	retries := tc.KeepaliveRetry
	if retries <= 0 {
		retries = 3
	}
	return r.remote == tc.Destination &&
		r.source == tc.Source &&
		r.transportInstance == keepaliveTransportInstance(tc) &&
		r.interval == tc.Keepalive &&
		r.maxRetries == retries
}

// keepaliveProber resolves the prober used by keepalive goroutines: the
// injected test fake when set, else the production datagram-ICMP prober.
func (t *tunnelManager) keepaliveProber() tunnelProber {
	if t.prober != nil {
		return t.prober
	}
	return icmpProber{}
}

// stopAll cancels all running keepalive goroutines and waits for them
// to exit. Acquires mu.
//
// #848: draining (not just cancelling) is required because
// keepaliveLoop touches the netlink handle on bring-up/down. The
// façade Close() then closes the handle, so any in-flight tick that
// hadn't yet checked ctx.Done() would use-after-close. The done
// channel makes the drain explicit.
func (t *tunnelManager) stopAll() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.stopAllKeepalivesLocked()
}

// stopAllKeepalivesLocked cancels all keepalive goroutines and waits
// for them to exit. Caller MUST hold mu.
func (t *tunnelManager) stopAllKeepalivesLocked() {
	runners := t.keepalives
	t.keepalives = make(map[string]*keepaliveRunner)
	for name, runner := range runners {
		runner.cancel()
		<-runner.done
		slog.Debug("stopped keepalive", "tunnel", name)
	}
}

// stopKeepaliveLocked cancels, drains, and REMOVES the keepalive
// runner for one tunnel, if any. Removing the map entry matters
// (#1884 SMR2-2): a cancelled runner left behind would make
// GetKeepaliveState report a dead probe and would let the apply
// reconcile "retain" a corpse. Caller MUST hold mu.
func (t *tunnelManager) stopKeepaliveLocked(name string) {
	runner, ok := t.keepalives[name]
	if !ok {
		return
	}
	runner.cancel()
	<-runner.done
	delete(t.keepalives, name)
	slog.Debug("stopped keepalive", "tunnel", name)
}

// startKeepalive starts a keepalive probe goroutine for a tunnel.
// source is the tunnel local endpoint IP the probe binds to (#1918
// §5c); transportInstance is the routing-instance carrying the outer
// tunnel traffic; addrs are the tunnel's configured CIDRs for post-recovery
// address reconciliation (#19367). Caller MUST hold mu.
func (t *tunnelManager) startKeepalive(tunnelName, transportInstance, source, remoteAddr string, interval, maxRetries int, addrs []string) {
	// Stop existing keepalive for this tunnel if any. Drain on done
	// so the replacement doesn't race the old goroutine on the handle.
	t.stopKeepaliveLocked(tunnelName)

	if maxRetries <= 0 {
		maxRetries = 3
	}

	state := &KeepaliveState{
		Up:                true,
		RemoteAddr:        remoteAddr,
		SourceAddr:        source,
		transportInstance: transportInstance,
		Interval:          interval,
		MaxRetries:        maxRetries,
		configuredAddrs:   append([]string(nil), addrs...),
	}

	// Capture the current generation token (#1918 §6 Axis D
	// defense-in-depth). The runner reads it LOCK-FREE — it never takes
	// t.mu — so an Apply blocked on the drain can never deadlock a tick.
	gen := t.linkGenForLocked(tunnelName)
	startGen := gen.Load()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.keepalives[tunnelName] = &keepaliveRunner{
		cancel:            cancel,
		state:             state,
		done:              done,
		remote:            remoteAddr,
		source:            source,
		transportInstance: transportInstance,
		interval:          interval,
		maxRetries:        maxRetries,
		linkGen:           gen,
		startGen:          startGen,
	}

	prober := t.keepaliveProber()
	go t.keepaliveLoop(ctx, done, tunnelName, state, prober, gen, startGen)
	slog.Info("started keepalive", "tunnel", tunnelName,
		"source", source, "remote", remoteAddr, "interval", interval, "retries", maxRetries)
}

// maxKeepaliveIntervalSec bounds the tunnel keepalive interval before it
// is multiplied into a time.Duration. time.Duration is int64 nanoseconds,
// so time.Duration(sec)*time.Second overflows once sec exceeds ~9.2e9;
// an overflowed product wraps non-positive, and time.NewTicker panics on
// a non-positive interval, crashing xpfd (#5705). The commit-check schema
// rejects an out-of-range keepalive at admission (pkg/config
// tunnelSchemaChildren, ValidateInteger(0, 32767)); this ceiling mirrors
// that bound as a runtime clamp so an un-gated value (stale DB, a path
// that bypasses SchemaValidate) still cannot overflow or panic. 32767 s
// matches the de-facto GRE keepalive ceiling and 32767*1e9 ns is far
// under the int64 limit.
const maxKeepaliveIntervalSec = 32767

// clampKeepaliveIntervalSec constrains a keepalive interval to a
// positive, non-overflowing range [1, maxKeepaliveIntervalSec]. The
// keepalive loop only starts for intervals > 0, so the min-1 floor is
// purely defensive against a degenerate non-positive value reaching
// time.NewTicker (which would panic).
func clampKeepaliveIntervalSec(sec int) int {
	if sec < 1 {
		return 1
	}
	if sec > maxKeepaliveIntervalSec {
		return maxKeepaliveIntervalSec
	}
	return sec
}

// keepaliveProbeDeadline returns the per-probe round-trip budget: a
// fraction of the interval, capped at 800ms (R5). Keeps the probe well
// inside the tick so a slow/lost reply cannot overrun the next tick. The
// interval is clamped first so a huge value cannot overflow the
// Duration multiply into a bogus (potentially in-range positive) budget.
func keepaliveProbeDeadline(intervalSec int) time.Duration {
	const maxDeadline = 800 * time.Millisecond
	half := time.Duration(clampKeepaliveIntervalSec(intervalSec)) * time.Second / 2
	if half <= 0 || half > maxDeadline {
		return maxDeadline
	}
	return half
}

// keepaliveLoop runs periodic ICMP echo probes to the tunnel underlay
// endpoint and drives the link admin state off REAL liveness (#1918).
// Closes `done` when it returns so stopAll can drain.
//
// Tick body is the §6 Axis D COMMIT-AFTER-SUCCESS sequence:
//  1. Under state.mu: classify the probe; commit pure counters
//     (Failures/LastSuccess/LastFailure/unknown bookkeeping); compute
//     the transition INTENT (wantUp/wantDown) WITHOUT writing Up; Unlock.
//     A racing GetStatus/Apply therefore never observes an uncommitted Up.
//  2. No intent → done (no netlink, no Up write).
//  3. LinkByName; on error do nothing (Up unchanged → retried next tick).
//  4. Lock-free gen.Load() guard: if the generation changed, the link
//     was recreated under us → DROP the action (do not down/up the
//     replacement). Never takes t.mu (AGY r5).
//  5. The single LinkSetUp/LinkSetDown, OUTSIDE state.mu, capturing err.
//  6. Commit Up ONLY on netlink success; on error leave Up unchanged so
//     the transition retries.
//
// #16582: the down intent is NOT gated solely on state.Up. Once
// Failures >= MaxRetries the tunnel is held down, and a second writer
// (the dataplane zone compile, an operator `ip link set up`) can have
// re-upped the netdev while state.Up stayed false — the old
// `state.Up && Failures>=MaxRetries` edge then never fired again and
// the dead tunnel stayed admin UP for the rest of the outage. A dead
// tick at/past threshold therefore also issues LinkSetDown when the
// OBSERVED link is admin UP (IFF_UP), even though state.Up is already
// false. That re-down is idempotent: when the link is observed down
// no netlink op is issued, so the steady held-down state still costs
// zero LinkSetDowns (TestKeepaliveDeadGoesDownOnce). A LinkSetDown
// error on the re-down leaves Up=false (already committed) and is
// simply retried on the next dead tick, because the observed-UP check
// runs again.
func (t *tunnelManager) keepaliveLoop(ctx context.Context, done chan struct{}, tunnelName string, state *KeepaliveState, prober tunnelProber, gen *atomic.Uint64, startGen uint64) {
	defer close(done)
	// Clamp before the Duration multiply: an un-gated / overflowing
	// interval would wrap non-positive and panic time.NewTicker (#5705).
	ticker := time.NewTicker(time.Duration(clampKeepaliveIntervalSec(state.Interval)) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			t.keepaliveTick(tunnelName, state, prober, gen, startGen)
		}
	}
}

// keepaliveTick runs one §6 Axis D commit-after-success probe cycle. It
// is the per-tick body of keepaliveLoop, extracted so tests can drive a
// single deterministic tick without a real ticker. It NEVER takes t.mu
// (AGY r5): only state.mu (two short sections) and a lock-free gen.Load().
func (t *tunnelManager) keepaliveTick(tunnelName string, state *KeepaliveState, prober tunnelProber, gen *atomic.Uint64, startGen uint64) {
	deadline := keepaliveProbeDeadline(state.Interval)
	seq := nextSeq(state)
	nonce := makeNonce()
	result, kind, reason := prober.Probe(state.transportInstance, state.SourceAddr, state.RemoteAddr, seq, nonce, deadline)

	// ---- Step 1: classify + commit counters, compute intent ----
	state.mu.Lock()
	var wantUp, wantDown, wantRestoreAddrs bool
	var restoreAddrs []string
	var snapAddrGen uint64
	switch result {
	case ProbeAlive:
		state.LastSuccess = time.Now()
		state.clearUnknownLocked()
		if !state.Up {
			wantUp = true // recovery edge
		} else if state.addrsNeedRestore {
			wantRestoreAddrs = true // retry transient post-recovery AddrAdd failure (#19367)
		}
		if wantUp || wantRestoreAddrs {
			restoreAddrs = append([]string(nil), state.configuredAddrs...)
			snapAddrGen = state.addrGen
		}
		state.Failures = 0
	case ProbeDead:
		state.LastFailure = time.Now()
		state.clearUnknownLocked()
		state.Failures++
		if state.Failures >= state.MaxRetries {
			// #16582: see the keepaliveLoop contract above — at/past
			// threshold the link must be down regardless of whether
			// state.Up still believes it is. wantDown here only
			// ARMS the observed-state check after LinkByName; the
			// LinkSetDown itself is suppressed below when the link
			// is already observed down.
			wantDown = true
		}
	case ProbeUnsupported:
		// Hold-on-unknown (§6 Axis C, C1): do NOT touch Failures,
		// do NOT transition the link. Surface as unknown; escalate a
		// sustained TRANSIENT unknown after MaxRetries ticks. The prober's
		// reason (real syscall/config detail) is recorded so the status and
		// escalation log are actionable (Copilot PR #1947).
		detail := reason
		if detail == "" {
			detail = classifyErrnoString(kind)
		}
		state.markUnknownLocked(tunnelName, kind, detail)
	}
	state.mu.Unlock()

	// ---- Step 2: no transition intent → nothing to do ----
	if !wantUp && !wantDown && !wantRestoreAddrs {
		return
	}

	// ---- Step 3: resolve the link; error → retry next tick ----
	link, err := t.ops.LinkByName(tunnelName)
	if err != nil {
		// Do NOT write Up; the guard in step 1 fires again next
		// tick (Up unchanged). No spurious latch from a transient
		// netlink lookup hiccup (§4.6).
		slog.Debug("keepalive transition deferred: link lookup failed",
			"tunnel", tunnelName, "err", err)
		return
	}

	// ---- Step 3b (#16582): suppress a redundant down ----
	// wantDown at/past threshold with state.Up already false means
	// either the ordinary held-down steady state (link observed down:
	// nothing to do, no netlink op) or an external re-up (link
	// observed admin UP: fall through and re-down it). wantUp and the
	// primary down edge (state.Up true at intent time) always act.
	if wantDown {
		state.mu.Lock()
		alreadyDown := !state.Up
		state.mu.Unlock()
		if alreadyDown && link.Attrs().Flags&net.FlagUp == 0 {
			return
		}
	}

	// ---- Step 4: lock-free generation guard (defense-in-depth) --
	if gen.Load() != startGen {
		// The link was recreated by Apply since this runner started.
		// Drop the action so we never down/up the replacement link.
		slog.Debug("keepalive transition dropped: link generation changed",
			"tunnel", tunnelName)
		return
	}

	// ---- Step 5: the single netlink op, OUTSIDE state.mu --------
	var nlErr error
	if wantUp {
		nlErr = t.ops.LinkSetUp(link)
	} else if wantDown {
		nlErr = t.ops.LinkSetDown(link)
	}

	// ---- Step 6: commit Up only on netlink success -------------
	if nlErr != nil {
		// Up retains its pre-transition value → the transition is
		// retried next tick until the kernel op succeeds. Never a
		// lost transition (Codex r3 counterexample). For a #16582
		// re-down Up is already false, so retaining it is correct and
		// the observed-UP check re-arms the retry next dead tick.
		slog.Warn("keepalive netlink transition failed; will retry",
			"tunnel", tunnelName, "want_up", wantUp, "err", nlErr)
		return
	}

	// ---- Step 6b (#19367): post-recovery address belt -----------
	// Re-ensure configured addresses AFTER LinkSetUp and BEFORE firing
	// livenessChange so IPv6 addresses and connected routes are present
	// even if keep_addr_on_down could not be written or was externally
	// reset to 0. Runs outside state.mu and never takes t.mu.
	var restored int
	var restoreErr error
	if (wantUp || wantRestoreAddrs) && len(restoreAddrs) > 0 {
		restored, restoreErr = t.restoreKeepaliveAddrs(link, tunnelName, restoreAddrs, state, snapAddrGen, gen, startGen)
	}

	state.mu.Lock()
	wasUp := state.Up
	switch {
	case wantUp:
		state.Up = true
		state.Failures = 0
		if state.addrGen == snapAddrGen {
			state.addrsNeedRestore = restoreErr != nil
		}
		slog.Info("tunnel keepalive recovered", "tunnel", tunnelName,
			"remote", state.RemoteAddr)
	case wantRestoreAddrs:
		if state.addrGen == snapAddrGen {
			state.addrsNeedRestore = restoreErr != nil
		}
	default:
		state.Up = false
		state.addrsNeedRestore = false
		slog.Warn("tunnel keepalive failed, marking down",
			"tunnel", tunnelName, "remote", state.RemoteAddr,
			"failures", state.Failures)
	}
	state.mu.Unlock()
	// #16582: a re-down of an externally re-upped link is not a
	// liveness transition (Up was already false; the snapshot already
	// reports the endpoint down), so it must not re-fire the
	// liveness-change callback — that would spuriously nudge the
	// route listener on every re-down. On a delayed #19367 address
	// retry, notify only if at least one address was actually restored.
	var shouldNotify, notifyUp bool
	switch {
	case wantUp:
		shouldNotify = true
		notifyUp = true
	case wantDown && wasUp:
		shouldNotify = true
		notifyUp = false
	case wantRestoreAddrs && restored > 0:
		shouldNotify = true
		notifyUp = true
	}
	if shouldNotify {
		if callback := t.livenessChange.Load(); callback != nil {
			(*callback)(tunnelName, notifyUp)
		}
	}
}

// restoreKeepaliveAddrs ensures every configured tunnel address is present on
// link after a keepalive recovery LinkSetUp (#19367). It is strictly additive
// (never deletes addresses, so it cannot race Apply's appliedAddrs link-local
// ownership gate) and NEVER takes t.mu (AGY r5 deadlock invariant). Before
// each AddrAdd it checks both linkGen and state.addrGen so a recreated link or
// concurrent config address change drops any stale restore.
func (t *tunnelManager) restoreKeepaliveAddrs(link netlink.Link, tunnelName string, addrs []string, state *KeepaliveState, snapAddrGen uint64, gen *atomic.Uint64, startGen uint64) (int, error) {
	if gen.Load() != startGen || state.addrGenChanged(snapAddrGen) {
		return 0, nil
	}
	existing := map[string]bool{}
	list, listErr := t.ops.AddrList(link, netlink.FAMILY_ALL)
	if listErr != nil {
		slog.Warn("keepalive recovery: failed to list tunnel addresses; attempting idempotent restore",
			"tunnel", tunnelName, "err", listErr)
	} else {
		for i := range list {
			if list[i].IPNet != nil {
				existing[list[i].IPNet.String()] = true
			}
		}
	}

	var restored int
	var errs []error
	for _, addrStr := range addrs {
		addr, parseErr := netlink.ParseAddr(addrStr)
		if parseErr != nil {
			continue
		}
		if existing[addr.IPNet.String()] {
			continue
		}
		if gen.Load() != startGen || state.addrGenChanged(snapAddrGen) {
			return restored, nil
		}
		if addErr := t.ops.AddrAdd(link, addr); addErr != nil {
			if errors.Is(addErr, unix.EEXIST) {
				continue
			}
			slog.Warn("keepalive recovery: failed to restore tunnel address; will retry",
				"tunnel", tunnelName, "addr", addrStr, "err", addErr)
			errs = append(errs, addErr)
			continue
		}
		restored++
	}
	if restored > 0 {
		// Re-assert keep_addr_on_down=1 in case an external reset to 0 caused
		// the flush, preventing address loss on the next down/up cycle.
		t.ensureKeepAddrOnDown(tunnelName, "tunnel")
		slog.Info("restored tunnel addresses after keepalive recovery",
			"tunnel", tunnelName, "restored", restored)
	}
	return restored, errors.Join(errs...)
}

// nextSeq returns a fresh monotonic 16-bit sequence number for a probe
// (§5a). Wraps at 0xffff; the per-probe nonce disambiguates a wrapped
// collision. Mutates Failures-adjacent state under its own lock.
func nextSeq(state *KeepaliveState) int {
	state.mu.Lock()
	state.seq = (state.seq + 1) & 0xffff
	s := state.seq
	state.mu.Unlock()
	return s
}

// clearUnknownLocked resets the hold-on-unknown bookkeeping after a
// definitive Alive/Dead probe. Caller MUST hold state.mu.
func (s *KeepaliveState) clearUnknownLocked() {
	s.Unknown = false
	s.UnknownKind = UnsupportedNone
	s.UnknownErrno = ""
	s.unknownStreak = 0
	s.warnedUnknown = false
}

// markUnknownLocked records a ProbeUnsupported tick. Structural emits a
// one-shot Warn and holds indefinitely; transient holds but escalates to
// slog.Error after MaxRetries consecutive unknown ticks (§6 Axis C,
// transient escalation). Never changes Up or Failures. Caller MUST hold
// state.mu.
func (s *KeepaliveState) markUnknownLocked(tunnelName string, kind UnsupportedKind, errStr string) {
	s.Unknown = true
	s.UnknownKind = kind
	s.UnknownErrno = errStr
	s.unknownStreak++
	switch kind {
	case UnsupportedStructural:
		if !s.warnedUnknown {
			s.warnedUnknown = true
			slog.Warn("tunnel keepalive cannot probe (ICMP unavailable); holding prior state",
				"tunnel", tunnelName, "remote", s.RemoteAddr,
				"hint", "set net.ipv4.ping_group_range or grant CAP_NET_RAW")
		}
	case UnsupportedTransient:
		if s.unknownStreak >= s.MaxRetries && !s.warnedUnknown {
			s.warnedUnknown = true
			slog.Error("tunnel keepalive probe failing on local resource error; cannot verify peer liveness",
				"tunnel", tunnelName, "remote", s.RemoteAddr,
				"errno", errStr, "consecutive", s.unknownStreak)
		}
	}
}

// classifyErrnoString renders a short label for the unknown kind used in
// the status string.
func classifyErrnoString(kind UnsupportedKind) string {
	switch kind {
	case UnsupportedTransient:
		return "probe socket error"
	case UnsupportedStructural:
		return "ICMP probe unavailable"
	default:
		return "unknown"
	}
}

// GetKeepaliveState returns the keepalive state for a tunnel, or nil
// if no keepalive is configured.
//
// #848: mu protects the keepalives map against concurrent
// startKeepalive / stopAll mutations from Apply / Clear. The returned
// *KeepaliveState pointer is safe to dereference outside the lock —
// Go GC keeps the value alive even if a subsequent stopAll removes it
// from the map.
func (t *tunnelManager) GetKeepaliveState(tunnelName string) *KeepaliveState {
	t.mu.Lock()
	defer t.mu.Unlock()
	runner, ok := t.keepalives[tunnelName]
	if !ok {
		return nil
	}
	return runner.state
}

// TunnelHeldDown reports whether a live keepalive runner for the
// tunnel currently holds it down: a runner exists and its committed
// state is Up==false with Failures at/past MaxRetries (#16582).
//
// The failures threshold matters: a freshly started runner is
// Up==true, and a runner that has merely not yet succeeded (or is in
// hold-on-unknown with failures below threshold) must not be read as
// holding the link down — the link's admin state was never taken down
// by keepalive in that case. Only the state keepaliveTick itself
// commits on the down edge (Up=false after Failures>=MaxRetries,
// including a LinkSetDown that is still being retried via the
// observed-UP check) counts.
//
// Callers outside the routing package (the dataplane zone compile,
// via a resolver registered by the daemon) use this to avoid
// re-upping a tunnel keepalive is holding down. A nil manager or a
// tunnel with no runner answers false.
func (t *tunnelManager) TunnelHeldDown(tunnelName string) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	runner, ok := t.keepalives[tunnelName]
	t.mu.Unlock()
	if !ok || runner == nil || runner.state == nil {
		return false
	}
	state := runner.state
	state.mu.Lock()
	defer state.mu.Unlock()
	return !state.Up && state.Failures >= state.MaxRetries
}
