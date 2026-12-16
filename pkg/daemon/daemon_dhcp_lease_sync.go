package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dhcpserver"
)

// daemon_dhcp_lease_sync.go: the #2239 HA DHCP-server lease-sync push/seed
// orchestration (PATH C). It re-instantiates the IPsec-SA-sync precedent
// (syncIPsecSAPeriodic + reinitiateIPsecSAs) for Kea leases:
//
//   - syncDHCPLeasesPeriodic — the RG-MASTER push loop. A slow heartbeat tick
//     (lease-sync re-push of the full set, so a freshly-restarted standby is
//     never empty) PLUS a fast change-detect tick (an on-grant push: it reads
//     the active set and pushes ONLY when it differs from the last push,
//     bounding the duplicate-allocation window far tighter than the heartbeat
//     interval — Q1). Gated on DHCPLeaseSync + the same node-level MASTER gate
//     the DDNS loop uses (dhcpLeaseSyncGateOpen).
//   - seedDHCPLeasesFromPeer — the takeover seed. After this node becomes
//     MASTER and Kea is (re)started, the held peer lease set is re-anchored to
//     the local clock and written into Kea via lease{4,6}-add (Q3 backstop).
//     The pre-Kea-start memfile pre-seed (which FULLY closes the dup-alloc
//     window) is done by preSeedDHCPLeaseMemfile before the Kea ApplyAsync.
//
// CONTROL-SOCKET RULE (CLAUDE.md): this loop talks to KEA's own unix socket and
// the CLUSTER sync channel only — NEVER the userspace-helper control socket. It
// cannot starve session installs. The push is coalesced (change-detect) and the
// heartbeat is slow, keeping the cluster channel budget well under the
// per-second session sweep.

const (
	// dhcpLeaseSyncHeartbeat is the full-set re-push cadence. It keeps a
	// restarted standby from staying empty (Q7) and bounds steady-state
	// staleness. Matches the IPsec SA 30s parity; far above any control-socket
	// throttle (which it does not touch).
	dhcpLeaseSyncHeartbeat = 30 * time.Second
	// dhcpLeaseSyncChangePoll is the fast change-detect cadence (the on-grant
	// push, Q1). It reads the active lease set and pushes ONLY on a change, so
	// a new grant reaches the standby within this interval, shrinking the
	// duplicate-allocation window from the heartbeat interval to ~2s. A no-op
	// poll is a cheap socket read; an idle DHCP server pushes nothing.
	dhcpLeaseSyncChangePoll = 2 * time.Second
	// dhcpLeaseReadTimeout bounds one lease read pass.
	dhcpLeaseReadTimeout = 5 * time.Second
	// dhcpLeaseSeedSocketWait bounds the post-start control-socket-ready wait
	// before seeding on takeover.
	dhcpLeaseSeedSocketWait = 10 * time.Second
	dhcpLeaseSeedPoll       = 50 * time.Millisecond

	// dhcpLeaseSeedApplyWaitWarnAfter is the old 20s fail-open deadline,
	// retained as a diagnostic cadence only. A pending takeover apply never
	// authorizes seeding before restart; the seed waits until apply or
	// cancellation. Tests inject a shorter value via parameters, never a
	// mutable package-level seam that live waiters could race on.
	dhcpLeaseSeedApplyWaitWarnAfter = 20 * time.Second
)

// dhcpLeaseSyncState groups the #2239 HA DHCP-server lease-sync (PATH C)
// runtime state that used to live as flat dhcpLease* fields on Daemon
// (#4407 god-struct decomposition, increment 1). The push loop runs on the
// RG-MASTER, reads the active lease set (Kea control socket → memfile
// fallback), and replicates it over the cluster sync channel; the standby
// holds the peer set in SessionSync.peerDHCPLeases{4,6} and seeds Kea on
// takeover. The loop talks ONLY to Kea's own socket + the cluster channel —
// never the userspace-helper control socket (CLAUDE.md rule). Grouping only;
// no field semantics, locking, or lifecycle changed.
type dhcpLeaseSyncState struct {
	nowCh      chan struct{} // nudge: grant/commit/MASTER takeover
	inFlight   atomic.Bool   // no-freeze skip-if-in-flight guard
	lastSentMu sync.Mutex
	lastSent4  string // last-pushed v4 set fingerprint (change-detect)
	lastSent6  string // last-pushed v6 set fingerprint (change-detect)

	// #10170: the sender's ownership generation stays stable across lease
	// heartbeat pushes and advances on a MASTER apply. The applied
	// generation is tracked by the applier (AppliedGeneration), not here.
	authorityMu         sync.Mutex
	authorityGeneration uint64

	// loopMu guards the push-loop lifecycle (#4647). loopCancel is the
	// cancel func of the currently-running push loop's context (nil when the
	// loop is not running). ensureDHCPLeaseSyncLoop starts/stops the loop
	// idempotently on a `dhcp-lease-synchronization` knob toggle so a runtime
	// commit — not only a daemon restart — (re)launches it.
	loopMu     sync.Mutex
	loopCancel context.CancelFunc
	// seedWG tracks the takeover-seed goroutine (#17884) so tests can cancel
	// and join it: an unapplied generation would otherwise be waited on
	// forever, and a fixture that exits first strands a live waiter.
	seedWG sync.WaitGroup
	// seedFamily coalesces post-start takeover seed waiters per family (index 0
	// for v4, 1 for v6) so repeated takeovers behind a persistently failing
	// family cannot accumulate unbounded pollers or duplicate recovery passes
	// (#19892).
	seedFamily    [2]dhcpLeaseFamilySeedState
	seedWaitPolls atomic.Uint64

	// enqueueMu serializes (nextDHCPLeaseApplyAuthority, ApplyAsync*) under
	// ddnsResetMu.RLock() so concurrent HA callers cannot invert
	// authority.Generation against dhcpserver.Manager.applyGen (#19268). It is
	// a short leaf-side enqueue mutex — never held by pre-seeding or across
	// dhcpserver.Manager.mu.
	enqueueMu sync.Mutex
}

type dhcpLeaseFamilySeedState struct {
	mu        sync.Mutex
	active    bool
	pending   bool
	activeGen uint64
	targetGen uint64
	warnAfter time.Duration
	ctx       context.Context
	notify    chan struct{}
}

func dhcpFamilyIndex(family int) int {
	if family == 6 {
		return 1
	}
	return 0
}

// dhcpLeaseSyncEnabled reports whether #2239 lease sync is configured for this
// commit: a cluster with the `dhcp-lease-synchronization` knob set. Standalone
// (no cluster) is always false. Used to gate the Kea control-socket/hook
// emission AND the push loop. The cfg argument carries the just-committed
// config's cluster knob (the daemon's clusterConfig() reads the ACTIVE config,
// which during commitAndApply may lag the candidate being applied).
func (d *Daemon) dhcpLeaseSyncEnabled(cfg *config.Config) bool {
	if d.cluster == nil || cfg == nil || cfg.Chassis.Cluster == nil {
		return false
	}
	return cfg.Chassis.Cluster.DHCPLeaseSync
}

// dhcpLeaseSyncGateOpen reports whether this node should PUSH leases now: the
// node-level MASTER gate, identical in shape to ddnsWriterGateOpen. SOUND
// without per-lease RG attribution for the same reason: the Kea config each
// node serves is MASTER-FILTERED (filterDHCPConfigForMasterRGs), so this node's
// live lease set is ONLY its own MASTER-RG leases and the two nodes' sets are
// disjoint by RG ownership. The soundness holds ONLY for rows read from the
// live control socket: when Kea is stopped the memfile survives with the last
// served set (#16854), so pushDHCPLeasesOnce suppresses memfile-fallback rows
// and advertises Served:false for every scope instead. Standalone is never a
// pusher (the loop never runs).
func (d *Daemon) dhcpLeaseSyncGateOpen() bool {
	if d.cluster == nil {
		return false
	}
	for _, isMaster := range d.snapshotRethMasterState() {
		if isMaster {
			return true
		}
	}
	return false
}

// ensureDHCPLeaseSyncLoop starts or stops the #2239 lease-sync push loop to
// match the `dhcp-lease-synchronization` knob at runtime (#4647). It is
// idempotent and safe to call from both the cluster connect-time launch
// (daemon_ha_sync.go) and the config-apply path (daemon_apply.go): a commit
// that toggles the knob (re)launches or stops the loop WITHOUT a daemon
// restart. Before #4647 the loop was launched only from the connect-time block,
// so a knob-ON commit on a running cluster was a silent no-op (counters stayed
// 0/0 until a restart).
//
// The loop is scoped to the live cluster comms context (clusterCommsCtx) so it
// shares the lifetime of the session-sync channel it pushes over; a comms
// restart / stopClusterComms tears it down and the next connect-time launch
// starts a fresh loop (see resetDHCPLeaseSyncLoop).
func (d *Daemon) ensureDHCPLeaseSyncLoop(enabled bool) {
	d.dhcpLeaseSync.loopMu.Lock()
	defer d.dhcpLeaseSync.loopMu.Unlock()

	if !enabled {
		if d.dhcpLeaseSync.loopCancel != nil {
			d.dhcpLeaseSync.loopCancel()
			d.dhcpLeaseSync.loopCancel = nil
			slog.Info("cluster: DHCP lease-sync push loop stopped (knob disabled)")
		}
		return
	}
	if d.dhcpLeaseSync.loopCancel != nil {
		return // already running — idempotent (guards double-launch)
	}
	// Comms must be up: the loop reads the peer session-sync channel and
	// early-returns if either dhcpServer or sessionSync is nil. When they are
	// not ready yet (e.g. the apply path runs before the peer connects), skip
	// here — the connect-time launch calls this again once sessionSync is
	// established, so the knob-ON state is not lost.
	commsCtx := d.getClusterCommsCtx()
	if d.dhcpServer == nil || d.getSessionSync() == nil || commsCtx == nil {
		return
	}
	loopCtx, cancel := context.WithCancel(commsCtx)
	d.dhcpLeaseSync.loopCancel = cancel
	go d.runDHCPLeaseSyncLoop(loopCtx)
	slog.Info("cluster: DHCP lease-sync push loop started")
}

// resetDHCPLeaseSyncLoop clears the push-loop lifecycle handle when cluster
// comms are torn down (#4647). The loop's context derives from the comms
// context, so cancelling comms already stops the goroutine; this only clears
// the cancel handle so the next comms session's connect-time launch starts a
// fresh loop instead of no-oping on a stale handle.
func (d *Daemon) resetDHCPLeaseSyncLoop() {
	d.dhcpLeaseSync.loopMu.Lock()
	d.dhcpLeaseSync.loopCancel = nil
	d.dhcpLeaseSync.loopMu.Unlock()
}

// runDHCPLeaseSyncLoop is the supervised lease-sync push loop. It runs for the
// lifetime of the cluster comms session (joined via the comms context) and
// exits on ctx cancellation. It is (re)launched idempotently by
// ensureDHCPLeaseSyncLoop in cluster mode with the knob enabled.
func (d *Daemon) runDHCPLeaseSyncLoop(ctx context.Context) {
	if d.dhcpServer == nil || d.getSessionSync() == nil {
		return
	}
	heartbeat := time.NewTicker(dhcpLeaseSyncHeartbeat)
	defer heartbeat.Stop()
	change := time.NewTicker(dhcpLeaseSyncChangePoll)
	defer change.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-heartbeat.C:
			// Heartbeat: full re-push regardless of change (defeats the
			// change-detect fingerprint) so a reconnected/restarted standby
			// is refreshed even if the set is unchanged.
			d.dispatchDHCPLeasePush(ctx, true)
		case <-change.C:
			d.dispatchDHCPLeasePush(ctx, false)
		case <-d.dhcpLeaseSync.nowCh:
			// Nudge: commit or MASTER takeover or peer-connected → push now.
			d.dispatchDHCPLeasePush(ctx, true)
		}
	}
}

// dispatchDHCPLeasePush runs one push pass in a guarded goroutine
// (skip-if-in-flight), mirroring runGuardedDDNSReconcile, so a slow Kea socket
// read can never wedge the loop. force=true bypasses the change-detect (full
// re-push); force=false pushes only when the set changed since the last push.
func (d *Daemon) dispatchDHCPLeasePush(ctx context.Context, force bool) {
	if !d.dhcpLeaseSync.inFlight.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer d.dhcpLeaseSync.inFlight.Store(false)
		d.pushDHCPLeasesOnce(ctx, force)
	}()
}

// pushDHCPLeasesOnce reads this node's active lease set and replicates it to
// the peer, per family. Fail-open: a read/send error is logged + counted and
// never blocks serving. Only the RG-MASTER pushes (the gate).
func (d *Daemon) pushDHCPLeasesOnce(ctx context.Context, force bool) {
	cc := d.clusterConfig()
	if cc == nil || !cc.DHCPLeaseSync || d.dhcpServer == nil {
		return
	}
	if !d.dhcpLeaseSyncGateOpen() {
		return
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, dhcpLeaseReadTimeout)
	defer cancel()
	now := time.Now()

	if cfg.System.DHCPServer.DHCPLocalServer != nil {
		d.pushDHCPLeaseFamilyOnce(rctx, cfg, 4, now, force)
	}
	if cfg.System.DHCPServer.DHCPv6LocalServer != nil {
		d.pushDHCPLeaseFamilyOnce(rctx, cfg, 6, now, force)
	}
}

type dhcpLeaseReadFence struct {
	family        int
	generation    uint64
	scopes        []dhcpserver.LeaseScopeAuthority
	resultGen     uint64
	resultScopes  []dhcpserver.LeaseScopeAuthority
	resultApplied bool
}

func (d *Daemon) captureDHCPLeaseReadFence(cfg *config.Config, family int) dhcpLeaseReadFence {
	d.dhcpLeaseSync.authorityMu.Lock()
	if d.dhcpLeaseSync.authorityGeneration == 0 {
		d.dhcpLeaseSync.authorityGeneration = 1
	}
	generation := d.dhcpLeaseSync.authorityGeneration
	d.dhcpLeaseSync.authorityMu.Unlock()

	masters := d.snapshotRethMasterState()
	scopes := dhcpLeaseScopeAuthorities(cfg, family, generation, false, masters)
	resultGen, resultScopes, resultApplied := d.dhcpServer.LeaseAuthorityResult(family)
	return dhcpLeaseReadFence{
		family:        family,
		generation:    generation,
		scopes:        scopes,
		resultGen:     resultGen,
		resultScopes:  resultScopes,
		resultApplied: resultApplied,
	}
}

func dhcpLeaseAuthorityResultScopesEqual(left, right []dhcpserver.LeaseScopeAuthority) bool {
	if len(left) != len(right) {
		return false
	}
	type scopeKey struct {
		family     int
		rgID       int
		cidr       string
		generation uint64
		served     bool
		applied    bool
	}
	counts := make(map[scopeKey]int, len(left))
	for _, s := range left {
		cidr := canonicalLeaseScopeCIDR(s.CIDR)
		if cidr == "" {
			cidr = s.CIDR
		}
		counts[scopeKey{
			family:     s.Family,
			rgID:       s.RGID,
			cidr:       cidr,
			generation: s.Generation,
			served:     s.Served,
			applied:    s.Applied,
		}]++
	}
	for _, s := range right {
		cidr := canonicalLeaseScopeCIDR(s.CIDR)
		if cidr == "" {
			cidr = s.CIDR
		}
		k := scopeKey{
			family:     s.Family,
			rgID:       s.RGID,
			cidr:       cidr,
			generation: s.Generation,
			served:     s.Served,
			applied:    s.Applied,
		}
		n, ok := counts[k]
		if !ok || n == 0 {
			return false
		}
		if n == 1 {
			delete(counts, k)
		} else {
			counts[k] = n - 1
		}
	}
	return len(counts) == 0
}

func dhcpLeaseReadFenceStable(before, after dhcpLeaseReadFence) bool {
	if before.family != after.family ||
		before.generation != after.generation ||
		before.resultGen != after.resultGen ||
		before.resultApplied != after.resultApplied {
		return false
	}
	if !dhcpLeaseAuthorityResultScopesEqual(before.scopes, after.scopes) {
		return false
	}
	return dhcpLeaseAuthorityResultScopesEqual(before.resultScopes, after.resultScopes)
}

func (d *Daemon) pushDHCPLeaseFamilyOnce(rctx context.Context, cfg *config.Config, family int, now time.Time, force bool) {
	// #19890: capture generation, scope, and applied-authority evidence BEFORE
	// issuing the unserialized Kea socket read, then recheck afterward without
	// holding the apply mutex over I/O. If an apply or ownership transition
	// completed during the read window, discard the pre-transition rows and
	// reschedule a fresh read instead of stamping old rows with the new
	// generation's applied proof.
	before := d.captureDHCPLeaseReadFence(cfg, family)

	var (
		leases []dhcpserver.SyncLease
		live   bool
		err    error
	)
	if family == 6 {
		leases, live, err = d.dhcpServer.GetSyncLeases6WithSource(rctx, now)
	} else {
		leases, live, err = d.dhcpServer.GetSyncLeases4WithSource(rctx, now)
	}
	if err != nil {
		slog.Debug("cluster: DHCP lease read failed (retrying)", "family", family, "err", err)
		return
	}

	cc := d.clusterConfig()
	if cc == nil || !cc.DHCPLeaseSync || !d.dhcpLeaseSyncGateOpen() {
		return
	}
	afterCfg := d.store.ActiveConfig()
	if afterCfg == nil || !dhcpFamilyConfigured(afterCfg, family) {
		return
	}
	after := d.captureDHCPLeaseReadFence(afterCfg, family)
	if !dhcpLeaseReadFenceStable(before, after) {
		slog.Debug("cluster: discarding DHCP lease read spanning authority transition",
			"family", family,
			"before_gen", before.generation, "after_gen", after.generation,
			"before_result_gen", before.resultGen, "after_result_gen", after.resultGen)
		d.nudgeDHCPLeaseSync()
		return
	}

	snapshot := makeDHCPLeaseSnapshotFromFence(after, pushableLeases(leases, live), live)
	d.maybePushFamily(family, snapshot, force)
}

// pushableLeases returns the rows a push may carry. Only a live control-socket
// read is the node's serving set; a memfile-fallback read is the last set this
// node served before Kea stopped, and pushing it would re-bind released
// addresses on the peer (#16854, the #9853 consequence class). A non-live read
// therefore pushes an explicit empty set: the snapshot still carries the
// Served:false scopes, which the receiver treats as negative proof.
func pushableLeases(leases []dhcpserver.SyncLease, live bool) []dhcpserver.SyncLease {
	if !live {
		return nil
	}
	return leases
}

// makeDHCPLeaseSnapshot builds one family's push snapshot. live is the
// live-socket proof from the lease read: only a live read may adopt the
// Manager's Applied authority scopes. A memfile-fallback read keeps the
// current-mastership scopes (Applied:false), because the applied Kea config
// no longer proves what this node serves while its Kea is stopped (#16854).
func (d *Daemon) makeDHCPLeaseSnapshot(cfg *config.Config, family int, leases []dhcpserver.SyncLease, live bool) dhcpserver.LeaseSyncSnapshot {
	return makeDHCPLeaseSnapshotFromFence(d.captureDHCPLeaseReadFence(cfg, family), leases, live)
}

func makeDHCPLeaseSnapshotFromFence(fence dhcpLeaseReadFence, leases []dhcpserver.SyncLease, live bool) dhcpserver.LeaseSyncSnapshot {
	scopes := fence.scopes
	if live &&
		fence.resultGen == fence.generation &&
		dhcpLeaseAuthorityScopesMatchCurrent(scopes, fence.resultScopes, fence.family, fence.generation) {
		scopes = fence.resultScopes
	}
	return dhcpserver.LeaseSyncSnapshot{
		Leases:     leases,
		Generation: fence.generation,
		Scopes:     scopes,
		Received:   true,
	}
}

func dhcpLeaseAuthorityScopesMatchCurrent(current, result []dhcpserver.LeaseScopeAuthority, family int, generation uint64) bool {
	if len(current) != len(result) {
		return false
	}
	remaining := make(map[string]bool, len(current))
	for _, scope := range current {
		if scope.Family != family || scope.Generation != generation {
			return false
		}
		cidr := canonicalLeaseScopeCIDR(scope.CIDR)
		if cidr == "" {
			return false
		}
		key := fmt.Sprintf("%d|%d|%s", family, scope.RGID, cidr)
		if remaining[key] {
			return false
		}
		remaining[key] = scope.Served
	}
	for _, scope := range result {
		if scope.Family != family || scope.Generation != generation {
			return false
		}
		cidr := canonicalLeaseScopeCIDR(scope.CIDR)
		if cidr == "" {
			return false
		}
		key := fmt.Sprintf("%d|%d|%s", family, scope.RGID, cidr)
		served, ok := remaining[key]
		if !ok || served != scope.Served {
			return false
		}
		delete(remaining, key)
	}
	return len(remaining) == 0
}

func canonicalLeaseScopeCIDR(cidr string) string {
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return ""
	}
	return network.String()
}

// maybePushFamily pushes the family's lease set when force=true or the set
// changed since the last push.
func (d *Daemon) maybePushFamily(family int, snapshot dhcpserver.LeaseSyncSnapshot, force bool) {
	fp := dhcpLeaseSetFingerprint(snapshot.Leases)
	d.dhcpLeaseSync.lastSentMu.Lock()
	prev := d.dhcpLeaseSync.lastSent4
	if family == 6 {
		prev = d.dhcpLeaseSync.lastSent6
	}
	changed := fp != prev
	if force || changed {
		if family == 6 {
			d.dhcpLeaseSync.lastSent6 = fp
		} else {
			d.dhcpLeaseSync.lastSent4 = fp
		}
	}
	d.dhcpLeaseSync.lastSentMu.Unlock()
	if !force && !changed {
		return
	}
	if ss := d.getSessionSync(); ss != nil {
		ss.QueueDHCPLeaseSnapshot(family, snapshot)
	}
}

// dhcpLeaseSetFingerprint computes a stable, order-independent fingerprint of a
// lease set for change detection. It includes every field that affects the
// failover seed or lease-conflict arbitration, excluding Remaining and
// PreferredRemaining because both are countdowns that change on every poll.
func dhcpLeaseSetFingerprint(leases []dhcpserver.SyncLease) string {
	if len(leases) == 0 {
		return ""
	}
	keys := make([]string, 0, len(leases))
	for _, l := range leases {
		keys = append(keys, fmt.Sprintf("%d|%q|%d|%q|%q|%q|%d|%q|%d|%q|%t|%t|%d|%d",
			l.Family, l.Address, l.SubnetID, l.HWAddress, l.ClientID, l.DUID,
			l.IAID, l.LeaseType, l.PrefixLen, l.Hostname, l.FQDNFwd, l.FQDNRev,
			l.ValidLife, l.State))
	}
	sort.Strings(keys)
	return strings.Join(keys, "|")
}

// nudgeDHCPLeaseSync requests an immediate full-set lease push (config commit,
// MASTER takeover, peer reconnect). Non-blocking depth-1 send, coalescing a
// burst. Safe before the loop starts.
func (d *Daemon) nudgeDHCPLeaseSync() {
	if d.dhcpLeaseSync.nowCh == nil {
		return
	}
	select {
	case d.dhcpLeaseSync.nowCh <- struct{}{}:
	default:
	}
}

func (d *Daemon) clearPendingDHCPPreSeed(rgID int) {
	if async, ok := d.dhcpServer.(dhcpAsyncPreSeeder); ok {
		async.PrunePendingPreSeedRG(rgID)
	}
}

// runPendingDHCPPreSeed executes the coalesced takeover memfile pre-seed on
// dhcpServer's singleton applyAsyncWorker (or ahead of a superseding non-clear
// sync apply) immediately before m.apply (#19268). rgIDs is the exact
// request-scoped set of promoted RGs carried on that request (never a global
// shared map), and applyGen is passed through to withQuiescedPreSeedForGen so
// supersession is checked under dhcpserver.Manager.mu before dhcp-disable.
func (d *Daemon) runPendingDHCPPreSeed(applyGen uint64, rgIDs []int) {
	ctx := d.applyCancelCtx()
	if d.directVIPShuttingDown.Load() || d.isResetting() || ctx.Err() != nil || len(rgIDs) == 0 {
		return
	}
	pending := make(map[int]bool, len(rgIDs))
	for _, rgID := range rgIDs {
		pending[rgID] = true
	}
	masters := d.snapshotRethMasterState()
	anyPendingActive := false
	for rgID := range pending {
		if masters[rgID] {
			anyPendingActive = true
			break
		}
	}
	if !anyPendingActive {
		return
	}
	stillMastering := false
	for otherRG, isMaster := range masters {
		if isMaster && !pending[otherRG] {
			stillMastering = true
			break
		}
	}
	d.preSeedDHCPLeaseMemfileCtxGen(ctx, applyGen, stillMastering)
}

// preSeedDHCPLeaseMemfile writes leases into the Kea memfile CSV(s) BEFORE Kea
// is (re)started on takeover (#2239 Q3, the dup-alloc-window closer per SMR
// NIT-1). Pre-seeding the memfile means the just-started Kea loads the in-use
// bindings into its lease manager at boot, so it can NEVER answer a DISCOVER
// with an in-use address even in the brief window before the post-start lease-add
// seed runs. Best-effort + fail-open: a write failure is logged; the post-start
// lease-add (seedDHCPLeasesFromPeer) is the backstop.
//
// #5040: the pre-seed writes the UNION of this node's current local active
// leases and the held peer leases, NOT the peer-only set. On a per-RG
// active-active takeover this node is already MASTER for some RGs whose leases
// are live locally; overwriting the shared memfile with peer-only rows wiped
// those still-mastered leases and let Kea re-allocate their in-use addresses.
// The merge (PreSeedMemfileMerged{4,6}) reads the local set and fails closed on
// an untrusted local source rather than replacing it. If Kea is down while
// another RG remains MASTER, stillMastering preserves the fallback union
// (instead of a peer-only replacement). Since #14730/#16856 every merged
// write is an active+declined snapshot that also removes stale LFC
// generations, because a retained generation would resurrect state=2
// rows on the Kea reload; declined rows are preserved with state=1.
//
// In production, runPendingDHCPPreSeed invokes this on dhcpServer's singleton
// applyAsyncWorker immediately before m.apply (#19268) so HA event loops never
// block on dhcpserver.Manager.mu or systemctl. The worker holds no applySem,
// so factory reset cannot block this direct memfile writer by gate alone: it
// observes the reset generation AND takes ddnsResetMu.RLock, which
// factoryReset locks exclusively across the wipe and its post-wipe lease
// verification. A resetting check alone cannot close the race — a pre-seed
// already inside its write could land after the wipe's final stat — but mutual
// exclusion with the wipe can: a pre-seed ordered before the wipe has its
// output erased by it, and one ordered after aborts on the still-set reset bit
// (success path) or correctly re-seeds for the retained config (failed-reset
// path, bit cleared).
func (d *Daemon) preSeedDHCPLeaseMemfile(stillMastering bool) {
	d.preSeedDHCPLeaseMemfileCtxGen(d.applyCancelCtx(), 0, stillMastering)
}

func (d *Daemon) preSeedDHCPLeaseMemfileCtxGen(parentCtx context.Context, applyGen uint64, stillMastering bool) {
	if d.isResetting() || d.directVIPShuttingDown.Load() {
		return
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if parentCtx.Err() != nil {
		return
	}
	ss := d.getSessionSync()
	if ss == nil || d.dhcpServer == nil || d.store == nil {
		return
	}
	cc := d.clusterConfig()
	if cc == nil || !cc.DHCPLeaseSync {
		return
	}
	cfg := d.store.ActiveConfig()
	ctx, cancel := context.WithTimeout(parentCtx, dhcpLeaseReadTimeout)
	defer cancel()
	now := time.Now()
	d.ddnsResetMu.RLock()
	defer d.ddnsResetMu.RUnlock()
	asyncPreSeeder, hasGenGuard := d.dhcpServer.(dhcpAsyncPreSeeder)
	for _, family := range []int{4, 6} {
		if d.isResetting() || d.directVIPShuttingDown.Load() || ctx.Err() != nil {
			return
		}
		var snapshot dhcpserver.LeaseSyncSnapshot
		if family == 4 {
			snapshot = ss.PeerDHCPLeaseSnapshot4()
		} else {
			snapshot = ss.PeerDHCPLeaseSnapshot6()
		}
		if !snapshot.Received {
			continue
		}
		authority := d.dhcpLeaseAuthority(cfg, family)
		var err error
		if hasGenGuard && applyGen != 0 {
			if family == 4 {
				err = asyncPreSeeder.PreSeedMemfileMerged4WithAuthorityForGen(ctx, applyGen, snapshot, now, stillMastering, authority)
			} else {
				err = asyncPreSeeder.PreSeedMemfileMerged6WithAuthorityForGen(ctx, applyGen, snapshot, now, stillMastering, authority)
			}
		} else if family == 4 {
			err = d.dhcpServer.PreSeedMemfileMerged4WithAuthority(ctx, snapshot, now, stillMastering, authority)
		} else {
			err = d.dhcpServer.PreSeedMemfileMerged6WithAuthority(ctx, snapshot, now, stillMastering, authority)
		}
		if err != nil {
			if errors.Is(err, dhcpserver.ErrPreSeedSuperseded) {
				slog.Debug("cluster: DHCP lease memfile pre-seed skipped (superseded)", "family", family, "err", err)
			} else {
				slog.Warn("cluster: DHCP lease memfile pre-seed failed (post-start lease-add is backstop)", "family", family, "err", err)
			}
		} else {
			peerCount := len(dhcpserver.PeerLeasesForAuthority(snapshot, family, authority))
			slog.Info("cluster: DHCP leases pre-seeded into memfile before Kea start", "family", family, "count", peerCount)
		}
	}
}

// seedDHCPLeasesFromPeer seeds the just-started Kea with the held peer leases
// via lease{4,6}-add over the control socket. It uses the same authority
// filter as memfile pre-seeding, so an unproven or mismatched scope remains
// conservative while a proven peer snapshot cannot seed another RG.
func (d *Daemon) seedDHCPLeasesFromPeer(ctx context.Context) {
	d.seedDHCPLeasesFromPeerGen(ctx, 0)
}

// seedDHCPLeasesFromPeerGen is seedDHCPLeasesFromPeer ordered after the
// takeover ApplyAsync (#16855): gen is that apply's lease-authority
// generation (0 = unknown/legacy, seed immediately). When gen != 0 each
// family independently waits for the manager to mark that family's
// generation applied before touching its control socket. The former
// 20-second fail-open deadline is diagnostic only: the post-start seed is
// the sole backstop after a failed memfile pre-seed, and seeding the
// still-running pre-restart Kea can reject the adds and permanently lose
// the backstop. Fresh peer snapshots are re-fetched after the apply/socket
// waits so standby residence continues aging through both waits before
// lease lifetimes are re-anchored. Families proceed independently so one
// family's failed apply never starves the other's backstop.
func (d *Daemon) seedDHCPLeasesFromPeerGen(ctx context.Context, gen uint64) {
	d.seedDHCPLeasesFromPeerGenWithWait(ctx, gen, dhcpLeaseSeedApplyWaitWarnAfter)
}

// seedDHCPLeasesFromPeerGenWithWait is the #17884-seamed entry: the warn
// interval arrives as a value, never through mutable shared state.
func (d *Daemon) seedDHCPLeasesFromPeerGenWithWait(ctx context.Context, gen uint64, warnAfter time.Duration) {
	if d.isResetting() {
		return
	}
	ss := d.getSessionSync()
	if ss == nil || d.dhcpServer == nil {
		return
	}
	cc := d.clusterConfig()
	if cc == nil || !cc.DHCPLeaseSync {
		return
	}
	cfg := d.store.ActiveConfig()
	// These initial snapshots establish whether a family has anything to do.
	// Their lease values are discarded; each family is aged again immediately
	// before seeding below.
	snap4 := ss.PeerDHCPLeaseSnapshot4()
	snap6 := ss.PeerDHCPLeaseSnapshot6()
	leases4 := dhcpserver.PeerLeasesForAuthority(snap4, 4, d.dhcpLeaseAuthority(cfg, 4))
	leases6 := dhcpserver.PeerLeasesForAuthority(snap6, 6, d.dhcpLeaseAuthority(cfg, 6))
	if len(leases4) == 0 && len(leases6) == 0 {
		return
	}
	want4 := cfg != nil && cfg.System.DHCPServer.DHCPLocalServer != nil && len(leases4) > 0
	want6 := cfg != nil && cfg.System.DHCPServer.DHCPv6LocalServer != nil && len(leases6) > 0

	// Families seed independently: a failed v6 apply must never starve the
	// healthy v4 backstop (or vice versa). Each worker waits only for its own
	// family's applied generation, then its own control socket, re-checks,
	// and re-fetches. The wait is per-family but still ordered: an unapplied
	// family never touches its pre-restart Kea.
	var wg sync.WaitGroup
	if want4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.seedDHCPLeaseFamily(ctx, gen, warnAfter, 4)
		}()
	}
	if want6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.seedDHCPLeaseFamily(ctx, gen, warnAfter, 6)
		}()
	}
	wg.Wait()
}

// seedDHCPLeaseFamily runs one family's restart-before-seed backstop.
func (d *Daemon) seedDHCPLeaseFamily(ctx context.Context, gen uint64, warnAfter time.Duration, family int) {
	d.seedDHCPLeaseFamilyWithState(ctx, gen, warnAfter, family, nil)
}

func dhcpFamilyConfigured(cfg *config.Config, family int) bool {
	if cfg == nil {
		return false
	}
	if family == 6 {
		return cfg.System.DHCPServer.DHCPv6LocalServer != nil
	}
	return cfg.System.DHCPServer.DHCPLocalServer != nil
}

func dhcpFamilyConfiguredServer(srv *config.DHCPServerConfig, family int) bool {
	if srv == nil {
		return false
	}
	if family == 6 {
		return srv.DHCPv6LocalServer != nil && len(srv.DHCPv6LocalServer.Groups) > 0
	}
	return srv.DHCPLocalServer != nil && len(srv.DHCPLocalServer.Groups) > 0
}

func filterPostStartSeedLeasesForLocalEligibility(
	leases []dhcpserver.SyncLease,
	cfg *config.Config,
	family int,
	localScopes []dhcpserver.LeaseScopeAuthority,
) []dhcpserver.SyncLease {
	if len(leases) == 0 || len(localScopes) == 0 {
		return leases
	}
	attributionComplete := dhcpScopeAttributionComplete(cfg, family)
	// Merge repeated identical canonical prefixes from multi-pool same-subnet
	// configs (#9785, #19891) by local serving truth rather than treating them
	// as unknown: if any pool on the prefix is locally served, the prefix is
	// served; if all pools on the prefix are unserved, the prefix is known
	// unserved.
	byPrefix := make(map[netip.Prefix]bool, len(localScopes))
	var lengths []int
	seenLen := make(map[int]struct{}, 4)
	for _, scope := range localScopes {
		if scope.Family != family || scope.CIDR == "" {
			continue
		}
		p, err := netip.ParsePrefix(scope.CIDR)
		if err != nil {
			continue
		}
		p = p.Masked()
		if curServed, exists := byPrefix[p]; exists {
			byPrefix[p] = curServed || scope.Served
			continue
		}
		byPrefix[p] = scope.Served
		bits := p.Bits()
		if _, ok := seenLen[bits]; !ok {
			seenLen[bits] = struct{}{}
			lengths = append(lengths, bits)
		}
	}
	sort.Slice(lengths, func(i, j int) bool { return lengths[i] > lengths[j] })

	out := make([]dhcpserver.SyncLease, 0, len(leases))
	for _, lease := range leases {
		if lease.Family != family {
			continue
		}
		addr, err := netip.ParseAddr(lease.Address)
		if err != nil {
			if !attributionComplete {
				out = append(out, lease)
			}
			continue
		}
		if addr.Is4In6() {
			addr = addr.Unmap()
		}
		known := false
		served := false
		for _, bits := range lengths {
			if (family == 4 && !addr.Is4()) || (family == 6 && addr.Is4()) {
				continue
			}
			prefixServed, ok := byPrefix[netip.PrefixFrom(addr, bits).Masked()]
			if !ok {
				continue
			}
			known = true
			served = prefixServed
			break
		}
		if attributionComplete {
			if known && served {
				out = append(out, lease)
			}
		} else {
			if !known || served {
				out = append(out, lease)
			}
		}
	}
	return out
}

func (d *Daemon) seedDHCPLeaseFamilyWithState(ctx context.Context, gen uint64, warnAfter time.Duration, family int, st *dhcpLeaseFamilySeedState) {
	if d.isResetting() || d.directVIPShuttingDown.Load() {
		return
	}
	// Loop waitForDHCPApplyGen -> WaitControlSocket whenever a superseding
	// takeover advances the family's target generation during the socket wait
	// so the restarted Kea instance's control socket is always waited on before
	// seeding (#19891, #19892).
	effectiveGen := gen
	for {
		if effectiveGen != 0 && !d.waitForDHCPApplyGen(ctx, effectiveGen, warnAfter, family, st) {
			return
		}
		waitedGen := effectiveGen
		if st != nil {
			st.mu.Lock()
			if st.activeGen > waitedGen {
				waitedGen = st.activeGen
			}
			st.mu.Unlock()
		}
		socketReady := false
		if family == 6 {
			socketReady = d.dhcpServer.WaitControlSocket6(ctx, dhcpLeaseSeedSocketWait)
		} else {
			socketReady = d.dhcpServer.WaitControlSocket4(ctx, dhcpLeaseSeedSocketWait)
		}
		if !socketReady {
			slog.Warn("cluster: DHCP control socket not ready; relying on memfile pre-seed", "family", family)
			return
		}
		nextGen := waitedGen
		if st != nil {
			st.mu.Lock()
			if st.activeGen > nextGen {
				nextGen = st.activeGen
			}
			if st.pending && st.targetGen > nextGen {
				nextGen = st.targetGen
			}
			st.mu.Unlock()
		}
		if nextGen > waitedGen {
			effectiveGen = nextGen
			continue
		}
		if waitedGen != 0 && !d.waitForDHCPApplyGen(ctx, waitedGen, warnAfter, family, st) {
			return
		}
		if st != nil {
			st.mu.Lock()
			if st.activeGen > waitedGen {
				effectiveGen = st.activeGen
				st.mu.Unlock()
				continue
			}
			st.mu.Unlock()
		}
		break
	}
	if d.isResetting() || d.directVIPShuttingDown.Load() || (ctx != nil && ctx.Err() != nil) {
		return
	}
	cc := d.clusterConfig()
	if cc == nil || !cc.DHCPLeaseSync {
		return
	}
	ss := d.getSessionSync()
	if ss == nil || d.dhcpServer == nil || d.store == nil {
		return
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil || !dhcpFamilyConfigured(cfg, family) {
		return
	}
	masters := d.snapshotRethMasterState()
	if d.cluster != nil {
		desired := d.desiredClusterDHCPConfigWithMasters(cfg, masters)
		if !dhcpFamilyConfiguredServer(desired, family) {
			slog.Info("cluster: DHCP family no longer locally served after takeover wait; skipping seed", "family", family)
			return
		}
	}
	authority := dhcpserver.LeaseSyncAuthority{
		Scopes: dhcpLeaseScopeAuthorities(cfg, family, 0, false, masters),
	}
	var snap dhcpserver.LeaseSyncSnapshot
	if family == 6 {
		snap = ss.PeerDHCPLeaseSnapshot6()
	} else {
		snap = ss.PeerDHCPLeaseSnapshot4()
	}
	fresh := dhcpserver.PeerLeasesForAuthority(snap, family, authority)
	fresh = filterPostStartSeedLeasesForLocalEligibility(fresh, cfg, family, authority.Scopes)
	if len(fresh) == 0 {
		slog.Info("cluster: DHCP leases aged out or no longer locally eligible after takeover wait; nothing to seed", "family", family)
		return
	}
	var n int
	var err error
	if family == 6 {
		n, err = d.dhcpServer.SeedSyncLeases6(ctx, fresh, time.Now())
	} else {
		n, err = d.dhcpServer.SeedSyncLeases4(ctx, fresh, time.Now())
	}
	ss.RecordDHCPLeasesSeeded(n)
	if err != nil {
		slog.Warn("cluster: DHCP lease seed had errors (fail-open)", "family", family, "seeded", n, "err", err)
	} else {
		slog.Info("cluster: DHCP leases seeded into Kea on takeover", "family", family, "count", n)
	}
}

// spawnDHCPLeaseSeed schedules coalesced per-family post-start takeover seed
// workers tracked on dhcpLeaseSyncState.seedWG (#17884, #19892). At most one
// waiter per family (v4/v6) polls behind a failing apply; superseding takeover
// edges advance that family's pending target generation in place rather than
// stacking unbounded goroutines, tickers, or duplicate recovery passes, while
// keeping v4 and v6 strictly independent.
func (d *Daemon) spawnDHCPLeaseSeed(ctx context.Context, gen uint64, warnAfter time.Duration) {
	if d.isResetting() || d.directVIPShuttingDown.Load() {
		return
	}
	ss := d.getSessionSync()
	if ss == nil || d.dhcpServer == nil || d.store == nil {
		return
	}
	cc := d.clusterConfig()
	if cc == nil || !cc.DHCPLeaseSync {
		return
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil {
		return
	}
	snap4 := ss.PeerDHCPLeaseSnapshot4()
	snap6 := ss.PeerDHCPLeaseSnapshot6()
	leases4 := dhcpserver.PeerLeasesForAuthority(snap4, 4, d.dhcpLeaseAuthority(cfg, 4))
	leases6 := dhcpserver.PeerLeasesForAuthority(snap6, 6, d.dhcpLeaseAuthority(cfg, 6))
	want4 := cfg.System.DHCPServer.DHCPLocalServer != nil && len(leases4) > 0
	want6 := cfg.System.DHCPServer.DHCPv6LocalServer != nil && len(leases6) > 0
	if want4 {
		d.scheduleDHCPLeaseFamilySeed(ctx, gen, warnAfter, 4)
	}
	if want6 {
		d.scheduleDHCPLeaseFamilySeed(ctx, gen, warnAfter, 6)
	}
}

func (d *Daemon) scheduleDHCPLeaseFamilySeed(ctx context.Context, gen uint64, warnAfter time.Duration, family int) {
	st := &d.dhcpLeaseSync.seedFamily[dhcpFamilyIndex(family)]
	st.mu.Lock()
	if st.notify == nil {
		st.notify = make(chan struct{}, 1)
	}
	if !st.pending || gen > st.targetGen {
		st.targetGen = gen
	}
	if warnAfter > 0 && (st.warnAfter == 0 || warnAfter < st.warnAfter) {
		st.warnAfter = warnAfter
	}
	if st.ctx == nil || st.ctx.Err() != nil {
		st.ctx = ctx
	}
	st.pending = true
	shouldStart := !st.active
	if shouldStart {
		st.active = true
		d.dhcpLeaseSync.seedWG.Add(1)
	}
	notify := st.notify
	st.mu.Unlock()

	if shouldStart {
		go func() {
			defer d.dhcpLeaseSync.seedWG.Done()
			d.runDHCPLeaseFamilySeedWorker(family)
		}()
		return
	}
	select {
	case notify <- struct{}{}:
	default:
	}
}

func (d *Daemon) runDHCPLeaseFamilySeedWorker(family int) {
	st := &d.dhcpLeaseSync.seedFamily[dhcpFamilyIndex(family)]
	for {
		st.mu.Lock()
		if !st.pending {
			st.active = false
			st.activeGen = 0
			st.targetGen = 0
			st.warnAfter = 0
			st.ctx = nil
			st.mu.Unlock()
			return
		}
		ctx := st.ctx
		gen := st.targetGen
		warnAfter := st.warnAfter
		if warnAfter <= 0 {
			warnAfter = dhcpLeaseSeedApplyWaitWarnAfter
		}
		st.activeGen = gen
		st.pending = false
		st.mu.Unlock()

		d.seedDHCPLeaseFamilyWithState(ctx, gen, warnAfter, family, st)

		if ctx != nil && ctx.Err() != nil {
			st.mu.Lock()
			if st.ctx == ctx || st.ctx == nil || st.ctx.Err() != nil {
				st.pending = false
				st.active = false
				st.activeGen = 0
				st.targetGen = 0
				st.warnAfter = 0
				st.ctx = nil
				st.mu.Unlock()
				return
			}
			st.mu.Unlock()
		}
	}
}

func (d *Daemon) dhcpSeedWaitInvalidated(family int) bool {
	if d.isResetting() || d.directVIPShuttingDown.Load() {
		return true
	}
	if d.store == nil {
		return false
	}
	if d.cluster != nil {
		cc := d.clusterConfig()
		if cc == nil || !cc.DHCPLeaseSync {
			return true
		}
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil || !dhcpFamilyConfigured(cfg, family) {
		return true
	}
	return false
}

// waitForDHCPApplyGen waits until the given family's applied generation
// reaches gen. A timeout is only a warning interval, not permission to seed:
// the sole seed goroutine must keep waiting to preserve restart-before-seed
// ordering. Context cancellation (e.g. daemon shutdown) or invalidation
// (reset, knob disabled, family removed) ends the wait.
func (d *Daemon) waitForDHCPApplyGen(ctx context.Context, gen uint64, warnAfter time.Duration, family int, coalesce ...*dhcpLeaseFamilySeedState) bool {
	var st *dhcpLeaseFamilySeedState
	var notify <-chan struct{}
	if len(coalesce) > 0 && coalesce[0] != nil {
		st = coalesce[0]
		st.mu.Lock()
		notify = st.notify
		st.mu.Unlock()
	}
	if gen == 0 {
		return true
	}
	ticker := time.NewTicker(dhcpLeaseSeedPoll)
	defer ticker.Stop()
	nextWarning := time.Now().Add(warnAfter)
	for {
		if st != nil {
			st.mu.Lock()
			if st.pending {
				if st.targetGen > gen {
					gen = st.targetGen
				}
				if st.warnAfter > 0 && st.warnAfter < warnAfter {
					warnAfter = st.warnAfter
				}
				st.pending = false
			}
			if gen > st.activeGen {
				st.activeGen = gen
			}
			st.mu.Unlock()
		}
		if d.dhcpSeedWaitInvalidated(family) {
			return false
		}
		if d.dhcpServer.AppliedGeneration(family) >= gen {
			return true
		}
		now := time.Now()
		if !now.Before(nextWarning) {
			slog.Warn("cluster: DHCP lease seed still waiting for takeover apply", "gen", gen, "family", family)
			nextWarning = now.Add(warnAfter)
		}
		select {
		case <-ctx.Done():
			return false
		case <-notify:
		case <-ticker.C:
			d.dhcpLeaseSync.seedWaitPolls.Add(1)
		}
	}
}
func (d *Daemon) dhcpLeaseAuthority(cfg *config.Config, family int) dhcpserver.LeaseSyncAuthority {
	return dhcpserver.LeaseSyncAuthority{Scopes: dhcpLeaseScopeAuthorities(cfg, family, 0, false, d.snapshotRethMasterState())}
}

// dhcpScopeSetForMasters returns the set of pool CIDRs (per family) the
// master-filtered config serves under masters, derived from the SAME scope
// attribution the lease-authority proof uses. A scope the attribution cannot
// prove is absent; the takeover gate separately refuses to skip work if any
// configured DHCP group cannot be fully attributed.
func dhcpScopeSetForMasters(cfg *config.Config, family int, masters map[int]bool) map[string]struct{} {
	out := make(map[string]struct{})
	for _, scope := range dhcpLeaseScopeAuthorities(cfg, family, 0, false, masters) {
		if scope.Served {
			out[scope.CIDR] = struct{}{}
		}
	}
	return out
}

// dhcpScopeAttributionComplete reports whether every configured pool in a
// family can be tied to exactly one RG. The takeover fast path may skip only
// with complete proof; an unattributed, filtered, or mixed-RG group might
// change its served config even though it is absent from the authority scopes.
func dhcpScopeAttributionComplete(cfg *config.Config, family int) bool {
	if cfg == nil {
		return false
	}
	var groups map[string]*config.DHCPServerGroup
	switch family {
	case 4:
		if cfg.System.DHCPServer.DHCPLocalServer != nil {
			groups = cfg.System.DHCPServer.DHCPLocalServer.Groups
		}
	case 6:
		if cfg.System.DHCPServer.DHCPv6LocalServer != nil {
			groups = cfg.System.DHCPServer.DHCPv6LocalServer.Groups
		}
	}
	owners := cfg.RethRGOwners()
	for _, group := range groups {
		if group == nil {
			return false
		}
		if len(group.Pools) == 0 {
			continue
		}
		if group.MembersFiltered || len(group.Interfaces) == 0 {
			return false
		}
		rgID := 0
		for i, iface := range group.Interfaces {
			rg, ok := dhcpLeaseRGForInterface(cfg, iface, owners)
			if !ok || (i > 0 && rg != rgID) {
				return false
			}
			rgID = rg
		}
		for _, pool := range group.Pools {
			if pool == nil || pool.Subnet == "" {
				return false
			}
			if _, _, err := net.ParseCIDR(pool.Subnet); err != nil {
				return false
			}
		}
	}
	return true
}

// dhcpTakeoverWorkNeeded reports whether a MASTER edge for rgID changes the
// DHCP-served scope set (#16854). The takeover pre-seed quiesces the live Kea
// (dhcp-disable) and forces a restart, so it must run only when the edge
// actually moves DHCP ownership. The decision is fail-open: takeover work is
// skipped ONLY when the edge is provably DHCP-free, i.e. all of:
//
//   - rgID owns no DHCP scope this node now serves;
//   - every configured pool in both families is attributable to one RG;
//   - the attributable served scope set is non-empty;
//   - the served set with rgID mastered equals the set without it.
//
// Every other shape — no DHCP config at all, an unattributable or mixed-RG
// group, or a served set the attribution cannot describe — keeps the legacy
// takeover behavior. An edge for a DHCP-less RG (the canonical WAN RG) on a
// node already serving another RG satisfies all four conditions and skips the
// quiesce, the forced restart, and the peer seed.
func dhcpTakeoverWorkNeeded(cfg *config.Config, rgID int, masters map[int]bool) bool {
	if cfg == nil || !masters[rgID] {
		return true // cannot prove the edge is DHCP-free; keep legacy behavior
	}
	if !dhcpScopeAttributionComplete(cfg, 4) || !dhcpScopeAttributionComplete(cfg, 6) {
		return true // an unknown group could change service outside the attributed scopes
	}
	servedAny := false
	for _, family := range []int{4, 6} {
		for _, scope := range dhcpLeaseScopeAuthorities(cfg, family, 0, false, masters) {
			if scope.RGID == rgID && scope.Served {
				return true // rgID owns a DHCP scope this node now serves
			}
			if scope.Served {
				servedAny = true
			}
		}
	}
	if !servedAny {
		return true // attribution describes no served scope; cannot prove free
	}
	without := make(map[int]bool, len(masters))
	for rg, isMaster := range masters {
		without[rg] = isMaster
	}
	without[rgID] = false
	for _, family := range []int{4, 6} {
		nowSet := dhcpScopeSetForMasters(cfg, family, masters)
		prevSet := dhcpScopeSetForMasters(cfg, family, without)
		if len(nowSet) != len(prevSet) {
			return true
		}
		for cidr := range nowSet {
			if _, ok := prevSet[cidr]; !ok {
				return true
			}
		}
	}
	return false
}

// dhcpLeaseScopeAuthorities derives ownership by configured subnet CIDR and
// the RG that serves its unambiguous DHCP group. A group narrowed at runtime,
// or spanning multiple RGs/node-local interfaces, is intentionally omitted:
// without a pool-to-RG edge, excluding a row would be unsafe.
func dhcpLeaseScopeAuthorities(cfg *config.Config, family int, generation uint64, applied bool, masters map[int]bool) []dhcpserver.LeaseScopeAuthority {
	if cfg == nil {
		return nil
	}
	var groups map[string]*config.DHCPServerGroup
	switch family {
	case 4:
		if cfg.System.DHCPServer.DHCPLocalServer != nil {
			groups = cfg.System.DHCPServer.DHCPLocalServer.Groups
		}
	case 6:
		if cfg.System.DHCPServer.DHCPv6LocalServer != nil {
			groups = cfg.System.DHCPServer.DHCPv6LocalServer.Groups
		}
	}
	owners := cfg.RethRGOwners()
	var scopes []dhcpserver.LeaseScopeAuthority
	seen := make(map[string]struct{})
	for _, group := range groups {
		if group == nil || group.MembersFiltered {
			continue
		}
		rgs := make(map[int]struct{})
		unattributed := false
		for _, iface := range group.Interfaces {
			rg, ok := dhcpLeaseRGForInterface(cfg, iface, owners)
			if !ok {
				unattributed = true
				break
			}
			rgs[rg] = struct{}{}
		}
		if unattributed {
			continue
		}
		if len(rgs) != 1 {
			continue
		}
		var rgID int
		for rg := range rgs {
			rgID = rg
		}
		for _, pool := range group.Pools {
			if pool == nil || pool.Subnet == "" {
				continue
			}
			_, network, err := net.ParseCIDR(pool.Subnet)
			if err != nil {
				continue
			}
			cidr := network.String()
			key := fmt.Sprintf("%d|%s", rgID, cidr)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			scopes = append(scopes, dhcpserver.LeaseScopeAuthority{
				Family:     family,
				CIDR:       cidr,
				RGID:       rgID,
				Generation: generation,
				Served:     masters[rgID],
				Applied:    applied,
			})
		}
	}
	sort.Slice(scopes, func(i, j int) bool {
		if scopes[i].CIDR != scopes[j].CIDR {
			return scopes[i].CIDR < scopes[j].CIDR
		}
		return scopes[i].RGID < scopes[j].RGID
	})
	return scopes
}

// dhcpLeaseRGForInterface answers the ref→RG question against a
// caller-built RethRGOwners map (#17086): the shared chain walk in
// pkg/config (RefRGFromOwners), so a member ref resolves through its
// RedundantParent chain to the owning RETH and a stray group owns
// nothing — identical answers to InterfaceRefRG without rebuilding
// the owners map per interface. The bool reports a positive group.
func dhcpLeaseRGForInterface(cfg *config.Config, iface string, owners map[string]int) (int, bool) {
	if cfg == nil {
		return 0, false
	}
	rg, owned := cfg.RefRGFromOwners(iface, owners)
	return rg, owned && rg > 0
}
func (d *Daemon) nextDHCPLeaseApplyAuthority(cfg *config.Config, masterState ...map[int]bool) dhcpserver.LeaseApplyAuthority {
	d.dhcpLeaseSync.authorityMu.Lock()
	if d.dhcpLeaseSync.authorityGeneration == 0 {
		d.dhcpLeaseSync.authorityGeneration = 1
	} else {
		d.dhcpLeaseSync.authorityGeneration++
	}
	generation := d.dhcpLeaseSync.authorityGeneration
	d.dhcpLeaseSync.authorityMu.Unlock()
	var masters map[int]bool
	if len(masterState) > 0 {
		masters = masterState[0]
	} else {
		masters = d.snapshotRethMasterState()
	}
	return dhcpserver.LeaseApplyAuthority{
		Generation: generation,
		Scopes4:    dhcpLeaseScopeAuthorities(cfg, 4, generation, false, masters),
		Scopes6:    dhcpLeaseScopeAuthorities(cfg, 6, generation, false, masters),
	}
}

// enqueueDHCPApplyWithAuthorityState reports the apply generation and whether
// the reset fence skipped the enqueue. Callers that track service convergence
// must keep their tail pending when resetFenced is true; a zero generation
// caused by a missing DHCP applier is not itself a reset-fenced skip.
func (d *Daemon) enqueueDHCPApplyWithAuthorityState(cfg *config.DHCPServerConfig, reason string, fullCfg *config.Config, masters map[int]bool) (generation uint64, resetFenced bool) {
	return d.enqueueDHCPApplyWithPreSeedAndAuthorityState(cfg, reason, fullCfg, masters, false, 0, 0)
}

func (d *Daemon) enqueueDHCPApplyWithPreSeedAndAuthorityState(
	cfg *config.DHCPServerConfig,
	reason string,
	fullCfg *config.Config,
	masters map[int]bool,
	wantPreSeed bool,
	preSeedRG int,
	expectedEpoch uint64,
) (generation uint64, resetFenced bool) {
	d.ddnsResetMu.RLock()
	defer d.ddnsResetMu.RUnlock()
	d.dhcpLeaseSync.enqueueMu.Lock()
	defer d.dhcpLeaseSync.enqueueMu.Unlock()
	if d.isResetting() {
		return 0, true
	}
	if d.directVIPShuttingDown.Load() || d.dhcpServer == nil {
		return 0, false
	}
	if expectedEpoch != 0 && d.directVIPEpoch19050(preSeedRG) != expectedEpoch {
		return 0, false
	}
	if cfg == nil {
		fullCfg = nil
	}
	authority := d.nextDHCPLeaseApplyAuthority(fullCfg, masters)
	var preApply dhcpserver.PreSeedFunc
	if wantPreSeed {
		preApply = d.runPendingDHCPPreSeed
	}
	if async, ok := d.dhcpServer.(dhcpAsyncPreSeeder); ok {
		async.ApplyAsyncWithPreSeedAndLeaseAuthority(cfg, reason, authority, preApply, preSeedRG)
	} else {
		d.dhcpServer.ApplyAsyncWithLeaseAuthority(cfg, reason, authority)
	}
	return authority.Generation, false
}
