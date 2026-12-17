package vrrp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/config"
)

// instanceKey identifies a unique VRRP instance.
//
// family distinguishes a dual-stack VRRP group (#5083): an IPv4 and an IPv6
// group configured on the SAME unit with the SAME VRID are two independent
// VRRP protocol instances (distinct multicast groups / adverts), and the
// generic collector emits one Instance per family. Without family in the key
// they would collapse to one map entry and UpdateInstances would silently drop
// a family (last-wins). The unit is already encoded in iface — the collector
// stores the resolved KERNEL device name, so a VLAN sub-interface / non-zero
// unit yields a distinct iface (ge-0-0-0.100) on its own. Generic instances
// carry inet/inet6 even when single-stack; implicit RETH instances leave family
// empty so their keys remain byte-identical to before.
type instanceKey struct {
	iface   string
	groupID int
	family  string
}

type electionKey struct {
	iface   string
	groupID int
}

type electionDomains struct {
	mixed bool
	inet  bool
	inet6 bool
}

func (d *electionDomains) conflictingFamily(family string) (string, bool) {
	switch family {
	case "":
		// Empty-family RETH consumes both wire families and therefore overlaps
		// every existing domain. Keep the reported conflict deterministic.
		if d.mixed {
			return "", true
		}
		if d.inet {
			return "inet", true
		}
		if d.inet6 {
			return "inet6", true
		}
	case "inet", "inet6":
		if d.mixed {
			return "", true
		}
	}
	return "", false
}

func (d *electionDomains) add(family string) {
	switch family {
	case "":
		d.mixed = true
	case "inet":
		d.inet = true
	case "inet6":
		d.inet6 = true
	}
}

// validateInstanceFamily enforces the generic-collector family identity at
// the manager boundary. RETH instances intentionally leave Family empty and
// may carry both families in one state machine; a family-tagged generic
// instance must carry only VIPs from that election domain. The config commit
// path normally guarantees this, but lenient/peer loads and direct callers
// can reach the manager, where accepting a mismatch would reintroduce
// cross-family election coupling under a misleading key.
func validateInstanceFamily(inst *Instance) error {
	if inst == nil {
		return fmt.Errorf("nil VRRP instance")
	}
	if inst.Family == "" {
		return nil
	}
	if inst.Family != "inet" && inst.Family != "inet6" {
		return fmt.Errorf("invalid VRRP family %q on interface %q VRID %d", inst.Family, inst.Interface, inst.GroupID)
	}
	for _, vip := range inst.VirtualAddresses {
		if family := familyOfAddrs([]string{vip}); family != "" && family != inst.Family {
			return fmt.Errorf(
				"VRRP family %q on interface %q VRID %d conflicts with VIP %q (%s)",
				inst.Family, inst.Interface, inst.GroupID, vip, family,
			)
		}
	}
	return nil
}

// isRethInstance distinguishes the implicit cluster/RETH state machines from
// generic standalone VRRP. CollectRethInstances deliberately leaves Family
// empty; CollectInstances always assigns inet/inet6. Cluster control methods
// must not commandeer a valid standalone VRID that happens to equal 100+RG.
func isRethInstance(inst Instance) bool {
	return inst.Family == ""
}

// isReth reports whether vi is a RETH-backed instance by reading only its
// immutable Family identity field without copying mutable cfg fields such as
// Priority (#19898).
func (vi *vrrpInstance) isReth() bool {
	return vi.cfg.Family == ""
}

// Manager manages all VRRP instances.
type Manager struct {
	mu             sync.RWMutex
	instances      map[instanceKey]*vrrpInstance
	eventCh        chan VRRPEvent
	closeEventOnce sync.Once // guards closing eventCh
	cancel         context.CancelFunc
	stopped        bool
	syncHold       bool        // suppress preemption until session sync completes
	syncHoldTimer  *time.Timer // safety timeout to release hold
	syncHoldReason string      // "bulk-sync-complete", "timeout-degraded", or "peer-confirmed-absent"
	// kernelUpgradeHold (#14404): while set, RETH instances must not become
	// MASTER. Mirrors cluster.Manager's kernel-upgrade election hold; the
	// daemon sets/clears it in lockstep with the cluster hold. Distinct from
	// syncHold: syncHold only suppresses PREEMPTION, dead-master takeover is
	// ungated by it — this hold gates becomeMaster itself.
	kernelUpgradeHold bool
	// onSyncHoldRelease, when set, fires after the sync hold releases by
	// EITHER edge (bulk sync or its own 30s timer) — the daemon uses it
	// to clear the #16741 startup-hold election debt, whose release must
	// not depend on which edge fired.
	onSyncHoldRelease func()
	onEventDrop       func() // called when an event is dropped (full channel)

	// Interface tracking (#1814): ONE singleton link-watcher goroutine
	// feeds trackDown into instances whose cfg.TrackInterface matches.
	watcherRunning  bool          // guarded by mu — singleton latch
	watcherStarts   int           // guarded by mu — observability/test seam
	watcherStop     chan struct{} // closed by Stop()
	watcherStopOnce sync.Once

	// Injectable link-state seams (unit tests must not require real
	// netlink). Production defaults are set in NewManager.
	linkState      func(name string) (bool, error)
	subscribeLinks func(ch chan<- netlink.LinkUpdate, done <-chan struct{}) error

	// linkNames is the link-watcher's ifindex -> current-name cache (#2944).
	// The kernel emits a runtime rename as a SINGLE RTM_NEWLINK carrying the
	// SAME ifindex with the NEW name and NO RTM_DELLINK for the old name, so
	// name-only matching would leave an instance tracking the old name stuck at
	// its last (typically up) state forever. Keying on the stable ifindex lets
	// the watcher notice that an ifindex's name CHANGED and re-evaluate the old
	// (now-vanished) name so the tracking instance demotes. Guarded by mu;
	// owned by the singleton link-watcher goroutine and reset per run.
	linkNames map[int]string

	// Source-address watcher (#2528): ONE singleton goroutine subscribing to
	// netlink ADDRESS updates so an instance's cached advert source
	// (localIP/localIPv6) is re-resolved when the interface's address changes
	// — closes the stale-source split-brain window opened by the RETH MAC
	// reprogram cycle. Distinct latch from the link-watcher; both share
	// m.watcherStop for cancellation. subscribeAddrs defaults to
	// netlink.AddrSubscribe and is injectable so unit tests need no real
	// netlink.
	addrWatcherRunning bool // guarded by mu — singleton latch
	addrWatcherStarts  int  // guarded by mu — observability/test seam
	subscribeAddrs     func(ch chan<- netlink.AddrUpdate, done <-chan struct{}) error

	// desiredIfaces is the set of interface NAMES from the most recent
	// UpdateInstances desired set (#2788). It lets the addr-watcher recognise
	// an address event for a CONFIGURED interface that has no instance yet —
	// the late-appearing-interface case: a member/VLAN/RETH netdev that did
	// not exist (or was unresolvable) at the UpdateInstances that last ran, so
	// resolveIface failed and no instance was built and added to m.instances.
	// Such an interface is absent from BOTH addrwatch match loops (cached
	// ifindex and name-drift), so its first address event would be dropped and
	// the instance would wait up to ~2s for the periodic reconcile to retry
	// the build. Recording the desired names lets us schedule an immediate
	// reconcile on that first event instead. Guarded by mu.
	desiredIfaces map[string]struct{}

	// unbuiltDesired records desired VRRP keys that are not currently proven
	// ready: a missing instance, a retained instance whose ifindex rebind failed,
	// or an in-place VIP delta/socket update that remains incomplete. It is the
	// source of truth RGVRRPReady consults so a partially built or dark RG is not
	// reported ready. The value is a human-readable failure reason. Recomputed
	// wholesale each reconcile from build/actuation outcomes and the authoritative
	// desiredMap-versus-m.instances diff, so a recovered key clears itself.
	// Guarded by mu.
	unbuiltDesired map[instanceKey]string

	// pendingRebind tracks live instance keys whose interface ifindex drifted
	// from the bound socket's ifindex and whose rebind has not yet completed
	// (nor has the original ifindex been re-verified). Stored as typed state
	// independent of diagnostic wording in unbuiltDesired so any replacement
	// failure (resolve, MTU capacity, socket open) persists across subsequent
	// transient probe failures (#19899). Guarded by mu.
	pendingRebind      map[instanceKey]string
	pendingVIPRemovals map[vipClaimKey]*pendingVIPRemovalRecord

	// resolveLinkName maps a kernel ifindex to its current link NAME. The
	// addr-watcher (#2707) calls it ONLY on a cached-ifindex miss — when an
	// address event arrives for an ifindex no instance is bound to. A
	// VLAN/GRE/WireGuard link that is deleted+recreated (config change, driver
	// restart, link-cycle recovery) gets a NEW ifindex, so the cached
	// vi.iface.Index no longer matches and every subsequent address event on
	// the recreated link would be ignored until the ~2s reconcile noticed the
	// drift. Resolving the event ifindex back to a name lets us re-match the
	// instance by its STABLE configured name and trigger an immediate
	// reconcile. Defaults to a netlink.LinkByIndex wrapper; injectable so unit
	// tests need no real netlink.
	resolveLinkName func(ifindex int) (string, error)

	// Injectable instance-lifecycle seams (#2156). Unit tests must not
	// require real raw sockets or a live run() goroutine to exercise the
	// build-before-teardown ordering in UpdateInstances. Production
	// defaults are set in NewManager:
	//   resolveIface       -> net.InterfaceByName
	//   openInstanceSocket -> vi.openSocket()   (the "proof" step)
	//   runInstance        -> `go vi.run()`     (the "commit" step)
	//   stopInstance       -> vi.stop()
	resolveIface       func(name string) (*net.Interface, error)
	openInstanceSocket func(vi *vrrpInstance) error
	runInstance        func(vi *vrrpInstance)
	stopInstance       func(vi *vrrpInstance)
	// ensureVIPFamilySockets proves a newly introduced address family has a
	// send socket (and, on raw-socket fallback, starts its receiver) before
	// updateVIPs publishes that family's addresses. Tests replace this with a
	// no-network stub; production uses the instance socket setup.
	ensureVIPFamilySockets func(vi *vrrpInstance, vips []string) error
	vrrpFollowerHub20935
}

// SetOnEventDrop registers a callback invoked when a VRRP event is dropped
// due to a full channel. The daemon uses this to schedule an immediate
// reconciliation pass.
func (m *Manager) SetOnEventDrop(fn func()) {
	m.mu.Lock()
	m.onEventDrop = fn
	m.syncFollowerEventSinkLocked()
	m.mu.Unlock()
}

// NewManager creates a new VRRP manager.
func NewManager() *Manager {
	m := &Manager{
		instances:          make(map[instanceKey]*vrrpInstance),
		unbuiltDesired:     make(map[instanceKey]string),
		pendingRebind:      make(map[instanceKey]string),
		eventCh:            make(chan VRRPEvent, 256),
		watcherStop:        make(chan struct{}),
		linkNames:          make(map[int]string),
		linkState:          netlinkLinkState,
		subscribeLinks:     netlinkLinkSubscribe,
		subscribeAddrs:     netlink.AddrSubscribe,
		resolveLinkName:    netlinkLinkName,
		resolveIface:       net.InterfaceByName,
		openInstanceSocket: func(vi *vrrpInstance) error { return vi.openSocket() },
		runInstance:        func(vi *vrrpInstance) { go vi.run() },
		stopInstance:       func(vi *vrrpInstance) { vi.stop() },
		ensureVIPFamilySockets: func(vi *vrrpInstance, vips []string) error {
			return vi.ensureVIPFamilySockets(vips)
		},
	}
	m.syncFollowerEventSinkLocked()
	return m
}

// Start initializes the manager (no shared socket — each instance has its own).
//
// Start is reuse-safe: a Manager that was previously Stop()ped can be
// Start()ed again. Stop() closes the run-scoped channels (watcherStop,
// eventCh) and cancels the context; Start() re-allocates those channels,
// resets the sync.Once guards, and clears the singleton watcher latches so
// the next UpdateInstances cleanly re-spawns the link/addr watchers
// (#2625). Without this re-init a Stop->Start cycle would: hand callers a
// closed eventCh (send-on-closed panic), make every freshly-spawned
// watcher observe the already-closed watcherStop and exit immediately, and
// leave watcherRunning/addrWatcherRunning latched true so ensure*Locked
// never re-spawns. Production creates the Manager once and only Stop()s at
// shutdown, so this is a latent-lifecycle fix; the unit tests are the
// safety net (the cluster failover gate exercises the single-run path).
func (m *Manager) Start(ctx context.Context) error {
	m.mu.Lock()
	m.resetRunStateLocked()
	_, m.cancel = context.WithCancel(ctx)
	m.mu.Unlock()
	slog.Info("vrrp: manager started")
	return nil
}

// resetRunStateLocked re-initializes the per-run channels, once-guards, and
// singleton watcher latches so the Manager is safe to Start() after a Stop().
// Caller MUST hold m.mu. It is also invoked implicitly from NewManager's
// equivalent field initialization — the values here mirror NewManager's
// run-scoped defaults so a fresh-construct and a reuse-after-Stop converge on
// the same state. It deliberately does NOT touch instances, seams
// (linkState/subscribe*/resolve*/run/stop/open), or the onEventDrop callback:
// those are construction-time or caller-owned, not run-scoped.
func (m *Manager) resetRunStateLocked() {
	m.stopped = false
	m.watcherStop = make(chan struct{})
	m.watcherStopOnce = sync.Once{}
	m.eventCh = make(chan VRRPEvent, 256)
	m.closeEventOnce = sync.Once{}
	m.watcherRunning = false
	m.addrWatcherRunning = false
	// Drop the previous run's ifindex->name cache (#2944): a re-subscribe
	// re-seeds it from current kernel state (ListExisting), so a stale mapping
	// from before the Stop() must not survive into the new run.
	m.linkNames = make(map[int]string)
	m.syncFollowerEventSinkLocked()
}

// Stop stops all instances, removes VIPs, and cancels the context.
func (m *Manager) Stop() {
	m.mu.Lock()
	m.stopped = true
	m.syncFollowerEventSinkLocked()
	m.syncHold = false
	if m.syncHoldTimer != nil {
		m.syncHoldTimer.Stop()
		m.syncHoldTimer = nil
	}
	instances := make(map[instanceKey]*vrrpInstance, len(m.instances))
	for k, v := range m.instances {
		instances[k] = v
	}
	m.instances = make(map[instanceKey]*vrrpInstance)
	// Drop the desired-vs-built record too (#5641): with no instances left it
	// must not report stale un-built keys as un-ready across a Stop()/Start()
	// reuse; the next UpdateInstances recomputes it wholesale.
	m.unbuiltDesired = make(map[instanceKey]string)
	m.pendingRebind = make(map[instanceKey]string)
	m.pendingVIPRemovals = nil
	// Capture a CONSISTENT once/channel pair (and the channel) under the lock
	// so the close below operates on a matched generation. This keeps the
	// realistic sequential reuse correct: Stop() closes generation N's
	// channels, then a later Start() re-allocates generation N+1's via
	// resetRunStateLocked (also under m.mu).
	//
	// It does NOT make a concurrent Stop()+Start() race-free: the once-guard
	// Do() and the channel reads run AFTER the lock is released (they must —
	// vi.stop() below blocks on each run() goroutine exiting and cannot hold
	// m.mu, and the close has to follow the instance teardown ordering). A
	// hypothetical concurrent Start() resetting watcherStopOnce / re-allocating
	// the channels could still interleave. That is not reachable today: the
	// Manager is not designed for concurrent Stop/Start — its sole caller (the
	// daemon) does Start-once at init and Stop-once at shutdown, never
	// concurrently (#2625). No locking machinery is added for the unreachable
	// case; the capture is only to keep the pair self-consistent.
	watcherStop := m.watcherStop
	watcherStopOnce := &m.watcherStopOnce
	eventCh := m.eventCh
	closeEventOnce := &m.closeEventOnce
	cancel := m.cancel
	m.mu.Unlock()

	// Stop all instances (removes VIPs, sends priority-0, closes per-instance
	// socket) BEFORE closing eventCh: the stopCh shutdown arm in run() does not
	// emitEvent, but stopping instances first keeps the channel-close strictly
	// after all senders are quiesced regardless.
	for _, vi := range instances {
		vi.stop()
	}
	// Deactivate all silent followers (withdraw Active-gated connected routes
	// and VIPs) before closing eventCh (#20935).
	m.stopAllFollowers()

	// Stop the singleton link/addr watchers (done-channel cancellation; the
	// netlink subscriptions observe the same channel). Both watchers pinned
	// this exact channel at spawn time, so closing it cancels precisely this
	// run generation's goroutines; a later Start() re-allocates a fresh one.
	watcherStopOnce.Do(func() { close(watcherStop) })

	// Close events channel so watchers (e.g. daemon's watchVRRPEvents) unblock.
	closeEventOnce.Do(func() { close(eventCh) })

	if cancel != nil {
		cancel()
	}
	slog.Info("vrrp: manager stopped")
}

// SetSyncHold enables sync hold mode — all VRRP instances start with
// preempt=false regardless of config, suppressing preemption until session
// sync completes. A safety timeout releases the hold if sync never arrives.
func (m *Manager) SetSyncHold(timeout time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if m.syncHoldTimer != nil {
		m.syncHoldTimer.Stop()
		m.syncHoldTimer = nil
	}
	wasHeld := m.syncHold
	m.syncHold = true
	m.syncHoldReason = ""
	if !wasHeld {
		for _, vi := range m.instances {
			vi.suppressPreempt()
		}
	}
	m.syncHoldTimer = time.AfterFunc(timeout, func() {
		slog.Warn("vrrp: sync-hold timeout: bulk sync did not complete within timeout, releasing in degraded mode",
			"timeout", timeout)
		m.releaseSyncHoldWithReason("timeout-degraded")
	})
	slog.Info("vrrp: sync hold active, preemption disabled", "timeout", timeout)
}

// SetOnSyncHoldRelease installs a hook fired after the sync hold
// releases by either edge (bulk sync or the 30s timer). Nil clears it.
func (m *Manager) SetOnSyncHoldRelease(fn func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onSyncHoldRelease = fn
}

// ReleaseSyncHold restores configured preempt values on all instances,
// allowing normal VRRP preemption to proceed. Records reason as
// "bulk-sync-complete" (the normal path).
func (m *Manager) ReleaseSyncHold() {
	m.releaseSyncHoldWithReason("bulk-sync-complete")
}

// ReleaseSyncHoldWithReason atomically releases an active startup sync hold
// and records reason, returning true only when this call transitioned syncHold
// from true to false (#19116). It is a synchronous no-op when no hold is
// active or the manager has been stopped.
func (m *Manager) ReleaseSyncHoldWithReason(reason string) bool {
	return m.releaseSyncHoldWithReason(reason)
}

// releaseSyncHoldWithReason is the internal release path that records why
// the sync hold was released.
func (m *Manager) releaseSyncHoldWithReason(reason string) bool {
	m.mu.Lock()
	if !m.syncHold || m.stopped {
		m.mu.Unlock()
		return false
	}
	m.syncHold = false
	m.syncHoldReason = reason
	if m.syncHoldTimer != nil {
		m.syncHoldTimer.Stop()
		m.syncHoldTimer = nil
	}
	for _, vi := range m.instances {
		vi.restorePreempt()
		vi.triggerPreemptNow()
	}
	hook := m.onSyncHoldRelease
	m.mu.Unlock()
	slog.Info("vrrp: sync hold released, preemption enabled", "reason", reason)
	if hook != nil {
		hook()
	}
	return true
}

// InSyncHold returns true if the manager is in sync-hold state (startup,
// waiting for session sync before allowing preemption).
func (m *Manager) InSyncHold() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.syncHold
}

// SyncHoldReason returns why the sync hold was released: "bulk-sync-complete"
// for normal operation, "timeout-degraded" if the safety timeout fired before
// bulk sync arrived, or "" if sync hold was never set or is still active.
func (m *Manager) SyncHoldReason() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.syncHoldReason
}

// SetKernelUpgradeHold arms/clears the kernel-upgrade promotion hold
// (#14404). While armed, RETH instances refuse becomeMaster (see
// instance_transition.go) and ForceRGMaster is a no-op. The daemon drives
// this from the cluster hold: set at VRRP bringup when the cluster hold is
// armed, cleared when reconcileKernelUpgradeHold releases the cluster hold
// (and on fail-closed self-heal releases). Idempotent; clearing does not
// force promotion — the next master-down horizon promotes normally.
func (m *Manager) SetKernelUpgradeHold(held bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.kernelUpgradeHold = held
	for _, vi := range m.instances {
		vi.setKernelUpgradeHold(held)
	}
}

// KernelUpgradeHeld reports whether the kernel-upgrade promotion hold is set.
func (m *Manager) KernelUpgradeHeld() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.kernelUpgradeHold
}

// Events returns the event channel for state change notifications.
func (m *Manager) Events() <-chan VRRPEvent {
	return m.eventCh
}

func (m *Manager) updateRegularInstances(desired []*Instance) (map[instanceKey]*vrrpInstance, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	// Build desired map. Also record the set of desired interface NAMES so the
	// addr-watcher can recognise an address event for a configured interface
	// that has no instance built yet (#2788, late-appearing interface).
	desiredMap := make(map[instanceKey]*Instance, len(desired))
	rejectedDesired := make(map[instanceKey]string)
	domainsByElection := make(map[electionKey]*electionDomains, len(desired))
	desiredIfaces := make(map[string]struct{}, len(desired))
	// #14407: canonical VIP -> first claimant key, per interface+family.
	// A second distinct election claiming the same VIP is refused below.
	vipClaims := make(map[vipClaimKey]instanceKey)
	needsLinkWatcher := false
	for _, inst := range desired {
		if inst != nil {
			virtualAddresses := config.DedupeVRRPVIPs(inst.VirtualAddresses)
			if len(virtualAddresses) != len(inst.VirtualAddresses) {
				normalized := *inst
				normalized.VirtualAddresses = virtualAddresses
				inst = &normalized
			}
		}
		if err := validateInstanceFamily(inst); err != nil {
			return nil, err
		}
		key := instanceKey{iface: inst.Interface, groupID: inst.GroupID, family: inst.Family}
		// #4573 defensive VRID range guard. The GroupID is truncated onto the
		// single VRID wire byte (uint8(vi.cfg.GroupID) in instance.go). An
		// out-of-range id normally cannot reach here — the config commit gate
		// (validateVRRPGroupIDStrict) rejects it — but the tolerant load /
		// HA-sync path downgrades that gate to a warning (#1960 no-brick), so a
		// bad id could slip through and advertise the reserved VRID 0 (256→0) or
		// an aliased VRID (257→1). Refuse to build such an instance rather than
		// emit a wrong-VRID advert that a strict RFC peer discards.
		if inst.GroupID < MinVRID || inst.GroupID > MaxVRID {
			rejectedDesired[key] = fmt.Sprintf(
				"VRID %d out of range %d..%d",
				inst.GroupID, MinVRID, MaxVRID)
			slog.Warn("vrrp: refusing instance with out-of-range VRID",
				"interface", inst.Interface, "group_id", inst.GroupID,
				"valid_range", fmt.Sprintf("%d..%d", MinVRID, MaxVRID))
			continue
		}
		// #6779 defensive advert-capacity guard, same doctrine as the VRID guard
		// above. A VIP set carrying more addresses of one family than the u8
		// "Count IPvX Addr" field can express makes every Marshal for that
		// family fail — and sendAdvert discards that error at
		// slog.Debug. Building the instance anyway would put a node in the
		// election that claims VIPs and never advertises: the peer times out and
		// promotes too (dual-master), or the VIP is stranded. The config commit
		// gate (validateVRRPVIPCountStrict, pkg/config) rejects such a set, but
		// the tolerant load / HA-sync path downgrades it to a warning (#1960
		// no-brick), so refuse to build the instance rather than seat a silent
		// non-advertiser.
		if err := checkAdvertCapacity(inst.VirtualAddresses); err != nil {
			rejectedDesired[key] = fmt.Sprintf(
				"virtual addresses cannot produce a legal advertisement: %v", err)
			slog.Warn("vrrp: skipping instance whose virtual addresses cannot "+
				"produce a legal advertisement",
				"interface", inst.Interface, "group_id", inst.GroupID,
				"vip_count", len(inst.VirtualAddresses), "err", err)
			continue
		}
		// #14407 runtime backstop for the cross-group VIP overlap the config
		// gate (validateVRRPVIPCrossGroupStrict) rejects at commit. The
		// tolerant load / HA-sync path downgrades that gate to a warning
		// (#1960 no-brick), so two distinct elections claiming one canonical
		// VIP on the same interface+family can reach here. Each election's
		// master independently installs its VIPs, and divergent per-node
		// track state can elect different masters — both nodes would own
		// the same address. Refuse the second claimant (same refuse/skip
		// pattern as the VRID / advert-capacity arms): the first claimant
		// in desired order wins deterministically on every node given the
		// same desired slice. Family for the claim key is derived per-VIP
		// (a RETH instance leaves Family empty and carries both families),
		// so a v4 and a v6 spelling of unrelated addresses never collide.
		if conflictVIP, conflictKey, conflict := secondVIPClaimant(vipClaims, key, inst); conflict {
			rejectedDesired[key] = fmt.Sprintf(
				"virtual-address %s already claimed by VRID %d on interface %q; "+
					"refusing second VRRP election for the same virtual address",
				conflictVIP, conflictKey.groupID, inst.Interface)
			slog.Warn("vrrp: refusing second claimant for a virtual address",
				"interface", inst.Interface, "group_id", inst.GroupID,
				"family", inst.Family, "vip", conflictVIP,
				"first_group_id", conflictKey.groupID)
			continue
		}
		for _, vip := range inst.VirtualAddresses {
			if ck, ok := vipClaimKeyFor(inst.Interface, vip); ok {
				if _, exists := vipClaims[ck]; !exists {
					vipClaims[ck] = key
				}
			}
		}
		if _, exists := desiredMap[key]; exists {
			rejectedDesired[key] = fmt.Sprintf(
				"duplicate VRRP instance identity interface=%q VRID=%d family=%q; refusing second instance",
				inst.Interface, inst.GroupID, inst.Family)
			slog.Warn("vrrp: refusing duplicate instance identity, keeping first claimant",
				"interface", inst.Interface, "group_id", inst.GroupID,
				"family", inst.Family)
			continue
		}
		wireKey := electionKey{iface: inst.Interface, groupID: inst.GroupID}
		domains := domainsByElection[wireKey]
		if domains == nil {
			domains = &electionDomains{}
			domainsByElection[wireKey] = domains
		}
		if conflict, overlaps := domains.conflictingFamily(inst.Family); overlaps {
			first, second := conflict, inst.Family
			if second < first {
				first, second = second, first
			}
			rejectedDesired[key] = fmt.Sprintf(
				"overlapping VRRP election domains interface=%q VRID=%d families=%q,%q; empty-family RETH overlaps both wire families; refusing overlapping instance",
				inst.Interface, inst.GroupID, first, second)
			slog.Warn("vrrp: refusing overlapping election domain, keeping first claimant",
				"interface", inst.Interface, "group_id", inst.GroupID,
				"family", inst.Family, "conflict_family", conflict)
			continue
		}
		domains.add(inst.Family)
		desiredMap[key] = inst
		desiredIfaces[inst.Interface] = struct{}{}
		if inst.TrackInterface != "" || len(inst.TrackInterfaces) > 0 || (inst.IsIRB && len(inst.BridgeMembers) > 0) {
			needsLinkWatcher = true
		}
	}
	// Start watchers only after the desired set is classified. A
	// duplicate/overlapping identity is skipped above (recorded in
	// rejectedDesired) without publishing a partial desired-name set or
	// starting background work for the rejected instance.
	if needsLinkWatcher {
		// Lazily start the singleton link watcher once any instance tracks an
		// interface (#1814). Idempotent under m.mu.
		m.ensureLinkWatcherLocked()
	}
	if len(desiredMap) > 0 {
		// Every VRRP interface needs its advert source re-resolved when its
		// address changes (#2528), not just tracked ones.
		m.ensureAddrWatcherLocked()
	}
	// Publish the desired-name set for the addr-watcher (#2788). Replaced
	// wholesale every reconcile so a removed interface stops being treated as
	// late-appearing.
	m.desiredIfaces = desiredIfaces

	// Remove instances no longer desired.
	for key, vi := range m.instances {
		if _, ok := desiredMap[key]; ok {
			continue
		}
		if reason, rejected := rejectedDesired[key]; rejected {
			// Keep the last advertisable config active when a same-key desired
			// set is rejected. Readiness remains false until a valid config lands.
			slog.Warn("vrrp: retaining instance for rejected desired config",
				"key", vi.key(), "reason", reason)
			continue
		}
		slog.Info("vrrp: removing instance", "key", vi.key())
		if stopErr := vi.stop(); stopErr != nil {
			m.recordPendingVIPRemovalLocked(vi, stopErr)
		}
		delete(m.instances, key)
		delete(m.pendingRebind, key)
	}

	// buildFailReason records, per desired key, why its state is not yet
	// proven ready: build/ifindex rebind failure, new-family socket failure,
	// or incomplete in-place VIP actuation. RGVRRPReady reports these reasons
	// even when build-before-teardown retained an old instance in the map.
	buildFailReason := make(map[instanceKey]string)

	// #19895: coordinate cross-group VIP moves before running per-instance
	// updates. Withdrawing transferred VIPs from their former owners first
	// prevents destination-before-source ordering from accepting EEXIST and
	// then having the source delete the VIP from the kernel.
	withdrawFailed, rebindSources := m.withdrawTransferredVIPsLocked(desiredMap, buildFailReason)
	liveVIPs := buildLiveVIPIndex(m.instances)
	desiredKeys := sortedDesiredKeys(desiredMap, rebindSources)

	// Add or update instances.
	for _, key := range desiredKeys {
		inst := desiredMap[key]
		existing, ok := m.instances[key]
		ifindexChanged := false
		allowedVIPs, blockedVIP, blocker := liveVIPs.partitionDesired(key, inst.Interface, inst.VirtualAddresses)
		transferBlocked := blockedVIP != ""
		targetVIPs := inst.VirtualAddresses
		if transferBlocked {
			targetVIPs = allowedVIPs
			buildFailReason[key] = formatVIPTransferPendingReason(blockedVIP, blocker)
		}
		sourceWithdrawErr := withdrawFailed[key]
		if ok {
			// #2294: detect ifindex drift on an otherwise-unchanged
			// instance. The per-instance AF_PACKET / raw / IPv6 sockets are
			// bound to the member interface's kernel ifindex at openSocket()
			// time. If the netdev is deleted+recreated or renamed
			// (carrier/VLAN flap that fully removes and re-adds the link) its
			// ifindex changes while the xpf config stays byte-identical, so
			// the no-change and in-place (priority-only) branches below would
			// leave the instance bound to the STALE ifindex — its sockets can
			// no longer send/receive VRRP adverts and the RG goes permanently
			// silent (split-brain / blackhole) until an operator re-commit or
			// daemon restart. When the live ifindex differs from the bound
			// one we force the build-before-teardown restart path below (a
			// fresh socket is mandatory; a config-only in-place update cannot
			// rebind).
			//
			// The probe is a cheap, TOLERANT name->ifindex resolve: a resolve
			// FAILURE is treated as "no drift" so a transient netlink hiccup
			// never blocks a time-critical priority/preempt in-place update
			// (failover priority, sync-hold release) — those paths
			// historically never touched netlink, and the build block below
			// already owns the resolve-failure-keeps-old-instance recovery.
			// Detection is idempotent: an unchanged ifindex returns false and
			// the normal no-change / in-place path runs with no churn. This
			// runs every ~2s reconcile tick (daemon reconcileVRRPInstances),
			// so it neither allocates nor restarts on a steady config.

			probe, probeErr := m.resolveIface(inst.Interface)
			probeMTU := 0
			if probeErr == nil {
				probeMTU = ifaceMTU(probe)
			}
			if probeErr == nil {
				if probe.Index != existing.iface.Index {
					ifindexChanged = true
					m.setPendingRebindLocked(key, "")
				} else {
					delete(m.pendingRebind, key)
				}
			} else if m.hasPendingRebindLocked(key) {
				// #19899: once a drifted socket was observed, a later transient
				// probe failure cannot erase that unresolved rebind from readiness,
				// regardless of which replacement failure wording preceded it.
				ifindexChanged = true
			}

			// Check if config changed (and the live ifindex is unchanged).
			// AdvertiseInterval (advert timer / masterDown / wire Max-Adver-Int)
			// and GARPCount (per-VIP gratuitous-ARP burst on failover) are wire/
			// timer/burst fields the run loop re-reads from cfg, so a day-2 change
			// to EITHER must break the no-change shortcut and take the in-place
			// updateConfigHeld arm below — otherwise a commit changing only
			// reth-advertise-interval or gratuitous-arp-count is silently dropped
			// until an unrelated restart (#5087).
			existingVIPs := existing.vipsSnapshot()
			vipSetChanged := !vipsEqual(existingVIPs, targetVIPs)
			vipUpdateBlocked := false
			if !ifindexChanged && vipSetChanged && sourceWithdrawErr == "" {
				effectiveMTU := probeMTU
				if effectiveMTU <= 0 {
					effectiveMTU = existing.getIfaceMTU()
				}
				if err := checkAdvertCapacityForMTU(targetVIPs, effectiveMTU); err != nil {
					slog.Warn("vrrp: retaining instance for desired VIP set exceeding interface MTU",
						"key", existing.key(), "mtu", effectiveMTU, "err", err)
					buildFailReason[key] = fmt.Sprintf(
						"virtual addresses cannot produce an unfragmented advertisement on %s (MTU %d): %v",
						inst.Interface, effectiveMTU, err)
					vipUpdateBlocked = true
				}
			}
			// Refresh live MTU on unchanged or blocked-VIP paths (valid VIP
			// changes pass probeMTU into updateVIPsWithMTU so simultaneous MTU
			// drop + VIP shrink uses deleteFirst cleanly). Also retain any
			// existing advertCapacityErr during transient resolveIface misses.
			if !ifindexChanged && (!vipSetChanged || vipUpdateBlocked || sourceWithdrawErr != "") {
				m.refreshExistingInstanceMTU(existing, key, probeMTU, buildFailReason)
			}
			// #19900: when reconciliation proves desired VIP equality on a
			// healthy instance (e.g., exact revert after a failed family-socket
			// or netlink edit), clear current update divergence while keeping
			// historical failure counts and independent kernel/BACKUP flags.
			if !ifindexChanged && !vipSetChanged && !transferBlocked && sourceWithdrawErr == "" &&
				existing.getAdvertCapacityErr() == nil {
				if existing.vipUpdateDiverged.Swap(false) {
					existing.emitEvent()
				}
			}
			// #19896: retry any MASTER reconcileVIP repair debt even when the
			// desired config has not changed.
			if !ifindexChanged && existing.hasReconcileRepairDebt() &&
				(!vipSetChanged || vipUpdateBlocked || sourceWithdrawErr != "") {
				if err := existing.retryReconcileVIPRepair(); err != nil {
					if _, already := buildFailReason[key]; !already {
						buildFailReason[key] = err.Error()
					}
				}
			}
			// #19898: snapshot mutable scalar cfg fields under vi.mu.RLock so
			// comparison and logging never race commitPendingResign's write to
			// cfg.Priority under vi.mu.
			snap := existing.configSnapshot()
			expectedEffectivePreempt := inst.Preempt && !m.syncHold
			if !ifindexChanged &&
				snap.priority == inst.Priority &&
				snap.preempt == expectedEffectivePreempt &&
				snap.desiredPreempt == inst.Preempt &&
				snap.preemptHoldTime == inst.PreemptHoldTime &&
				snap.advertiseInterval == inst.AdvertiseInterval &&
				snap.garpCount == inst.GARPCount &&
				snap.version == inst.Version &&
				snap.checksumMode == inst.ChecksumMode &&
				snap.acceptData == inst.AcceptData &&
				snap.acceptDataSet == inst.AcceptDataSet &&
				snap.useVirtualMAC == inst.UseVirtualMAC &&
				snap.trackInterface == inst.TrackInterface &&
				snap.trackPriorityCost == inst.TrackPriorityCost &&
				trackEntriesEqual(snap.trackInterfaces, inst.TrackInterfaces) &&
				(!vipSetChanged || vipUpdateBlocked || sourceWithdrawErr != "") {
				if transferBlocked {
					if !existing.vipUpdateDiverged.Swap(true) {
						existing.emitEvent()
					}
				}
				continue // No change (or blocked VIP edit with no scalar change).
			}
			// Config changes on a bound interface update in place. In
			// particular, a VIP-set edit must never stop a MASTER: stop()
			// sends priority-zero resignation adverts, which cause an
			// immediate peer takeover and an unannounced out-and-back RG
			// transition. If the edit introduces a new address family, open
			// its send socket (and raw fallback receiver) before publishing
			// the set; family sockets are retained when a family loses its
			// last VIP.
			if !ifindexChanged {
				vipSocketsReady := true
				if sourceWithdrawErr == "" && vipSetChanged && !vipUpdateBlocked {
					oldV4, oldV6 := vipFamiliesIn(existingVIPs)
					newV4, newV6 := vipFamiliesIn(targetVIPs)
					if (newV4 && !oldV4) || (newV6 && !oldV6) {
						ensure := m.ensureVIPFamilySockets
						if ensure == nil {
							ensure = func(vi *vrrpInstance, vips []string) error {
								return vi.ensureVIPFamilySockets(vips)
							}
						}
						if err := ensure(existing, targetVIPs); err != nil {
							slog.Warn("vrrp: failed to open newly configured VIP family; keeping existing set",
								"key", existing.key(), "err", err)
							existing.vipUpdateFailures.Add(1)
							existing.vipUpdateDiverged.Store(true)
							buildFailReason[key] = fmt.Sprintf("new VIP family socket open failed: %v", err)
							vipSocketsReady = false
						}
					}
				}
				slog.Info("vrrp: in-place config update", "key", existing.key(),
					"old_pri", snap.priority, "new_pri", inst.Priority)
				trackIfaceChanged := snap.trackInterface != inst.TrackInterface ||
					!trackEntriesEqual(snap.trackInterfaces, inst.TrackInterfaces)
				instCfg := *inst
				if m.syncHold {
					instCfg.Preempt = false
				}
				existing.setKernelUpgradeHold(m.kernelUpgradeHold)
				existing.updateConfigHeld(instCfg, m.kernelUpgradeHold && isRethInstance(instCfg))
				if m.syncHold {
					existing.setDesiredPreempt(inst.Preempt)
				}
				if trackIfaceChanged {
					m.seedInstanceTracks20933(existing, inst)
				}
				if sourceWithdrawErr == "" && vipSetChanged && !vipUpdateBlocked && vipSocketsReady {
					if err := existing.updateVIPsWithMTU(targetVIPs, probeMTU); err != nil {
						slog.Warn("vrrp: VIP set updated with kernel truth; reconcile will retry incomplete actuation",
							"key", existing.key(), "err", err)
						buildFailReason[key] = err.Error()
					}
					liveVIPs.replace(key, inst.Interface, existing.vipsSnapshot())
					if existing.hasReconcileRepairDebt() {
						if err := existing.retryReconcileVIPRepair(); err != nil {
							if _, already := buildFailReason[key]; !already {
								buildFailReason[key] = err.Error()
							}
						}
					}
				} else if sourceWithdrawErr == "" && vipSetChanged && !vipUpdateBlocked && !vipSocketsReady {
					m.refreshExistingInstanceMTU(existing, key, probeMTU, buildFailReason)
					if existing.hasReconcileRepairDebt() {
						if err := existing.retryReconcileVIPRepair(); err != nil {
							if _, already := buildFailReason[key]; !already {
								buildFailReason[key] = err.Error()
							}
						}
					}
				}
				if transferBlocked {
					if !existing.vipUpdateDiverged.Swap(true) {
						existing.emitEvent()
					}
				}
				continue
			}
			// Ifindex drift cannot be updated in place: the old per-interface
			// sockets remain bound to the stale ifindex, so a replacement with
			// fresh sockets is required. VIP-set commits do not enter this path.
			// BUILD THE REPLACEMENT BEFORE TEARING DOWN the old one (#2156):
			// a transient member-link failure (carrier flap, mid-rename by
			// networkd) used to delete the working instance and then
			// `continue` on InterfaceByName/openSocket error, orphaning the
			// RG out of VRRP election until an operator re-commit. The old
			// instance is only stopped+replaced on a fully-built replacement.
			slog.Info("vrrp: restarting instance (ifindex changed)",
				"key", existing.key(), "old_ifindex", existing.iface.Index)
		}

		if transferBlocked {
			// Another live instance still holds a VIP claimed by this
			// desired instance (#19895); defer build/replacement until source
			// withdrawal succeeds.
			continue
		}

		// Build the (possibly replacement) instance. On ANY build failure we
		// leave m.instances untouched: an existing instance keeps its previous
		// config/state in the map, while a brand-new key is simply not created.
		// For ifindex drift its socket may remain bound to the retired ifindex;
		// this ordering avoids destroying the old object before the replacement
		// is proven buildable, but it does not claim that a stale socket is
		// still advertising. The 2s reconcile re-drive (daemon
		// reconcileVRRPInstances) and the two existing UpdateInstances callers
		// retry until the interface returns. No placeholder state is added to
		// m.instances; a brand-new key with no live instance is instead recorded
		// in m.unbuiltDesired below (#5641) so RGVRRPReady reports the RG NOT
		// ready while a sibling VIP is dark, rather than reporting ready off the
		// mere existence of one built key. This resolve is authoritative;
		// #2294's drift probe above is only a cheap detector.
		iface, err := m.resolveIface(inst.Interface)
		if err != nil {
			slog.Warn("vrrp: interface not found, keeping existing instance",
				"interface", inst.Interface, "have_existing", ok, "err", err)
			reason := fmt.Sprintf("interface %q resolve failed: %v", inst.Interface, err)
			if ok && ifindexChanged {
				reason = "ifindex rebind failed: " + reason
				m.setPendingRebindLocked(key, reason)
			}
			buildFailReason[key] = reason
			continue
		}
		if err := checkAdvertCapacityForMTU(inst.VirtualAddresses, ifaceMTU(iface)); err != nil {
			slog.Warn("vrrp: skipping instance whose virtual addresses exceed interface MTU",
				"interface", inst.Interface, "group_id", inst.GroupID,
				"mtu", ifaceMTU(iface), "vip_count", len(inst.VirtualAddresses), "err", err)
			reason := fmt.Sprintf(
				"virtual addresses cannot produce an unfragmented advertisement on %s (MTU %d): %v",
				inst.Interface, ifaceMTU(iface), err)
			if ok && ifindexChanged {
				reason = "ifindex rebind failed: " + reason
				m.setPendingRebindLocked(key, reason)
			}
			buildFailReason[key] = reason
			continue
		}

		instCfg := *inst
		if m.syncHold {
			instCfg.Preempt = false
		}
		// #14404: a held RETH instance carries priority 0 from
		// LocalPriorities/CollectRethInstances. Preserve it instead of
		// clamping 0 up to 1 (the #8597 config clamp); the manager hold
		// flag seeded below is the authority, 0 is its wire suppression.
		heldRETH := m.kernelUpgradeHold && isRethInstance(instCfg)
		// #8597: bound the CONFIGURED priority here, at the config->instance
		// boundary, rather than inside newInstance. newInstance is also the
		// constructor tests use to model states the runtime reaches by
		// MUTATION — notably the priority-0 resignation the run loop installs
		// via ResignRG — and clamping there would make the constructor unable
		// to express a state production genuinely holds. See
		// clampConfigPriority (instance.go) for why an unbounded config
		// priority is a resignation beacon rather than a wrong number.
		if heldRETH && instCfg.Priority == 0 {
			// preserve held 0
		} else {
			instCfg.Priority = clampConfigPriority(instCfg.Priority)
		}
		vi := newInstance(instCfg, iface, m.eventCh, m.onEventDrop)
		vi.onStateChange = m.notifyLeaderStateChange
		vi.setKernelUpgradeHold(m.kernelUpgradeHold)
		// Store the real configured preempt value for when sync hold releases.
		vi.desiredPreempt = inst.Preempt

		// Seed tracked-link state before the state machine starts so the
		// first advert already carries the effective priority (#1814).
		m.seedInstanceTracks20933(vi, inst)

		// PROOF step: open the per-instance socket. This is the operation
		// that fails on a transient member-link problem. On failure the new
		// instance is discarded WITHOUT touching m.instances — an old instance
		// retains its prior config/state, but its socket may still be bound to
		// the retired ifindex. buildFailReason keeps that stale key unready.
		// run() has NOT been started, so there is no goroutine to stop and no fd
		// leak (openSocket closes its own conn on error).
		if err := m.openInstanceSocket(vi); err != nil {
			slog.Warn("vrrp: failed to open socket, keeping existing instance",
				"interface", inst.Interface, "have_existing", ok, "err", err)
			reason := fmt.Sprintf("interface %q socket open failed: %v", inst.Interface, err)
			if ok && ifindexChanged {
				reason = "ifindex rebind failed: " + reason
				m.setPendingRebindLocked(key, reason)
			}
			buildFailReason[key] = reason
			continue
		}

		// COMMIT step: the replacement is proven buildable. Only now tear
		// down the old instance, then swap in and start the new one. stop()
		// blocks on the old run() goroutine exiting before the new run()
		// owns the key, so the two state machines never run concurrently
		// for the same key (no double-run).
		if ok {
			m.stopInstance(existing)
			if stopErr := existing.staleVIPResignErr(); stopErr != nil {
				m.recordPendingVIPRemovalLocked(existing, stopErr)
			}
		}
		m.instances[key] = vi
		m.runInstance(vi)
		delete(m.pendingRebind, key)
		delete(buildFailReason, key)
		liveVIPs.replace(key, inst.Interface, vi.vipsSnapshot())
	}

	// #5641: a desired key is ready only when its instance is built AND the
	// latest update/rebind was proven complete. Retained old instances are
	// deliberately included when a stale-ifindex replacement, family socket
	// open, or VIP delta failed: map presence alone does not prove dataplane
	// readiness. Recompute wholesale so successful retries clear the reason.
	unbuilt := make(map[instanceKey]string, len(buildFailReason)+len(rejectedDesired))
	for key, reason := range rejectedDesired {
		unbuilt[key] = reason
	}
	for key, reason := range buildFailReason {
		if _, wanted := desiredMap[key]; wanted {
			unbuilt[key] = reason
		}
	}
	for key := range desiredMap {
		if _, built := m.instances[key]; !built {
			if _, recorded := unbuilt[key]; !recorded {
				unbuilt[key] = "instance not built"
			}
		}
	}
	m.unbuiltDesired = unbuilt
	m.reconcilePendingVIPRemovalsLocked(liveVIPs)

	return m.snapshotLeaderInstancesLocked(), nil
}

// ResignRG forces all VRRP instances for the given redundancy group
// to resign by sending priority-0 adverts and transitioning to BACKUP.
// It records a PENDING resignation (priority 0 stashed on the
// instance) rather than overwriting the configured priority
// synchronously: until the run loop consumes the resign and
// becomeBackup has removed the VIPs, routine MASTER adverts keep
// carrying the pre-resign priority (#15213 A25-06). Writing 0 here —
// before the run-loop select — let an advertTimer win race a
// priority-0 routine advert out while this node still held its VIPs,
// triggering the peer's 1ms priority-0 takeover into a two-owner
// window. becomeBackup applies the stashed 0 once the VIPs are off
// the wire (an already-BACKUP instance applies it in the stepBackup
// resign arm, #16821); the explicit priority-0 burst after it remains
// the takeover signal. The resigned instance then keeps priority 0 —
// so its master-down skew is longest and it cannot win a re-election
// — until a priority restore (UpdateRGPriority / updateConfigHeld)
// supersedes and drops the stash.
// Used when cluster state transitions from Primary to Secondary
// (manual failover, weight drop, etc.) in non-preempt mode.
//
// The returned ResignBarrier completes when every targeted instance has
// physically released its virtual addresses (#6177 item 1). The resign
// signal is synchronous, but triggerResign is not: the advert burst and the
// becomeBackup VIP removal run on each instance's own goroutine, so ResignRG
// returning means "resignation signalled", NOT "the
// VIPs are off the wire". A caller fencing a remote failover against a
// two-owner window must wait on the barrier; a caller that only needs the
// election result (the reconcile safety net) may ignore it. Never nil: an RG
// with no matching instances yields an already-complete barrier.
func (m *Manager) ResignRG(rgID int) *ResignBarrier {
	m.mu.RLock()
	defer m.mu.RUnlock()
	vrid, validVRID := rethVRID(rgID)
	if !validVRID {
		slog.Warn("vrrp: refusing RETH resignation for out-of-range VRID",
			"rg_id", rgID, "valid_range", fmt.Sprintf("%d..%d", MinVRID, MaxVRID))
		return newResignBarrier(0)
	}
	var targets []*vrrpInstance
	for _, vi := range m.instances {
		if vi.isReth() && vi.cfg.GroupID == vrid {
			targets = append(targets, vi)
		}
	}
	barrier := newResignBarrier(len(targets))
	for _, vi := range targets {
		// Arm the barrier BEFORE the trigger so the run loop cannot complete
		// the release in the gap and leave this registration unreported.
		vi.armResignAck(barrier)
		// Record the pending resignation (priority 0 stashed) BEFORE
		// triggering resign. Without the pending marker, the masterDown
		// timer (~97ms) can fire before the debounced priority update
		// (500ms), causing the instance to re-elect at the old high
		// priority and knock the peer back to BACKUP; with it,
		// getPriority still advertises the pre-resign value on routine
		// adverts while masterDownInterval uses the stashed 0.
		vi.beginResign()
		vi.triggerResign()
	}
	return barrier
}

// UpdateRGPriority immediately sets the VRRP priority for all instances
// belonging to the given redundancy group. Used to restore priority
// after ResignRG set it to 0 — e.g. when a cluster event transitions
// the RG back to Primary before the debounced VRRP update fires.
func (m *Manager) UpdateRGPriority(rgID int, priority int) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	// #14404: while held, do not restore priority 200 — that would undo
	// the priority-0 suppression and re-arm the held candidate's election
	// (posture NeedsMaster path calls this with 200).
	if m.kernelUpgradeHold {
		return
	}
	vrid, validVRID := rethVRID(rgID)
	if !validVRID {
		slog.Warn("vrrp: refusing priority update for out-of-range VRID",
			"rg_id", rgID, "valid_range", fmt.Sprintf("%d..%d", MinVRID, MaxVRID))
		return
	}
	for _, vi := range m.instances {
		if vi.isReth() && vi.cfg.GroupID == vrid {
			vi.mu.Lock()
			old := vi.cfg.Priority
			newPriority := clampConfigPriority(priority)
			vi.cfg.Priority = newPriority
			// #16821 + #17859: this restore supersedes a pending
			// resignation — drop the stashed 0 so a later,
			// unrelated becomeBackup cannot install it, and bump
			// resignEpoch under mu so an already-extracted
			// resignation cannot overwrite this restore either.
			vi.discardPendingResignLocked()
			vi.mu.Unlock()
			if old != newPriority {
				slog.Info("vrrp: immediate priority update",
					"key", vi.key(), "old_pri", old, "new_pri", newPriority)
			}
		}
	}
}

// ForceRGMaster forces all VRRP instances for the given redundancy group
// to become MASTER, even with preempt=false. Used when the cluster state
// machine has determined this node is primary for the RG but VRRP hasn't
// transitioned (e.g. after failover reset with preempt=false).
// Uses a one-shot forcePreemptOnce flag instead of modifying cfg.Preempt,
// so the configured preempt value is never leaked.
func (m *Manager) ForceRGMaster(rgID int) {
	// #14406: never force MASTER during sync-hold. forcePreemptOnce
	// bypasses the Preempt=false the hold installed, so a cluster
	// promotion reaching here while held would preempt before bulk
	// session sync. The load-bearing gate is the daemon readiness
	// term; this is the manager-level backstop for any other caller.
	// Deliberately no queue/replay: after ReleaseSyncHold the
	// daemon reconcile re-derives promotion from cluster state.
	if m.InSyncHold() {
		slog.Info("vrrp: sync-hold active, refusing ForceRGMaster until bulk sync",
			"rg_id", rgID)
		return
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	// #14404: cluster-authoritative force must not override the
	// kernel-upgrade hold — a held candidate must not be forced MASTER on
	// an unverified kernel. (becomeMaster also refuses, defense in depth.)
	if m.kernelUpgradeHold {
		slog.Info("vrrp: refusing forced MASTER while kernel-upgrade hold is armed (#14404)",
			"rg_id", rgID)
		return
	}
	vrid, validVRID := rethVRID(rgID)
	if !validVRID {
		slog.Warn("vrrp: refusing MASTER force for out-of-range VRID",
			"rg_id", rgID, "valid_range", fmt.Sprintf("%d..%d", MinVRID, MaxVRID))
		return
	}
	for _, vi := range m.instances {
		if vi.isReth() && vi.cfg.GroupID == vrid && vi.forceMasterOnce() {
			slog.Info("vrrp: forcing MASTER (cluster authoritative)",
				"key", vi.key())
		}
	}
}

// ReconcileVIPs re-adds VIPs on any MASTER instances. Call this after
// operations that may remove addresses (e.g. programRethMAC link down/up).
func (m *Manager) ReconcileVIPs() {
	m.mu.RLock()
	for _, vi := range m.instances {
		vi.reconcileVIP()
	}
	m.mu.RUnlock()
	m.reconcilePendingVIPRemovals()
}

// ReconcileVIPsForRG re-adds VIPs and forces a GARP/NA burst on MASTER
// instances of the given redundancy group only. It is the RG-scoped sibling
// of ReconcileVIPs for a RETH member MAC change confined to one RG (#15276):
// the announce must reach exactly the RG whose MAC moved, and no other RG
// may be re-announced by it. An out-of-range RG ID has no synthesized VRID
// and reconciles nothing.
func (m *Manager) ReconcileVIPsForRG(rgID int) {
	vrid, validVRID := rethVRID(rgID)
	if !validVRID {
		slog.Warn("vrrp: refusing RG VIP reconcile for out-of-range VRID",
			"rg_id", rgID, "valid_range", fmt.Sprintf("%d..%d", MinVRID, MaxVRID))
		return
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, vi := range m.instances {
		if vi.isReth() && vi.cfg.GroupID == vrid {
			vi.reconcileVIP()
		}
	}
}

// SetGARPSuppression enables or disables GARP/NA suppression for all VRRP
// instances belonging to the given redundancy group. Used by strict-vip-ownership
// mode to prevent duplicate GARP/NA during failover windows.
func (m *Manager) SetGARPSuppression(rgID int, suppress bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	vrid, validVRID := rethVRID(rgID)
	if !validVRID {
		slog.Warn("vrrp: refusing GARP suppression for out-of-range VRID",
			"rg_id", rgID, "valid_range", fmt.Sprintf("%d..%d", MinVRID, MaxVRID))
		return
	}
	for _, vi := range m.instances {
		if vi.isReth() && vi.cfg.GroupID == vrid {
			// Swap (not Store) so we can detect the true->false EDGE.
			// Lifting suppression on an instance that is ALREADY MASTER
			// (common in active-active strict-vip negotiation where the
			// secondary briefly won the election before this node was
			// promoted to RG primary) does NOT trigger any VRRP state
			// transition, so becomeMaster's GARP/NA burst never fires —
			// the VIP stays silent and traffic blackholes until the
			// periodic timer eventually announces it. Fire a forced burst
			// on the unsuppress edge to refresh neighbor MAC bindings
			// immediately (#2940).
			old := vi.suppressGARP.Swap(suppress)
			slog.Info("vrrp: GARP suppression updated",
				"key", vi.key(), "rgID", rgID, "suppress", suppress)
			if old && !suppress && vi.getState() == StateMaster {
				// force=true bypasses ONLY the 500ms time dampener so a
				// routine GARP within the prior 500ms cannot swallow this
				// announce; the per-epoch dedup still applies, so an
				// idempotent re-unsuppress (or an epoch already announced)
				// does not re-emit. Async, matching becomeMaster, so the
				// cluster event handler is never blocked. sendGARP emits
				// both IPv4 GARP and IPv6 NA in one burst.
				slog.Info("vrrp: forcing GARP/NA on unsuppress while MASTER",
					"key", vi.key(), "rgID", rgID)
				go vi.sendGARP(true)
			}
		}
	}
}

// RGVRRPReady reports whether EVERY desired VRRP instance for the given
// redundancy group has a live state machine and a completed desired-state
// update — not merely whether one instance exists.
// The RG ID is mapped to VRID as 100 + rgID (the standard RETH VRID
// convention). hasRETH indicates whether the RG has any RETH interfaces
// configured. Returns (true, nil) if ready, (false, reasons) if not.
//
// #5641: an RG commonly has SEVERAL desired RETH keys under one VRID — a
// VLAN-tagged reth yields one instance per sub-interface (reth0.50, reth0.80),
// and multiple reths can share the RG. A missing key, failed ifindex rebind,
// unopened new-family socket, or incomplete VIP delta leaves a desired VIP
// unavailable or the old socket possibly dark even when a sibling instance is
// live. Reporting READY off map presence alone would release sync hold/preempt
// while the desired dataplane is incomplete. m.unbuiltDesired carries those
// reasons and is recomputed by UpdateInstances after each retry.
func (m *Manager) RGVRRPReady(rgID int, hasRETH bool) (bool, []string) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	vrid, validVRID := rethVRID(rgID)
	if !validVRID {
		if !hasRETH {
			return true, nil
		}
		return false, []string{fmt.Sprintf(
			"vrrp: RG %d derives an out of range RETH VRID (valid range %d..%d)",
			rgID, MinVRID, MaxVRID)}
	}

	// A desired RETH key for this RG that lacks a built instance or a complete
	// rebind/VIP update leaves its desired dataplane unproven. RETH keys carry
	// an empty family; VRID == 100+rgID maps a key to this RG. A family-tagged
	// generic VRRP key that happens to share the numeric VRID is a separate
	// election domain and must not gate this RG.
	var unready []string
	for key, reason := range m.unbuiltDesired {
		if key.family == "" && key.groupID == vrid {
			unready = append(unready, fmt.Sprintf(
				"vrrp: desired RETH instance %s (VRID %d) not ready: %s",
				key.iface, vrid, reason))
		}
	}
	unready = append(unready, m.pendingVIPRemovalReasonsForRGLocked(vrid)...)
	if len(unready) > 0 {
		sort.Strings(unready) // deterministic reasons for logs/tests
		return false, unready
	}

	hasInstance := false
	for _, vi := range m.instances {
		if vi.isReth() && vi.cfg.GroupID == vrid {
			hasInstance = true
			if vi.hasReconcileRepairDebt() {
				unready = append(unready, fmt.Sprintf(
					"vrrp: RETH instance %s (VRID %d) not ready: reconcile VIP re-add incomplete",
					vi.cfg.Interface, vrid))
			}
		}
	}
	if len(unready) > 0 {
		sort.Strings(unready)
		return false, unready
	}
	if hasInstance {
		return true, nil // an instance exists AND no desired key is un-built or diverged
	}

	// No instance for this RG. If the RG has no RETH interfaces
	// (e.g. RG 0 is control-plane only), it has no VRRP requirement.
	if !hasRETH {
		return true, nil
	}

	// RG has RETH interfaces but no VRRP instance yet — not ready.
	return false, []string{fmt.Sprintf("vrrp: no instance for RG %d (VRID %d)", rgID, vrid)}
}

// States returns the current state of all instances.
// Key format: "VI_<iface>_<group>[_<family>]" → "MASTER", "BACKUP", "INIT".
func (m *Manager) States() map[string]string {
	m.mu.RLock()
	states := make(map[string]string, len(m.instances))
	for _, vi := range m.instances {
		states[vi.key()] = vi.getState().String()
	}
	m.mu.RUnlock()
	m.mergeFollowerStates(states)
	return states
}

// InstanceStates returns structured per-instance state, the currently
// published VIP set, and any surfaced VIP divergence. Callers can distinguish
// MASTERship from a configuration delta that has not fully actuated.
func (m *Manager) InstanceStates() []VRRPEvent {
	m.mu.RLock()
	out := make([]VRRPEvent, 0, len(m.instances))
	for _, vi := range m.instances {
		_, effective, trackDown := vi.prioritySnapshot()
		txTotal, _, _, txErr := vi.advertTXSnapshot()
		out = append(out, VRRPEvent{
			Interface:         vi.cfg.Interface,
			Family:            vi.cfg.Family,
			GroupID:           vi.cfg.GroupID,
			State:             vi.getState(),
			VIPs:              vi.vipsSnapshot(),
			EffectivePriority: effective,
			TrackDown:         trackDown,
			VIPDiverged:       vi.isVIPDiverged(),
			VIPUpdateFailures: vi.vipUpdateFailures.Load(),
			AdvertTXFailures:  txTotal,
			LastAdvertTXError: txErr,
		})
	}
	m.mu.RUnlock()
	return m.appendFollowerEvents(out)
}

// RXDropStats returns per-instance RX drop, received, and unrecognized
// priority-0/255 advert counts.
// Key format: "VI_<iface>_<group>[_<family>]".
func (m *Manager) RXDropStats() map[string]uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()

	stats := make(map[string]uint64, len(m.instances)*7)
	for _, vi := range m.instances {
		k := vi.key()
		txTotal, txV4, txV6, _ := vi.advertTXSnapshot()
		stats[k+"/drops"] = vi.rxDrops.Load()
		stats[k+"/received"] = vi.rxReceived.Load()
		stats[k+"/truncated"] = vi.rxTruncated.Load()
		stats[k+"/unrecognized_master_adverts"] = vi.unrecognizedMasterAdverts.Load()
		stats[k+"/tx_errors"] = txTotal
		stats[k+"/tx_errors_ipv4"] = txV4
		stats[k+"/tx_errors_ipv6"] = txV6
	}
	return stats
}

// Status returns a formatted multi-line status string.
func (m *Manager) Status() string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if len(m.instances) == 0 && len(m.unbuiltDesired) == 0 && len(m.pendingVIPRemovals) == 0 {
		return "VRRP: no instances configured\n"
	}

	var sb strings.Builder
	m.formatStatusHeaderLocked(&sb)

	// Sort keys for deterministic output.
	keys := make([]instanceKey, 0, len(m.instances))
	for k := range m.instances {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].iface != keys[j].iface {
			return keys[i].iface < keys[j].iface
		}
		if keys[i].groupID != keys[j].groupID {
			return keys[i].groupID < keys[j].groupID
		}
		return keys[i].family < keys[j].family
	})

	for _, key := range keys {
		vi := m.instances[key]
		state := vi.getState()
		// #5718 (codex-182 C-HA C01c): snapshot the mutable cfg fields under
		// vi.mu.RLock before formatting. Priority/Preempt/AdvertiseInterval are
		// mutated under vi.mu.Lock (updateConfigHeld, UpdateRGPriority,
		// suppressPreempt/restorePreempt); reading them here while holding only
		// m.mu.RLock races a concurrent failover priority update — a
		// diagnostic-only data race go test -race flags. Mirrors the snapshot
		// idiom in advertiseIntervalMS/getPriority (#6230). VirtualAddresses is
		// mutable under vi.mu on an in-place VIP-set commit (#10780), so it is
		// deep-copied under this same lock alongside the raced scalar fields.
		// getState() already RLocks internally, so it stays outside this block;
		// vi.key() reads only immutable identity fields.
		vi.mu.RLock()
		preempt := vi.cfg.Preempt
		interval := vi.cfg.AdvertiseInterval
		vips := append([]string(nil), vi.cfg.VirtualAddresses...)
		vi.mu.RUnlock()
		// #15213 A25-04: display the EFFECTIVE priority (after track
		// demotion) and name the track state, not the configured value.
		_, effective, trackDown := vi.prioritySnapshot()
		track := ""
		if trackDown {
			track = ", track down"
		}
		sb.WriteString(fmt.Sprintf("  %s: state=%s, priority=%d, preempt=%t, interval=%dms%s\n",
			vi.key(), state, effective, preempt, interval, track))
		for _, vip := range vips {
			sb.WriteString(fmt.Sprintf("    VIP: %s\n", vip))
		}
		appendAdvertTXStatus(&sb, vi)
	}
	m.appendUnbuiltStatusLocked(&sb)
	m.appendPendingVIPRemovalsStatusLocked(&sb)

	return sb.String()
}

// bindSocketToDevice applies SO_BINDTODEVICE to fd, pinning it to ifName. It
// is a package var so tests can intercept the call and assert whether the
// per-interface raw-socket setup binds to the device (it must on a plain
// interface, must NOT on a VLAN sub-interface) without needing CAP_NET_RAW or
// a real socket fd. Both the IPv4 (openPerInterfaceSocket) and IPv6
// (openIPv6Socket) paths route through this seam so the VLAN-skip decision is
// observable and stays symmetric across families (#2786).
var bindSocketToDevice = func(fd int, ifName string) error {
	return unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, ifName)
}

// rawConnJoinGroup joins a multicast group on the IPv4 raw conn. Package var
// so tests can stub a join failure and observe the Warn without a real socket
// (#17217).
var rawConnJoinGroup = func(rawConn *ipv4.RawConn, ifi *net.Interface, group *net.IPAddr) error {
	return rawConn.JoinGroup(ifi, group)
}

// v6JoinGroup performs the IPV6_JOIN_GROUP setsockopt. Package var so tests
// can stub a join failure (e.g. ENOBUFS) and observe the Warn without a real
// socket (#17217).
var v6JoinGroup = func(fd int, mreq *unix.IPv6Mreq) error {
	return unix.SetsockoptIPv6Mreq(fd, unix.IPPROTO_IPV6, unix.IPV6_JOIN_GROUP, mreq)
}

// v6SetDontFrag performs the IPV6_DONTFRAG setsockopt. Package var so tests
// can verify the option value and best-effort degradation without CAP_NET_RAW
// (#19453).
var v6SetDontFrag = func(fd, val int) error {
	return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, val)
}

// applyIPv6DontFrag sets IPV6_DONTFRAG=1 best-effort on the ip6:112 raw socket
// (#19453): peers hard-drop Next-Header 44 (Fragment) in both cBPF and
// walkIPv6ExtHeaders, so EMSGSIZE is strictly preferable to silent fragmentation.
func applyIPv6DontFrag(fd int, ifName string) {
	if err := v6SetDontFrag(fd, 1); err != nil {
		slog.Debug("vrrp: enable IPV6_DONTFRAG failed", "interface", ifName, "err", err)
	}
}

// packetAddAllmultiMembership performs the PACKET_ADD_MEMBERSHIP (ALLMULTI)
// setsockopt. Package var so tests can stub a failure and observe the Warn
// without CAP_NET_RAW (#17217).
var packetAddAllmultiMembership = func(fd int, mreq *unix.PacketMreq) error {
	const level, opt = unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP
	return unix.SetsockoptPacketMreq(fd, level, opt, mreq)
}

// maybeBindToDevice applies SO_BINDTODEVICE to fd ONLY when ifName is a plain
// (non-VLAN) interface. On a VLAN sub-interface it is a no-op: generic-XDP
// VLAN tag handling makes the kernel's interface association unpredictable, so
// pinning the socket to the sub-interface index can drop VRRP multicast. Both
// the IPv4 (openPerInterfaceSocket) and IPv6 (openIPv6Socket) raw-socket paths
// MUST route their device bind through this single decision so the two
// families behave identically on a VLAN RETH member — an asymmetry here lets
// one family miss peer adverts and split-brain (#2786).
func maybeBindToDevice(fd int, ifName string, isVLAN bool) error {
	if isVLAN {
		return nil
	}
	return bindSocketToDevice(fd, ifName)
}

// openPerInterfaceSocket creates a raw IP socket (proto 112) and joins the
// VRRP multicast group (224.0.0.18) on the given interface.
// For non-VLAN interfaces, SO_BINDTODEVICE is used for isolation.
// For VLAN sub-interfaces, SO_BINDTODEVICE is skipped because generic XDP
// VLAN handling makes the kernel's interface association unpredictable —
// the packet may be delivered on the parent or sub-interface depending on
// when VLAN stripping occurs. The VRID filter in receiver() provides demuxing.
func openPerInterfaceSocket(ifName string, iface *net.Interface, isVLAN bool) (*ipv4.RawConn, net.PacketConn, error) {
	// Open raw socket for VRRP (protocol 112).
	conn, err := net.ListenPacket("ip4:112", "0.0.0.0")
	if err != nil {
		return nil, nil, fmt.Errorf("listen ip4:112: %w", err)
	}

	// For plain (non-VLAN) interfaces, bind to the interface via SyscallConn
	// (avoids File() which sets blocking mode and removes the fd from Go's
	// poller). maybeBindToDevice skips the bind on VLAN sub-interfaces.
	if !isVLAN {
		sc, err := conn.(*net.IPConn).SyscallConn()
		if err != nil {
			conn.Close()
			return nil, nil, fmt.Errorf("syscall conn: %w", err)
		}
		var bindErr error
		if err := sc.Control(func(fd uintptr) {
			bindErr = maybeBindToDevice(int(fd), ifName, isVLAN)
		}); err != nil {
			conn.Close()
			return nil, nil, fmt.Errorf("control: %w", err)
		}
		if bindErr != nil {
			conn.Close()
			return nil, nil, fmt.Errorf("SO_BINDTODEVICE %s: %w", ifName, bindErr)
		}
	}

	rawConn, err := ipv4.NewRawConn(conn)
	if err != nil {
		conn.Close()
		return nil, nil, fmt.Errorf("raw conn: %w", err)
	}

	// Do not loop our own adverts back to local sockets (#6560). This socket
	// both sends and receives, and it joins 224.0.0.18 below, so with the
	// default IP_MULTICAST_LOOP=1 the kernel clones every advert we transmit
	// back up the local receive path and into this very socket. The option is
	// per-SENDING-socket, so it suppresses only the loopback of our own
	// transmissions; a peer's advert arriving from the wire is unaffected.
	if err := rawConn.SetMulticastLoopback(false); err != nil {
		slog.Debug("vrrp: disable ipv4 multicast loopback failed", "interface", ifName, "err", err)
	}

	// Join VRRP multicast group on this interface. One-time setup: if the
	// join fails this socket may never receive peer adverts, so this is a
	// Warn (visible at the default level), not Debug (#17217).
	group := net.IPv4(224, 0, 0, 18)
	if err := rawConnJoinGroup(rawConn, iface, &net.IPAddr{IP: group}); err != nil {
		slog.Warn("vrrp: join multicast failed, VRRP adverts may not be received", "interface", ifName, "err", err)
	}

	return rawConn, conn, nil
}

// afPacketSocket is the socket(2) entry point used by openAfPacketReceiver.
// It is a package var so tests can intercept the call and assert the type
// flags (notably SOCK_CLOEXEC) without needing CAP_NET_RAW.
var afPacketSocket = unix.Socket

// afPacketBind is the bind(2) entry point used by openAfPacketReceiver. It
// lets receiver tests exercise setup past bind without requiring a raw socket.
var afPacketBind = unix.Bind

// afPacketSetsockoptInt is the setsockopt(2) entry point used by
// openAfPacketReceiver for PACKET_IGNORE_OUTGOING. Package var for the same
// reason as afPacketSocket: it lets a test assert the EXACT (level, option,
// value) the call site uses, deterministically and without CAP_NET_RAW.
var afPacketSetsockoptInt = unix.SetsockoptInt

// VRRP advertisement multicast destination MACs. IPv4 VRRP adverts go to
// 224.0.0.18 which maps to the Ethernet multicast MAC 01:00:5e:00:00:12; IPv6
// VRRP adverts go to ff02::12 which maps to 33:33:00:00:00:12. These are kept
// as named constants for documentation and for any future PACKET_MR_MULTICAST
// (specific-group) membership; the current receiver joins via ALLMULTI (see
// buildAfPacketMembership / #2870).
var (
	vrrpGroupMACv4 = [6]byte{0x01, 0x00, 0x5e, 0x00, 0x00, 0x12}
	vrrpGroupMACv6 = [6]byte{0x33, 0x33, 0x00, 0x00, 0x00, 0x12}
)

// buildAfPacketMembership builds the PACKET_ADD_MEMBERSHIP request that the
// VRRP AF_PACKET receiver applies to its capture socket. It returns a
// PACKET_MR_ALLMULTI membership (receive all multicast) rather than
// PACKET_MR_PROMISC (receive everything) -- ALLMULTI delivers the VRRP group
// multicast adverts without disabling unicast hardware filtering, fixing the
// tenant-unicast leak and the all-frames-to-CPU overhead of promisc (#2870).
// Factored out so a unit test can assert the membership type without needing
// CAP_NET_RAW.
func buildAfPacketMembership(ifIndex int) unix.PacketMreq {
	return unix.PacketMreq{
		Ifindex: int32(ifIndex),
		Type:    unix.PACKET_MR_ALLMULTI,
	}
}

// vrrpCBPFFilter returns the AF_PACKET SOCK_RAW cBPF prefilter that admits VRRP
// adverts and kernel-drops everything else, cutting RX-goroutine wakeups on a
// data-bearing RETH VLAN. SOCK_RAW includes the Ethernet header.
// Protocol/next-header offsets:
//
//	IPv4 untagged:  ethertype 0x0800 @12, proto @23 (14+9)
//	IPv6 untagged:  ethertype 0x86DD @12, next-hdr @20 (14+6)
//	IPv4 single-tag: outer 0x8100/0x88a8 @12, real 0x0800 @16, proto @27 (18+9)
//	IPv6 single-tag: outer 0x8100/0x88a8 @12, real 0x86DD @16, next-hdr @24 (18+6)
//
// #5088: the outer-VLAN check admits BOTH 802.1Q (0x8100) AND 802.1ad (0x88a8)
// — a single S-tag has the identical layout (real ethertype @16), and the Go
// receiver (parseAfPacket, instance.go) already accepts both. Before this the
// prefilter matched only 0x8100, so on an S-tagged / provider-bridged segment
// the kernel dropped every advert before Go saw it and BOTH nodes went mutually
// deaf → split-brain despite the parser's advertised 802.1ad support. The kernel
// prefilter and the userspace parser MUST admit the same encapsulation set.
// DOUBLE-tag QinQ (0x88a8 then 0x8100, real ethertype @20) is deliberately NOT
// admitted here because the Go parser does not decode it either (a single-tag
// walk); the shared contract stays "untagged + single-tag {0x8100, 0x88a8}".
//
// IPv4 matches base proto == 112 (the IPv4 arm re-validates IHL + TTL in Go, so
// it tolerates IPv4 options). IPv6 must additionally admit VRRP adverts carrying
// IPv6 extension headers (#2155): the base Next-Header is then the FIRST
// ext-header's type, not 112. A fixed-offset cBPF cannot walk an ext-header
// chain, so the IPv6 arm matches the base Next-Header against the small set
//
//	{112 VRRP, 0 Hop-by-Hop, 43 Routing, 60 Dest-Opts}
//
// (approach A2). Fragment (44) and AH (51) are deliberately NOT admitted (VRRP
// adverts are never fragmented or AH-wrapped). The authoritative ext-header walk
// + proto-112 + hop-limit-255 + VRID validation happens in Go; the cBPF is only
// an in-kernel volume reducer.
//
// Jump offsets (Jt/Jf) are relative to the NEXT instruction; they were recomputed
// for the inserted 0x88a8 instruction (#5088). A bpf.VM test
// (cbpf_8021ad_5088_test.go) runs this exact array against synthetic frames.
func vrrpCBPFFilter() []unix.SockFilter {
	return []unix.SockFilter{
		{Code: 0x28, K: 12},                    //  0: ldh [12] — ethertype
		{Code: 0x15, Jt: 8, Jf: 0, K: 0x0800},  //  1: jeq 0x0800 → 10 (check_ipv4)
		{Code: 0x15, Jt: 15, Jf: 0, K: 0x86DD}, //  2: jeq 0x86DD → 18 (check_ipv6)
		{Code: 0x15, Jt: 2, Jf: 0, K: 0x8100},  //  3: jeq 0x8100 → 6 (check_vlan)
		{Code: 0x15, Jt: 1, Jf: 0, K: 0x88a8},  //  4: jeq 0x88a8 → 6 (check_vlan); else reject
		{Code: 0x06, K: 0},                     //  5: ret reject
		// check_vlan: single-tag (0x8100 or 0x88a8) → real ethertype @16
		{Code: 0x28, K: 16},                    //  6: ldh [16] — real ethertype
		{Code: 0x15, Jt: 6, Jf: 0, K: 0x0800},  //  7: jeq 0x0800 → 14 (check_ipv4_vlan)
		{Code: 0x15, Jt: 16, Jf: 0, K: 0x86DD}, //  8: jeq 0x86DD → 25 (check_ipv6_vlan)
		{Code: 0x06, K: 0},                     //  9: ret reject
		// check_ipv4: proto at 14+9=23
		{Code: 0x30, K: 23},                // 10: ldb [23]
		{Code: 0x15, Jt: 0, Jf: 1, K: 112}, // 11: jeq 112 → accept; else reject
		{Code: 0x06, K: 0xFFFFFFFF},        // 12: ret accept
		{Code: 0x06, K: 0},                 // 13: ret reject
		// check_ipv4_vlan: proto at 18+9=27
		{Code: 0x30, K: 27},                // 14: ldb [27]
		{Code: 0x15, Jt: 0, Jf: 1, K: 112}, // 15: jeq 112 → accept; else reject
		{Code: 0x06, K: 0xFFFFFFFF},        // 16: ret accept
		{Code: 0x06, K: 0},                 // 17: ret reject
		// check_ipv6: base next-header at 14+6=20. Accept {112,0,43,60}.
		{Code: 0x30, K: 20},                // 18: ldb [20]
		{Code: 0x15, Jt: 4, Jf: 0, K: 112}, // 19: jeq 112 → 24 accept
		{Code: 0x15, Jt: 3, Jf: 0, K: 0},   // 20: jeq 0   → 24 accept (Hop-by-Hop)
		{Code: 0x15, Jt: 2, Jf: 0, K: 43},  // 21: jeq 43  → 24 accept (Routing)
		{Code: 0x15, Jt: 1, Jf: 0, K: 60},  // 22: jeq 60  → 24 accept (Dest-Opts)
		{Code: 0x06, K: 0},                 // 23: ret reject
		{Code: 0x06, K: 0xFFFFFFFF},        // 24: ret accept
		// check_ipv6_vlan: base next-header at 18+6=24. Same accept set.
		{Code: 0x30, K: 24},                // 25: ldb [24]
		{Code: 0x15, Jt: 4, Jf: 0, K: 112}, // 26: jeq 112 → 31 accept
		{Code: 0x15, Jt: 3, Jf: 0, K: 0},   // 27: jeq 0   → 31 accept (Hop-by-Hop)
		{Code: 0x15, Jt: 2, Jf: 0, K: 43},  // 28: jeq 43  → 31 accept (Routing)
		{Code: 0x15, Jt: 1, Jf: 0, K: 60},  // 29: jeq 60  → 31 accept (Dest-Opts)
		{Code: 0x06, K: 0},                 // 30: ret reject
		{Code: 0x06, K: 0xFFFFFFFF},        // 31: ret accept
	}
}

// openAfPacketReceiver opens an AF_PACKET SOCK_RAW socket bound to the
// given interface for receiving VRRP packets. This is used on VLAN sub-
// interfaces where raw IP sockets don't reliably receive multicast.
// SOCK_RAW keeps the Ethernet header — the cBPF VLAN filter and the Go
// parser both expect data starting at the L2 header.
func openAfPacketReceiver(ifIndex int) (int, error) {
	// Use ETH_P_ALL (same as tcpdump) — VLAN sub-interface + multicast
	// delivery is unreliable with ETH_P_IP protocol filtering.
	proto := htons(unix.ETH_P_ALL)
	// SOCK_CLOEXEC is OR'd into the type so the raw packet-capture fd is set
	// close-on-exec ATOMICALLY at creation. A raw unix.Socket does NOT get
	// CLOEXEC by default (unlike Go net sockets), so without this the fd would
	// be inherited by every child the daemon execs (frr-reload.py, swanctl,
	// dhcp helpers) — an fd leak and a security boundary issue (a child could
	// read raw VRRP frames off the capture socket). The atomic OR-into-type
	// avoids the fork race of a separate post-creation fcntl(FD_CLOEXEC).
	fd, err := afPacketSocket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(proto))
	if err != nil {
		return -1, fmt.Errorf("af_packet socket: %w", err)
	}

	// Ask the kernel not to deliver our OWN transmissions to this capture
	// socket (#6560).
	//
	// This socket is an ETH_P_ALL tap, which is what tcpdump uses and why it
	// shows egress traffic: dev_queue_xmit_nit clones every outbound frame to
	// each ptype_all tap with skb->pkt_type = PACKET_OUTGOING, and packet_rcv
	// drops only PACKET_LOOPBACK. Adverts leave on the raw AF_INET/AF_INET6
	// sockets, but they egress the very netdev this socket is bound to, so a
	// MASTER's own advertisement lands in its own receive queue -- passing the
	// cBPF filter, which matches ethertype and IP protocol only and has no
	// pkttype ancillary load.
	//
	// Set BEFORE bind, deliberately. socket(AF_PACKET, SOCK_RAW,
	// htons(ETH_P_ALL)) with a non-zero protocol is already capturing on every
	// interface at creation, so setting this after bind would leave a window in
	// which our own frames could already be queued.
	//
	// Best-effort: PACKET_IGNORE_OUTGOING is Linux >= 4.20. An older kernel
	// returns ENOPROTOOPT and keeps working, because the receive loop's
	// sll_pkttype check (receiverAfPacket) is the belt this is the braces for.
	if err := afPacketSetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_IGNORE_OUTGOING, 1); err != nil {
		slog.Debug("vrrp: PACKET_IGNORE_OUTGOING unavailable; relying on the sll_pkttype check",
			"ifindex", ifIndex, "err", err)
	}

	// Bind to specific interface.
	if err := afPacketBind(fd, &unix.SockaddrLinklayer{
		Protocol: proto,
		Ifindex:  ifIndex,
	}); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("bind af_packet to ifindex %d: %w", ifIndex, err)
	}

	// Receive timeout so the receiver goroutine can check stopCh.
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("set rcvtimeo: %w", err)
	}

	// Put the NIC into receive-all-multicast (ALLMULTI) mode rather than full
	// promiscuous mode (#2870). VRRP advertisements are ALWAYS sent to a
	// multicast destination MAC -- 01:00:5e:00:00:12 for IPv4 (224.0.0.18) and
	// 33:33:00:00:00:12 for IPv6 (ff02::12) -- so ALLMULTI delivers every frame
	// the old PROMISC membership delivered for VRRP, while leaving hardware
	// UNICAST filtering intact. That closes two PROMISC problems: the NIC no
	// longer copies every tenant unicast frame on a data-bearing RETH VLAN to
	// the host CPU (perf), and the raw capture socket no longer sees other
	// tenants' unicast traffic (isolation).
	//
	// ALLMULTI is provably non-regressive for VRRP reception relative to the
	// previous PROMISC: on a VLAN sub-interface both flags propagate to the
	// physical parent through the SAME kernel path (vlan_dev_change_rx_flags ->
	// dev_set_allmulti / dev_set_promiscuity on the real device), and every
	// frame PROMISC delivered with a multicast destination MAC is also
	// delivered under ALLMULTI. The only frames no longer delivered are unicast
	// frames not addressed to our MAC -- exactly the leak we are closing.
	//
	// A tighter PACKET_MR_MULTICAST membership for just the two VRRP group MACs
	// (hardware-filtering to the group instead of all multicast) is the
	// theoretical optimum, but it routes through a different propagation path
	// (dev_mc_add -> dev_mc_sync -> the VF's rx-mode programming) whose
	// reliability on the mlx5 SR-IOV VFs under a VLAN sub-interface is not
	// confirmed; a silent MC-filter miss there would drop adverts and cause
	// split-brain. ALLMULTI is the conservative correct choice. See
	// docs/vrrp-afpacket-receiver.md.
	mreq := buildAfPacketMembership(ifIndex)
	if err := packetAddAllmultiMembership(fd, &mreq); err != nil {
		slog.Warn("vrrp: failed to set allmulti, VRRP adverts may not be received", "ifindex", ifIndex, "err", err)
	}

	// Request PACKET_AUXDATA so recvmsg also delivers the VLAN TCI the
	// kernel stripped into skb metadata (#15049). Without it a stripped
	// 802.1Q tag is invisible to userspace: the frame arrives on the
	// parent's ETH_P_ALL tap looking native, and a same-VRID sibling
	// election on a tagged unit drives the untagged unit's instance.
	// receiverAfPacket drops such frames on non-VLAN netdevs. Best-effort
	// like PACKET_IGNORE_OUTGOING above: an old kernel that refuses the
	// option keeps working, and the auxdata parser fails open (no cmsg ==
	// not proven tagged) rather than deafening the native election.
	if err := afPacketSetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_AUXDATA, 1); err != nil {
		slog.Debug("vrrp: PACKET_AUXDATA unavailable; stripped-VLAN sibling frames cannot be filtered",
			"ifindex", ifIndex, "err", err)
	}

	// cBPF prefilter: accept VRRP for untagged + single-tag {802.1Q, 802.1ad}
	// variants (#5088). Built by vrrpCBPFFilter so the exact instruction array
	// the kernel runs can be exercised against synthetic frames in a bpf.VM.
	filter := vrrpCBPFFilter()
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{
		Len:    uint16(len(filter)),
		Filter: &filter[0],
	}); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("attach bpf filter: %w", err)
	}

	return fd, nil
}

// openIPv6Socket creates a raw IPv6 socket (IPPROTO_VRRP = 112) bound to
// the given interface for sending VRRPv3 IPv6 advertisements.
// Returns the PacketConn and the raw fd for setsockopt operations.
//
// SO_BINDTODEVICE is applied identically to the IPv4 path
// (openPerInterfaceSocket): used on plain interfaces for isolation, but
// SKIPPED on VLAN sub-interfaces. Generic-XDP VLAN tag handling makes the
// kernel's interface association unpredictable — pinning the socket to the
// VLAN sub-interface index can drop incoming/locally-looped multicast when
// the tag is stripped/modified before delivery. Before #2786 the IPv6 path
// bound unconditionally while IPv4 skipped, so the two families saw VRRP
// traffic differently on a VLAN RETH member (e.g. reth0.50/reth0.80): the
// IPv6 instance could miss peer adverts entirely and both nodes would hold
// MASTER → split-brain / dual-MASTER. IPv6 multicast egress is still steered
// by IPV6_MULTICAST_IF below, which does not depend on SO_BINDTODEVICE.
func openIPv6Socket(ifName string, iface *net.Interface, isVLAN bool) (net.PacketConn, int, error) {
	conn, err := net.ListenPacket("ip6:112", "::")
	if err != nil {
		return nil, -1, fmt.Errorf("listen ip6:112: %w", err)
	}

	sc, err := conn.(*net.IPConn).SyscallConn()
	if err != nil {
		conn.Close()
		return nil, -1, fmt.Errorf("syscall conn: %w", err)
	}

	var fd int
	var bindErr error
	if err := sc.Control(func(rawfd uintptr) {
		fd = int(rawfd)
		// Bind to interface — skip on VLAN sub-interfaces (matches the IPv4
		// path; see openPerInterfaceSocket and the doc comment above).
		bindErr = maybeBindToDevice(fd, ifName, isVLAN)
		if bindErr != nil {
			return
		}
		// Set hop limit to 255 (RFC 5798 requirement).
		bindErr = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_HOPS, 255)
		if bindErr != nil {
			return
		}
		bindErr = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, 255)
		if bindErr != nil {
			return
		}
		// Set multicast interface.
		bindErr = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_IF, iface.Index)
	}); err != nil {
		conn.Close()
		return nil, -1, fmt.Errorf("control: %w", err)
	}
	if bindErr != nil {
		conn.Close()
		return nil, -1, fmt.Errorf("ipv6 socket setup on %s: %w", ifName, bindErr)
	}

	// Join VRRP IPv6 multicast group (ff02::12).
	mreq := &unix.IPv6Mreq{
		Interface: uint32(iface.Index),
	}
	copy(mreq.Multiaddr[:], net.ParseIP("ff02::12").To16())
	// This socket was created above in this function, so it cannot already
	// have joined ff02::12; only EADDRINUSE is treated as success, any other
	// errno is a real one-time setup failure and warns (#17217).
	if err := sc.Control(func(rawfd uintptr) {
		if err := v6JoinGroup(int(rawfd), mreq); err != nil && !errors.Is(err, unix.EADDRINUSE) {
			slog.Warn("vrrp: ipv6 join multicast failed, VRRP adverts may not be received", "interface", ifName, "err", err)
		}
		// Do not loop our own adverts back to local sockets (#6560) — the v6
		// twin of the IP_MULTICAST_LOOP disable on the IPv4 raw conn. Same
		// reasoning: this socket sends AND joins ff02::12, so the default
		// loopback delivers our own adverts straight back into it.
		if err := unix.SetsockoptInt(int(rawfd), unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_LOOP, 0); err != nil {
			slog.Debug("vrrp: disable ipv6 multicast loopback failed", "interface", ifName, "err", err)
		}
		// Never fragment IPv6 VRRP adverts (#19453): peers hard-drop Next-Header
		// 44 (Fragment) in both cBPF and walkIPv6ExtHeaders, so EMSGSIZE is
		// strictly preferable to silent fragmentation.
		applyIPv6DontFrag(int(rawfd), ifName)
	}); err != nil {
		slog.Warn("vrrp: ipv6 join multicast failed, VRRP adverts may not be received", "interface", ifName, "err", err)
	}

	return conn, fd, nil
}

// htons converts a uint16 from host to network byte order.
func htons(v uint16) uint16 {
	b := [2]byte{}
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}
