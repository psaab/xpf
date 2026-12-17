package userspace

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os/exec"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"net/netip"

	"github.com/cilium/ebpf"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpruntime "github.com/psaab/xpf/pkg/dataplane/runtime"
	"github.com/psaab/xpf/pkg/geoip"
)

var _ dataplane.ConfigSink = (*Manager)(nil)
var _ dataplane.RuntimeDataPlane = (*Manager)(nil)
var _ interface {
	AttachedXDPIfindexes() []int
	WithAttachedXDPFence(func([]int) error) error
} = (*Manager)(nil)

// DataplaneMode describes which packet-processing pipeline is active.
type DataplaneMode int

const (
	ModeEBPFOnly        DataplaneMode = iota // Fallback-only, no userspace forwarding
	ModeUserspaceCompat                      // Userspace preferred, degraded transit fails closed
	ModeUserspaceStrict                      // Strict userspace only, no transit fallback
)

const userspaceXDPEntryProg = "xdp_userspace_prog"

func (m DataplaneMode) String() string {
	switch m {
	case ModeEBPFOnly:
		return "ebpf_only"
	case ModeUserspaceCompat:
		return "userspace_compat"
	case ModeUserspaceStrict:
		return "userspace_strict"
	default:
		return "unknown"
	}
}

func init() {
	// RegisterRuntimeBackend retains the userspace runtime as a
	// compatibility / test seam for callers that go through the legacy
	// dataplane.NewRuntimeDataPlane(...) factory (and for the existing
	// canaries that exercise the registry round-trip). Daemon startup
	// prefers userspace.Boot() directly via the pkg/daemon helper, so
	// this registry entry is no longer the canonical boot path.
	// Removing it is out of scope for #1520; #1474 already permits its
	// presence as the test / compatibility seam.
	dataplane.RegisterRuntimeBackend(dataplane.TypeUserspace, func() dataplane.RuntimeDataPlane {
		return Boot()
	})
}

// Boot constructs the userspace AF_XDP runtime and returns it as a
// dataplane.RuntimeDataPlane wrapped in the legacy-compatible adapter.
//
// Daemon startup prefers Boot() over dataplane.NewRuntimeDataPlane(
// TypeUserspace) for the default and explicit userspace selections.
// The runtime backend registry entry for TypeUserspace (see init()
// above) is retained as a compatibility / test seam — it remains
// reachable via dataplane.NewRuntimeDataPlane(TypeUserspace) but is
// no longer the canonical daemon boot path.
//
// The legacy "dataplane-type ebpf" backend is retired (#1373/#1476):
// dataplane.NewRuntimeDataPlane(TypeEBPF) and dataplane.NewDataPlane(TypeEBPF)
// hard-reject it with dataplane.ErrEBPFBackendRetired rather than
// constructing a legacy eBPF backend.
//
// The returned value still implements dataplane.DataPlane via the
// adapter, so daemon.legacyDP() can keep handing a compatibility handle
// to the remaining CLI, gRPC, and cluster session-sync call sites until
// #1451 finishes the surface shrink. When #1521 / #1473 need to thread
// additional construction configuration in, they should add a typed
// options argument here. No empty options struct is added pre-emptively
// (YAGNI).
func Boot() dataplane.RuntimeDataPlane {
	return NewLegacyDataPlaneAdapter(New())
}

type Manager struct {
	bpfShim *dataplane.Manager
	// compileUserspaceShimHook is nil in production. Tests use it to bypass
	// the privileged XDP compile/attach leg while exercising pre-mutation
	// snapshot validation and apply_snapshot publication.
	compileUserspaceShimHook func(*config.Config, func(*dataplane.CompileResult) error) (*dataplane.CompileResult, error)
	// unintendedGenericXDPHook is nil in production; the #19110 F4 cells use
	// it in place of the shim manager's generic-fallback record.
	unintendedGenericXDPHook func() map[int]string
	// genericDataMemberNames maps this node's RETH data members (ifindex ->
	// Linux name), resolved at compile/refresh for the #19110 F4 guard; the
	// reason itself is computed live from the shim's record.
	// genericDataMembersLogged is the last reason set logged (log-on-change).
	// Both guarded by mu.
	genericDataMemberNames   map[int]string
	genericDataMembersLogged []string
	// genericDataMemberCfg is the membership authority: the most recent
	// compile's config. Refresh and revalidation re-resolve ITS members
	// (Codex delta P2-2). Guarded by memberObsMu (#19207); writers also hold mu.
	genericDataMemberCfg *config.Config
	// #19110/#19207 missing-data-member readiness (missing_data_member_19110.go):
	// memberVerdict is the last observation pass's live verdict, shimProgID the
	// pass's identification of the loaded entry program, and memberLogged the
	// last-logged kind per member. All guarded by memberObsMu (never mu, so
	// helper RPC stalls under mu never stall XDP shim observations).
	// entryProgramHook is a seam for the cells.
	memberVerdict    memberXDPVerdict
	shimProgID       shimProgIDCache
	memberLogged     map[string]string
	entryProgramHook func() *ebpf.Program
	// memberLink is each RETH data member's link generation and last resolved
	// ifindex (#19110), bumped by the link-refresh path on a device change.
	// Guarded by memberObsMu (#19207).
	memberLink map[string]memberLinkState
	// memberShimVerdict (#19140) is the readiness classification of every
	// configured RETH data member, republished under memberObsMu whenever an
	// input changes (an observation pass, a link-generation bump, a compile)
	// and read lock-free by the daemon's member-shim debt producer
	// (DataMemberShimVerdict).
	memberShimVerdict atomic.Pointer[DataMemberShimVerdict]
	// attachInterfaceXDPHook, when non-nil, replaces bpfShim.AttachXDP in the
	// interface-link refresh reconciliation (#14133) so tests can observe the
	// attach attempt without privileged BPF state. Production leaves it nil.
	attachInterfaceXDPHook func(ifindex int, forceGeneric bool) error
	// revalidateChangedIfindex records that the most recent
	// prepareSnapshotForApply revalidation (or interface-row rebuild)
	// moved at least one row's Ifindex/ParentIfindex (#14333). Guarded
	// by mu; consumed and cleared by consumeRevalidateAttachLocked in
	// the shared send path (and applyCompiledSnapshot) to decide whether
	// the pre-publish XDP attach reconciliation must run (#15042).
	revalidateChangedIfindex bool

	mu        sync.Mutex
	sessionMu sync.Mutex // separate lock for session sync requests (Phase 3)
	// clearMu (#19320) serializes slow ClearAllSessions RPCs (up to
	// clearAllDeadline = 30s) independently of sessionMu and m.mu so a
	// multi-second clear never blocks UpdateHAWatchdog lease refreshes,
	// UpdateRGActive ownership fences, or stopLocked teardown drains. Never
	// acquired while holding m.mu or sessionMu, and nothing holding clearMu
	// acquires m.mu or sessionMu.
	clearMu      sync.Mutex
	controlReqMu sync.Mutex // serializes control-socket requests while statusLoop releases mu for its poll
	// ctrlIOMu guards ctrlIOConns and ctrlShutdown, the #8526 stop bound on
	// control-socket round trips. It is a LEAF: nothing holding it acquires
	// m.mu, and the only legal order is m.mu -> ctrlIOMu. That is what lets
	// BeginControlShutdown run — and cut an in-flight round trip short —
	// while another goroutine holds m.mu across that very round trip. See
	// control_shutdown_8526.go for the hazard and the ordering rule.
	ctrlIOMu sync.Mutex
	// memberObsMu (#19207) is a LEAF lock guarding the #19110/#19140 RETH data
	// member observation inputs and verdict (genericDataMemberCfg, memberLink,
	// memberVerdict, shimProgID, memberLogged). Strict lock hierarchy:
	//   m.mu -> memberObsMu -> bpfShim.mu
	//   memberObsPassMu -> memberObsMu -> bpfShim.mu
	// Nothing holding memberObsMu ever acquires m.mu or performs syscalls, so
	// helper round trips holding m.mu never delay observeDataMembers().
	memberObsMu sync.Mutex
	// memberObsPassMu (#19207) serializes observeDataMembers() passes so two
	// overlapping calls cannot publish verdicts out of order. Never acquired
	// while holding m.mu or memberObsMu.
	memberObsPassMu sync.Mutex
	// ctrlIOConns is the set of control-socket connections whose round trip
	// is in flight right now. requestDetailedLocked serializes on m.mu, so in
	// production this holds at most one entry; it is a set rather than a
	// single field so the bound does not depend on that staying true.
	ctrlIOConns map[net.Conn]struct{}
	// lastArmedControlDeadline is the deadline armControlIO last applied to a
	// control-socket connection, guarded by ctrlIOMu (#9344).
	//
	// It exists so the WIRING is checkable. requestDetailedLocked's choice of
	// sizing function was severable without a single test failing — a
	// mutation swapped controlWorkDeadline back for controlRoundtripDeadline
	// and the suite stayed green, because the cell that checks the floor calls
	// the sizing function directly and nothing observed what the socket got.
	// A behavioural alternative (a helper that sleeps past the base deadline)
	// would work but makes the cell timing-dependent; this makes it exact.
	lastArmedControlDeadline time.Duration
	// ctrlShutdown latches once the PROCESS is stopping, and never clears.
	// Only BeginControlShutdown sets it, and its only caller is the daemon's
	// runShutdownSequence, which the process does not return from. Close and
	// Teardown deliberately do NOT set it: the bootstrap rollback tears the
	// dataplane down and reuses this object, and a latch there would cap every
	// later apply at controlShutdownCeiling for the life of the daemon.
	ctrlShutdown bool
	proc         *exec.Cmd
	// procSup is the supervisor record for the CURRENTLY spawned helper
	// generation: the single goroutine that owns cmd.Wait() for it, plus the
	// channel that goroutine closes when the child is reaped (#5838).
	//
	// INVARIANT: procSup is non-nil exactly while proc is non-nil, and each
	// spawn allocates a strictly greater procGen. Every asynchronous callback
	// that can outlive a generation (the waiter itself, and the restart timer)
	// re-checks its captured generation against procGen under m.mu before
	// mutating anything, so a stale notification from generation N can never
	// clear or restart generation N+1.
	procSup *helperGeneration
	// procGen counts helper PROCESS generations. Distinct from `generation`,
	// which counts CONFIG snapshots: one config can outlive many helper
	// processes across a crash-restart, and one helper can serve many configs.
	procGen uint64
	// onHelperGenChange is an optional asynchronous callback invoked on helper
	// start/stop transitions so control-plane state fenced to helper memory
	// (e.g. PCP leases/epoch, #19737) resets immediately on store loss.
	onHelperGenChange func(uint64)
	// lastLBSync caches the most recent Maglev L4 LB program (#19580) so helper
	// startup and crash-recovery respawns automatically replay it. Guarded by mu.
	lastLBSync    *LBSyncRequest
	lbSyncPending bool
	// lastPBASyncLeases caches the most recent HA-replicated CGNAT PBA block
	// lease set (#19581) so helper restarts automatically replay it.
	// lastPBASyncAt records the monotonic receipt time so delayed replays age
	// relative durations and omit expired hold-down leases (#19746).
	// pbaSyncHasSnapshot distinguishes an authoritative empty full-set flush
	// from never having received a snapshot (#19745). Guarded by mu.
	lastPBASyncLeases  []PBABlockSyncWire
	lastPBASyncAt      time.Time
	pbaSyncHasSnapshot bool
	pbaSyncPending     bool
	// pbaSyncSeq increments on every PBA sync cache write, replay, or
	// invalidation so an off-lock paged import detects supersession between
	// batches; pbaSyncImportInFlight prevents on-lock replay from interleaving
	// with an active off-lock multi-batch import (#20161).
	pbaSyncSeq            uint64
	pbaSyncImportInFlight bool
	pbaReplay             pbaReplayRuntimeState
	// pbaSyncMu serializes multi-page PBA export/import sequences without
	// holding m.mu across control-socket round trips (#20161).
	pbaSyncMu sync.Mutex
	// persistentNatImportMu serializes generation validation, single clear
	// barriers, and off-lock chunked idle-lease imports (#20786). Canonical
	// lock order: persistentNatImportMu -> m.mu.
	persistentNatImportMu sync.Mutex
	idleLeasePlanHook     func() // test seam invoked during off-lock chunk planning (#20786)
	// natLogInterimMu serializes multi-page `nat_log_interim` walks across the
	// helper's single snapshot slot without holding m.mu across exporter I/O (#19749).
	natLogInterimMu sync.Mutex
	// staticNeighMu and staticKernelNeighbors track config-authored NUD_PERMANENT
	// kernel ARP/ND bindings programmed by reconcileConfiguredStaticKernelNeighbors
	// so updates/deletes/disables reconcile cleanly without touching dynamic entries (#20082).
	staticNeighMu         sync.Mutex
	staticKernelNeighbors map[staticKernelNeighborKey]staticKernelNeighborSpec
	// lastEvpnDomains caches the most recent EVPN Type-2/Type-3 FDB push (#19576)
	// so snapshot rebuilds and helper crash-restarts replay it automatically. Guarded by mu.
	lastEvpnDomains []EvpnDomainSyncSnapshot
	evpnSyncPending bool
	// lastMPLSDynamicRoutes caches the most recent live AF_MPLS route sync (#19810)
	// so snapshot rebuilds and helper restarts preserve dynamic LFIB state. Guarded by mu.
	lastMPLSDynamicRoutes []MplsLabelRouteSnapshot
	mplsSyncPending       bool
	mplsDynamicSynced     bool
	// #19808: crash-recovery NIC journal controller and cached PktIo runtime config.
	nicJournal       *NICJournalController
	lastPktIOSync    *PktIOSyncRequest
	pktioSyncPending bool
	cniPorts         map[string]PktIOPortWire
	cniPortIDs       map[string]uint16
	nextCNIPortID    uint16
	// Optional link-existence probe for pruning vanished AF_PACKET CNI ports
	// (#20041). When nil, production checks /sys/class/net/<name> only during
	// recovery after a helper sync failure.
	cniLinkExists func(string) bool
	// sessionInventoryDebtGen is the helper process generation whose complete
	// peer-owned session inventory has not yet been replayed. A helper restart
	// starts with an empty table even when the cluster sync transport survives.
	// Zero means there is no generation-scoped inventory debt.
	sessionInventoryDebtGen uint64
	// sessionInventoryDebtOwed marks that the NEXT spawned helper generation
	// owes an inventory replay. Set at reset time (when the next generation
	// number is not yet knowable — StopHelperForReset bumps procGen again),
	// converted into sessionInventoryDebtGen=procGen by
	// startHelperSupervisorLocked at spawn time (Opus F1: predicting
	// procGen+1 at reset desyncs to newGen=3 debt=2 and deadlocks the gate).
	sessionInventoryDebtOwed bool
	// sessionInventoryRequestAt throttles peer bulk requests while the current
	// helper generation waits for its authoritative session inventory.
	sessionInventoryRequestAt time.Time
	// sessionInventoryRequestSeq mints a new local token only when a replay is
	// first armed or re-armed. Retries of an outstanding replay reuse its token;
	// tokens are paired with procGen and never go on the wire.
	sessionInventoryRequestSeq uint64
	// sessionInventoryRequestToken is the token currently expected to complete
	// the outstanding session-inventory request.
	sessionInventoryRequestToken uint64
	// sessionInventoryReplayState describes overflow replay progress in
	// readiness refusals; empty means no request has started.
	sessionInventoryReplayState string
	// sessionInventoryReplayWindow identifies which accepted BulkStart owns
	// the active diagnostic, preventing a delayed abort from demoting its
	// replacement window.
	sessionInventoryReplayWindow uint64
	// sessionInventoryStaleCompletionRejected preserves operator visibility
	// when a stale completion was rejected while a newer replay is active.
	sessionInventoryStaleCompletionRejected bool
	// sessionInventoryRequester asks the connected peer to send its authoritative
	// owner-RG session inventory. It is installed by daemon cluster-sync wiring.
	sessionInventoryRequester func(generation, requestToken uint64) bool
	// sessionOperationID is monotonic within this Manager/helper lifecycle and
	// is paired with procGen on every helper-first tuple mutation.
	sessionOperationID uint64
	// tailscaleReplay caches desired Tailscale UDP claim and peer session state
	// so helper startup and crash-recovery respawns replay it automatically (#19578).
	tailscaleReplay *tailscaleReplayCache
	// helperCrashEpisodes is the #8397 bounded ring of COMPLETED recovery
	// episodes, oldest-first; helperCrashEpisodesTotal counts those episodes
	// independently of the ring. helperCrashUnexpectedExitsTotal is the
	// monotonic daemon-lifetime count exported by the crash counter, incremented
	// when a helper that reached readiness exits unexpectedly.
	helperCrashEpisodes             []HelperCrashEpisode
	helperCrashEpisodesTotal        int
	helperCrashUnexpectedExitsTotal int

	// helperCrash records the last UNEXPECTED helper exit for the operator and
	// drives the restart backoff. Zero value means "no crash on record".
	helperCrash HelperCrashRecord
	// bringUpRetry tracks bounded retry backoff after an intentional restart
	// stops a running helper and fails to bring up its replacement (#19267).
	// bringUpBootstrapMapsDirty records that a failed Compile mutated BPF
	// bootstrap maps for a rejected config, so the next bring-up retry must
	// reprogram them to match (m.lastSnapshot, m.cfg) before spawning.
	// Guarded by mu.
	bringUpRetry              helperBringUpRetryState
	bringUpBootstrapMapsDirty bool
	// helperCrashLastAt anchors the quiet window between unexpected exits and
	// failed supervisor retries. The status loop closes a recovered episode
	// only after this full interval has passed.
	helperCrashLastAt time.Time
	// restartAttemptInProgress distinguishes a supervisor retry from ordinary
	// Compile bring-up, which is allowed to end a prior crash episode.
	restartAttemptInProgress bool
	// bringUpGen is the generation spawned by the in-progress
	// ensureProcessLocked bring-up (0 = none). A child that dies
	// before proving ready is that bring-up's failure, not a fresh
	// unexpected exit: stopLocked must not crash-charge it (#18394).
	bringUpGen uint64
	// retryChildExitCountedLocked records that stopLocked already
	// routed the current supervisor retry's published child exit
	// through the crash handler (counted + charged), so
	// ensureProcessLocked's deferred NM-1 charge must not fire again.
	retryChildExitCountedLocked bool
	// helperSupervisorObserver is a wake-only callback notified when the
	// supervised helper changes between running and stopped. It is called
	// under m.mu and MUST NOT call back into Manager; the daemon observer only
	// signals its transit-gate loop.
	helperSupervisorObserver func()
	// restartTimerFn overrides how a crash restart is armed. Production leaves
	// it nil (time.AfterFunc); a test injects a synchronous or recording timer.
	// Per-Manager, not a package var — see scheduleRestartTimer.
	restartTimerFn func(time.Duration, func())
	// persistentNatLeaseGeneration is the durable HA revocation watermark for
	// idle persistent-NAT imports. Guarded by mu alongside helper control I/O.
	persistentNatLeaseGeneration       persistentNatLeaseGenerationState
	persistentNatLeaseGenerationLoaded bool
	persistentNatLeaseGenerationPath   string
	// persistentNatLeaseNowFn overrides the wall clock for persistent-NAT
	// lease generation bookkeeping. Production leaves it nil (time.Now);
	// tests inject a fake clock. Guarded by mu.
	persistentNatLeaseNowFn func() time.Time
	// persistentNatLocalClearDropLoggedAt rate-limits fenced-batch warnings
	// per origin. Runtime-only; guarded by mu.
	persistentNatLocalClearDropLoggedAt map[string]time.Time
	// persistentNatStaleDropLoggedAt rate-limits stale-batch (#14580)
	// warnings per origin. Runtime-only; guarded by mu.
	persistentNatStaleDropLoggedAt map[string]time.Time
	cfg                            config.UserspaceConfig
	clusterHA                      bool
	captureEpochProvider           CaptureEpochProvider
	captureAuthorityCommitter      func(configGeneration uint64, snapshot *ConfigSnapshot)
	appliedConfigCommitter         func(configGeneration uint64, cfg *config.Config)
	policySnapshotCommitter        func(configGeneration uint64)
	policySnapshotPrePublisher     func(generation uint64) error
	// policySnapshotPrepublishGeneration records the deferred full snapshot
	// whose prepublish capture succeeded. Recovery reuses that proof only while
	// its policy/rename identity remains unchanged, even if a partial publish
	// advances the snapshot generation.
	policySnapshotPrepublishGeneration uint64
	// policySnapshotPrepublishIdentity binds that capture to the policy/rename
	// inputs. Neighbor, fabric, and FIB-only partial updates preserve this proof.
	policySnapshotPrepublishIdentity [32]byte
	policySnapshotPublishFailure     func(generation uint64, err error)
	// helperHAStatePublished records whether THIS helper process has been sent a
	// non-empty HA group inventory (a successful update_ha_state with a
	// non-empty group set). It is NOT derivable from len(m.haGroups): that is the
	// MANAGER's view, which seedHAGroupInventoryLocked populates from config
	// before any publish, so it is non-empty long before the helper knows
	// anything.
	//
	// #7465: arming and inventory publication are independent.
	// desiredForwardingArmedLocked never reads the helper's HA state — on a
	// clustered node it returns true whenever any RG with ID>0 is configured — and
	// the 1 Hz status poll calls syncDesiredForwardingStateLocked
	// UNCONDITIONALLY while the HA publish above it is gated on an active
	// signature, a 2s post-activation hold and a 5s throttle. Arming is cheap and
	// eager; publication is expensive and reluctant. So a helper that holds a
	// snapshot but no inventory gets armed, and the Rust per-packet gate reads an
	// empty ha_state as "this box is not clustered" and delivers LocalDelivery
	// traffic it would otherwise mark HAInactive.
	//
	// Cleared in resetAfterHelperGoneLocked: a new helper starts with an empty
	// inventory, so the fact that the PREVIOUS one was told says nothing.
	helperHAStatePublished bool
	// haWatchdogHelperInventory is the last FULL group set acknowledged by the
	// current helper. During an apply, seedHAGroupInventoryLocked intentionally
	// narrows m.haGroups to the new config before the maps are replayed; retain
	// this acknowledged membership in the lock-free watchdog snapshot so a
	// contended refresh remains compatible with the helper's 16-entry inventory.
	// Guarded by m.mu; cleared with helperHAStatePublished on helper reset.
	haWatchdogHelperInventory []HAGroupStatus

	generation uint64
	// neighborReplaceGen is a dedicated monotonic counter for the #6034
	// manager-neighbor replace-generation envelope. Every authoritative
	// update_neighbors replace (RegenerateNeighborSnapshot, BumpFIBGeneration)
	// allocates the next value and stamps it on the ControlRequest so the
	// helper can fence a stale/reordered replace and ACK the applied
	// generation. Distinct from `generation` (the config-snapshot counter):
	// this only advances on a neighbor push and is never reused, so a retry
	// always carries a strictly higher generation. Guarded by m.mu (both
	// senders hold it across the send).
	neighborReplaceGen uint64
	syncCancel         context.CancelFunc
	// syncDone (#9642, parent review; #19207) is closed when BOTH statusLoop
	// and memberObsLoop started by startStatusLoopLocked exit, so a joiner can
	// acknowledge genuine exit of all status-loop workers instead of inferring
	// it from a canceled context. Guarded by m.mu like syncCancel; production
	// stop paths deliberately do NOT wait on it (joining under m.mu would
	// deadlock against the tick body that needs the same lock) — only test
	// harnesses join.
	syncDone   chan struct{}
	lastStatus ProcessStatus
	// helperStatusView is the immutable, atomically published read-only view
	// of lastStatus. Status and metrics readers must not wait behind the
	// status poll's BPF reconciliation or control-socket work (#13093).
	helperStatusView atomic.Pointer[ProcessStatus]
	// helperStatusObserved records that a helper status has been decoded at
	// least once in this Manager's life — i.e. lastStatus describes a helper
	// we actually heard from rather than a zero value (#6691 round 10).
	//
	// It exists because a required-protocol gate must arm on an OBSERVED
	// too-old version and never on the ABSENCE of one, and
	// lastStatus.ConfigSnapshotProtocolVersion == 0 cannot tell those apart: it
	// is equally "no helper has ever answered" and "a helper answered without
	// the field". Both are < ProtocolVersion, and only the second is an
	// incompatibility. Guarded by m.mu, like lastStatus itself.
	helperStatusObserved bool
	// helperStatusObservationSequence advances only when a decoded helper
	// status is published into the manager cache; CLI readers use it to
	// distinguish a new helper observation from a repeated cached snapshot.
	helperStatusObservationSequence uint64
	// lastStatusSeq counts helper-status PUBLICATIONS into lastStatus (#9902
	// F-026): bumped inside setLastStatusLocked, so it advances exactly when
	// the cache is replaced — never on a failed apply (which leaves the
	// cache in place) and never on a clear (gen-0 ⇒ incoherent ⇒ HOLD
	// anyway). The NAT exhaustion monitor keys its freshness gate off it: a
	// repeated sequence means the sampler re-read the same cached sample.
	// Guarded by m.mu, like lastStatus itself.
	lastStatusSeq uint64
	// cosSojournWindow retains a bounded 60 s rolling max of per-queue
	// SojournWindowPeakNS across 1 Hz helper status polls so slower Prometheus
	// scrapes and CLI reads do not lose spikes to quiet intervening polls
	// (#19470). Guarded by m.mu.
	cosSojournWindow cosSojournWindowTracker
	// nowFn optionally overrides time.Now in package tests. Guarded by m.mu.
	nowFn                        func() time.Time
	lastSnapshot                 *ConfigSnapshot
	lastLearnedRouteCapShedKey   string
	lastLearnedRouteCapShedKnown bool
	// bindingIfindexView is the immutable, atomically published projection of
	// lastSnapshot's AF_XDP-bound physical parents and logical child -> parent
	// mappings (#19458). SNMP ifTable/ifXTable reads this lock-free so helper
	// control-socket round trips holding m.mu never stall SNMP polls.
	// bindingViewCleared (guarded by m.mu) latches in Close/Teardown and clears
	// on full apply/publish so retained-only folds (m.proc == nil) cannot
	// resurrect torn-down AF_XDP parent bindings.
	bindingIfindexView atomic.Pointer[BindingIfindexScope]
	bindingViewCleared bool
	// policySchedulerVersion identifies successful scheduled-policy snapshot
	// publications; unchanged scheduler ticks refresh its dataplane lease.
	policySchedulerVersion     uint64
	lastSchedulerHeartbeatAt   time.Time
	hasScheduledPolicySnapshot bool
	lastApply                  *dataplane.ApplyResult
	// policyRenameAncestry and policySessionRebinds are daemon-provided
	// pre-publication metadata consumed by the Rust rotation path.
	policyRenameAncestry []PolicyRenameAncestry
	policySessionRebinds []PolicySessionRebind
	// deferredReplay* is populated only after a worker-deferred full snapshot
	// has been accepted into lastSnapshot. It is the exact compile attempt that
	deferredReplayAncestry []PolicyRenameAncestry
	deferredReplayRebinds  []PolicySessionRebind
	deferredReplayReady    bool
	deferredReplayInFlight bool
	// lastSnapshotRejectReasons holds the most recent Go-side policy-content
	// diagnostics: whole-snapshot refusal reasons and per-rule DNS quarantine
	// warnings. Set under m.mu for each full snapshot build and surfaced via
	// ProcessStatus.LastSnapshotRejectReasons plus the established content
	// diagnostic gauge. A DNS quarantine does not mean the snapshot was rejected;
	// current Rust helpers enforce the affected rule as deny and load siblings.
	lastSnapshotRejectReasons []string
	// lastZoneIDCollisions holds the #3719 diagnostic: the zones the most
	// recent snapshot build QUARANTINED because their StableZoneID collided
	// with an earlier-sorting zone. Set under m.mu at every full snapshot
	// build, surfaced via ProcessStatus.ZoneIDCollisions and the
	// xpf_userspace_zone_id_collision gauge. nil/empty means no active
	// collision.
	lastZoneIDCollisions []string
	// expectedPolicyCount is the HARDENING (#15742 follow-up) send-site
	// ground truth: the effective post-quarantine policy count of the
	// last SUCCESSFUL full Compile (stamped in Compile from the built
	// snapshot, whose count the builder invariant already validated).
	// Partial publishers clone the retained snapshot and must preserve
	// this expectation; the send gate refuses any publish whose
	// len(Policies) differs — including a snapshot zeroing BOTH Policies
	// and Summary.PolicyCount. Guarded by m.mu (the send site holds it).
	// Negative = no full Compile has stamped yet (gate falls back to
	// self-consistency + the helper's installed-set gate). Initialized
	// to -1 by New().
	expectedPolicyCount int
	// policySchedulerActive is the APPLIED scheduler-state view exposed to
	// show surfaces. It changes only after a snapshot carrying the state has
	// been accepted by the helper; a failed/deferred publication leaves it at
	// the state the helper is still enforcing.
	policySchedulerActive map[string]bool
	// policySchedulerAppliedFailClosed is carried by the last helper-accepted
	// snapshot and advances with policySchedulerActive at the same commit
	// boundary (#17837).
	policySchedulerAppliedFailClosed bool
	// policySchedulerDesired is the scheduler state staged by the daemon before
	// a full apply or partial republish. It is build input, not an applied/show
	// view, so a failed publication may leave it ahead of policySchedulerActive.
	policySchedulerDesired    map[string]bool
	policySchedulerDesiredSet bool
	// policySchedulerDesiredFailClosed carries the action-aware stale-republish
	// disposition alongside the desired map into the next full snapshot build.
	policySchedulerDesiredFailClosed bool
	// routeOverlay is the ip-monitoring effective-route overlay
	// (#1827 PR-1b). Cached so the FULL apply path
	// (buildSnapshotWithSchedulerState in ApplyConfig) preserves the
	// overlay across operator commits while a policy is FAILED.
	// Updated by SetRouteOverlay / PublishRouteOverlaySnapshot.
	routeOverlay []config.RouteOverlayEntry
	// feedOverlay is the dynamic-address feed-prefix overlay (#2049):
	// address-name -> union of live feed-backed CIDR strings. Cached so
	// the FULL apply path (buildSnapshotWithSchedulerState in ApplyConfig)
	// merges the current feed prefixes into the address book the helper
	// enforces. Set by SetFeedSnapshots (daemon, from feeds.Manager) under
	// m.mu, mirroring routeOverlay. A feed onUpdate re-runs applyConfig
	// against the SAME *config.Config; the overlay is what makes the
	// rebuilt snapshot's AddressBooks (and thus the content hash) shift on
	// a feed change so the duplicate-publish gate lets the refresh through.
	feedOverlay map[string][]string
	haGroups    map[int]HAGroupStatus
	// transferPreActive (#18559) holds the data RGs whose helper forwarding
	// is opened ahead of the cluster promotion while this node requests a
	// transfer, each with its backstop deadline and whether its connected
	// routes are published yet (#19167). It is an overlay on the
	// helper-facing view only: haGroups and the rg_active BPF map keep the
	// cluster truth. See manager_ha_preactivate.go. Guarded by m.mu.
	transferPreActive map[int]transferPreActivation
	// preActivateNowFn replaces the pre-activation clock (#19103); unit-test
	// seam, nil in production.
	preActivateNowFn func() time.Time
	// helperEpoch (#19167 fold 1) advances on every helper reset and every
	// spawn. A pre-activation's routes-ready is bound to the epoch its Begin
	// saw: a helper replaced between the route republish and the publish
	// never sees the RG active. Guarded by m.mu.
	helperEpoch uint64
	// rgActiveWritten (#19093) records, per rg_active slot, whether THIS
	// process has landed a write to that slot through UpdateRGActive. The
	// rg_active map is pinned under /sys/fs/bpf/xpf and outlives an unclean
	// exit (SIGKILL, OOM, panic, stop-timeout), so a restarted process finds
	// the dead one's 1s there. mergeHAStateFromMaps imports a slot's value as
	// ownership only when its bit is set; an unset slot is INHERITED and is
	// published inactive whatever the pin holds, then cleared best-effort.
	//
	// It is the BASE-ownership barrier: haGroups.Active can only become true
	// from this process's own landed write. The #18559 transfer pre-activation
	// above is a separate, in-memory overlay of this process and is untouched.
	//
	// Process lifetime by construction: there is one Manager per daemon
	// process (buildRuntimeDataPlane has a single call site) and nothing ever
	// clears this array — not helper exit or respawn (resetAfterHelperGoneLocked),
	// not Close/Teardown, not a re-Start. UpdateRGActive is its only writer and
	// sets a bit inside the same m.mu+sessionMu hold as the map write, right
	// after the write lands; every refresh holds m.mu, so none can observe a
	// landed write without its bit. Guarded by m.mu.
	rgActiveWritten [dataplane.MaxRedundancyGroups]bool
	// rgActiveInheritedLogged and rgActiveInheritedClearErr are the log-once
	// state for the inherited-slot clear in refreshHAStateFromMapsLocked: the
	// status poll refreshes every second, and a clear that keeps failing must
	// WARN once per distinct error, not every tick. Guarded by m.mu.
	rgActiveInheritedLogged   bool
	rgActiveInheritedClearErr string
	// rgPrimaryProvider reports local RG primacy for the route builder
	// (#15742). Nil means no provider wired yet (boot window before
	// applyDataplaneAndHACore, standalone, or tests): the builder then
	// keeps RG>0 connected rows (#15919) rather than suppressing them on
	// no evidence. Once wired, an unknown RG verdict fails closed
	// (filtered). Wired by the daemon from cluster state at client
	// construction and refreshed in applyDataplaneAndHACore, mirroring
	// frrHADemotionState's IsLocalPrimary source.
	rgPrimaryProvider func(rgID int) (primary bool, known bool)
	// heldRGReleaseFn is told which RGs an acknowledged helper inventory
	// just DROPPED from the #18620 connected-row hold, so the owner of the
	// routes-only publish can withdraw their connected rows. Called under
	// m.mu: it must not block and must not take m.mu. Guarded by m.mu.
	heldRGReleaseFn func(rgIDs []int)
	// rgProviderWired latches true once SetRGPrimaryProvider installs a
	// non-nil provider (#15919). The daemon gates clustered snapshot
	// builds on RGProviderWiredFor so the nil-provider window cannot
	// publish at all; the predicate's fail-open is only the backstop for
	// builds that bypass the gate. Guarded by mu (set under mu).
	rgProviderWired bool
	// haWatchdogMapWrite writes the watchdog timestamp into the Go-owned
	// ha_watchdog map. It runs on EVERY heartbeat tick — never throttled — so
	// Go's own HA refresh paths (refreshHAStateFromMapsLocked,
	// refreshHAWatchdogOnlyFromMapsLocked) always read a fresh timestamp. No
	// live userspace-XDP shim BPF program consumes this map (#10791); the
	// fail-closed backstop is the helper's receipt-anchored 10s forwarding
	// lease, refreshed by the update_ha_state IPC, not by this write.
	// Indirected through a field so tests can drive the IPC-throttle path in
	// UpdateHAWatchdog without a loaded BPF map. Defaults to
	// bpfShim.UpdateHAWatchdog (set in New()); nil-safe at the call site.
	haWatchdogMapWrite func(rgID int, timestamp uint64) error
	// haRGActiveMapWrite is a map-free test seam for the first operation in
	// UpdateRGActive. Production leaves it nil and uses bpfShim.UpdateRGActive.
	haRGActiveMapWrite func(rgID int, active bool) error
	// haWatchdogIPCSynced tracks, per RG, the watchdog timestamp and Active
	// state last published to the helper via the update_ha_state socket IPC.
	// It throttles that IPC (see UpdateHAWatchdog): the Go-owned map write above
	// happens every tick, but the JSON socket round-trip fires only on an
	// Active-state change (failover/failback — instant) or a periodic backstop
	// comfortably under the helper's receipt-anchored 10s lease. Guarded by m.mu.
	haWatchdogIPCSynced map[int]haWatchdogIPCSyncState
	// haWatchdogSnapshot is a lock-free-readable copy of the HA watchdog
	// refresh inputs (#9629, verdict item 1). It is published under m.mu by
	// publishHAWatchdogSnapshotLocked at every site that mutates what the
	// watchdog sends (watchdog ticks, ownership transitions, map refreshes,
	// and helper-status capability changes); read WITHOUT m.mu by the
	// degraded watchdog path when m.mu is contended.
	//
	// The pointed-to struct and its slice are immutable after publication, so
	// one atomic load observes a consistent group-set generation. Nil until
	// the first publish (bare Manager literals remain valid test fixtures).
	haWatchdogSnapshot atomic.Pointer[haWatchdogSnapshot]
	// helperSupervisorState is the generation-fenced, lock-free pair consumed by
	// the transit gate. Startup may hold m.mu for the full readiness wait, so the
	// gate must not acquire it to decide whether to keep or drop the RGs.
	helperSupervisorState atomic.Pointer[helperSupervisorSnapshot]
	// haWatchdogProcessGen is the lock-free current helper-session epoch paired
	// with haWatchdogSnapshot.processGen. It advances independently of procGen:
	// crash teardown must retire the epoch before reset publishes its
	// processLive=false snapshot, even though the restart timer still uses the
	// dead helper's procGen. Every stop/crash/start also fences sessionMu.
	haWatchdogProcessGen atomic.Uint64
	// haWatchdogIntentGen advances whenever Go's desired HA ownership or
	// membership changes. Session payloads capture this alongside the helper
	// process epoch so a request queued on sessionMu cannot send stale Active
	// bits after a demotion or config removal publishes a newer intent.
	haWatchdogIntentGen atomic.Uint64
	// haWatchdogPendingDemotions covers demotions that have started but are
	// still waiting to publish their state under m.mu. The degraded watchdog
	// must not refresh the older ownership snapshot during that window.
	// Per-RG (#11160): a pending demotion for one RG must not suppress
	// refreshes for the others.
	haWatchdogPendingDemotions pendingDemotionSet

	// haDegradedMu is a leaf held only across the degraded merge/throttle
	// decision, never across socket I/O, so snapshot application cannot wedge
	// the degraded watchdog path.
	haDegradedMu sync.Mutex
	// haDegradedCurrent is the monotonic, merged watchdog payload for the
	// contended path. It carries every RG's freshest timestamp seen while the
	// manager lock is unavailable, so one full-set refresh does not regress
	// another RG's timestamp.
	haDegradedCurrent map[int]haWatchdogIPCSyncState
	// haDegradedLastSent is the last full payload acknowledged/attempted by the
	// degraded path. Active changes are compared against it for immediate sends.
	haDegradedLastSent map[int]haWatchdogIPCSyncState
	// haDegradedLastSentAt is the scalar full-set backstop. A heartbeat batch
	// sends at most once per 3-second window, regardless of RG iteration order.
	haDegradedLastSentAt   uint64
	haDegradedHaveLastSent bool
	// fabricSnapshotBuilder resolves the fabric snapshots (with live peer/local
	// MACs from kernel neighbor + link state) that SyncFabricState pushes to the
	// helper. Indirected through a field so tests can inject a deterministic
	// resolved MAC without real netlink neighbor state, mirroring
	// haWatchdogMapWrite. nil-safe at the call site: it defaults to
	// buildFabricSnapshots when unset (so bare &Manager{} literals still work).
	fabricSnapshotBuilder func(*config.Config) []FabricSnapshot

	// neighborSnapshotBuilder samples the kernel neighbor table for a config.
	// Nil means buildNeighborSnapshots; tests inject a sample (#9684), the same
	// seam fabricSnapshotBuilder gives the fabric rows.
	neighborSnapshotBuilder func(*config.Config) []NeighborSnapshot

	// ingressFoldResolver maps a peer's #7095 cluster-stable ingress fold to
	// this node's own {ifindex, vlan}. Injected by the daemon, which owns both
	// the config (reth -> local member) and the ifindex snapshot; rebuilt on
	// every apply and every interface-link refresh (#15263), and its answers
	// are fenced against lastSnapshot in resolveIngressFoldLocked so a stale
	// closure can never name a dead ifindex. Nil resolves nothing, which is
	// the pre-#7095 import behaviour.
	ingressFoldResolver func(uint32) (uint32, uint16, bool)
	lastIngressIfaces   []uint32
	// ingressInventoryAdopted records whether this Manager has reconciled
	// lastIngressIfaces against the rows actually present in the PINNED
	// userspace_ingress_ifaces map (#6784). It is false on a freshly
	// constructed Manager, which is exactly the daemon-restart case: the map
	// is PinByName-pinned at /sys/fs/bpf/xpf and its rows outlive the process,
	// but lastIngressIfaces does not — so without one adoption pass the reap
	// loop in syncIngressIfaceMapLocked scans an EMPTY inventory and deletes
	// nothing, leaving rows this process never wrote and cannot name. Set once
	// per Manager, after a successful enumeration; within a process the
	// inventory is then maintained exactly as #6537 established.
	ingressInventoryAdopted bool
	// ingressFastInitialized records whether this Manager has performed its
	// initial full sweep of the L1-hot userspace_ingress_ifaces_fast Array map.
	ingressFastInitialized bool
	// localBloomSynced records whether userspace_local_bloom has been populated
	// from a complete local-address enumeration; gates
	// userspaceCtrlFlagNoPassToKernel so the fast-transit bypass never arms
	// against an empty/unpopulated bloom filter.
	localBloomSynced bool
	lastRSTv4        []netip.Addr
	lastRSTv6        []netip.Addr
	lastRSTAttempt   time.Time
	lastRSTInstallOK bool
	lastSnapshotHash [32]byte // content hash of last published snapshot (excludes volatile fields)
	// applySnapshotOutcomeUnknown (#9520) is set while the helper may hold content
	// this Manager never saw it accept, so lastSnapshot and lastSnapshotHash may
	// not describe it. See recordApplySnapshotOutcomeLocked.
	applySnapshotOutcomeUnknown bool
	// hasPublishedSnapshot (#19111) is a monotonic lifetime latch set the first
	// time the helper acknowledges a snapshot in this Manager's lifetime (via
	// recordApplySnapshotOutcomeLocked(nil) or markAppliedSnapshotLocked).
	// Unlike publishedSnapshot/appliedSnapshot, resetAfterHelperGoneLocked never
	// clears it, so PolicyReadNeverPublished distinguishes a cold-boot
	// never-published Manager from post-crash/post-stop or unknown-outcome states.
	hasPublishedSnapshot bool
	// retryDebtSince (#9642) marks when the current unknown-outcome debt began:
	// stamped by the outcome recorder on every mark-setting transition, so it
	// covers all producers (including direct-producer failures later converted
	// by a partial success, which never adopt). Zero when no debt is
	// outstanding. Feeds the indebted-for age in the rate-limited debt Warn.
	// Set and cleared with the mark under m.mu; read-only elsewhere under the
	// same lock.
	retryDebtSince time.Time
	// lastRetryDebtWarn (#9642) is the last time an indebted-sync failure
	// Warned (transition or rate-limited repeat). Guards the once-a-minute
	// repeat in the tick caller. See retryDebtWarnDueLocked.
	lastRetryDebtWarn time.Time
	// partialOutcomeUnknown (#9684) marks the sections the helper may hold from
	// an update_neighbors / update_fabrics round trip whose response was lost, so
	// lastSnapshot's copy may not describe them. See partial_update_outcome_9684.go.
	partialOutcomeUnknown partialSections
	// partialUpdateEpoch (#9684) advances on every update_neighbors /
	// update_fabrics request (requestLocked) and on every re-sample of a section
	// into a publish (resampleSectionsLocked). Compile reads it before building
	// its snapshot outside m.mu and compares it under the lock, so the kernel is
	// sampled under m.mu only when something may have sent the helper newer
	// section content in between.
	partialUpdateEpoch atomic.Uint64
	// #19584/#19715: retained latest compiled GeoIP prefix table plus
	// helper-acknowledged generation and bounded retry backoff so a transient
	// update_geoip RPC error converges in steady state without storms (#3970).
	lastGeoIP          *GeoIPTableSnapshot
	geoIPDesiredGen    uint64
	geoIPAckedGen      uint64
	geoIPAckedCounts   geoip.RecordCounts
	geoIPSyncPending   bool
	geoIPRetryAttempts int
	geoIPNextRetryAt   time.Time
	geoIPNowFn         func() time.Time
	// #19652: cached forwarding-group program and BGP/BMP eligibility tables
	// replayed by generation after helper restart and interface resolution.
	fwdGroupsCache *forwardingGroupsReplayCache
	// #1866 D3: canonical summary of the WG endpoint set in the last
	// successfully published snapshot, for publish-boundary transition
	// logging (logWgEndpointSetTransitionLocked).
	lastPublishedWgEndpoints string
	// #1197: O(1) neighbor lookup index for the listener hot path.
	// Keyed by (ifindex, ip-string). Rebuilt whenever lastSnapshot.Neighbors
	// is replaced. Read under m.mu (existing snapshot lock).
	neighborIndex map[neighborIndexKey]*NeighborSnapshot
	// #1197: ifindex set for listener filter; rebuilt on config commit.
	monitoredIfindexes map[int]struct{}
	lastBindingIndices []uint32
	neighborsPrewarmed bool
	ctrlEnableAt       time.Time
	ctrlWasEnabled     bool
	// ctrlFailedClosed (#19492) is set when a status-apply or classifier-map
	// failure drives userspace_ctrl to Enabled=0 (or fails while updating
	// userspace_ctrl) without publishing a replacement m.lastStatus, so
	// takeoverReadyForRGLocked cannot wave through a frozen lastStatus.Enabled
	// == true while the shim is failed closed. Cleared on every clean
	// applyHelperStatusAtLocked completion (when an authoritative replacement
	// status is published) or when clearLastStatusLocked drops cached status.
	ctrlFailedClosed       bool
	ctrlFailedClosedAtomic atomic.Bool
	initialCtrlCleanupDone bool
	ctrlDisabledAt         uint64    // monotonic ktime_ns when ctrl was last disabled
	lastDemotionTime       time.Time // wall clock when last RG demotion occurred
	xskLivenessFailed      bool
	xskLivenessProven      bool
	// xskLivenessProvenAtomic (#19118) is the lock-free mirror of
	// (m.proc != nil && m.proc.Process != nil && m.publishedSnapshot != 0 &&
	// m.xskLivenessProven && !m.xskLivenessFailed). Published under m.mu by
	// publishXSKLivenessProvenLocked at every mutation of those fields so the
	// daemon's transit/apply gates never acquire m.mu.
	xskLivenessProvenAtomic atomic.Bool
	xskProbeStart           time.Time
	lastXSKRX               uint64
	lastNAPIBootstrap       time.Time
	lastStandbyNeighResolve time.Time
	bindingsBusySince       time.Time
	lastBindingsAutoRebind  time.Time
	// consecutiveFailedAutoRebinds counts auto-rebind attempts that did not
	// clear the wedge (#7497 blocker 5). Reset to 0 the moment no wedge is
	// detected. Guarded by the same mutex as the two fields above — every
	// reader and writer is on a ...Locked path reached from the status poll.
	consecutiveFailedAutoRebinds int
	publishedSnapshot            uint64
	publishedPlanKey             string
	// pendingFullSnapshotMetadata marks a complete snapshot retained before
	// its first apply_snapshot, including unknown-outcome retry debt. Partial
	// republishes must preserve single-use commit metadata only while this
	// latch is set; generation inequality alone is not sufficient because FIB
	// bumps advance lastSnapshot.Generation without publishing a full snapshot.
	pendingFullSnapshotMetadata bool
	// hostDivergenceEpoch (#20461) increments on every failed Compile (shim or
	// post-shim pre-publish) under m.mu so a stale full-build snapshot landing
	// asynchronously cannot clear host divergence recorded by a newer failed
	// Compile.
	hostDivergenceEpoch uint64
	// appliedSnapshot is the config + generation the helper is currently
	// enforcing, as tracked by successful full or retained-snapshot publishes
	// and status-loop catch-up via markAppliedSnapshotLocked. It is NOT the
	// last full ApplyResult: partial snapshot publishes advance this identity
	// without replacing m.lastApply. FIB-bump / neighbor-regen / dedup-only
	// paths do not advance it, so it remains the generation-coherent source
	// for AppliedNATView's config and counters.
	appliedSnapshot       appliedSnapshot
	sessionMirrorFailed   bool
	sessionMirrorErr      string
	sessionSocketRequests atomic.Uint64
	sessionSocketErrors   atomic.Uint64
	sessionSocketTimeouts atomic.Uint64
	// sessionRepairOverflowErr is unrecoverable per-key convergence debt:
	// the helper committed authority but could not reserve a bounded worker
	// repair slot. Unlike a pending repair, one successful socket round-trip
	// cannot prove this row converged, so it independently gates takeover
	// (#18661). It clears ONLY when an inventory request for the armed
	// overflow generation has fired and its matching helper-generation replay
	// completes with no overflow since that request was fired; the bulk
	// callback alone cannot prove worker convergence.
	sessionRepairOverflowErr string
	// sessionRepairOverflowGen is the helper process generation armed by the
	// latest repair overflow (#18661). TakeoverReadyForPeer snapshots this
	// generation when it fires the inventory request.
	sessionRepairOverflowGen uint64
	// sessionRepairOverflowReplayGen is the generation snapshotted for an
	// inventory replay that can clear the overflow latch (0 = none fired).
	sessionRepairOverflowReplayGen uint64
	// sessionRepairOverflowReplayToken is the request token expected to complete
	// the snapshotted replay. It remains stable while a replay is outstanding,
	// so periodic readiness retries cannot supersede a healthy slow replay.
	sessionRepairOverflowReplayToken uint64
	// sessionRepairOverflowReplayOverflow records an overflow that happened
	// while a matching inventory request/replay was in flight; that replay
	// cannot clear the latch and re-arms a fresh generation-bound request.
	sessionRepairOverflowReplayOverflow bool

	// napiBoundBootstrapGen is the helper generation whose all-bindings-bound
	// NAPI bootstrap has fired (#18707, ensureXSKBoundNAPIBootstrapLocked).
	napiBoundBootstrapGen uint64
	// napiFloorBootstrapGen / napiFirstBoundGen / napiFirstBoundAt drive the
	// partial-bind floor (ensurePartialBindNAPIBootstrapFloorLocked): the
	// generation whose floor bootstrap fired (or was retired by all-bound),
	// and when the generation was first seen with a bound binding.
	napiFloorBootstrapGen uint64
	napiFirstBoundGen     uint64
	napiFirstBoundAt      time.Time

	// abandonUnsupportedWarned / abandonUnsupportedGen latch the #18752 Warn
	// that the helper lacks the abandon_owner_rg_export verb: once per helper
	// generation (procGen), Debug after. The bool keeps a procGen of 0 from
	// reading as "already warned".
	abandonUnsupportedWarned bool
	abandonUnsupportedGen    uint64

	// #18621: latest peer-synced standby RETH neighbor set cached for replay
	// after helper apply_snapshot / restart, bounded dedup/TTL, and sticky
	// unknown-verb suppression per helper procGen. Guarded by mu.
	standbyNeighbors               []NeighborSnapshot
	standbyNeighborRGIDs           []int
	standbyNeighborsByRG           map[int]standbyNeighborRGCache // per-RG replay cache (#20761)
	standbyNeighborsValid          bool
	standbyNeighborsReceivedAt     time.Time
	standbyNeighborsCacheSeq       uint64
	standbyNeighborsSent           bool
	standbyNeighborsSentGen        uint64
	standbyNeighborsSentAt         time.Time
	standbyNeighborsUnsupported    bool
	standbyNeighborsUnsupportedGen uint64
	standbyNeighborsNow            func() time.Time // test seam; nil uses time.Now

	// syncedImportRefusals counts HA synced-session imports the helper REFUSED
	// on semantic grounds (#6785) — a stale install generation, the aggregate
	// import ceiling, or a translated-tuple reservation refusal. Each one rolls
	// back this node's BPF mirror row, so the counter is the health DEBT the
	// rollback leaves behind: the peer believes it synced a session this node
	// does not hold, and only the peer's next full sync closes that gap.
	//
	// It is deliberately NOT the sticky sessionMirrorFailed flag. That flag
	// gates HA takeover-readiness (#5247) and means the session socket is sick;
	// a refusal comes from a HEALTHY helper answering correctly. Counting it
	// separately keeps the refusal visible without making a standby that a peer
	// oversubscribed look unfit to take over. Atomic because it is read by the
	// status path without m.mu.
	syncedImportRefusals atomic.Uint64
	mapsSyncTelemetry    mapsSyncTelemetryCounters
	deferWorkers         bool // skip worker spawn until NotifyLinkCycle
	xskBoundNotified     bool // OnXSKBound fired at most once
	// pendingWorkerArm records "generation debt" from a deferred-MAC
	// re-apply that failed to publish (#5134). After a live RETH
	// virtual-MAC change with no link cycle, the first apply publishes a
	// workerless DeferWorkers=true snapshot and the daemon issues a
	// MANDATORY re-apply to arm the workers with the now-correct MAC. If
	// that re-apply's apply_snapshot fails, the manager keeps the
	// workerless snapshot as lastSnapshot/publishedSnapshot and the commit
	// still reports success — a silent forwarding outage. The daemon records
	// the debt here instead of swallowing the error; the status reconcile
	// loop (retryDeferredWorkerArmLocked) then retries the DeferWorkers=false
	// publish every tick until the workers bind, self-healing a transient
	// helper / control-socket error.
	pendingWorkerArm bool

	// pendingHAStateClear records "clear debt" from a standalone (non-cluster)
	// HA-state clear whose idempotent empty update_ha_state RPC failed (#5487).
	// A cluster->standalone reconfig clears the helper's HA groups; if that RPC
	// hits a transient control-socket error the apply returns an error but the
	// helper keeps the stale groups while the manager is clusterHA=false. The
	// status poll's HA sync is gated behind m.clusterHA, so the clear is never
	// retried and owner_rg_id<=0 forwarding candidates stay HAInactive (transit
	// drop). The poll tick retries clearHelperHAStateLocked while this is set,
	// OUTSIDE the clusterHA guard, until the helper reports no groups.
	pendingHAStateClear bool

	// pendingHAStateReplay records a clustered inventory publish that is not yet
	// acknowledged by the helper after retry-debt convergence. Snapshot
	// publication can succeed while update_ha_state fails, so the snapshot
	// generation gate alone cannot drive this retry. Keep the obligation until
	// a non-empty update_ha_state is acknowledged; helper restart state does
	// not clear it.
	pendingHAStateReplay bool

	// clearHelperHAStateHook, when non-nil, replaces the update_ha_state RPC in
	// clearHelperHAStateLocked so tests can inject a transient clear failure
	// without a control socket (#5487). Production leaves it nil.
	clearHelperHAStateHook func() error

	// refreshHAStateFromMapsHook, when non-nil, replaces the BPF-map-backed
	// merge in refreshHAStateFromMapsLocked so the debt-convergence HA replay
	// is reachable without privileged maps (#10034). Production leaves it nil.
	// The stub owns the m.haGroups state under test (seeded directly); the map
	// merge itself stays pinned by the privileged mergeHAStateFromMaps cells.
	refreshHAStateFromMapsHook func() error

	lookupUserspaceCtrlForFailClosedHook userspaceCtrlLookupHook

	// disableCtrlMapHook, when non-nil, replaces the bpfShim userspace_ctrl
	// map in disableUserspaceCtrlLocked so tests can inject Lookup/Update/
	// readback faults without a privileged BPF map (#5486). Production leaves
	// it nil.
	disableCtrlMapHook ctrlMapUpdater
	// helperStatusCtrlMapHook / helperStatusBindingsMapHook, when non-nil,
	// replace the two bpfShim maps applyHelperStatusLocked operates on. The
	// bindings hook is also consumed by verifyBindingsMapLocked so both status
	// apply and watchdog repairs are testable without privileged BPF maps.
	// Production leaves both nil. This is the SAME map-free seam
	// disableCtrlMapHook establishes for the disable path (#5486); #6994 exists
	// because applyHelperStatusLocked lacked it, which made its whole body —
	// including the #6871 link-cycle gate — unreachable to every unprivileged
	// test and therefore bound by nothing CI runs.
	helperStatusCtrlMapHook     ctrlMapUpdater
	helperStatusBindingsMapHook ctrlMapUpdater
	// failClosedCtrlMapHook, when non-nil, replaces the bpfShim userspace_ctrl
	// map in failClosedUserspaceCtrlMapLocked (#9337), so "a rejected publish
	// drove ctrl to Enabled=0" — the #4959 security property — is observable
	// without CAP_BPF. Production leaves it nil; unprivileged the shim map is
	// nil and the fail-closed write silently no-ops, which is exactly the state
	// in which a guard cannot tell fail-closed from never-tried.
	failClosedCtrlMapHook ctrlMapUpdater
	// syncClassifierMapsHook, when non-nil, replaces the ingress, local-address,
	// WG-zone/admission, and interface-NAT classifier map writes in unit tests
	// (#7468). Nil in production.
	syncClassifierMapsHook func(*ConfigSnapshot) error
	// programBootstrapMapsHook replaces bootstrap-map programming in tests that
	// exercise Compile classification without privileged BPF maps.
	programBootstrapMapsHook func(*ConfigSnapshot, config.UserspaceConfig) error

	// controlRequestHook replaces requestLocked in unit tests that exercise
	// manager state transitions without opening a Unix control socket.
	controlRequestHook func(ControlRequest, *ProcessStatus) error
	// controlLockedTransportHook replaces the control-socket I/O AFTER
	// controlReqMu is held and the HA inventory re-expired (#19103 fold 2),
	// so a cell can hold the real queue. Unit-test seam; nil in production.
	controlLockedTransportHook func(ControlRequest) (ControlResponse, error)
	// controlQueueHook runs just before a control request takes controlReqMu
	// (#19103 fold 2). Unit-test seam; nil in production.
	controlQueueHook func(ControlRequest)

	// sessionRequestHook replaces the session-socket round trip in unit tests
	// (mirror of controlRequestHook, which only covers requestLocked and never
	// the session path — without this the #9629 sender would ship bound by
	// nothing CI runs, the #6994 failure mode).
	sessionRequestHook func(ControlRequest, *ProcessStatus) error
	// ambiguousSyncZoneWarned records truncated session zone ids already
	// reported as ambiguous (#18515), so the warning fires once per value per
	// process (never reset; bounded by the 65536 possible values).
	// Guarded by mu.
	ambiguousSyncZoneWarned map[uint16]struct{}
	// bumpFIBGenerationHook replaces the shim's generation-map bump in tests
	// that need a nonzero generation without loading privileged BPF maps.
	// Production leaves it nil.
	bumpFIBGenerationHook func() (uint32, error)

	// haWatchdogSessionLockHook is a test-only rendezvous immediately before
	// the generation-fenced watchdog sender takes sessionMu. Production leaves
	// it nil; it makes the queued-on-sessionMu restart fence deterministic.
	haWatchdogSessionLockHook func()
	// haWatchdogSessionFenceHook is a test-only rendezvous after the final
	// process/intent checks and before the session request hook. It makes the
	// check-to-send window observable for lock-order regression coverage.
	haWatchdogSessionFenceHook func()
	// haRGActiveSessionHoldHook is a test-only rendezvous immediately after
	// UpdateRGActive acquires sessionMu. It pauses the mutation while tests
	// probe ownership of the production mutex.
	haRGActiveSessionHoldHook func()
	// haRGActiveAfterMapWriteHook is a test-only rendezvous inside
	// UpdateRGActive's m.mu+sessionMu hold, immediately after the rg_active map
	// write landed and its rgActiveWritten bit was set (#19093). It lets a cell
	// prove the bit and the write are published together, under the lock every
	// refresh takes.
	haRGActiveAfterMapWriteHook func()

	// restartBringupHook, when non-nil, replaces ensureProcessLocked in the
	// binding-plan restart branch of syncSnapshotLocked, so a test can simulate
	// a successful respawn without spawning a helper process. Teardown
	// (stopLocked), the loop ensure, and subsequent status ticks stay real;
	// only the spawn itself is substituted. Production leaves it nil. The hook
	// must leave m.proc usable for ticks (non-nil with a non-nil Process);
	// never point it at the test runner's own process — teardown signals
	// through process lifecycle on some paths (#9642).
	restartBringupHook func(config.UserspaceConfig) error

	// addrListForLocalSyncHook, when non-nil, replaces netlink.AddrList in
	// buildDesiredLocalAddressSets so tests can inject a transient
	// enumeration failure (#3924). Production leaves it nil.
	addrListForLocalSyncHook addrListHook
	// localAddressCapacityAlarm latches the #9646 capacity refusal text while
	// it persists, so the 1/s status poll alarms once per transition. Guarded
	// by mu.
	localAddressCapacityAlarm string
	// detachDebtAlarm latches the #10519 obsolete-attachment reconciliation
	// error while any detach debt persists. Guarded by mu; the acceptance
	// paths call noteDetachDebtLocked immediately after reconciliation and
	// before recordApplyResultLocked stamps DetachedWithErrors.
	detachDebtAlarm string

	mode DataplaneMode // current active runtime mode; write ONLY via setModeLocked
	// modeSnapshot mirrors mode for the lock-free Mode() (#18711). A demotion
	// handler must not wait on mu, whose holders can sit in 3 s round trips
	// against a wedged helper (an abandoned UpdateRGActive). setModeLocked is
	// its only writer, under mu. The atomic store is the public mode
	// transition's linearization point: between the field write and the
	// store, Mode() returns the previous mode, a valid read before
	// publication. That interval is not a wall-clock bound, since a writer
	// can be descheduled there.
	modeSnapshot       atomic.Int32
	configuredMode     DataplaneMode // user-configured desired mode (from config)
	lastHASyncTime     time.Time     // throttle HA watchdog sync to avoid control socket contention
	lastRGActivateTime time.Time     // wall clock of last update_ha_state; statusLoop skips HA sync for 2s
	// liveness counts consecutive unanswered status polls (#9651). Guarded by mu.
	liveness helperLiveness
	// #18685: round-trip and heartbeat liveness for the current helper
	// generation (leaf mutex inside; never needs m.mu), and the generation
	// a wedge kill last targeted, stored as gen+1 so zero means none (the
	// watchdog and the status-loop path kill a generation at most once).
	liveTrack      helperLivenessTracker
	wedgeKilledGen atomic.Uint64
	// #18697: set when the helper exits unexpectedly (a crash or a wedge
	// kill), and retained through replacement spawn until an armed status is
	// successfully applied with ctrl.Enabled=1. The tracker then carries any
	// remaining not-ready verdict through health hysteresis.
	helperDownUnexpected atomic.Bool
	// #19267: set when an intentional restart (binding-plan mismatch or
	// Compile replacement) stops a running helper and fails to bring up its
	// replacement. Raises immediate fail-closed HA election debt (no #18791
	// grace) until a replacement becomes forwarding-ready or an intentional
	// teardown cancels the episode.
	helperDownBringUpFailed atomic.Bool
	// #18791: the unexpected-exit grace (helper_exit_grace_18791.go): the
	// monotonic deadline of the current exit's grace (nil = none: debt at
	// once), why it was waived, and the monotonic time of the last unexpected
	// exit (the crash-loop window). Lock-free.
	exitGraceDeadlineAt  atomic.Pointer[time.Time]
	exitGraceWaiveReason atomic.Pointer[string]
	lastUnexpectedExit   atomic.Pointer[time.Time]
	// #18794: distinguishes an unarmed replacement (VIP-first demotion) from a
	// control socket that is still silent. Per-generation so late replies from
	// a departed child cannot report the replacement's control socket healthy.
	helperControlGeneration atomic.Pointer[helperControlGeneration]
	// exitGraceAfterFunc arms the grace-expiry wake; nil is time.AfterFunc
	// (cells inject a recorder). testAfterExitFlagRead runs between the exit
	// flag's read and the tracker reset at a generation start (cells only).
	exitGraceAfterFunc    func(time.Duration, func())
	testAfterExitFlagRead func()

	rgTransitionInFlight atomic.Bool // set before syncHAStateLocked, cleared on completion

	// linkCycleLeaseUntil is the #6871 link-cycle lease: the deadline until
	// which an in-flight RETH MAC link DOWN/UP owns the dataplane, or 0 when no
	// cycle is in flight. The unit is MONOTONIC nanoseconds since
	// linkCycleLeaseEpoch, not UnixNano — a wall-clock deadline would let an NTP
	// step expire a live lease or strand a dead one (#6871 round 6). See the lease
	// block in process_linkcycle.go for what it suppresses, why a deadline
	// rather than a bare flag, and why the daemon renews it per RETH member.
	//
	// atomic, and for exactly the reason rgTransitionInFlight above is: the
	// guard has to survive m.mu being RELEASED. PrepareLinkCycle joins the
	// workers and returns, dropping m.mu while the daemon takes the NIC down —
	// and every other holder of m.mu is free to run in that window, including
	// the 1 Hz status tick, which has four independent ways to undo the join
	// before the link comes back up.
	linkCycleLeaseUntil atomic.Int64

	// linkCycleHB owns the #6871 round-8 lease heartbeat: the goroutine that
	// renews a live lease on a FIXED period, so the interval the TTL has to
	// cover is a constant instead of a function of operator-controlled
	// cardinality. See linkCycleLeaseHeartbeat in process_linkcycle.go.
	//
	// Its own mutex, not m.mu: acquire/release run under m.mu in production but
	// not in tests, and the heartbeat goroutine must never need m.mu (it calls
	// RenewLinkCycle, which is pure atomics) or stopping it from under m.mu
	// would deadlock.
	linkCycleHB linkCycleHeartbeat

	// neighborPrewarmInFlight is the #5104 singleflight guard for the async
	// neighbor-resolve prewarm scan spawned by the status loop. The loop kicks
	// a full scan every 1s for the first 60s (then every 10s on HA standby); a
	// scan does route-indexed NeighList dumps and a bounded probe sweep. Under
	// slow netlink or a large RIB a scan can outlast its tick, so this flag
	// coalesces overlapping ticks onto the running scan: CAS false->true before
	// spawning, cleared (via defer) when the scan goroutine returns. Lock-free
	// (like rgTransitionInFlight) because the clear happens off m.mu in the
	// background scan goroutine.
	neighborPrewarmInFlight atomic.Bool
	// neighborPrewarmScan runs one prewarm scan. Indirected through a field so
	// tests can inject a deterministic/blocking scan to exercise the #5104
	// singleflight coalescing without real netlink. nil-safe at the call site:
	// it defaults to proactiveNeighborResolveAsync when unset, so bare
	// &Manager{} literals still work.
	neighborPrewarmScan func(ctx context.Context, cfg *config.Config)

	// Counter delta tracking: previous binding counter totals for computing
	// deltas to write into BPF counter maps (#332).
	prevBindingCounters userspaceCounterSnapshot

	eventStream       *EventStream
	eventStreamCancel context.CancelFunc
	// eventStreamBase retains daemon-owned event-stream counters across helper
	// incarnations. Guarded by m.mu, like eventStream.
	eventStreamBase EventStreamStatus

	// OnXSKBound is called once when all XSK bindings are bound.
	// Used by the daemon to defer IPVLAN creation until after XSK
	// binds in zerocopy mode on fabric parents.
	OnXSKBound func()

	// #1620: cold-path latency histogram sample mask. Set by the
	// daemon via SetColdPathSampleMask once at startup. Stamped onto
	// every ConfigSnapshot built by buildSnapshotWithSchedulerState.
	// nil pointer ⇒ omit the field from the wire (userspace-dp
	// defaults to 0xff per #1620 plan §4.3).
	coldPathSampleMask *uint64

	// #17736: Linux names of parents quarantined by the RX-VLAN audit.
	// refreshAttachAdmission refuses these until the audit confirms that
	// the tag-strip hazard is gone. Guarded by mu.
	rxVlanQuarantinedParents map[string]bool
	// rxVlanPreconditionCheck is a test seam. Production uses
	// dataplane.EnsureRxVlanParsePreconditions directly.
	rxVlanPreconditionCheck func(string) (error, error)
}

// #1620: set the cold-path sample mask. Called by the daemon at
// startup with the validated CLI flag value (powers-of-two-minus-one
// or 0 with --enable-cold-path-1-in-1-sampling). nil means "no
// operator setting; let userspace-dp use its default 0xff."
func (m *Manager) SetColdPathSampleMask(mask *uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.coldPathSampleMask = mask
}

// SetRxVlanParentQuarantined records whether the RX-VLAN audit has detached
// parentLinuxName because its RX tag-strip precondition could not be met.
// The link-refresh reconciler consults this state before attempting an XDP
// attach; clearing it is safe only after the audit has confirmed recovery.
func (m *Manager) SetRxVlanParentQuarantined(parentLinuxName string, quarantined bool) {
	if m == nil || parentLinuxName == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if quarantined {
		if m.rxVlanQuarantinedParents == nil {
			m.rxVlanQuarantinedParents = make(map[string]bool)
		}
		m.rxVlanQuarantinedParents[parentLinuxName] = true
		return
	}
	delete(m.rxVlanQuarantinedParents, parentLinuxName)
}

// RGPrimaryProvider reports whether this node is primary for rgID and
// whether that group is known (#15742). The userspace route builder uses
// it to HA-filter connected prefixes: a RETH unit's connected prefix on a
// peer-owned RG must not shadow the default on the non-owner, aligning
// the helper FIB with zebra (which withdraws the prefix with the VIPs).
type RGPrimaryProvider func(rgID int) (primary bool, known bool)

// SetRGPrimaryProvider wires the daemon's cluster-ownership source into
// the route builder. Nil clears it (tests / standalone pre-wiring).
func (m *Manager) SetRGPrimaryProvider(provider RGPrimaryProvider) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	wasWired := m.rgProviderWired
	m.rgPrimaryProvider = provider
	m.rgProviderWired = provider != nil
	if m.rgProviderWired && !wasWired {
		slog.Info("userspace: RG primary provider wired; clustered connected-prefix filtering is authoritative (#15919)")
	} else if !m.rgProviderWired && wasWired {
		slog.Warn("userspace: RG primary provider cleared; clustered snapshot builds are gated until it is rewired (#15919)")
	}
}

// SetHeldRGReleaseFunc wires the callback that withdraws the connected rows
// of RGs leaving the #18620 hold (helperActiveRGsLocked). Whichever path gets
// the helper to acknowledge a deactivation fires it: the demotion edge, the
// reconcile retry after a failed write, or a replay. Nil disables it.
func (m *Manager) SetHeldRGReleaseFunc(fn func(rgIDs []int)) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.heldRGReleaseFn = fn
}

// RGProviderWiredFor reports whether a snapshot build for cfg may rely
// on RG ownership verdicts (#15919). Standalone configs (no chassis
// cluster) never need a provider and always return true. Clustered
// configs require SetRGPrimaryProvider to have installed a non-nil
// provider; before that the daemon must not publish a clustered
// snapshot at all (its connected rows would carry no ownership
// evidence). A nil Manager never blocks builds.
func (m *Manager) RGProviderWiredFor(cfg *config.Config) bool {
	if m == nil || cfg == nil || cfg.Chassis.Cluster == nil {
		return true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rgProviderWired
}

// rgProviderWiredForLocked is RGProviderWiredFor for callers already
// holding m.mu — notably requestApplySnapshotPreparedLocked, the single
// apply_snapshot send site, which runs under m.mu on every publish
// path. It must never take the lock itself.
func (m *Manager) rgProviderWiredForLocked(cfg *config.Config) bool {
	if m == nil || cfg == nil || cfg.Chassis.Cluster == nil {
		return true
	}
	return m.rgProviderWired
}

// rgPrimaryNow snapshots the wired provider under m.mu, or nil. Callers
// must NOT already hold m.mu; m.mu-held callers use rgPrimaryNowLocked.
func (m *Manager) rgPrimaryNow() RGPrimaryProvider {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rgPrimaryNowLocked()
}

// rgPrimaryNowLocked is rgPrimaryNow for callers already holding m.mu —
// notably prepareSnapshotForApply's derived-section rebuild, which runs
// under m.mu on every publish path (#15939). It must never take the lock
// itself.
func (m *Manager) rgPrimaryNowLocked() RGPrimaryProvider {
	if m == nil {
		return nil
	}
	// #18559: route builders see a transfer pre-activation as local primacy.
	return m.routeRGPrimaryLocked()
}

const rstSuppressionRetryBackoff = 5 * time.Second

func shouldAttemptRSTSuppression(
	now time.Time,
	desiredV4 []netip.Addr,
	desiredV6 []netip.Addr,
	appliedV4 []netip.Addr,
	appliedV6 []netip.Addr,
	lastAttempt time.Time,
	lastInstallOK bool,
) bool {
	if lastAttempt.IsZero() {
		return true
	}
	if !slices.Equal(desiredV4, appliedV4) || !slices.Equal(desiredV6, appliedV6) {
		return true
	}
	if lastInstallOK {
		return false
	}
	return now.Sub(lastAttempt) >= rstSuppressionRetryBackoff
}

func New() *Manager {
	bpfShim := dataplane.New()
	bpfShim.SelectUserspaceXDPShimEntryProgram()
	m := &Manager{
		bpfShim:             bpfShim,
		expectedPolicyCount: -1,
		configuredMode:      ModeUserspaceCompat,
		haGroups:            make(map[int]HAGroupStatus),
		haWatchdogMapWrite:  bpfShim.UpdateHAWatchdog,
		haWatchdogIPCSynced: make(map[int]haWatchdogIPCSyncState),
		haDegradedCurrent:   make(map[int]haWatchdogIPCSyncState),
		haDegradedLastSent:  make(map[int]haWatchdogIPCSyncState),
	}
	m.publishHAWatchdogSnapshotLocked()
	return m
}

func (m *Manager) ApplyConfig(ctx context.Context, cfg *config.Config) (*dataplane.ApplyResult, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	compiled, err := m.Compile(cfg)
	if err != nil {
		var tailErr *PublishedSnapshotTailError
		if errors.As(err, &tailErr) {
			return m.LastApplyResult(), err
		}
		// Compile can fail after it has built the desired interface models,
		// e.g. when the helper cannot start or accept the snapshot. Preserve
		// those models for independent daemon reconciles such as networkd;
		// they are not a successful dataplane publication and must not replace
		// LastApplyResult's retained authority.
		return dataplane.ApplyResultFromCompileResult(compiled), err
	}
	return m.LastApplyResult(), nil
}

// ForwardingSupported reports whether a capability gate has disarmed transit
// forwarding, for #8447's xpf_dataplane_forwarding_supported metric.
//
// Reads the SAME field `desiredForwardingArmedLocked` gates on
// (`m.lastStatus.Capabilities.ForwardingSupported`), so the metric and the
// arm/disarm decision cannot disagree about why traffic stopped. A metric
// derived from a second copy of this state would be free to read healthy while
// the bindings were disarmed, which is the failure this exists to end.
//
// Note this is the CAPABILITY gate, not the HA arming decision below it: a
// standby node with capabilities intact reports true here while legitimately
// not forwarding. Distinguishing an intentional standby from a disarmed box is
// what the reasons list is for, and it is on `show chassis forwarding`.
func (m *Manager) ForwardingSupported() bool {
	view := m.helperStatusView.Load()
	return view != nil && view.Capabilities.ForwardingSupported
}

func (m *Manager) LastApplyResult() *dataplane.ApplyResult {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastApply.Clone()
}

func (m *Manager) RuntimeSessionDeltaSource() dpruntime.SessionDeltaSource {
	return runtimeSessionDeltaSource{manager: m}
}

func (m *Manager) Start(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	// #7409: arm the kernel-learned route import for every subsequent
	// snapshot build. This is the ONE production bring-up path for the
	// userspace dataplane (LegacyDataPlaneAdapter.Start delegates here), and
	// the import defaults to DISABLED precisely so that reaching this line is
	// the only way it can switch on — see EnableLearnedRouteImport in
	// routes.go for why a build-host-dependent default would be worse than
	// no feature at all.
	EnableLearnedRouteImport()
	return m.Load()
}

// AttachedXDPLinkCount forwards the daemon's kernel-truth XDP link census to
// the retained shim Manager. The count is a snapshot; callers must not treat
// it as a writer-maintained counter.
func (m *Manager) AttachedXDPLinkCount() int {
	if m == nil || m.bpfShim == nil {
		return 0
	}
	return m.bpfShim.AttachedXDPLinkCount()
}

// AttachedXDPIfindexes forwards the provenance-bearing kernel-truth XDP
// census to the retained shim Manager.
func (m *Manager) AttachedXDPIfindexes() []int {
	if m == nil || m.bpfShim == nil {
		return nil
	}
	return m.bpfShim.AttachedXDPIfindexes()
}

// WithAttachedXDPFence serializes armed-fence installation with XDP ownership
// changes in the retained shim Manager.
func (m *Manager) WithAttachedXDPFence(fn func([]int) error) error {
	if fn == nil {
		return nil
	}
	if m == nil || m.bpfShim == nil {
		return fn(nil)
	}
	return dataplane.WithAttachedXDPFence(m.bpfShim, fn)
}

// SetAttachedLinksObserver installs a wake-only callback on the retained shim.
// The callback carries no count; the daemon re-reads AttachedXDPLinkCount when
// woken, and its periodic tick remains the completeness guarantee.
func (m *Manager) SetAttachedLinksObserver(fn func()) {
	if m == nil || m.bpfShim == nil {
		return
	}
	m.bpfShim.SetAttachedLinksObserver(fn)
}

func (m *Manager) Link() dataplane.LinkController {
	return userspaceLinkController{manager: m}
}

func (m *Manager) HA() dataplane.HAController {
	return userspaceHAController{manager: managerHAOps{manager: m}}
}

func (m *Manager) Sessions() dataplane.SessionStore {
	return userspaceSessionStore{
		SessionStore: dataplane.NewDataPlaneSessionStore(NewLegacyDataPlaneAdapter(m)),
		source:       m.RuntimeSessionDeltaSource(),
	}
}

func (m *Manager) SessionDeltas() dpruntime.SessionDeltaSource {
	return m.RuntimeSessionDeltaSource()
}

func (m *Manager) Telemetry() dataplane.Telemetry {
	return dataplane.NewDataPlaneTelemetry(NewLegacyDataPlaneAdapter(m))
}

func (m *Manager) recordApplyResultLocked(result *dataplane.ApplyResult, caps UserspaceCapabilities, generation uint64) {
	if result == nil {
		return
	}
	result.Capabilities = dataplane.Capabilities{
		ForwardingSupported: caps.ForwardingSupported,
		UnsupportedReasons:  append([]string(nil), caps.UnsupportedReasons...),
	}
	result.Generation = generation
	m.lastApply = result.Clone()
}

// EventStream returns the event stream instance, or nil if not available.
func (m *Manager) EventStream() *EventStream {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.eventStream
}

// XSKBoundNotified reports whether the OnXSKBound callback has already fired.
// The daemon uses this to distinguish first applyConfig (defer IPVLAN) from
// subsequent calls (reconcile normally).
func (m *Manager) XSKBoundNotified() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.xskBoundNotified
}

func (m *Manager) SetOnXSKBound(fn func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.OnXSKBound = fn
}

// Mode returns the current active dataplane runtime mode. It is LOCK-FREE
// (#18711): the daemon's demotion path calls it (injectBlackholeRoutes ->
// userspaceDataplaneActiveFor) before its bounded rg_active write, and mu's
// holders can sit in 3 s round trips against a wedged helper, so taking mu
// here delayed each RG's demotion behind the previous RG's abandoned write.
// The zero value is ModeEBPFOnly, as for the field, so a manager that never
// applied a status reads the same as before.
func (m *Manager) Mode() DataplaneMode {
	return DataplaneMode(m.modeSnapshot.Load())
}

// setModeLocked is the ONLY writer of mode, and publishes it to the lock-free
// Mode() (#18711). Caller holds mu.
func (m *Manager) setModeLocked(md DataplaneMode) {
	m.mode = md
	m.modeSnapshot.Store(int32(md))
}

// SetConfiguredMode sets the user-configured desired dataplane mode.
// The active mode is computed in applyHelperStatusLocked based on runtime
// state and may differ from the configured mode.
func (m *Manager) SetConfiguredMode(mode DataplaneMode) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.configuredMode = mode
}

func (m *Manager) SessionSyncSweepProfile() (bool, time.Duration, time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil {
		return false, 0, 0
	}
	if !m.lastStatus.Enabled || !m.lastStatus.ForwardingArmed || !m.lastStatus.Capabilities.ForwardingSupported {
		return false, 0, 0
	}
	// Userspace forwarding already streams authoritative open/close deltas, so
	// the walk is not the primary path; slow it from the 1s cadence that was
	// tuned for the eBPF session tables.
	//
	// #7842: this used to say "keep a periodic refresh for long-lived flows",
	// which the sweep does NOT do and structurally cannot. Its filter is
	// `val.Created >= s.lastSweepTime` (`cluster/sync_conn_sweep.go`), so it
	// only ever queues sessions created SINCE the last sweep; a long-lived flow
	// has `Created < threshold` and is never re-sent. That file says so itself:
	// "every session that existed before the sweep started is permanently
	// invisible to it". The sentence mattered because it was cited as the
	// justification for narrowing the walk to a refresh it was never doing.
	//
	// What the walk IS: the recovery path for a `queueMessage` send-queue
	// overflow. That branch arms `syncBackfillNeeded`, whose only consumers are
	// in the sweep, and an overflowing sweep declines to advance
	// `lastSweepTime` so the next one replays the same window. Both the delta
	// stream and the sweep queue through that one bounded channel, so this is
	// the repair for a DROPPED DELTA, not merely a second copy of one.
	//
	// The `enabled` bool below is NOT an on/off switch for the sweep --
	// `sweepIntervalsForDataPlane` consults it only to decide whether to adopt
	// these intervals, and false falls through to the 1s/10s defaults.
	return true, 15 * time.Second, 60 * time.Second
}

func (m *Manager) Load() error {
	m.mu.Lock()
	m.ingressFastInitialized = false
	m.localBloomSynced = false
	m.mu.Unlock()
	if m.bpfShim == nil {
		return nil
	}
	return m.bpfShim.LoadUserspaceShim()
}

func (m *Manager) Close() error {
	// #8526: cut any in-flight control round trip BEFORE taking m.mu. Both
	// stop paths below block on a mutex that another goroutine may be holding
	// across a control round trip whose reachable deadline is 67s — 3.35x the
	// unit's TimeoutStopSec. Cutting first lets this acquisition complete
	// inside the stop budget instead of being resolved by systemd's SIGKILL.
	// Ordering is the whole mechanism: moving either call below the Lock makes
	// it unreachable exactly when it is needed.
	//
	// cutInFlightControlIO, not BeginControlShutdown: neither of these methods
	// is reliably terminal for the Manager (the bootstrap rollback tears down
	// and reuses the object), so they must not latch the shutdown ceiling. See
	// control_shutdown_8526.go.
	m.cutInFlightControlIO()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked()
	m.clearBindingIfindexViewLocked()
	m.clearGreTxSeqCacheLocked()
	m.ingressFastInitialized = false
	m.localBloomSynced = false
	if m.bpfShim == nil {
		return nil
	}
	return m.bpfShim.Close()
}
func (m *Manager) Teardown() error {
	m.cutInFlightControlIO()
	m.mu.Lock()
	m.stopLocked()
	m.clearBindingIfindexViewLocked()
	m.clearGreTxSeqCacheLocked()
	m.ingressFastInitialized = false
	m.localBloomSynced = false
	shim := m.bpfShim
	nj := m.nicJournal
	m.mu.Unlock()

	var err error
	if shim != nil {
		err = shim.Teardown()
	}
	if nj != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		nj.RestoreAllOnShutdownContext(ctx)
		cancel()
	}
	return err
}

// StopHelperForReset stops the helper process without releasing BPF handles,
// for factory reset after a successful wipe (#10769 d05-F6): the helper's
// final state write must land before the reset sweeps and verifies its
// output, and the RPC success must not precede that verification. Unlike
// Close/Teardown this leaves BPF state alone (the process stop that follows
// still runs the full teardown, whose stopLocked is a no-op once proc is
// nil). Idempotent: stopping an already-stopped helper is a no-op.
func (m *Manager) StopHelperForReset() {
	m.cutInFlightControlIO()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked()
}

// SetDeferWorkers tells the manager to skip worker startup during the next
// Compile(). Workers will be started on the first NotifyLinkCycle() instead.
// Use this when RETH MAC programming will follow Compile() — avoids the
// double-bind that causes EBUSY on mlx5 zero-copy queues.
func (m *Manager) SetDeferWorkers(v bool) {
	m.mu.Lock()
	m.deferWorkers = v
	m.mu.Unlock()
}

// ArmCoverageSummary forwards the #7191 arm-coverage proof from the bpf shim so
// the daemon can gate on per-interface attach coverage. The userspace manager
// holds no coverage state of its own — one source, per #7191.
func (m *Manager) ArmCoverageSummary() (uncovered, total int, ran, seen bool) {
	if m == nil || m.bpfShim == nil {
		return 0, 0, false, false
	}
	return m.bpfShim.ArmCoverageSummary()
}

// publishXSKLivenessProvenLocked updates the lock-free XSK-liveness mirror
// from the current manager state (#19118). Caller holds m.mu.
func (m *Manager) publishXSKLivenessProvenLocked() {
	if m == nil {
		return
	}
	m.xskLivenessProvenAtomic.Store(
		m.proc != nil &&
			m.proc.Process != nil &&
			m.publishedSnapshot != 0 &&
			m.xskLivenessProven &&
			!m.xskLivenessFailed,
	)
}

// XSKLivenessProven reports whether a live userspace helper with a published
// snapshot has proven its XSK liveness gate without failure (#19118). Lock-free
// (reads xskLivenessProvenAtomic, never takes m.mu); a nil manager reports
// false (fail-closed).
func (m *Manager) XSKLivenessProven() bool {
	if m == nil {
		return false
	}
	return m.xskLivenessProvenAtomic.Load()
}
