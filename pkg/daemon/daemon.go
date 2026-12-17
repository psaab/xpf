// Package daemon implements the xpf daemon lifecycle.
package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/bmp"
	"github.com/psaab/xpf/pkg/clockskew"
	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/clusterfailover"
	"github.com/psaab/xpf/pkg/coalesce"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/dhcp"
	"github.com/psaab/xpf/pkg/dhcprelay"
	"github.com/psaab/xpf/pkg/dhcpserver"
	"github.com/psaab/xpf/pkg/eventengine"
	"github.com/psaab/xpf/pkg/feeds"
	"github.com/psaab/xpf/pkg/flowexport"
	"github.com/psaab/xpf/pkg/forwarding"
	"github.com/psaab/xpf/pkg/frr"
	"github.com/psaab/xpf/pkg/fsatomic"
	"github.com/psaab/xpf/pkg/geoip"
	"github.com/psaab/xpf/pkg/grpcapi"
	"github.com/psaab/xpf/pkg/ipmon"
	"github.com/psaab/xpf/pkg/ipsec"
	"github.com/psaab/xpf/pkg/k8s"
	"github.com/psaab/xpf/pkg/lb"
	"github.com/psaab/xpf/pkg/lldp"
	"github.com/psaab/xpf/pkg/logging"
	"github.com/psaab/xpf/pkg/natpoolalarm"
	"github.com/psaab/xpf/pkg/networkd"
	"github.com/psaab/xpf/pkg/nfqueue"
	xnft "github.com/psaab/xpf/pkg/nftables"
	"github.com/psaab/xpf/pkg/pcp"
	"github.com/psaab/xpf/pkg/ra"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/psaab/xpf/pkg/rpm"
	"github.com/psaab/xpf/pkg/scheduler"
	"github.com/psaab/xpf/pkg/snmp"
	"github.com/psaab/xpf/pkg/tailscale"
	"github.com/psaab/xpf/pkg/upgrade"
	"github.com/psaab/xpf/pkg/vrrp"
)

// Options configures the daemon.
type Options struct {
	ConfigFile string
	// APIAuthArchiveMigrationDir explicitly opts an xpf-owned local archive
	// root into legacy api-auth cleanup. Production supplies only its default
	// local archive path; tests/custom users leave it empty or inject a temp dir.
	APIAuthArchiveMigrationDir string
	NoDataplane                bool   // set to true to run without a dataplane (config-only mode)
	APIAddr                    string // HTTP API listen address (empty = disabled)
	GRPCAddr                   string // gRPC API listen address
	Version                    string // build version for the config DB compatibility envelope
	// #1620: cold-path latency histogram sample mask. nil pointer ⇒
	// userspace-dp uses default 0xff (1-in-256). Non-nil pointer ⇒
	// the operator explicitly set --cold-path-sample-mask (and, if
	// the value is 0, also --enable-cold-path-1-in-1-sampling). The
	// daemon forwards this verbatim to userspace-dp via the
	// `cold_path_sample_mask` field on ConfigSnapshot.
	ColdPathSampleMask *uint64
	// #19808: optional Unix domain socket path for local CNI plugin REST API.
	CNISocket string
	// #20040: optional persisted CNI port inventory path (defaults to cni-ports.json
	// beside CNISocket when CNISocket is configured).
	CNIStatePath string
	// #19808: optional Kubernetes API reconciler config (nil = disabled unless XPF_K8S_ENABLED=1).
	K8sConfig *k8s.ReconcilerConfig
}

// defaultConfigFile is the appliance config path used when -config is unset.
const defaultConfigFile = "/etc/xpf/xpf.conf"

// nodeIDFile is the path to the cluster node ID file.
// If this file exists and contains a valid integer (0 or 1), the daemon
// runs in cluster mode with ${node} variable expansion. If the file does
// not exist, the daemon runs in standalone mode.
const nodeIDFile = "/etc/xpf/node-id"

// dpSlot is the immutable publication payload for Daemon.dpCell (#2114):
// the runtime dataplane interface value, frozen at Store time so a reader
// observes either no dataplane or the full (type, data) pair — never a
// torn multiword interface read.
type dpSlot struct{ v dataplane.RuntimeDataPlane }

// clusterCommsEpoch owns joins for work launched by one communications
// generation. The pointer is published and captured under clusterCommsMu;
// Adds for either group happen under the same lock before workers start.
type clusterCommsEpoch struct {
	generation       uint64
	constructorWG    sync.WaitGroup
	fabricPopulateWG sync.WaitGroup
}

// Daemon is the main xpf daemon.
type Daemon struct {
	opts  Options
	store *configstore.Store

	// feedHistoryMu fences history callbacks across zeroize. Once a wipe has
	// succeeded, feedHistoryWipeSucceeded keeps the fence sticky even if a
	// later same-process reset attempt fails before daemon shutdown.
	feedHistoryMu            sync.Mutex
	feedHistoryFenced        bool
	feedHistoryWipeSucceeded bool

	// #19579: RFC 7854 BMP provenance receiver & intent-based forwarding groups.
	bmpReconcileMu   sync.Mutex
	bmpMu            sync.Mutex
	bmpSrv           *bmp.Server
	bmpCfg           *config.BMPConfig
	bmpErr           string
	bmpGen           uint64
	bmpShuttingDown  atomic.Bool
	bmpRetryCancel   context.CancelFunc
	bmpRetryDone     chan struct{}
	bmpRetryWake     chan struct{}
	bmpRetryInterval time.Duration
	bmpListenFn      func(bmp.Config) (*bmp.Server, error)
	fwdMgrOnce       sync.Once
	fwdMgr           atomic.Pointer[forwarding.Manager]

	// #20174: async non-blocking HA peer LB health-agent replication worker.
	lbSyncMu           sync.Mutex
	lbAgentImportCh    chan lbAgentImportBatch
	lbAgentSendNudgeCh chan struct{}
	lbSyncCancel       context.CancelFunc
	lbSyncDone         chan struct{}
	lbSyncShuttingDown atomic.Bool

	// #19808: CNI ephemeral port manager, NIC crash-recovery journal, K8s reconciler.
	cniMgrOnce           sync.Once
	cniMgr               *daemonCNIPortManager
	cniUnixMu            sync.Mutex
	cniUnixCancel        context.CancelFunc
	cniUnixDone          chan struct{}
	nicJournalMu         sync.Mutex
	nicJournalOpts       dpuserspace.NICJournalOptions
	nicJournal           *dpuserspace.NICJournalController
	k8sMu                sync.Mutex
	k8sPolicyApplyMu     sync.Mutex
	k8sServiceSyncMu     sync.Mutex
	k8sReconciler        *k8s.Reconciler
	k8sLastSnapshot      k8s.ReconcileSnapshot
	k8sLastPolicyStanzas string
	k8sLastPolicyOverlay *K8sPolicyOverlay
	k8sLastServiceGroups []k8s.ServiceBackendGroup
	k8sOwnedVIPs         map[string]struct{}
	k8sVIPOwner          map[string]k8sServiceOwner
	k8sLBHBCancel        context.CancelFunc
	k8sLBHBDone          chan struct{}
	k8sPolicyHook        func(*k8s.CompiledState, string)
	k8sPolicyApplier     func(*k8s.CompiledState, *K8sPolicyOverlay, string) error
	k8sServiceHook       func([]k8s.ServiceBackendGroup)

	// pendingRenameApplies is keyed by the monotonic promoted active
	// generation. A failed apply keeps its exact ancestry available for retry;
	// a later promotion has a different key even if its text is identical.
	pendingRenameMu      sync.Mutex
	pendingRenameApplies map[uint64]pendingRenameApply
	// fatalCh carries a condition that must END the daemon rather than be
	// logged and survived (#8233). Buffered so the reporting goroutine never
	// blocks, and single-shot: the first fatal wins and later ones are dropped,
	// since the shutdown they trigger is already under way.
	//
	// Today the only producer is the gRPC supervisor giving up on a management
	// port another xpfd holds. It is a channel rather than a direct cancel so
	// the REASON reaches Run and becomes the process exit status — a bare
	// cancel is indistinguishable from a SIGTERM, and "the daemon exited
	// because a duplicate was running" is exactly the fact an operator needs.
	fatalCh chan error
	// dpCell is the #2114 single synchronized publication point for the
	// runtime dataplane. A nil cell means no dataplane (NoDataplane mode,
	// a retired-backend construction failure, or an arm-failure
	// teardown). Every ACQUISITION goes through dataplane() /
	// setDataplane(); the same atomic.Pointer publication idiom as
	// natPoolAlarm (#2116) below. The plain interface field this replaces
	// raced the bootstrap-exit `d.dp = nil` writer against the
	// forwarding-status sampler, the HA watcher chain, and the recovered
	// commit-confirmed rollback timer (#2114).
	//
	// The cell is a PUBLICATION protocol, not a LIFETIME one. It does not
	// stop an acquired handle from outliving its publication, and it does
	// not un-publish a backend that Teardown() has detached (the
	// commit-confirmed rollback deliberately keeps the torn-down object
	// here so a corrected commit re-arms it — #6741 owns that window).
	// The three operator-facing management servers therefore receive
	// liveDataPlane (daemon_dp_live.go), which re-reads this cell per
	// call, instead of a startup snapshot of the handle; cluster
	// SessionSync is the sole deliberate capture-once consumer and the
	// userspace event-stream loop re-resolves per tick (rationale in
	// daemon_dp_live.go and pkg/daemon/README.md).
	dpCell atomic.Pointer[dpSlot]

	// dataplaneArmed is the #5275 arm state: true ONLY while the runtime
	// dataplane has been proven to have STARTED (rt.Start /
	// LoadUserspaceShim returned nil) in this daemon's lifetime. It is the
	// predicate the kernel transit-forwarding gate keys off — see
	// daemon_transit_gate.go for the full contract, the two knobs it owns,
	// and why an unarmed node must not route transit.
	//
	// Deliberately SEPARATE from dpCell: the cell answers "is a backend
	// published", which is not the same question. A backend is published
	// before Start is attempted, and the commit-confirmed rollback keeps a
	// torn-down backend published on purpose (#6741), so a non-nil cell is
	// not proof of an armed forwarding path.
	dataplaneArmed atomic.Bool
	// dataplaneDisarmOrigin records why dataplaneArmed is currently false
	// (#19118). Cleared to dataplaneDisarmNone whenever the dataplane arms, and
	// stamped under transitGateMu on every disarm transition. Only an
	// apply-stage arm-coverage failure (dataplaneDisarmApplyCoverage) is
	// eligible for apply-boundary re-arm; boot/Start failures, deliberate
	// not-armed states, and rxvlan-audit quarantines remain strictly one-way
	// until their own owning boundary acts.
	dataplaneDisarmOrigin atomic.Uint32
	// bondGhostReapDone latches after this process's first interface
	// reconcile so the #16587 untracked peer-fabric ghost reap runs only
	// in the upgrade window, never on every commit.
	bondGhostReapDone atomic.Bool
	// transitGateOwned latches kernel-transit ownership once the appliance
	// marker, committed config, or a successful dataplane arm establishes it.
	// It stays true for this daemon lifetime so a first-commit rollback that
	// clears EverCommitted still closes transit before detaching the dataplane.
	transitGateOwned atomic.Bool
	// transitGateMu serializes every sysctl/barrier actuation with the periodic
	// kernel-truth census. A wake callback can arrive from any dataplane writer,
	// while the tick is the completeness guarantee for writers no observer sees.
	transitGateMu sync.Mutex
	// memberShim is the #19140 RETH member-shim debt producer's episode
	// state. Guarded by transitGateMu.
	memberShim          memberShimTracker
	transitGateWakeOnce sync.Once
	transitGateWake     chan struct{}

	// #9506 S4 permit/queue authority. The pointer is initialized before
	// background loops start and retained until Run's joined shutdown.
	ipsecS4 *ipsecSupervisor
	// #10484 D11 attestation is daemon-owned so final ledger survives runtime
	// teardown and authority restoration.
	d11Ledger *nfqueue.D11AttestationLedger
	d11Armer  *nfqueue.D11AttestationArmer
	// #9506 S5 capture actor and staged generation. The mutex protects
	// provider/reconcile publication while queue receive loops remain lock-free.
	// Publication serializes current-runtime sampling with authority locking.
	ipsecCaptureMu                       sync.Mutex
	ipsecCapturePublishMu                sync.Mutex
	ipsecCapture                         *ipsecCaptureRuntime
	ipsecCaptureStaged                   *ipsecCaptureRuntime
	ipsecCaptureStagePending             bool
	ipsecCaptureRemovalPending           atomic.Bool
	ipsecCaptureAuthorityRevision        atomic.Uint64
	ipsecCaptureStageGeneration          uint64
	ipsecCaptureSnapshotLandedGeneration uint64
	// ipsecCaptureKernelOrphaned (#14696): a guarded/actor failure
	// retained kernel quarantine/divert tables while the runtime
	// pointers were cleared via restore(nil). Guarded by ipsecCaptureMu.
	ipsecCaptureKernelOrphaned bool
	ipsecOverlay               atomic.Pointer[xnft.HostInputFenceOverlay]
	ipsecOverlayAcked          atomic.Pointer[xnft.HostInputFenceOverlay]
	ipsecOverlayRetry          atomic.Pointer[ipsecOverlayRetryState]
	ipsecTopologyDirty         atomic.Bool
	ipsecTopologySubscribed    atomic.Bool

	// --- always-on transit-gate link watcher (#9848) ---
	// The watcher has its own subscription seam so it remains independent of
	// the SNMP-gated link-state monitor. nil means the production netlink
	// subscription; tests inject a channel that can model ENOBUFS closure.
	transitGateLinkSubscribe func(ch chan<- netlink.LinkUpdate, done <-chan struct{}, onErr func(error)) error
	// Zero means nlWatchBackoffDefault (2s).
	transitGateLinkResubBackoff time.Duration
	// rssKeyReapplier tracks RSS-configured data interfaces and re-applies the
	// cached per-boot RSS hash key on netdev re-registration via the existing
	// transit-gate RTNL link watch (#19097). Lazily initialized via
	// rssKeyReapplier() so zero-value Daemon structs in unit tests work safely.
	rssKeyReapplierOnce sync.Once
	rssKeyReapplierInst *dataplane.RSSKeyReapplier
	// flowSteering owns the hardware ethtool -N / ntuple elephant-flow RX-ring
	// balancer for multi-worker userspace-dp interfaces. Lazily initialized on
	// first reconcileFlowSteering and torn down on daemon shutdown.
	flowSteeringMu      sync.Mutex
	flowSteering        *flowSteeringBalancer
	flowSteeringStopped bool
	// ipsecTopologyLinkSubscribe is the IPsec topology owner's seam;
	// nil uses defaultIpsecTopologyLinkSubscribe (#17064).
	ipsecTopologyLinkSubscribe func(ch chan<- netlink.LinkUpdate, done <-chan struct{}, onErr func(error)) error

	// #9239: whether the LAST DHCP lease-change pass saw a delegated prefix
	// mapped to an RA interface.
	//
	// The recompile predicate asks `len(DelegatedPrefixesForRA()) > 0`, and the
	// lease-change callback runs AFTER commitLease has already deleted a
	// withdrawn prefix. So the post-state of "the last PD was just withdrawn"
	// and "this box never had one" is the same empty set, and the one event
	// that most needs a re-apply is the one that reads as needing none.
	//
	// Remembering the previous pass makes the TRANSITION visible. It is written
	// only by onDHCPAddressChange, which runs once per lease-change event, so
	// the predicate itself stays pure and testable.
	//
	// A config commit that removes the DHCPv6 client can leave this true with
	// no callback to clear it; the cost is one conservative full apply on the
	// next lease change, which then clears it. Erring toward an extra apply is
	// the right direction here — the failure it guards is a box advertising a
	// prefix upstream has withdrawn.
	pdForRAPresent atomic.Bool

	// #7437 route-listener observability. The PAIR is the point: marks counts
	// kernel route events that warranted a refresh, republishes counts the
	// coalesced actuations, and marks >> republishes is the evidence that
	// coalescing is working. Neither alone answers "is the listener alive and
	// is it bounded?" — which is the question an operator has today with no
	// way to ask it, and the reason #7409's staleness window went unnoticed
	// long enough to need #7437.
	routeListenerMarks atomic.Uint64
	// routeListenerErrors counts netlink subscription errors (#8915). Each one
	// forces a coalescer mark, because the bounded update channel means an
	// overflow drops the only refresh edge the daemon has.
	routeListenerErrors atomic.Uint64
	routeListenerLoop   atomic.Pointer[coalesce.Loop]
	// routeListenerPending preserves urgent refresh requests that arrive before
	// the route listener loop is installed during startup.
	routeListenerPending atomic.Bool
	// routeListenerCarveoutDirty records whether a main-table route event
	// overlapping an admitted next-table leak (or a subscription gap/error)
	// occurred since the last carve-out reconciliation (#19426). Non-main and
	// non-overlapping events still refresh the helper FIB without triggering a
	// main-table carve-out dump/reconcile.
	routeListenerCarveoutDirty atomic.Bool
	// clusterNull0Retry tracks bounded retry state and registration ownership
	// for #19081 cluster-Null0 RIB provenance verification.
	clusterNull0Retry clusterNull0RetryState19081
	// routingApplyEpoch is bumped on every applyPolicyRoutingRules pass under
	// applySem (#19426) so an out-of-lock PrepareNextTableCarveouts cannot
	// reconcile a stale plan across a same-pointer routing re-apply.
	routingApplyEpoch atomic.Uint64

	// #7194: last session-delta schema fingerprint advertised by the RUNNING
	// helper, recorded from the ProcessStatus that DrainSessionDeltas returns.
	// 0 == never observed / helper predates the field, which
	// CompareSessionDeltaSchema treats as unknown-and-deferred.
	//
	// It is read on the delta consumption chokepoint, so a helper whose delta
	// schema is not this binary's cannot install records whose zeros mean
	// "field not carried" rather than "no value".
	userspaceDeltaSchemaFP atomic.Uint64
	// userspaceDeltaSchemaLogged dampens the mismatch warning to once per
	// episode. Fail-closed must be LOUD, but a per-batch log at 100ms drain
	// cadence would flood the ring buffer and bury the one line that matters
	// (the #4958 hot path runs this per batch).
	userspaceDeltaSchemaLogged atomic.Bool
	// userspaceDeltaSchemaWithheld counts delta batches refused by the #7194
	// gate. Withholding silently would replace a silent zero-fill with a
	// silently dead HA sync, which is worse; this is the observable.
	userspaceDeltaSchemaWithheld atomic.Uint64
	// #9631: session-delta opens/updates dropped while the HA sync peer is
	// down. The reconnect path's authoritative reconciliation normally
	// re-derives live sessions (cold-prime bulk is the normal authoritative
	// path), but this counter alone does not prove that reconciliation
	// completed; answering them not-ready instead queues one pending frame per
	// delta and storms the event stream on the 4096 cap for the whole outage.
	// Closes are NOT counted here: they fall through to the normal queue path
	// and journal for replay like the drain fallback's. Surfaced via
	// UserspaceDeltaPeerDownDroppedCount.
	userspaceDeltaPeerDownDropped atomic.Uint64
	// #9631: monotonic, lock-free warning deadline for peer-down shedding.
	// Keep the full time.Time (including its monotonic reading) so a wall-clock
	// step cannot turn a sustained outage into warning churn.
	userspaceDeltaPeerDownWarn userspaceWarnThrottle
	// #9631: helper FullResync resyncs shed while the peer is down — wire
	// barriers plus refusal-triggered resyncs (gap/decode paths invoke the
	// callback directly). Each shed barrier latches
	// userspaceFullResyncOwedWhileDown for post-reconnect repayment instead
	// of wedging the pending queue head. Surfaced via
	// UserspaceFullResyncPeerDownDroppedCount.
	userspaceFullResyncPeerDownDropped atomic.Uint64
	// #9631/F4: connected-state readiness gaps are visible but dampened.
	userspaceFullResyncWarn userspaceWarnThrottle
	// #9631: a FullResync shed while down is owed a repayment export once
	// the peer reconnects. Process restart clears this in-memory latch; the
	// cold-start bulk is an authoritative, broader recovery window that also
	// reconciles stale receiver entries, rather than the same paced export.
	userspaceFullResyncOwedWhileDown atomic.Bool
	// #15217: fallback drains whose helper response carried deltas together
	// with a status-apply error. The deltas are consumed by the helper and
	// queued before the error propagates, so the count is an observability
	// signal for the status divergence, not a loss count. Surfaced via
	// UserspaceDeltaDrainStatusErrorCount.
	userspaceDeltaDrainStatusErrors atomic.Uint64
	userspaceDeltaDrainStatusWarn   userspaceWarnThrottle

	networkd *networkd.Manager
	routing  *routing.Manager
	frr      *frr.Manager
	ipsec    *ipsec.Manager
	// ipsecInitiateFn overrides the swanctl initiate call. Test seam only
	// (#9139); nil in production. See Daemon.ipsecInitiate.
	ipsecInitiateFn func(name string) error
	// ipsecSAIndex caches the #9511 SA name index per active config, so a
	// takeover wave does not re-render every VPN once per redundancy group.
	ipsecSAIndex atomic.Pointer[ipsecSAIndexCache]
	// ipsecSAIndexMu serialises cache MISSES in cachedIPsecSANameIndex, so
	// the per-RG re-initiate goroutines of one takeover wave build and warn
	// once instead of once each. Leaf lock: it is taken only there, and
	// while it is held only store.mu (read) and slog handler locks are taken.
	ipsecSAIndexMu sync.Mutex
	// ipsecLoadedCfg is the config whose IPsec section strongSwan has actually
	// LOADED from this process (#9511), recorded by applyIPsecTracked. HA IPsec
	// attribution reads it rather than the promoted config, because a failed
	// render or reload leaves the previous generation loaded. Nil until the
	// first successful load in this process.
	ipsecLoadedCfg atomic.Pointer[config.Config]
	// ipsecAttribution is the config the latest HA IPsec attribution pass resolved
	// (#9641), so the SA index cache can tell a current pass from a stale one without
	// asking charon again (isCurrentIPsecAttribution).
	ipsecAttribution atomic.Pointer[config.Config]
	// ipsecGeneration caches the retained generation charon's marker last named
	// (#9641), so a takeover wave recompiles an older generation once.
	ipsecGeneration atomic.Pointer[ipsecGenerationCache]
	// ipsecGenerationNote is the attribution outcome the last pass logged (#9641),
	// so a takeover wave logs a changed outcome once rather than once per RG.
	ipsecGenerationNote atomic.Pointer[string]
	// ipsecWritten lists the generations this process most recently wrote into the
	// swanctl file (#9641), newest first, at most ipsecWrittenMax. A commit-confirmed
	// rollback drops the rolled-back tree from the store, yet charon keeps running it
	// if the rollback's own reload fails.
	ipsecWritten atomic.Pointer[[]ipsecGenerationCache]
	// ipsecLastLoaded pins the generation this process last LOADED successfully
	// (#9641). A run of failed writes can push it out of ipsecWritten while charon
	// still runs it.
	ipsecLastLoaded atomic.Pointer[ipsecGenerationCache]
	// ipsecApplyActive and ipsecApplySeq bracket applyIPsecTracked (#9641).
	// Attribution trusts charon's marker only when no apply was running as its pass
	// started and none started or finished before the pass ended.
	ipsecApplyActive atomic.Int32
	ipsecApplySeq    atomic.Uint64
	// ipsecApplyMu serializes applyIPsecTracked across commits, DHCP lease
	// rebinds, factory-reset clear, and HA RG ownership transitions (#19272)
	// so concurrent callers never race on xpf.conf writes or swanctl --load-all.
	ipsecApplyMu            sync.Mutex
	ipsecLastAppliedCfg     *config.Config
	ipsecLastAppliedPassive map[string]bool
	ipsecLastAppliedValid   bool
	ipsecPeerFailover       ipsecPeerFailoverState
	// ipsecActiveNamesFn overrides the swanctl active-SA read. Test seam only
	// (#9139); nil in production. See Daemon.ipsecActiveNames — it exists so
	// the ADVERTISE GATE'S CALL SITE is observable, not just the gate function.
	ipsecActiveNamesFn func() ([]string, error)
	// ipsecTerminateFn overrides the swanctl terminate call. Test seam only
	// (#15194); nil in production. See Daemon.ipsecTerminate.
	ipsecTerminateFn func(name string) error
	// ipsecRGOwnershipEpochs tracks per-RG ownership epochs (#16820).
	// Every promotion/demotion edge bumps the epoch for that RG; a
	// demotion sweep captures the epoch at launch and re-checks it (plus
	// !IsLocalPrimary) immediately before each terminate, so a sweep
	// still running when the RG fails back cannot terminate the SA
	// the now-primary node just re-initiated. Guarded by
	// ipsecRGEpochMu; lazily initialised so zero-value Daemons work.
	ipsecRGEpochMu         sync.Mutex
	ipsecRGOwnershipEpochs map[int]uint64
	ra                     *ra.Manager
	dhcp                   *dhcp.Manager
	// dnsBootDone gates the #1715 DNS boot policy. It is false during the
	// single boot-time applyConfig (which runs before DHCP clients start,
	// so the lease set is empty) and set true immediately after. While
	// false, an empty DNS merge only repairs a dangling/stub/missing
	// /etc/resolv.conf and never clobbers a pre-existing good file; once
	// true, an empty merge is a declarative "clear DNS" (deleting all
	// `name-server` / expiring the last lease clears the file). Written
	// once after the boot apply and read only under applySem in
	// reconcileDNSLocked.
	dnsBootDone bool

	// reconcileDNSFn overrides the DNS reconcile (#6792). Nil means the real
	// one. It exists so a test can drive the REAL applyTailReconciles and prove
	// a DNS failure reaches the commit result — before #6792 that error could
	// not propagate at all, and the per-function cells stay green if the join
	// is removed again.
	reconcileDNSFn func(*config.Config, bool) error
	// dhcpServer is an INTERFACE, not *dhcpserver.Manager (#9349), so a test
	// can drive applyServicesReconcile and assert on the config that actually
	// reaches the applier. Production assigns dhcpserver.New().
	dhcpServer dhcpApplier
	// ddns is the always-on DHCP dynamic-DNS manager (#1387 inc-2). It is
	// constructed UNCONDITIONALLY at daemon start (plan §4.2) — even when
	// DDNS is disabled — so an enabled→disabled commit always has a running
	// loop to withdraw the records it published. The reconcile loop is
	// file-I/O + DNS-network only (no control-socket calls), gated to the
	// HA-active node, and nudged on commit + MASTER transition.
	ddns *dhcpserver.DDNSManager
	// #19582: RFC 6887 PCP v2 server lifecycle and dataplane backend.
	pcpMu                 sync.Mutex
	pcpShuttingDown       atomic.Bool
	pcpSrv                *pcp.Server
	pcpLn                 *pcp.Listener
	pcpBackend            *daemonPCPBackend
	pcpBindingsKey        string
	pcpDesiredBindings    int
	pcpFailedBindings     int
	pcpUnresolvedBindings int
	pcpStartupAnnounced   bool
	pcpIfIndexFn          func(dev string) (uint16, bool)
	pcpHASync             pcpHASyncState
	// #19581: CGNAT RFC 8158 attribution logging & HA PBA lease sync lifecycle.
	cgnatMu               sync.Mutex
	cgnatShuttingDown     atomic.Bool
	cgnatActivePools      atomic.Bool
	pbaLastSyncNonEmpty   atomic.Bool
	natAttrExporter       *flowexport.NATAttributionExporter
	cgnatLoopCancel       context.CancelFunc
	cgnatLoopDone         chan struct{}
	pbaImportCh           chan pbaImportBatch
	pbaSyncNudgeCh        chan struct{}
	cgnatNowFn            func() time.Time
	pbaExportSyncLeasesFn func() ([]dpuserspace.PBABlockSyncWire, error)
	pbaQueueSyncLeasesFn  func([]dpuserspace.PBABlockSyncWire) error
	// ddnsReconcileNowCh nudges the DDNS reconcile loop for an immediate
	// pass (config commit / VRRP MASTER takeover). Buffered depth 1 +
	// non-blocking send: coalesces a burst into one pending wakeup.
	ddnsReconcileNowCh chan struct{}
	// ddnsReconcileInFlight is the no-freeze guard for the DDNS loop: a
	// reconcile pass runs in a guarded goroutine (mirrors the neighbor
	// loop) so a hung DNS server can never wedge the loop or starve the
	// nudge channel.
	ddnsReconcileInFlight atomic.Bool
	// ddnsResetMu serializes launch of DDNS reconcile passes, DHCP lease
	// pre-seeding, and asynchronous DHCP applies (shared RLock) with
	// factory-reset quiescing and wipe verification (exclusive Lock). Once
	// resetting is set and the exclusive lock has been acquired, no new writer
	// can race withdrawal or file erasure, while an in-flight async pre-seed
	// cannot block concurrent HA DHCP enqueues or DDNS reconciles (#19268).
	ddnsResetMu sync.RWMutex
	// surfaceA groups the always-on Surface A (router/interface-address) DDNS
	// manager plus its reconcile-supervision + per-warning-dedup state. This is
	// increment 5 of the #4407 Daemon god-struct decomposition — pure field
	// grouping, no behavior/locking change; every field keeps its exact type and
	// access contract and is reached as d.surfaceA.<field>. See surfaceAState in
	// daemon_ddns_surface_a.go (the file that owns the reconcile loop). Surface B
	// — the DHCP-lease ddns* manager above — stays a set of flat Daemon fields:
	// it is a DIFFERENT DDNS mechanism, exactly the two-mechanism split increment
	// 1's note anticipated when it kept the mirrored ddnsReconcile* fields flat.
	surfaceA surfaceAState
	// #2239 HA DHCP-server lease sync (PATH C). These fields were grouped
	// into dhcpLeaseSyncState (see daemon_dhcp_lease_sync.go) as increment 1
	// of the #4407 Daemon god-struct decomposition — grouping only, no
	// behavior change. The mirrored ddnsReconcile* fields above remain flat.
	dhcpLeaseSync dhcpLeaseSyncState
	// #18621: peer RETH neighbor sync state (30s reconcile + debounced nudges).
	rethNeighSync rethNeighborSyncState
	// #8967: lifecycle for the IPsec SA advertisement loop, so the knob can
	// be toggled from the apply path like its three sibling loops.
	ipsecSASync    ipsecSASyncState
	ipsecSANudgeCh chan struct{} // nudge: peer (re)connect -> IPsec SA re-advertise (#4385)
	// #17784 retry state coalesces peer-fenced fallback names; the same mutex
	// guards one asynchronous retry pass so fallback initiation never runs in
	// the IPsec advertisement loop.
	ipsecFallbackMu           sync.Mutex
	ipsecFallbacks            map[string]ipsecFallbackRetryState
	ipsecFallbackRetryRunning bool
	// #4899 DHCP-lease-change IPsec rebind recovery state. When a DHCP
	// renewal moves the kernel address an IPsec gateway is dynamically bound
	// to (external-interface, no explicit local-address), the management-only
	// lease callback re-renders swanctl local_addrs best-effort via
	// managementOnlyLeaseRefresh → reapplyIPsecLocked. Before #4899 a
	// swanctl reload failure on
	// that path was dropped as a slog.Warn: strongSwan kept binding the STALE
	// lease address, the tunnel could not re-establish, and the operator had
	// no signal and no recovery. These fields make the failure RECOVERABLE
	// (a single-flight retry loop mirroring probePinRetryLoop, #1895) and
	// VISIBLE (the ipsecRebindPending gauge). All mutations of the two flags
	// happen under ipsecRebindMu; ipsecRebindPending is atomic so the metrics
	// collector reads it lock-free.
	ipsecRebindMu          sync.Mutex
	ipsecRebindPending     atomic.Bool // health signal: local_addrs stale, rebind not yet reconverged
	ipsecRebindRetryActive bool        // single-flight guard for the retry loop (guarded by ipsecRebindMu)
	// #5523 C179-093: cancel + join for the retry loop at shutdown. The loop
	// used to bind directly to d.daemonCtx (the RAW background context that is
	// NEVER cancelled in production, #5807), so it leaked past shutdown and a
	// 30s rebind tick could run a swanctl reapply while teardown was in flight.
	// It now binds to a cancellable child (ipsecRebindCancel) and is tracked on
	// ipsecRebindWg so stopIPsecRebindLoop can cancel + join it, mirroring the
	// #5308 stopPinRetryLoop. ipsecRebindStopped latches the stop so a late
	// armIPsecRebind after shutdown never starts a new loop (that Add would race
	// ipsecRebindWg.Wait). All three are guarded by ipsecRebindMu.
	ipsecRebindCancel  context.CancelFunc
	ipsecRebindWg      sync.WaitGroup
	ipsecRebindStopped bool
	ipsecRebindJoined  bool
	// ipsecRebindRetryEvery overrides the retry cadence (tests); 0 =
	// ipsecRebindRetryInterval.
	ipsecRebindRetryEvery time.Duration
	// ipsecApply is the test seam for the swanctl re-render+reload on the
	// lease-change path; nil = d.ipsec.Apply(ipsec.PrepareConfig(cfg)).
	ipsecApply func(*config.Config) error
	// ipsecRebindActiveCfg is the test seam for the config the retry loop
	// re-renders against; nil = d.store.ActiveConfig (so a commit that
	// removes the VPN naturally converges the loop instead of resurrecting
	// deleted config).
	ipsecRebindActiveCfg func() *config.Config
	feeds                *feeds.Manager
	// feedsMu serializes reconcileFeeds callers and guards activeFeedsHash
	// (#5036). d.feeds itself is constructed once at boot (unconditionally,
	// even with no feed servers) and never reassigned, so its pointer is
	// race-free; only the day-2 reconcile bookkeeping needs the lock.
	feedsMu sync.Mutex
	// activeFeedsHash is the config-hash gate for the day-2 feed reconcile
	// (#5036): d.feeds.Apply (producer swap; persisted feeds carry their
	// last-good snapshot forward, #5282) runs only when the feed-server
	// configuration actually changes, so a feed CONTENT update (which re-enters
	// applyConfig via onUpdate) does not thrash the refresh goroutines.
	activeFeedsHash [32]byte
	rpm             *rpm.Manager
	rpmMu           sync.Mutex // serializes reconcileRPM callers (#1827)
	activeRPMHash   [32]byte   // config-hash gate for RPM re-apply (#1827)
	// rpmPinsFailed records that readback or the last probe-pin install found
	// at least one unbacked pin (#12088). Affected tests are held and failed
	// installs retry through reconcileRPM and the periodic pin monitor.
	// Guarded by rpmMu.
	rpmPinsFailed bool
	// rpmPinInstallFailures are installer-reported failures that readback has
	// not yet disproved. Only these preserve immediate hash-gated retries;
	// readback-only drift waits for the periodic monitor retry. Guarded by rpmMu.
	rpmPinInstallFailures map[string]error
	// rpmPinRetryActive is true while the pin monitor/retry goroutine is
	// running (#1895/#12088). With a readback implementation it stays active
	// while pins are configured, watching kernel link/address events and
	// periodically checking for silent kernel route deletion. Guarded by rpmMu.
	rpmPinRetryActive bool
	// rpmEffective/rpmRethMap/rpmCfg are the last-applied effective RPM
	// config + RETH map + compiled config, kept for the periodic pin health
	// check (which has no fresh cfg in hand, #19339). Guarded by rpmMu.
	rpmEffective *config.RPMConfig
	rpmRethMap   map[string]string
	rpmCfg       *config.Config
	// rpmFirstReconcileDone latches after the first hash-gated RPM
	// apply in this process (#16636). Until it does, the first apply
	// bursts every ip-monitoring-referenced probe, like an HA
	// takeover: a restarted process has no verdict at all, so its
	// empty overlay must not wait (successive-loss-1)x test-interval
	// to re-derive a fail that was active before the restart.
	// Guarded by rpmMu.
	rpmFirstReconcileDone bool
	// rpmObservedRGPrimary records the last per-RG IsLocalPrimary snapshot
	// observed by reconcileRPMMode (#19514). Tracking it alongside
	// rpmEffective lets any reconcile path — ordinary reconcileRPM as well
	// as reconcileRPMForHATransition — detect an RG false->true promotion
	// from one point-in-time primaryship snapshot and trigger the takeover
	// probe burst for newly un-gated ip-monitoring probes without spuriously
	// bursting on non-promotion commits. Guarded by rpmMu.
	rpmObservedRGPrimary map[int]bool
	// probePinRetryEvery overrides the periodic pin-health cadence
	// (tests); 0 = probePinRetryInterval.
	probePinRetryEvery time.Duration
	// probePinApply is the test seam for probe-pin programming; nil =
	// d.routing.ApplyProbePins (#1895).
	probePinApply func([]routing.ProbePin) map[string]error
	// probePinVerify is the test seam for kernel readback of per-test
	// rules and routes; nil = d.routing.VerifyProbePins (#12088).
	probePinVerify func([]routing.ProbePin) map[string]error
	// probePinEgressStateFn is the egress admin-state lookup seam for RPM pin
	// holds; nil reads IFF_UP from the live netlink link.
	probePinEgressStateFn func(string) probePinEgressState
	// probePinLinkSubscribe and probePinAddrSubscribe start the link/address
	// netlink subscriptions used by probePinRetryLoop. Nil uses the real
	// netlink subscription; seams let tests inject a channel close.
	probePinLinkSubscribe func(ch chan<- netlink.LinkUpdate, done <-chan struct{}, onError func(error)) error
	probePinAddrSubscribe func(ch chan<- netlink.AddrUpdate, done <-chan struct{}, onError func(error)) error
	// probePinResubBackoff overrides the close/error resubscribe delay; 0 uses
	// nlWatchBackoffDefault.
	probePinResubBackoff time.Duration
	// pinRetryCancel/pinRetryWg/pinRetryStopped scope the probePinRetryLoop
	// lifecycle so daemon shutdown can cancel + join it BEFORE FRR/routing
	// teardown (#5308). The loop used to bind to d.daemonCtx (never cancelled
	// in production), so a late retry tick could run routing-pin syscalls
	// after the routing manager was gone — and it leaked outright for library
	// callers where Run() returns. maybeStartPinRetryLoopLocked now derives a
	// cancellable child of d.daemonCtx and tracks the goroutine on pinRetryWg;
	// stopPinRetryLoop cancels + joins. All three are guarded by rpmMu;
	// pinRetryStopped latches on shutdown so no new loop can be started after
	// the join (which would race pinRetryWg.Wait).
	pinRetryCancel      context.CancelFunc
	pinRetryWg          sync.WaitGroup
	pinRetryStopped     bool
	ipmon               *ipmon.Engine
	lb                  *lb.Manager
	geoip               *geoip.Manager
	tailscaleOpMu       sync.Mutex
	tailscaleMu         sync.Mutex
	tailscale           *tailscale.Controller
	tailscaleLoopCancel context.CancelFunc
	tailscaleLoopDone   chan struct{}
	tailscaleStopped    bool
	tailscaleHAPending  atomic.Bool
	tailscaleHARunning  atomic.Bool
	// natPoolAlarm is the #2079 NAT source pool-utilization-alarm monitor:
	// a slow (10s) loop over the helper's last-applied NAT pool snapshot
	// that raises/clears `show security alarms` entries with hysteresis and
	// emits one structured RT_NAT syslog line per transition. Nil in
	// NoDataplane mode (no helper to sample).
	//
	// #2114: atomic.Pointer because the monitor is now started/stopped at
	// RUNTIME (bootstrap exit arms it; bootstrap rollback stops+discards
	// it) concurrently with the `show security alarms` render reader
	// (natPoolAlarms, wired into the gRPC/CLI callbacks). All access goes
	// through maybeStartNATPoolAlarm / stopAndDiscardNATPoolAlarm /
	// natPoolAlarms so the pointer is never read or written unsynchronized.
	natPoolAlarm atomic.Pointer[natpoolalarm.Monitor]
	// natPoolAlarmTestTick overrides the monitor's sampler cadence at
	// construction time (#2114 race tests only). Zero in production (default
	// 10s). Read once in maybeStartNATPoolAlarm before Start.
	natPoolAlarmTestTick time.Duration
	// clockSkewAlarm is the daemon-resident pre-break monitor for clustered
	// fabric-auth time skew (#10025). It is published atomically because the
	// CLI and gRPC read surfaces remain live while bootstrap/shutdown swaps
	// the monitor.
	clockSkewAlarm atomic.Pointer[clockskew.Monitor]
	// clockSkewAlarmTestTick overrides the production cadence in tests.
	clockSkewAlarmTestTick time.Duration
	// pendingFIBBump records an UNCONFIRMED FIB-generation bump after a
	// successful route-overlay or interface-link snapshot publish (#1844,
	// #11530): the bump_fib_generation control message failed, so the next
	// actuator or link-refresh pass retries the bump even when its publish is a
	// duplicate-skip — otherwise cached flow routes stay pinned to stale paths.
	// Mutated only by route-overlay actuators and interface-link refreshes under
	// applySem.
	pendingFIBBump bool
	// ipmonFRRFail19137 rate-limits repeated hard FRR reload failure WARNs
	// while the ip-monitoring route overlay stays dirty (#19137). Mutated
	// only inside actuateRouteOverlayLocked under applySem.
	ipmonFRRFail19137 frr.ReloadFailLogEpisode19137
	// ipmonNowFn optionally overrides time.Now for deterministic ip-monitoring
	// failure-log rate-limit tests (#19137).
	ipmonNowFn func() time.Time
	// interfaceLinkSnapshotPending is the health signal for a failed RTNL
	// snapshot refresh or its FIB-generation invalidation. The single worker
	// retries the owed refresh; metrics read this atomically.
	interfaceLinkSnapshotPending atomic.Bool
	// #17057: the NetFlow v9 / IPFIX lifecycle twins are one parameterized
	// flowFamily per protocol (daemon_flowexport.go). flowFamilies[0] is
	// netflow-v9, [1] is ipfix; every reconcile/retain/teardown/callback
	// body lives once on *flowFamily. Daemon-wide state that is NOT
	// per-family (open fanout, live feed, retry) stays here.
	// New initializes flowFamilies eagerly; flowFamiliesOnce guards the
	// lazy fallback for &Daemon{} fixtures that never went through New,
	// so no goroutine writes the array unsynchronized after construction.
	flowFamilies     [2]*flowFamily
	flowFamiliesOnce sync.Once
	// #16303: the single SESSION_OPEN fanout callback. Separate from the
	// two protocol close callbacks so an open is sampled once even when
	// both exporter families are registered on the same EventReader.
	flowOpenCBOnce sync.Once
	// flowStateMu linearizes callback/open decision-state access with
	// carry+publish so a close cannot mutate only the pre-swap copy.
	flowStateMu sync.Mutex
	// flowRoutingSnap caches a bounded forwarding/routing snapshot for IPFIX
	// metadata enrichment (next-hop, ingress VRF ID, local AS) without hot-path
	// netlink syscalls (#19701).
	flowRoutingSnap atomic.Pointer[flowRoutingSnapshot]
	// flowDPIAppNames caches the apply-time L7 DPI AppID -> name table so
	// EventReader flow-export callbacks resolve protocols-file and custom L7
	// names without disk I/O under flowStateMu (#20130).
	flowDPIAppNames atomic.Pointer[appid.DPIAppNameTable]
	// #9166: single-flight lifecycle of the autonomous flow-exporter build
	// retry. reconcileFlowExporters runs only from the apply tail and the boot
	// block, so before this the retry cadence was "the next commit" — which on
	// a stable box is never, while the two faults that cause a build failure
	// (collector DNS, a source bind before the interface is up) both clear on
	// their own minutes later.
	flowRetry flowExportRetryState
	// flowRetryActiveCfg is a test seam for the config the retry loop
	// reconciles against; production reads the LIVE active config so a commit
	// removing flow export converges the loop.
	flowRetryActiveCfg func() *config.Config
	// #16303 F5: live session-counter poll feeding the flow trackers.
	// Started once when the first exporter with a tracker publishes;
	// test seam overrides the per-key counter source.
	flowLiveFeedOnce sync.Once
	flowLiveCounters func(key flowexport.FlowKey) (fwdPkts, fwdBytes, revPkts, revBytes uint64, ok bool)
	// #16760: live-feed lookups that found no session-store entry for a
	// tracked flow. Surfaced via FlowLiveFeedMisses() and the
	// xpf_flow_export_live_feed_misses_total Prometheus counter.
	flowLiveFeedMisses atomic.Uint64
	dhcpRelay          *dhcprelay.Manager
	// mgmt owns the HTTP/HTTPS management-listener lifecycle (#5866): it starts
	// the listener at boot and, on every day-2 commit, reconciles the live
	// listener + authentication snapshot against the committed web-management
	// config (make-before-break rebind on an endpoint change; live auth swap on
	// an unchanged bind). nil when the API is not enabled (--api-addr empty).
	// #6719: an atomic pointer, not a plain field. It is written once in
	// startHTTPServer and read from goroutines that are already running by then
	// — startClusterComms is ~190 lines EARLIER in Run, so the peer-sync apply
	// path reaches reconcileWebManagement while this is still nil. A plain field
	// write racing those reads is a data race on the pointer that gates the
	// management auth reconcile, which is what #6827 round 5 narrowed to the
	// stale-cert path and explicitly left open elsewhere ("Do not read this as
	// 'mgmt is guarded'; it is not"). The type now enforces it: every access is
	// a Load or a Store, so a future edit cannot reintroduce the plain read.
	mgmt atomic.Pointer[managementReconciler]
	// staleCertMu guards staleCertPending and staleCertGen. It no longer
	// publishes the mgmt pointer — mgmt is atomic (above), so the stale-cert
	// delivery path loads it like every other reader and does not need this
	// mutex to make that read safe.
	staleCertMu sync.Mutex
	// staleCertPending records that a `set system host-name` moved the kernel
	// name and the management-TLS staleness diagnostic has NOT yet been
	// delivered (#6827). It is a FLAG, not a stored name: the host name is read
	// from the kernel at delivery time, so a deferred diagnosis can never
	// report a name that is no longer current.
	//
	// It stays set until a delivery actually reaches a served certificate. The
	// boot config apply runs in startup phase 4 while startHTTPServer builds
	// mgmt much later in Run, and HTTPS may be off or fail to bind for far
	// longer than that — but the certificate is DURABLE on disk, so the
	// staleness outlives every one of those gaps. Clearing the flag on a
	// delivery that reached nothing would lose the diagnosis permanently: the
	// next boot's applyHostname sees the name already applied and returns
	// early, and the load path's inferred heuristic declines cross-shape drift
	// by design (see hostNameLikelyAccessIdentity's residual note).
	//
	// It is process-local: a debt still owed when the daemon stops is
	// discarded, which is one of the two states that residual note covers.
	//
	// Guarded by staleCertMu.
	staleCertPending bool
	// lastSeenHostName is the kernel host name as of the last observation, used
	// to detect a rename xpfd did NOT perform (#6863).
	//
	// Guarded by staleCertMu, and moved by renameHostNotingStaleMgmtCert under
	// that same hold. That is what keeps the watcher from double-firing on the
	// daemon's own renames: applyHostname already records the debt and delivers,
	// so if the baseline did not move with it the next tick would see the new
	// name as external and record a second debt for one rename — the duplicate
	// WARN the #6827 generation fence exists to prevent, reintroduced from
	// outside.
	//
	// Empty means "not yet observed": the first observation seeds the baseline
	// and records nothing, because a daemon that has just started has no earlier
	// name to have been renamed FROM.
	lastSeenHostName string
	// staleCertGen advances on every rename. A delivery claims a generation and
	// clears the debt only if it is still current, so a rename landing while an
	// in-flight delivery is unlocked is not settled by that older delivery
	// (#6827 round 5).
	//
	// Guarded by staleCertMu.
	staleCertGen uint64
	snmpAgent    *snmp.Agent

	// --- SNMP subsystem reconcile-on-commit state (#3967) ---
	// The SNMP agent is a start-once-at-boot subsystem: the boot block in
	// daemon_run.go performs the first start (respecting config-only /
	// bootstrap modes), and every later commit reconciles through
	// reconcileSNMP (called from applyConfigLocked). snmpReconMu serializes
	// the reconcile against itself; the agent's own cfgMu still guards the
	// live authorization/community swap done by UpdateConfig.
	snmpReconMu        sync.Mutex
	snmpCtx            context.Context                    // lifetime context for the agent + monitor goroutines
	snmpCancel         context.CancelFunc                 // cancels snmpCtx (day-2 disable / shutdown)
	snmpWg             *sync.WaitGroup                    // joins the listener + link-state monitor goroutines
	snmpHash           uint64                             // FxHash-free FNV of the SNMP stanza and its management-VRF bind
	snmpHashSet        bool                               // true once snmpHash reflects a running agent
	snmpVRFDevice      string                             // VRF device pinned by the running listener; empty means main table
	snmpVRFIndex       int                                // kernel ifindex of snmpVRFDevice at listener start; 0 = main table / unknown (#16626)
	snmpMonitorRunning bool                               // true while the link-state monitor goroutine is live
	snmpLastChange     atomic.Pointer[lastChangeTracker]  // per-agent ifLastChange tracker anchored to snmpAgent.StartTime() (#19513)
	snmpSpeedCache     atomic.Pointer[snmpLinkSpeedCache] // per-agent TTL + event-invalidated ethtool link-speed cache (#19512)
	// Cumulative SNMP trap counters survive Agent replacement during
	// disable/re-enable and management-VRF changes. Guarded by snmpReconMu.
	snmpTrapsEnqueued uint64
	snmpTrapsSent     uint64
	snmpTrapsDropped  uint64
	snmpBootReady     bool // set true after the boot block; gates the reconcile START path
	// snmpServe binds the agent's UDP/161 listener and then serves for the
	// lifetime of ctx. It reports the bind outcome on `ready` exactly once —
	// nil once bound (before serving), or the bind error — so startSNMPLocked
	// can publish the running-config hash ONLY on a confirmed bind (#5110). nil
	// ⇒ the default Agent.Bind + Agent.Serve split (binds UDP/161, needs
	// CAP_NET_BIND_SERVICE). The reconcile unit test injects a seam so it can
	// drive enable/disable — and simulate a bind failure — without binding a
	// privileged socket (#3967, #5110).
	snmpServe func(ctx context.Context, agent *snmp.Agent, ready chan<- error)
	// snmpBootsPath overrides the SNMPv3 engineBoots persistence path passed
	// to snmp.NewAgentWithPaths. Empty ⇒ the package default. Tests inject
	// a temp path so a reconcile-triggered start does not touch /var/lib/xpf
	// (#3967).
	snmpBootsPath string
	// snmpEngineIDPath overrides the per-device EngineID component persistence
	// path (#5283). Empty ⇒ the package default. Tests inject a temp path so a
	// reconcile-triggered start does not touch /var/lib/xpf.
	snmpEngineIDPath string
	lldpMgr          *lldp.Manager
	evpnMirror       *routing.EVPNFDBMirror
	evpnExporter     *routing.EVPNLocalMACExporter
	mplsWatcher      *routing.MPLSWatcher
	lldpApplied      *lldp.LLDPConfig // last effective LLDP config Apply()'d (#2372 diff-guard); nil = stopped
	lldpApplyInit    bool             // true once reconcileLLDP has run at least once
	// lldpUnresolved is the set of configured LLDP interfaces the LAST
	// Manager.Apply could not resolve to a kernel interface (#6794). Apply is
	// partial — it brings each interface up independently and skips the ones it
	// cannot find — so this is what makes an INCOMPLETE generation
	// distinguishable from a converged one. Written AFTER the apply, from the
	// apply's own return, and read by lldpRecoveryDue to decide whether an
	// unchanged-config reconcile should nevertheless re-apply. Mutated under
	// applySem like the two fields above.
	lldpUnresolved []string
	// lldpManagedNames is the sorted kernel-interface inventory covered
	// by the last `all` expansion (#14617). Compared on unchanged-config
	// reconciles so a NIC that appears later joins LLDP without an
	// unrelated commit bouncing a converged explicit config.
	lldpManagedNames []string
	// policyActivationSecs is CLOCK_MONOTONIC seconds captured immediately
	// BEFORE the dataplane apply publishes a new policy set (#6948).
	//
	// Runtime policy ids are POSITIONAL (policySetID*MaxRulesPerPolicy +
	// ruleIndex), so deleting a policy renumbers every later one. The
	// commit-time invalidation sweep computes its id set from the OLD config's
	// numbering but runs AFTER applyConfigLocked returns — and the dataplane
	// admits sessions under the NEW numbering the moment the apply publishes it.
	// A session admitted in that window by a policy that INHERITED a deleted
	// policy's id matches the sweep set and is dropped although it is correctly
	// permitted.
	//
	// The window is not a few instructions: the policy set goes live in
	// applyDataplaneAndHACore, and the sweep does not run until the whole
	// remainder of applyConfigLocked has finished, including applyTailReconciles
	// (DNS, sudoers, sshd, IPsec, VRRP, FRR). That is easily seconds on a real
	// box.
	//
	// Session rows carry no config epoch and no stable admitting-rule identity,
	// but they DO carry Created — "seconds since boot" on the BPF side
	// (bpf/headers/xpf_common.h) and CLOCK_MONOTONIC seconds on the Go side
	// (daemonMonotonicSeconds), the SAME clock. So a session created strictly
	// after this stamp was admitted under the new numbering and must not be
	// swept by an old-numbering id set.
	//
	// Mutated under applySem like the fields above, and read by the sweep the
	// same commit's caller runs while still holding it.
	policyActivationSecs uint64
	// policyInvalidationPlan / policyInvalidationCapture are the #6948
	// PRE-PUBLICATION capture that supersedes policyActivationSecs on a
	// commit-class apply: the (old, new) pair armed by the caller, and the
	// candidate sessions read just before the new snapshot is published.
	// Mutated under applySem. Rationale: daemon_policy_invalidate_capture.go.
	policyInvalidationPlan    *policyInvalidationPlan
	policyInvalidationCapture *policyInvalidationCapture
	// policyInvalidationDebt retains the config pair and pre-publication
	// candidate capture until the corresponding snapshot has actually landed.
	// A deferred userspace publish records its helper generation here so the
	// status-loop publication callback can discharge only the matching debt.
	// Mutated under applySem.
	policyInvalidationDebt *policyInvalidationDebt
	// Coalesces repeated manager completion callbacks while the serialized
	// invalidation worker is queued or running.
	policyInvalidationDischargeWorker atomic.Bool
	// deferredSnapshotApply retains a not-yet-published full snapshot's digest
	// and HA completion until the status loop reports publication or refusal.
	deferredSnapshotApplyMu sync.Mutex
	deferredSnapshotApply   *deferredSnapshotApply
	// policyInvalidationPublishLanded is reset for each apply and set only when
	// its full snapshot is known published (or there is no dataplane). It gates
	// policy invalidations and applied markers. Deferred configs remain pending
	// until a status-loop publication callback settles their captured digest.
	policyInvalidationPublishLanded bool
	// policyInvalidationDebtAdopted is true when a bare retry apply re-captures
	// a previously failed/deferred pair; applyConfigLocked discharges that debt
	// on a synchronous successful publish.
	policyInvalidationDebtAdopted bool
	// scheduler is the live policy-window scheduler. It is an atomic.Pointer so
	// the metrics collector can read it lock-free for the
	// xpf_scheduler_republish_fail_closed SSOT gauge
	// (SchedulerRepublishFailClosed → scheduler.RepublishFailClosed) while a
	// commit-time reconcile swaps it under applySem. All mutations still happen
	// under applySem (the "Locked" reconcile convention); the atomic only makes
	// the concurrent lock-free read of the pointer word race-clean (#5669).
	scheduler       atomic.Pointer[scheduler.Scheduler]
	schedulerMu     sync.Mutex
	schedulerCancel context.CancelFunc
	// schedulerWg tracks every policy-scheduler Run() goroutine generation so
	// daemon shutdown can join it after cancelling, and schedulerStopped
	// latches shutdown so no new generation is started once stop begins (#5308).
	// schedulerMu serializes schedulerStopped admission, schedulerCancel
	// exchange, and schedulerWg.Add independently of applySem so a timed-out
	// shutdown apply-drain can never data-race an in-flight reconcile (#20717).
	schedulerWg               sync.WaitGroup
	schedulerStopped          atomic.Bool
	policySchedulerConfigHash [32]byte
	policySchedulerEpoch      atomic.Uint64
	// #3780: scheduler republish-failure observability.
	// schedulerRepublishFailing is 1 while the most recent
	// scheduler-driven policy republish failed and has not yet
	// converged (stale enforcement past a schedule window);
	// schedulerRepublishFirstFailNanos is the wall-clock start of the
	// current failure streak (0 when healthy) for the stale-age gauge.
	// Set in publishPolicyScheduleState, cleared on recovery or
	// scheduler teardown; read lock-free by the metrics collector.
	schedulerRepublishFailing        atomic.Bool
	schedulerRepublishFirstFailNanos atomic.Int64
	// rg0WasPrimary latches a local-primary observation until secondary
	// handling consumes it, distinguishing dropped demotions from initial
	// secondary seating after restart.
	rg0WasPrimary atomic.Bool
	cluster       *cluster.Manager
	// kernelUpgradeHoldFailClosed records that the kernel-upgrade election hold
	// was set FAIL-CLOSED because the kernel-upgrade journal was UNREADABLE at
	// boot (I/O error / corruption / parse failure — NOT a clean ENOENT), rather
	// than because a candidate was affirmatively ARMED (#5682 / codex-review-182
	// M24). It distinguishes the two holds for reconcileKernelUpgradeHold: a
	// normal armed hold releases ONLY on the durable promotion marker (so the
	// revert window can't transiently promote an unverified candidate), whereas a
	// fail-closed hold ALSO self-heals — a later SUCCESSFUL journal read that
	// shows the node is not armed releases it, so a transient I/O blip does not
	// strand the node SECONDARY forever. Written once at boot (before the
	// self-recovery goroutine starts) and read/written only from that goroutine's
	// reconcile tick thereafter, so no lock is needed.
	kernelUpgradeHoldFailClosed bool
	// kernelRunnerFn / kernelSystemFn are test seams for the kernel-upgrade
	// election-hold path (#5682). nil in production: the real KernelRunner (over
	// the /var/lib/xpf journal) and the real KernelSystem are used. Tests inject a
	// runner pointed at a temp journal + a stub system to drive the
	// armed/not-armed/unreadable branches without a live UEFI host.
	kernelRunnerFn func() (*upgrade.KernelRunner, error)
	kernelSystemFn func() upgrade.KernelSystem
	sessionSync    *cluster.SessionSync
	// sessionSyncPtrMu is ordered strictly after clusterCommsMu and
	// userspace.Manager.mu (and before leaf SessionSync.primaryLivenessScanIntervalMu)
	// (#19209). Every production write to sessionSync holds clusterCommsMu ->
	// sessionSyncPtrMu via setSessionSyncLocked, while getSessionSync and
	// updateSessionSyncTimeoutProfile acquire only sessionSyncPtrMu so:
	//  - callbacks under userspace.Manager.mu never acquire clusterCommsMu and
	//    cannot form a transitive cycle against clusterCommsMu ->
	//    cluster.Manager.mu -> userspace.Manager.mu, and
	//  - the #16880 (sessionSyncTimeoutProfile, sessionSync) handoff stays
	//    strictly serialized against publishSessionSyncIfCurrent.
	sessionSyncPtrMu           sync.Mutex
	syncBulkPrimed             atomic.Bool
	syncPeerBulkPrimed         atomic.Bool
	syncPeerConnected          atomic.Bool
	lastStandbyNeighborRefresh atomic.Int64
	// neighborGuards groups the #1780 Path A per-phase supervision state for
	// runPeriodicNeighborResolution (in-flight overlap guards, last-success
	// timestamps, loop-started gate, plus the warmNeighborCache warmup guard).
	// See neighborPeriodicGuards in daemon_neighbor.go. This is increment 2 of
	// the #4407 Daemon god-struct decomposition — pure field grouping, no
	// behavior/locking change; the fields keep their exact atomic types and are
	// reached as d.neighborGuards.<field>. lastStandbyNeighborRefresh (above)
	// stays a flat Daemon field: it is the standby-side refresh rate limit read
	// in daemon_health.go, a different mechanism from the periodic-resolution
	// supervision grouped here.
	neighborGuards neighborPeriodicGuards
	// neighborProbeMaxTargets caches the validated per-tick force-probe target
	// cap once at daemon construction (#17330). Zero falls back to
	// neighborProbeMaxTargetsDefault so struct-literal Daemons in unit tests
	// work without calling New.
	neighborProbeMaxTargets int
	// neighborWarmDialer is the socket factory warmNeighborCache uses to trigger
	// kernel neighbor (ARP/ND) resolution on failover. Nil in production (the
	// default udpNeighborWarmDialer is used); tests inject a fake to count
	// sockets and capture probed destinations without touching the network
	// (#5451).
	neighborWarmDialer neighborWarmDialer
	// neighborWarmPlanInputs replaces the runtime inputs of the #18617 warm
	// plan (RG ownership, per-interface kernel addresses) in tests; zero
	// value = production (cluster state + netlink).
	neighborWarmPlanInputs neighborWarmPlanInputs
	// lastNeighborWarmCounts is the most recent warmNeighborCache pass's
	// per-verdict counts (#18617), for tests and diagnostics.
	lastNeighborWarmCounts atomic.Pointer[neighborWarmCounts]
	// neighborWarmHealth is the edge state behind the warm-up's Warns
	// (primary prefix not held, probe-socket bind failure, force-probe
	// truncation), review of #18625.
	neighborWarmHealth neighborWarmHealth
	syncPrimeRetryGen  atomic.Uint64
	// syncPrimeRetryBeforeSleepForTest blocks the retry loop at the
	// sleep boundary for the 10387 drain-window cell. Nil in production.
	syncPrimeRetryBeforeSleepForTest func()
	// peerCallbackAfterSupersededForTest pauses callbacks at identity-check
	// boundaries, before and after taking clusterCommsMu. Nil in production.
	peerCallbackAfterSupersededForTest func(string)

	syncReadyTimerGen atomic.Uint64
	syncReadyTimerMu  sync.Mutex
	syncReadyTimer    *time.Timer
	syncReadyTimeout  time.Duration

	// #7162 no-RETH startup promotion hold. RETH VRRP mode suppresses
	// preemption at startup until bulk session sync completes
	// (vrrp.Manager.SetSyncHold); no-reth-vrrp and private-rg-election mode had
	// no equivalent, so a node in those modes could take over an RG before any
	// conntrack/NAT state had arrived and reset every established flow.
	//
	// This is a BOUNDED hold, not a sync-readiness conjunct. The distinction is
	// the whole point of #110: a continuous `IsSyncReady()` term in the
	// readiness AND has no bound when the session-sync channel is down, so a
	// peer alive on the control link with sync down blocks promotion FOREVER —
	// including the degraded-peer case preemption exists for. This holds for a
	// fixed duration and then releases itself no matter what.
	noRethSyncHoldMu     sync.Mutex
	noRethSyncHoldTimer  *time.Timer
	noRethSyncHold       atomic.Bool
	noRethSyncHoldReason atomic.Value // string: why the hold ended

	// #5863: config-sync to a reconnecting peer is level-triggered, not a
	// one-shot connect edge. syncPeerConnEpoch is bumped on every peer sync
	// (re)connect so the reconciler can tell one live connection from the
	// next. The config-sync marker (configSyncMu-guarded) records the
	// (peer-connection-epoch × config-generation) that has already been
	// pushed, so the reconciler pushes AT MOST ONCE per epoch/generation and
	// is a no-op once the desired state is satisfied. This keeps the shared
	// userspace control socket safe: a later RG0 promotion or the crossing of
	// the stability threshold re-evaluates the invariant and pushes exactly
	// once, instead of leaving the peer indefinitely divergent (the connect
	// edge could have skipped the only push) OR re-pushing on every tick.
	syncPeerConnEpoch atomic.Uint64
	// configSyncPushMu serializes config wire writes with publication of their
	// pushed markers. Never acquire it while holding configSyncMu.
	configSyncPushMu sync.Mutex
	configSyncMu     sync.Mutex
	// configSyncClaimSequence is protected by configSyncMu. Zero is reserved
	// and the sequence never wraps, so a claim token is never reused.
	configSyncClaimSequence uint64
	configSyncHasPushed     bool
	configSyncPushedEpoch   uint64
	configSyncPushedGen     uint64
	// configSyncPushedStoreGen records the configstore activeGen corresponding
	// to configSyncPushedGen so an A -> B (unpushed) -> A rollback does not
	// falsely match the pre-B text-hash marker (#18648). Guarded by configSyncMu.
	configSyncPushedStoreGen uint64
	// configSyncPushedClaimToken uniquely identifies the current marker owner
	// even when an invalidated claim's epoch/hash/wire generation repeat.
	configSyncPushedClaimToken uint64
	// configSyncPushedMarkerGen is zero before reservation and records the
	// claimed wire generation afterward; token identity is tracked separately.
	configSyncPushedMarkerGen uint64
	// configAckRepushAtMono rate-limits the #18521 overdue-ACK re-push
	// (cluster.MonotonicNanos of the last one; 0 = never).
	configAckRepushAtMono atomic.Int64
	// configAuthorityRepushAtMono paces the re-push that follows refusing a
	// peer's config as RG0 authority (#18610 review T2), at the same
	// configAckOverdueAfter spacing as the overdue-ACK re-push.
	configAuthorityRepushAtMono atomic.Int64
	// #15212: configSyncPushedDigest is the digest of the text carried by
	// configSyncPushedWireGen, so a late ACK can be matched to the exact
	// marked content it applied. configSyncAppliedGen is the highest wire
	// generation positively ACKed by the peer on this daemon. All guarded
	// by configSyncMu.
	configSyncPushedDigest  string
	configSyncPushedWireGen uint64
	configSyncAppliedGen    uint64
	// #18648: authority wire-generation binding for the currently published
	// active config on the current SessionSync instance. Guarded by
	// pendingRenameMu (acquired before store reads / configSyncMu). Reusing
	// this generation for unchanged reconnect/capability pushes keeps
	// configGenCounter aligned with concurrent cold-prime bulk session stamps
	// while keeping the non-authority stale-config barrier strictly fail-closed.
	// Any store publication change (commit, rollback including A->B->A,
	// SyncApply, DNS refresh), explicit operator push, peer NACK, dual-active
	// authority refusal, or RG0 demotion forces a fresh ReserveConfigGen().
	configSyncActiveWireSS      *cluster.SessionSync
	configSyncActiveStoreGen    uint64
	configSyncActiveTextHash    uint64
	configSyncActiveWireGen     uint64
	configSyncForceFreshWireGen bool
	// configSyncLastPeerAppliedStoreGen records the configstore activeGen
	// converged by the last successful peer config-sync apply (#18648). Used by
	// LocalConfigDivergedFromPeerApply to detect local split-brain commits
	// between reused-generation pushes without taking a lock.
	configSyncLastPeerAppliedStoreGen atomic.Uint64
	// A peer snapshot-protocol deferral remains an alarm until a compatible
	// generation is successfully shared. These fields share configSyncMu with
	// the reconciliation marker.
	configSyncPeerSnapshotDeferred        bool
	configSyncPeerSnapshotDeferredGen     uint64
	configSyncPeerSnapshotDeferredEpoch   uint64
	configSyncPeerSnapshotDeferredMessage string
	configSyncStable                      time.Duration // stability threshold; 0 → default 30s (test override)
	// configSyncPushForTest, when non-nil, replaces a push with a count-only
	// seam. Production queue-path tests use the generation-aware seam below.
	configSyncPushForTest func()
	// configSyncQueueForTest replaces only the socket queue after the production
	// snapshot/reservation path. Test-only.
	configSyncQueueForTest func(configText string, gen uint64) bool
	// configSyncAfterReserveForTest parks reconciliation after its production
	// reservation and before the marker-generation guard. Test-only.
	configSyncAfterReserveForTest func(gen uint64)
	// configResendForTest replaces the #18521 same-generation re-send's
	// queue call with a capture of the text and wire generation. Test-only.
	configResendForTest func(text string, gen uint64)

	// #9530: configPeerStateForTest, when non-nil, replaces the cluster-derived
	// (peer reachable, peer reads RG0 secondary) answer config sync uses to mark
	// and share commits. configDivergenceReported is the divergence already
	// raised as a cluster event, guarded by configDivergenceMu.
	configPeerStateForTest   func() (reachable, peerSecondary bool)
	configDivergenceMu       sync.Mutex
	configDivergenceReported time.Time

	slogHandler *logging.SyslogSlogHandler
	// #3932: the flow-traceoptions writer is published through an atomic
	// pointer read lock-free by a SINGLE stable EventReader callback that
	// traceCBOnce registers exactly once. Each commit that changes
	// traceoptions SWAPS the underlying writer (closing the old one) instead
	// of registering a new callback, so a long-lived daemon that re-commits
	// traceoptions repeatedly leaves exactly one callback and one live
	// TraceWriter regardless of commit count. traceReconMu serializes the
	// build+swap on the commit path; the callback reads the pointer lock-free.
	traceWriterPtr atomic.Pointer[logging.TraceWriter]
	traceCBOnce    sync.Once
	traceReconMu   sync.Mutex
	// #19508: cumulative loss/rotation/recovery counter tracker for replaced
	// and disabled flow-trace writers (mirrors EventReader.localRetired).
	traceStats  logging.TraceWriterStatsTracker
	eventBuf    *logging.EventBuffer
	eventReader *logging.EventReader
	eventEngine *eventengine.Engine
	// #4964: the session-aggregation reporter is published through an atomic
	// pointer read lock-free by a SINGLE stable EventReader callback that
	// aggCBOnce registers exactly once. Each report-enabled commit SWAPS the
	// active aggregator (nil-ing the pointer before cancelling the old Run
	// goroutine) instead of registering a new callback, so a long-lived daemon
	// that re-commits with reporting enabled leaves exactly one callback and
	// one live aggregator regardless of commit count. Before #4964
	// applyAggregator called er.AddCallback on every report-enabled reconcile:
	// the callback list is append-only (ringbuf.go: only ClearCallbacks
	// removes, and it is all-or-nothing), so N commits leaked N callbacks each
	// feeding a stale never-flushed 20k-key Space-Saving aggregator, and every
	// event was then dispatched to all N — growing per-event cost and memory
	// even after reporting was disabled. Disabling reporting stores nil; the
	// stable callback stays but becomes a no-op. aggReconMu serializes the
	// swap on the commit path; the callback reads the pointer lock-free.
	aggregatorPtr atomic.Pointer[logging.SessionAggregator]
	aggCancel     context.CancelFunc
	// aggSig is the derived-config signature of the live aggregator generation
	// (#5313). applyAggregator retires+rebuilds the running aggregator ONLY when
	// the newly-derived signature differs; an unchanged signature keeps the live
	// aggregator — and its pending flush window — running instead of discarding
	// ~5 min of SESSION_CLOSE counters on every report-enabled commit.
	aggSig     aggregatorSig
	aggCBOnce  sync.Once
	aggReconMu sync.Mutex
	// #5523 C179-093: the aggregator's Run goroutine binds to context.Background
	// (cancelled only via aggCancel), so shutdown used to leak it and skip its
	// #5313 ctx.Done final flush — up to a full ~5 min window of SESSION_CLOSE
	// counters was dropped on every daemon stop. aggWg tracks every started
	// generation (current + any still-flushing retired one) so stopAggregator
	// can cancel + JOIN them at shutdown; aggStopped latches the stop so a late
	// applyAggregator after shutdown never starts a new generation (that Add
	// would race aggWg.Wait). Both guarded by aggReconMu.
	aggWg      sync.WaitGroup
	aggStopped bool
	// #19943: aggDispatchMu fences in-flight aggregationCallback admission
	// against aggregator retirement so a callback that loaded aggregatorPtr
	// before a pointer swap finishes its in-memory TryAdd before cancel()
	// triggers Run's terminal flush. Neither aggDispatchMu nor aggReconMu is
	// held across logging I/O.
	aggDispatchMu    sync.RWMutex
	aggBeforeAddHook func() // test-only hook between pointer load and TryAdd
	vrrpMgr          *vrrp.Manager
	startTime        time.Time // daemon start time; used to suppress stale config sync

	// #846: applySem (capacity 1) serializes applyConfig + the
	// commit→apply pair across all entry points (HTTP/gRPC commits,
	// cluster sync recv, DHCP callbacks, config-poll, dynamic feeds,
	// event engine, in-process CLI commits, CLI auto-rollback).
	// Without this, two concurrent callers can interleave across
	// VRF/tunnel/FRR-reload steps, or one caller's commit can
	// interleave between another's commit and apply, leaving
	// configstore/kernel divergent. Used as a semaphore (not a
	// sync.Mutex) so handlers can Acquire(ctx, 1) and surface a 503
	// to the client when the lock holder is slow, instead of
	// hanging the request indefinitely.
	applySem *semaphore.Weighted
	// rxVlanAppliedParents retains physical VLAN parents from the last accepted
	// dataplane snapshot. During a failed/deferred replacement, the config store
	// may already name the new tree while the previous XDP policy is still live.
	// Read and written only while applySem is held.
	rxVlanAppliedParents map[string]struct{}
	// resetting enters the TERMINAL factory-reset (zeroize) generation
	// (#5281). A gRPC-initiated zeroize (factoryReset) sets it true while it
	// holds applySem and erases on-disk state, and — on a successful reset with
	// a clean handoff — leaves it set for the daemon's remaining lifetime (the
	// daemon is stopped moments later). Once set, every config writer that
	// acquires applySem (commitAndApply / commitConfirmedAndApply / syncAndApply /
	// executeConfirmedRollback, the applyConfigLocked reconcile, and the
	// periodic DHCP-lease IPsec rebind) short-circuits, so nothing re-persists
	// the just-erased .configdb SSOT or re-renders the wiped secrets
	// (frr.conf/swanctl PSKs/Kea/login accounts) in the window between the wipe
	// and the daemon stop. Read/written only via isResetting / enterReset...
	// exitResetGeneration (sync/atomic), so the zeroize goroutine and any
	// concurrent apply goroutine race safely. A failed reset clears it again
	// so the box stays recoverable (see factoryReset).
	resetting atomic.Bool
	// resetWipeSucceeded is sticky for the daemon lifetime: once a factoryReset
	// has fully succeeded, a later failed retry must not resume writers or leave
	// the terminal reset generation.
	resetWipeSucceeded atomic.Bool
	// dhcpClientsWipeSucceeded is sticky once wipe() returns nil inside
	// factoryReset (#19263): even if post-wipe verification or
	// FlipResetHandoffClean subsequently fails (leaving resetWipeSucceeded
	// false), <config-root> is already wiped, so resetFailed and later retries
	// must never unfence or restart d.dhcp clients and recreate dhcp-lease-* or
	// dhcpv6-duid-* files.
	dhcpClientsWipeSucceeded atomic.Bool
	// applyFenced marks the daemon as SHUTTING DOWN for background config
	// applies (#6788). The fence is set before DHCP Quiesce and the apply
	// drain, and never cleared because the process is exiting. The drain
	// acquires applySem to wait out an in-flight apply's closeout and then
	// releases it; a background waiter must not inherit it and run an apply
	// into a half-torn-down daemon.
	//
	// backgroundApplyContext cancels only background appliers' waits to
	// acquire applySem. If acquisition races cancellation, the gate re-tests
	// this fence while holding the semaphore and returns it without applying.
	// Once admitted, a background apply remains non-cancellable and runs to
	// completion, avoiding a half-finished apply. Commit paths are not gated:
	// they have request-scoped contexts, #2926 cancellation, and their servers
	// are stopped during teardown.
	// Read and written only through applyFencedForBackground /
	// fenceBackgroundApplies.
	applyFenced atomic.Bool
	// backgroundApplyContext is the cancellable admission context for
	// background apply semaphore waits. fenceBackgroundApplies cancels it
	// before shutdown's DHCP Quiesce join, so a callback parked on applySem
	// can leave Quiesce without allowing a late apply to run. The pipeline
	// itself remains Background-bound once the semaphore is acquired.
	backgroundApplyContext context.Context
	backgroundApplyCancel  context.CancelFunc
	// applyBodyForTest, when non-nil, replaces applyConfigLocked's
	// body. Test-only seam used by apply_serialize_test.go to
	// exercise the semaphore contract through the real applyConfig
	// / commitAndApply paths without standing up the full dataplane.
	applyBodyForTest func(*config.Config)
	// testBeforeSyncApplySemAcquire marks the admitted config-sync path just
	// before it can block on applySem; it is nil outside deterministic tests.
	testBeforeSyncApplySemAcquire func()
	// testBeforeConfigSyncPromotion pauses in the Store's pre-promotion gate
	// after admission-time checks, for deterministic authority-race tests.
	testBeforeConfigSyncPromotion func()
	// testBeforeHostInboundGenRaceRedrive fires after a commit/sync/rollback
	// releases its initial applySem hold and before its one-shot #18758
	// host-inbound re-drive acquires a new applySem hold; nil outside tests.
	testBeforeHostInboundGenRaceRedrive func()
	// testBeforeTransferPreActivateAcquire marks beginTransferPreActivation
	// right before it blocks on applySem; nil outside deterministic tests.
	testBeforeTransferPreActivateAcquire func()
	// commitLocalHadOtherErrs18758 records, strictly under applySem, whether
	// the most recent applyAndSyncCommittedWithPeerSnapshotAuthorization had
	// local errors other than a tail host-inbound overlay generation race.
	commitLocalHadOtherErrs18758 bool
	// commitAppliedCfg18758 records, strictly under applySem, the DNS-resolved
	// config pointer applied by applyAndSyncCommittedWithPeerSnapshotAuthorization
	// so the post-release #18758 re-drive uses the exact resolved pointer.
	commitAppliedCfg18758 *config.Config
	// applyConfigSeq is incremented at every applyConfigLocked entry under
	// applySem (#18758). A post-release re-drive captures it under hold #1 and
	// aborts under hold #2 if any same-generation or newer applyConfigLocked
	// interleaved in between.
	applyConfigSeq uint64
	// dnsRefreshMu guards the published-answer baseline.
	// lastDNSRefreshAnswers holds the DNS state (prefixes and resolver failure
	// flag) last actually APPLIED for lastDNSRefreshBase (store generation +
	// config pointer identity, read back after apply-time re-resolution under
	// applySem, never a pre-apply proposal). Every writer holds applySem and
	// records unconditionally — inside the hold it IS the newest applied
	// state; failed applies invalidate. (Round-4: digest CAS removed, it only
	// ever dropped the newest record.)
	dnsRefreshMu          sync.Mutex
	lastDNSRefreshBase    *config.Config
	lastDNSRefreshAnswers map[string]config.DNSAnswerState
	// dnsRefreshApplying identifies the periodic refresher clone while its
	// apply runs under applySem. The ordinary-apply baseline defer must not
	// publish it; applyDNSRefreshedConfig owns its generation-CAS publication.
	dnsRefreshApplying *config.Config
	// dnsResolvedConfigs maps resolved clones to their exact source config
	// (#16601); map membership also marks DNS already resolved outside
	// applySem, so the pre-apply resolver does not resolve it again.
	// Guarded by dnsRefreshMu.
	dnsResolvedConfigs map[*config.Config]*config.Config
	// relayRefRGIndex is the per-packet DHCP-relay gate's precomputed
	// ref→RG index (#17086), keyed by config pointer identity: rebuilt
	// only when the active config pointer changes, so the per-packet
	// Lookup stays O(1) instead of paying InterfaceRefRG's
	// O(interfaces) build per packet. Guarded by relayRefRGIndexMu.
	relayRefRGIndexMu sync.Mutex
	relayRefRGIndex   *config.RefRGIndex
	relayRefRGBase    *config.Config
	// lastRethMembers records the local RETH member Linux names programmed by
	// the previous apply (#16860). A member that leaves its RETH keeps the
	// virtual MAC until the next apply restores its PermHWAddr; without this
	// record a swap leaves two local ports on one MAC and recovery can claim
	// the former member for a missing replacement. Mutated only under applySem.
	lastRethMembers map[string]struct{}
	// buildRuntimeDataPlaneForTest replaces dataplane construction in the
	// startup fixture. It is nil in production and exists so the setup path
	// can be exercised without arming a host dataplane.
	buildRuntimeDataPlaneForTest func(string) (dataplane.RuntimeDataPlane, error)
	// afterNetworkdApplyForTest fires immediately after the networkd activation
	// boundary in applyDataplaneAndHACore. It lets the VRF startup regression
	// model networkd removing foreign policy rules without replacing the real
	// apply pipeline.
	afterNetworkdApplyForTest func()
	// afterActiveConfigApplyForTest fires after the synchronous startup apply
	// returns and before its final VRF miss-terminator reassertion. It models
	// networkd work that completes just after Apply returns.
	afterActiveConfigApplyForTest func()
	// beforeFinalVRFMissReassertForTest fires at the end of the core apply,
	// after management-VRF rebind and before the final terminator reassertion.
	// It models late networkd cleanup without replacing the apply pipeline.
	beforeFinalVRFMissReassertForTest func()
	// confirmTargetFeedInstallPending marks a rollback-target producer set
	// temporarily installed while C2 remains active. Its callback must not
	// re-apply C2 and tear the target feed back down before the next rollback
	// timer fire (#17741). Zero means no such installation is pending.
	confirmTargetFeedInstallPending atomic.Uint64
	// confirmFeedDeferrals counts, per commit-confirmed generation, how often a
	// timed-out rollback was deferred because its target waits on a
	// dynamic-address feed (#9615). Read and written only by
	// executeConfirmedRollback, under applySem.
	confirmFeedDeferrals map[uint64]int
	// preApplyHookForTest fires in a background apply CALLBACK after it has
	// finished reading config for its own decisions and immediately before it
	// hands off to applyActiveConfig / applyActiveConfigResult.
	//
	// It exists because the #6716 inversion is only observable in that exact
	// window: a callback must read the active config, THEN a commit must land,
	// THEN the apply must run. Firing the callback after committing lets the
	// callback's own read see the new config, so the test passes whether or not
	// the wiring re-reads under the semaphore — which is how a first version of
	// the #6716 guard stayed green against a reverted call site.
	preApplyHookForTest func()
	// beforeCommitConfirmedPromotionForTest fires after the rollback-target
	// pre-flight and before the store atomically checks the captured window
	// generation and promotes. It lets the #17695 test confirm the pending
	// window at the exact time-of-check/time-of-use boundary.
	beforeCommitConfirmedPromotionForTest func()

	// bootstrapTeardownForTest, when non-nil, replaces the real per-step
	// teardown executed inside enterBootstrapMode (#5868). Test-only seam:
	// it lets bootstrap_rollback_report_test.go inject synthetic teardown
	// step outcomes (including failures for the FRR-clear / dataplane-teardown
	// steps) to exercise the failure-aggregation and honest DEGRADED/complete
	// reporting without faking the concrete netlink/FRR/dataplane owners.
	bootstrapTeardownForTest func() []bootstrapTeardownStep

	// dhcpRelayReconcileForTest substitutes the relay reconcile result so
	// bootstrap's degraded aggregation can be tested without a live relay.
	dhcpRelayReconcileForTest func(*config.Config) error

	// applyErrForTest is the error the applyBodyForTest seam returns from
	// applyConfigLocked (default nil = success). Test-only: lets a test drive
	// commitAndApply / commitConfirmedAndApply through the real apply→sync
	// error-classification (#4034) with an injected FATAL protocol-gate error,
	// a non-fatal best-effort subsystem error, or a context abort, without
	// standing up the full dataplane. Only consulted when applyBodyForTest is
	// set, so a test that does not touch it is byte-identical to before.
	applyErrForTest error

	// syncPeerForTest, when non-nil, replaces the real commit/rollback peer
	// push after its snapshot-protocol preflight revalidation. Test-only seam:
	// the production route ultimately queues through the SessionSync
	// peer-snapshot-protocol guard and needs a live TCP transport, so tests
	// inject this to observe the committed/rolled-back config, including the
	// active text production reads from d.store.ShowActive().
	syncPeerForTest func()

	// hostInboundFailOpen groups the four previous-apply host-inbound
	// fail-open / ambiguity sets (#3698 addressless zones, #3710 addressless
	// {zone,iface,family} windows, #3718 order-dependent ambiguous addresses,
	// and #10431 ambiguous ingress netdevs). applyHostInboundFilter diffs the
	// current sets against these to emit state-transition logs only, keeping
	// warnings low-noise across repeated commits / DHCP renewals. All four maps
	// are written and read only under applySem in applyHostInboundFilter. See
	// hostInboundFailOpenState in daemon_nft.go (the file that owns the
	// diff/log functions). This is increment 4 of the #4407 Daemon god-struct
	// decomposition; the maps keep their exact map[string]bool types and are
	// reached as d.hostInboundFailOpen.<field>.
	hostInboundFailOpen hostInboundFailOpenState

	// hostInboundEnforced is the process-local historical gate for the #5644
	// cold-boot fallback. Successful real loads Store true, including program-only
	// generations; successful fallbacks Store true when their exact snapshot
	// contains a scoped host-inbound DROP (local-address or catalog-multicast
	// ingress). A fallback with no such scope leaves false so a later failed real
	// invocation can try another snapshot. A successful no-enforcement TEARDOWN
	// (the table is deleted because nothing is enforceable) Stores false: with no
	// table installed the "a protecting table exists" premise no longer holds, so
	// a later enforceable generation whose first real load fails must take the
	// cold-boot fence path rather than assume a retained table (#5790). A teardown
	// FAILURE (a table may still be installed) does NOT clear it. #16823: the
	// #15264 kernel-truth recheck ALSO Stores false (and clears the coverage
	// sets) when an established table is kernel-proven gone after an out-of-band
	// `nft flush ruleset` — the retention premise is equally false there, and a
	// failed re-apply must fence instead of trusting the stale covered set.
	// #17861: the recheck clears that state while holding applySem, so a
	// stale observation can never wipe a concurrently published fresh
	// generation's retention state.
	// True proves neither current xpf_hostinbound table presence nor coverage
	// of every current local address — the day-2 COVERAGE gap is tracked
	// separately by hostInboundCoveredAddrs (#5789, #5790). Production access
	// is serialized under applySem; atomic.Bool preserves the existing type,
	// not a current readiness reader. nft success and the following Store are
	// ordered operations in separate state domains, not one atomic publication.
	hostInboundEnforced atomic.Bool
	// hostInboundPreActivationFence retains temporary address drops across
	// consecutive applies until a successful full host-inbound render retires
	// the dedicated preactivation nftables table. applySem serializes access.
	hostInboundPreActivationFence *xnft.GapFenceSpec
	// hostInboundGapFenceSpec retains fail-closed gap inputs until a successful
	// real render removes the independent coverage-gap table.
	hostInboundGapFenceSpec *xnft.GapFenceSpec

	// earlyInputHandoffDone reports that the #10751 pre-networkd input barrier
	// has been handed off (removed after host-inbound enforcement, a scoped
	// fallback, or a no-enforcement teardown). Bootstrap installs a guard
	// without marking handoff. Before the
	// first handoff the barrier is EXPECTED present, so pre-apply attestation
	// reinstalls it when missing; after handoff it is EXPECTED absent and must
	// never be reinstalled. Serialized under applySem with the handoff sites
	// (plus the single-threaded bootstrap path, which runs before applies).
	earlyInputHandoffDone atomic.Bool
	// earlyInputHandoffRetryOwed18746 records that a first handoff was
	// refused (removeEarlyInputBarrierAtHandoff) and the barrier stayed up.
	// Its owner is reassertHostInboundGapOnce, which re-applies the active
	// config every hostInboundGapReassertInterval until the handoff
	// completes. Without it a boot-time refusal waited for the next commit or
	// lease, with the box closed (#18746, AG on #18759). setEarlyInputHandoffDone
	// discharges it.
	earlyInputHandoffRetryOwed18746 atomic.Bool

	// earlyInputBarrierStateMu guards the pre-handoff retained-hold state
	// below (#17854): the writers run under applySem, but the
	// HostInboundApplied projection and the 30s host-inbound gap loop read
	// the fields without it, so the fields need their own lock.
	earlyInputBarrierStateMu sync.Mutex
	// earlyInputHandoffPendingSince is the wall-clock start of the current
	// pre-handoff hold (#16785): the first apply that retained the barrier
	// for pending DHCP intent, lo0 failure, changed addresses, or an
	// uncovered fallback. Zero when no hold is open. Projection-only: it
	// drives BarrierRetained reporting, never the bound.
	earlyInputHandoffPendingSince time.Time
	// earlyInputHandoffPendingDetail names the scopes holding the barrier
	// (e.g. "untrust/ge-0/0/1.0 inet6"), for the retained log and the
	// HostInboundApplied projection.
	earlyInputHandoffPendingDetail string
	// earlyInputPendingBoundSince is the wall-clock start of the bounded
	// #16785 PENDING hold alone: only a retention for pending DHCP intent
	// opens it, and only it is compared against
	// earlyInputPendingHandoffBound. #17854: an lo0 failure or a
	// changed-addresses hold has no substitute backstop once the barrier
	// is gone, so it must never be timed out by this clock. The 30s
	// host-inbound gap loop re-drives an apply when it expires so the
	// bound fires without a commit. Zero when no pending hold is open.
	earlyInputPendingBoundSince time.Time
	// earlyInputBarrierRetainedNowFn is the wall clock for the pending
	// hold. A var so #16785 tests drive the bound deterministically.
	earlyInputBarrierRetainedNowFn func() time.Time

	// earlyInputGuardSwapFailed latches a failed bootstrap lifeline-guard
	// swap (the global barrier was retained instead). Surfaced via the
	// xpf_early_input_guard_swap_failed gauge and /health (non-fatal),
	// cleared by the next successful swap. Without it an indefinite
	// bootstrap with blocked remote recovery is invisible to monitoring.
	earlyInputGuardSwapFailed atomic.Bool
	// hostInboundDataplaneFresh is the #9637-D1 pre-landing fail-closed gate:
	// true iff the dataplane runs this generation's snapshot. applyHostInboundFilter
	// consults it to decide whether the reinject accept may be installed; a #5679
	// deferred-error generation (or any ApplyConfig failure, abort-class included)
	// clears it so the render omits the accept — byte-identical to the pre-#9637
	// ruleset — and the next successful install after any failure removes an
	// installed accept the same way (the tail re-renders accept-less while the
	// flag is clear). Zero value false is fail-closed: no accept renders before
	// first successful PUBLISHED ApplyConfig. Writers: set ONLY where this
	// generation's snapshot is published AND acknowledged — the ApplyConfig
	// call site in applyDataplaneAndHACore and the #5134 same-config
	// worker-arm re-apply (same cfg, so views/addresses cannot diverge
	// there) set it iff ApplyConfig succeeded WITHOUT deferring its publish
	// (ApplyResult.SnapshotPublishDeferred, set ONLY on the XSK-startup
	// deferred branch — the one success-without-publish site; the normal
	// tail publishes synchronously). Cleared on any ApplyConfig failure AND
	// on deferred-publish success (fail-closed: the helper still serves the
	// previous snapshot until the status loop lands it) AND on
	// post-promotion closeout entry (closeoutHostAuthOnPostPromotionError — the C1/C2
	// closeout renders the INCOMING config with the previous snapshot still
	// installed, F1-A). An InstallHostInbound failure deliberately leaves it
	// untouched: the retained table's staleness is the pre-existing #5789
	// class (commit fails closed via H7, next call-site outcome re-drives
	// the flag), and a compensating render here would fight the
	// gap-fence/coveredAddrs machinery that assumes the retained generation.
	// AVAILABILITY NOTE (not authorization): a deferred success renders
	// accept-less until the NEXT apply republishes (feed onUpdate
	// re-applies bound this in practice); a rejected deferred publish
	// disables ctrl via publishPreparedSnapshotFailClosedLocked, so no reinject can
	// reach the accept at all (residual in-flight drain only).
	hostInboundDataplaneFresh atomic.Bool

	// #7181 applied-state latch. hostInboundEnforced above is STICKY-TRUE and so
	// cannot distinguish "established and current" from "established but a later
	// render failed" -- the day-2 state daemon_nft.go's gap-fence branch exists to
	// handle. These four carry that distinction out to the operator-facing
	// projections via HostInboundApplied(); see host_inbound_applied_7181.go.
	// Written on the same applySem-serialized paths as hostInboundEnforced.
	hostInboundApplyGen            atomic.Uint64
	hostInboundLastApplyFailed     atomic.Bool
	hostInboundLastFailureUnixNano atomic.Int64
	hostInboundGapFenceActive      atomic.Bool
	// hostInboundEstablished15264 is the STICKY historical establishment bit
	// behind HostInboundApplied().Established (#16823): set wherever a real
	// load or scoped fallback first establishes host-inbound protection
	// (every hostInboundEnforced Store(true) site), cleared only by a
	// successful no-enforcement teardown — the same transitions that used to
	// drive Established through hostInboundEnforced. It exists separately
	// because #16823 clears hostInboundEnforced on kernel-proven drift (so a
	// failed re-apply takes the cold-boot fence path) while Established must
	// keep reporting "established but stale" until a real install succeeds,
	// and because the #15264 recheck probe gate must survive that clearing
	// (a latch-gated probe would go blind after the first drift episode).
	// Set under applySem alongside hostInboundEnforced; read atomically by
	// the recheck tick and the operator projections.
	hostInboundEstablished15264 atomic.Bool
	// hostDriftNoticed15264 de-dupes the #15264 kernel-drift Warn to one
	// line per episode (mirrors mgmtReassertNoticed #6803): set when the
	// low-rate kernel-truth recheck first finds an established table
	// missing, cleared when a later pass observes no drift.
	hostDriftNoticed15264 atomic.Bool
	// hostKernelTruthUnreadable18746 counts consecutive recheck passes whose
	// kernel reads failed (#18746, AD on #18759). An unreadable pass proves
	// nothing and stays Current, so a probe that is stuck unreadable would
	// otherwise be blind with no trace. See noteKernelTruthUnreadable18746.
	hostKernelTruthUnreadable18746 atomic.Int32

	// hostInboundConntrackDebt is the #6802 retry debt: a conntrack revocation
	// that FAILED, so stale kernel entries for now-denied host services may
	// still be riding the chain's leading `ct state established,related accept`.
	//
	// Deliberately not a commit failure. The nft table is already applied so
	// enforcement for NEW connections holds, and failing the commit would roll
	// back correct enforcement over a transient conntrack-subsystem error — that
	// rationale predates #6802 and is unchanged. What #6802 adds is everything
	// else: before it there was no return value, no dirty flag, no counter, no
	// metric and no periodic reconcile, so the failure left no trace and the only
	// re-attempt was the next externally-triggered apply.
	//
	// It stores the exact arguments the failed flush was called with, because a
	// retry must re-drive the SAME desired set: re-deriving it from the current
	// config would silently retry a different revocation than the one that
	// failed, and the two differ precisely when a commit landed in between.
	hostInboundConntrackDebt atomic.Pointer[hostInboundConntrackFlushRequest]
	// hostInboundConntrackFlushFailures counts revocation failures (#6802). It is
	// the operator-visible signal the pre-#6802 code had none of; a rising value
	// means now-denied host-inbound flows may still be authorized.
	hostInboundConntrackFlushFailures atomic.Uint64
	// keptSuspiciousMu guards keptSuspiciousStash: the last flush sweep's
	// kept-suspicious evidence (#10752 round 4). The commit funnel clears it
	// immediately before its apply; flushDeniedHostInboundConntrack stores a
	// fresh report at the end of every sweep it runs; the funnel reads it
	// when projecting the transition-aware commit warning. Same-goroutine
	// under applySem on the commit path; the mutex covers background applies
	// (DHCP/HA/retry) that also run the sweep.
	keptSuspiciousMu    sync.Mutex
	keptSuspiciousStash *keptSuspiciousApplyReport
	// tcpLoosePostureFailures counts nf_conntrack_tcp_loose=0 establish/verify
	// failures (#10752). tcpLooseDisabled latches true only when the value last
	// verified as zero; every successful host-inbound apply re-drives both, so
	// a manual revert converges on the next commit.
	tcpLoosePostureFailures atomic.Uint64
	tcpLooseDisabled        atomic.Bool
	// hostInputFenceConntrackDebt is separate from the service-tightening
	// reconcile above: an XFRM master overlay revokes every direct-host flow,
	// including flows that ordinary host-inbound policy still permits.
	hostInputFenceConntrackDebt     atomic.Pointer[hostInputFenceConntrackRequest]
	hostInputFenceConntrackFailures atomic.Uint64
	hostInputFenceConntrackActive   atomic.Pointer[hostInputFenceConntrackRequest]

	// mgmtReassertNoticed is the #6803 owner's down-STREAK flag: set on the first
	// tick of a management-listener outage, cleared when one is re-bound. It
	// exists only to keep the log honest — a permanently-unbindable endpoint is
	// re-driven every 30s for the life of the daemon, and a Warn on every tick
	// would bury the real diagnostics under ~2900 identical lines a day.
	mgmtReassertNoticed atomic.Bool

	// hostInboundCoveredAddrs tracks all unicast destinations denied by the
	// retained enforcement, including per-ingress IngressDeny addresses. Keys are
	// "<fam>|<addr>" ('4'/'6'). It is compared to the complete real-table desired
	// set and handoff newcomer set. Updated only after a successful real table or
	// cold-boot fence install; left unchanged on failure because nft retention
	// preserves that generation; cleared after successful teardown.
	hostInboundCoveredAddrs map[string]struct{}

	// hostInboundDHCPRetainedAddrs is the narrower destination-wide subset used
	// to exempt addresses from the new-interface DHCP backstop. IngressDeny
	// addresses are deliberately excluded: those rules are scoped to the old
	// ingress netdevs and cannot suppress a later unleased-DHCP interface guard.
	// Updated and cleared alongside hostInboundCoveredAddrs under applySem.
	hostInboundDHCPRetainedAddrs map[string]struct{}
	// kernelKnobs is the #17068 BestEffortKernelKnob lifecycle registry:
	// owners assert procfs knobs through it (prior captured on first
	// assert) and release them on config removal so the host returns to
	// its pre-assert state. Lazily created by knobs(); guarded by
	// kernelKnobsMu because apply paths and ipmon actuation can race.
	kernelKnobsMu sync.Mutex
	kernelKnobs   *fsatomic.KernelKnobs
	// lo0Enforced records whether the currently-loaded xpf_lo0 table is a REAL
	// operator filter (the #6476 lo0 cold-boot fence gate). It is set true ONLY by
	// a successful real InstallLo0 that RENDERED AT LEAST ONE KERNEL RULE. A cold-boot
	// FENCE deliberately does NOT set it — a fence is NOT a real filter (its chain is
	// `policy accept` and drops only the firewall-local addresses present in the
	// snapshot it was rendered from, so a later-appearing address is not covered), so
	// lo0Enforced stays false across a fence. A successful no-filter TEARDOWN Stores
	// false (the table is deleted); a teardown FAILURE (a table may still be
	// installed) does NOT clear it.
	//
	// #6529/#9940: a render that produces ZERO rules is refused by
	// applyLo0Filter BEFORE InstallLo0 can atomically replace the live table.
	// The daemon preflight covers a filter with no terms and a filter whose
	// terms all lower to zero rules (a Junos match-nothing scope, e.g. an
	// unresolved `from source-prefix-list`). A zero-rule render is not a
	// successful install: existing state is retained and the commit receives a
	// visible fault; cold start takes the #6476 fail-closed fence path.
	//
	// The preflight uses the retained daemon lowering, while the count reported
	// by Installer.InstallLo0 remains a defensive renderer-drift guard. This
	// keeps the empty-render refusal before the netlink transaction while
	// preserving the rendered-rule count as the enforcement latch's source of
	// truth for every successful non-empty install.
	//
	// It gates the day-2 fence-skip in applyLo0Filter: a failed InstallLo0 installs
	// a fence UNLESS a real filter is currently loaded. This must key on real-filter-
	// loaded, NOT "any protecting table exists" (#6489). The earlier design set a
	// single flag true on BOTH a real load AND a scoped fence, conflating the two —
	// so a fence -> new-address -> real-install-fails sequence SKIPPED re-fencing and
	// left the newly-appeared address reachable through the stale fence's
	// `policy accept` (fail-open). Because a fence no longer sets lo0Enforced, the
	// gate stays open after a fence and RE-RENDERS the whole-table fence from the
	// current snapshot on every day-2 failure while no real filter is loaded
	// (covering the new address); a retained REAL filter (true) is trusted to govern
	// every local address so no fence is installed — the intended divergence from the
	// host-inbound per-address gap fence (#5789), which lo0 does not need because the
	// operator's hand-authored filter is not per-destination-address scoped.
	//
	// The management-IP-on-non-lifeline lockout and the zone-less-router empty
	// fence that #6492 filed against the SHARED fence builder are fixed:
	// dpuserspace.BuildFenceAddrSets now derives a fence-only drop scope (shared
	// addresses withheld, every firewall-local address covered). One residual is
	// still open and is NOT addressed here: a retained REAL lo0 filter with no
	// catch-all term (a valid config, compiler_filter_nocatchall_3295_test) need
	// not itself cover a new day-2 address — the lo0 filter's own coverage
	// semantics, independent of this boot fence. Production access is serialized
	// under applySem (via applyLo0Filter); atomic.Bool matches the
	// hostInboundEnforced type.
	lo0Enforced atomic.Bool

	// lo0LastFailed records the outcome of the most recent applyLo0Filter call:
	// true iff it returned an error. applyTailReconciles runs lo0 before
	// host-inbound in every apply, so the host-inbound handoff reads this as
	// the CURRENT apply's lo0 outcome and retains the #10751 early barrier
	// when lo0 protection failed (an intended lo0-only policy must not lose
	// its only backstop to an independent teardown). Direct (non-tail)
	// host-inbound callers see false until the first lo0 apply, preserving
	// the un-gated behavior there.
	lo0LastFailed atomic.Bool

	// mgmtVRFInterfaces tracks interfaces bound to the management VRF (vrf-mgmt).
	// Used by collectDHCPRoutes to exclude management routes from FRR.
	//
	// Concurrency (#5113): the apply path publishes a fresh map on each commit
	// under applySem, but the DHCP-manager lease-change callback
	// (onDHCPAddressChange) reads it WITHOUT applySem — an unsynchronized
	// concurrent map-pointer read/write (a real Go data race). The published
	// maps are immutable (replaced wholesale, never mutated in place), so the
	// field is an atomic.Pointer: apply publishes with a single Store (see
	// publishMgmtVRFIfaces) and every reader Loads a consistent snapshot
	// lock-free (see mgmtVRFIfaceSet). Load may return nil before the first
	// publish — readers treat that as "no mgmt VRF interfaces yet".
	mgmtVRFInterfaces atomic.Pointer[map[string]bool]

	// hbControlLinkMoves is the control link's routing VRF master-move count
	// (routing.Manager.VRFMasterMoveSeq) at the last heartbeat-restart
	// decision (#18597). The heartbeat is restarted after a management-VRF
	// rebind only when the count moved since then, so a commit that leaves
	// em0 in vrf-mgmt keeps its heartbeat sockets. Read and written only by
	// the apply path under applySem; see controlLinkMovedSinceLastCheck.
	hbControlLinkMoves controlLinkMoveMark

	// rgStates tracks the unified cluster + VRRP state for each
	// redundancy group. Both watchClusterEvents and watchVRRPEvents
	// funnel transitions through rgStateMachine, which determines the
	// desired rg_active value and provides an epoch counter for
	// stale-update detection.
	rgStatesMu sync.RWMutex
	rgStates   map[int]*rgStateMachine
	// rethServices tracks the last RETH ownership edge driven per RG and
	// whether its service tail needs recovery (#16696). Generation fencing
	// prevents stale apply/clear completions from overwriting newer edges.
	// Guarded by rethServicesMu.
	rethServicesMu sync.Mutex
	rethServices   map[int]rethServicesEdgeStatus
	// nonVIPAnnounceMu / nonVIPAnnounced guard the legacy-VRRP non-VIP
	// announce (#17052) against duplicate bursts within one activation.
	// The map value is the rg-state ACTIVATION generation claimed
	// (rgStateMachine.CurrentActivation — increments only on
	// inactive->active transitions, never on no-change reconcile
	// inputs). SendAnnounceTargets is edge-triggered, so whichever
	// producer (cluster event, VRRP MASTER event, or reconcile pass)
	// first observes an activation claims its generation here; the
	// marker is cleared explicitly on the deactivation arms
	// (clearLegacyNonVIPAnnounce) so the next failover announces again.
	// Guarded by nonVIPAnnounceMu.
	nonVIPAnnounceMu sync.Mutex
	nonVIPAnnounced  map[int]uint64

	// blackholeRoutes tracks blackhole routes injected for inactive RG subnets.
	// When an RG goes BACKUP, we inject blackhole routes for its RETH subnets
	// to prevent FIB from routing return traffic via the default route (which
	// would escape via WAN). Instead, bpf_fib_lookup returns BLACKHOLE and
	// the FIB failure handler triggers fabric redirect to the peer.
	blackholeMu     sync.Mutex
	blackholeRoutes map[int][]netlink.Route

	// reconcileNowCh triggers an immediate RG state reconciliation pass.
	// Sent on event channel drops (cluster or VRRP) so recovery does not
	// wait for the 2-second periodic ticker.
	reconcileNowCh chan struct{}

	// reconcileTickHook, when non-nil, REPLACES the per-pass reconcile action
	// (reconcileRGState) in reconcileRGStateLoop. Test-only seam (#5681 / M23):
	// it lets the shutdown-ordering regression test make a reconcile pass
	// observably in-flight so it can prove the loop is joined by the run
	// WaitGroup BEFORE HA ownership-relinquish cleanup runs. Always nil in
	// production; reconcileRGStatePass calls the real reconcileRGState.
	reconcileTickHook func()

	// Fabric cross-chassis forwarding state for periodic refresh (#17040):
	// the two fabric slots (fab0/fab1) are one parameterized state, not
	// hand-mirrored field pairs — fab1 drifted into real defects twice
	// (#15683, #15918) while the copies were maintained by hand.
	//
	// Epoch-scoped (#17060): slot state is (re)installed by the populate
	// loops each comms epoch and zeroed by clearFabricSlots during
	// stopClusterComms or successor preflight.
	fabricMu sync.RWMutex
	// fabricSlots holds both slots under fabricMu, EXCEPT refreshCh,
	// which is guarded by clusterCommsMu exactly as the former
	// per-slot refresh-channel fields were (#4958): the constructor
	// publishes it and teardown/preflight nil it under that lock, while
	// populate loops receive their channel by value.
	fabricSlots [2]fabricSlot
	// vipWarnedIfaces tracks interfaces that already emitted a
	// "directAddVIPs: interface not found" warning to avoid log spam
	// from the reconcile ticker. Reset on config commit.
	//
	// #7532: guarded by its OWN mutex, and reachable only through
	// resetVIPWarnings / shouldWarnVIPIface / clearVIPWarning. The reset runs
	// on the apply path under applySem while the lazy-init, read, assign and
	// delete run on the VRRP reconcile path, which holds no such lock — so the
	// two used unrelated synchronization. A reset landing between the reconcile
	// path's nil-check and its assignment is `assignment to entry in nil map`,
	// and two reconcile writers are a fatal `concurrent map writes` throw.
	//
	// A dedicated lock rather than widening applySem: this is warning
	// suppression, it has no ordering relationship with an apply, and putting
	// the reconcile ticker behind the apply semaphore would couple a log-spam
	// guard to the heavy apply pipeline.
	vipWarnedMu     sync.Mutex
	vipWarnedIfaces map[string]bool

	// syncPeerAddr is the primary peer address used for gRPC peer dialing
	// (session queries, config sync). Set to control link or fabric
	// peer depending on sync transport mode.
	syncPeerAddr string
	// syncPeerAddr1 is the secondary fabric peer address (fab1) for
	// gRPC peer dialing failover.
	syncPeerAddr1         string
	syncPeerAddr1Disabled bool
	// fab1LocalHost is the fab1 local host (no port) the live dual-fabric
	// SessionSync bound at epoch construction (#18613). Guarded by fabricMu
	// and only valid when fab1LocalGen matches clusterCommsGen.
	fab1LocalHost string
	fab1LocalGen  uint64
	// fab1LocalWarnedGen records the comms generation for which the #18613
	// fab1-local mismatch warning was already emitted. A new epoch warns again.
	fab1LocalWarnedGen uint64

	// grpcSrv is the gRPC server published by startGRPCServer for the
	// fabric listener and live readers (#17264). grpcReady is closed once,
	// strictly after the first Store, so a waiter that observes the close
	// is guaranteed a non-nil Load. The channel is created lazily by
	// grpcReadyChan because Daemon is built by &Daemon{} literals that
	// never run a constructor.
	grpcSrv       atomic.Pointer[grpcapi.Server]
	grpcReady     chan struct{}
	grpcReadyInit sync.Once
	grpcReadyOnce sync.Once

	// daemonCtx is the parent context from Run(), used to derive
	// independently-cancellable sub-contexts for the daemon-lifetime
	// background goroutines (cluster comms, flow-export/IPFIX relays, RPM
	// probe-pin retry, the policy scheduler, and the dataplane runtime
	// dp.Start). In production cmd/xpfd passes context.Background() into Run,
	// so daemonCtx is NEVER cancelled — those goroutines are torn down
	// EXPLICITLY in the shutdown sequence (stopFlowExporter, rpm.StopAll,
	// cluster.Stop, dp.Teardown, ...), and the orderly teardown (logFinalStats
	// through dp.Telemetry, the HA rg_active clear through dp.HA()) still needs
	// the dataplane runtime live while it runs. daemonCtx is therefore NOT the
	// apply-abort signal; see applyCancelContext / applyCancelCtx (#2926).
	daemonCtx context.Context

	// applyCancelContext is the daemon-lifetime context whose cancellation
	// aborts an in-flight applyConfigLocked at its coarse boundaries
	// (C1/C2/C3) on daemon stop (#2926). Run creates it as a child of the
	// SIGTERM/SIGINT signal context, so a real `systemctl stop xpfd` cancels
	// it. It is kept SEPARATE from daemonCtx so the apply-abort signal does
	// not disturb the lifetimes of the other daemonCtx-derived background
	// goroutines (which the shutdown sequence tears down explicitly and which
	// the orderly teardown still needs live). applyCancelCtx() returns it; a
	// nil value (early boot / unit tests with no wiring) falls back to a
	// non-cancellable context so an apply never aborts spuriously.
	applyCancelContext context.Context

	// applyCancel cancels applyCancelContext. Run defers it and also calls it
	// explicitly at the start of the shutdown sequence so an in-flight apply
	// bails before the explicit subsystem teardown runs.
	applyCancel context.CancelFunc

	// clusterCommsCancel cancels the sub-context used by startClusterComms
	// goroutines. Set when cluster comms are started, called to restart them
	// on config change (#87).
	clusterCommsCancel context.CancelFunc

	// clusterCommsCtx is the currently-live cluster comms sub-context (the
	// context clusterCommsCancel cancels). Held so runtime knob toggles can
	// (re)launch comms-scoped loops — e.g. the #2239 DHCP lease-sync push loop
	// started on a `dhcp-lease-synchronization` commit (#4647) — against the
	// same lifetime as the connect-time launch. Nil when comms are stopped.
	clusterCommsCtx context.Context

	// activeClusterTransport stores the transport config used by the
	// currently running cluster comms. Compared on each applyConfig to
	// detect changes that require a comms restart (#87).
	//
	// Guarded by clusterCommsMu since #6290; write only through
	// setActiveTransportIfCurrent (epoch-gated) and read only through
	// activeTransport, which returns one snapshot. Never touch this field
	// directly — the boot writer holds neither applySem nor this mutex, so
	// an unguarded access here is a real data race, not a theoretical one.
	activeClusterTransport clusterTransportKey

	// clusterCommsRestartNeeded is set by a teardown that does NOT restart
	// (bootstrap rollback) and consumed by step 20 (#7901). Guarded by
	// clusterCommsMu.
	clusterCommsRestartNeeded bool

	// startClusterCommsFn is the startClusterComms entry point used by
	// applyTailReconciles step 20; overridable in tests (#6878).
	//
	// The real startClusterComms early-returns when the store holds no committed
	// cluster config, so in a unit harness its ABSENCE is unobservable: the three
	// #5078 subtests watch clusterCommsGen, which stopClusterComms bumps first,
	// and deleting the start call left the whole package green. A build that tore
	// comms down on every endpoint change and never brought them back up passed
	// the suite while every endpoint move silently left the cluster with no
	// session-sync.
	//
	// The seam is at the CALL SITE rather than inside startClusterComms so a test
	// can observe restart COMPLETION without standing up heartbeat/sync sockets.
	// nil selects the real method; production never sets it.
	startClusterCommsFn func(context.Context)

	// clusterCommsStopMu serializes stop-and-join operations. A stop detaches
	// its epoch before joining it; another stop must not mistake that detached
	// epoch for idle while its populate callbacks can still update fabric state.
	clusterCommsStopMu sync.Mutex
	// clusterCommsLifecycleMu serializes epoch creation and successor
	// preparation with final teardown side effects. It is acquired before
	// clusterCommsMu when both are needed. Stop joins its captured per-epoch
	// work outside this lock; successor preparation joins all registered
	// constructors while holding it, and constructor registration takes it too.
	clusterCommsLifecycleMu sync.Mutex
	// clusterCommsMu guards the cluster-comms epoch state that is published
	// asynchronously by the startClusterComms constructor goroutine and torn
	// down by stopClusterComms: sessionSync, the fabric slots' refreshCh channels,
	// clusterCommsCtx/clusterCommsCancel, clusterCommsGen (#4958), the current
	// clusterCommsEpoch and its constructor/fabric join groups, and
	// activeClusterTransport, which joined the epoch in #6290. Before #4958 the
	// constructor wrote sessionSync (and re-dereferenced it) and the fabric
	// channels from an untracked goroutine with no lock, so a stop→start restart
	// could nil-deref (stop nils sessionSync between the goroutine's write and its
	// next read) or let a stale constructor overwrite a newer epoch's
	// session/endpoints. The mutex makes every read/write of these fields
	// race-free; clusterCommsGen provides publish-if-current.
	clusterCommsMu sync.Mutex
	// sessionSyncTimeoutProfile is the latest applied timeout profile. The
	// atomic snapshot bridges apply callbacks and asynchronous sync publication.
	sessionSyncTimeoutProfile atomic.Pointer[cluster.ReceiverSessionTimeoutProfile]

	// clusterCommsGen is the cluster-comms epoch counter (#4958). Both
	// startClusterComms and stopClusterComms bump it under clusterCommsMu;
	// startClusterComms captures the post-bump value and hands it to its
	// constructor goroutine, which publishes sessionSync/fabric channels ONLY
	// while the counter still matches (publishSessionSyncIfCurrent). A late
	// constructor whose epoch was superseded by a restart drops its publish
	// instead of clobbering the live epoch's state.
	clusterCommsGen uint64

	// clusterCommsEpoch owns the constructor and fabric-loop joins for the
	// current generation. beginClusterCommsEpoch replaces it under this lock;
	// stopClusterComms captures and detaches it before waiting outside the lock.
	clusterCommsEpoch *clusterCommsEpoch
	// clusterCommsConstructorsWG joins constructors from predecessor epochs
	// before successor preparation retires a published SessionSync. Its Add
	// operations share clusterCommsLifecycleMu with Wait, preventing an Add
	// from racing the preflight join.
	clusterCommsConstructorsWG sync.WaitGroup

	// startupGoodbyeRA tracks whether cold-backup cleanup is complete for each
	// inactive RG. Distinct router identities must successfully receive a
	// goodbye; the shared stable RETH identity is intentionally suppressed so a
	// cold backup cannot withdraw the peer's live router. A send failure leaves
	// the bit unset so the reconcile ticker retries (#5093).
	// startupGoodbyeMu guards it plus startupGoodbyeInflight, which are written
	// from the async goodbye goroutine as well as the reconcile loop.
	startupGoodbyeMu       sync.Mutex
	startupGoodbyeRA       map[int]bool
	startupGoodbyeInflight map[int]bool
	// startupGoodbyeWithdrawFn is the WithdrawOnce entry the cold-boot goodbye
	// goroutine calls; overridable in tests to force per-interface outcomes
	// (#5093). Nil means use d.ra.WithdrawOnce.
	startupGoodbyeWithdrawFn func([]*config.RAInterfaceConfig) []ra.GoodbyeResult

	// Cluster RA convergence (#5861). In cluster mode RA senders run ONLY on
	// the RG that is the current active owner; the desired RA set is the union
	// of buildRAConfigs filtered to the currently-active RGs. reconcileClusterRAServices
	// funnels EVERY cluster RA transition — a day-2 config commit, a VRRP
	// MASTER/BACKUP transition, and a periodic dropped-event safety pass —
	// through one owner-gated + serialized applier so a config edit on a
	// stable-active RG (no ownership transition) actually re-applies RA instead
	// of stranding stale prefixes/lifetimes/options until the next failover.
	//
	// raReconcileMu serializes the ownership snapshot and the ra.Apply so a
	// config apply cannot race a demotion and re-arm/transmit RA on a node that
	// just became inactive (the demotion-race guard): the VRRP demote path
	// updates rg-state BEFORE taking this lock to converge RA sender state, so
	// the snapshot always reflects the true current owner at apply time.
	//
	// lastRAReconcileHash is the digest of the last successfully applied desired
	// set (empty = no senders). A matching hash short-circuits the periodic pass
	// so it costs nothing when nothing changed; a mismatch (config edit, PD
	// prefix change, or ownership move) drives ra.Apply, which diffs safely.
	//
	// raApplyFn is the ra.Apply entry point; overridable in tests to spy on the
	// applied desired set. Nil means use d.ra.Apply.
	raReconcileMu       sync.Mutex
	lastRAReconcileHash string
	// #16773: digest of the last successfully applied STANDALONE desired
	// set, guarded by raReconcileMu. Separate from lastRAReconcileHash so a
	// standalone apply (applyServicesReconcile / the renew reconcile) never
	// poisons the cluster digest across a mode transition.
	lastStandaloneRAHash string
	// #19359: leaf lock and activity flags for DHCPv6-PD LAN address
	// reconciliation (ProtoDHCPv6PD-stamped IPv6 router addresses on
	// update-router-advertisement netdevs). Lock order: applySem ->
	// raReconcileMu -> pdAddrReconcileMu -> {dhcp.mu, rgStatesMu}.
	pdAddrReconcileMu       sync.Mutex
	pdAddrActive            atomic.Bool
	pdAddrBootCleaned       atomic.Bool
	pdAddrDirty             atomic.Bool   // #19761: true while latest reconcileDHCPv6PDAddresses returned converged=false
	pdHostInboundSeq        atomic.Uint64 // #20001: incremented whenever reconcileDHCPv6PDAddresses adds/removes a PD LAN address
	pdHostInboundAppliedSeq atomic.Uint64 // #20001: highest pdHostInboundSeq covered by a successful applyHostInboundFilter
	// #20144/#20612: dedup and refresh state for pushing active RG-owned PD PIOs to the HA peer.
	pdPIOSyncMu       sync.Mutex
	lastSentPDPIOHash string
	lastSentPDPIOSync *cluster.SessionSync
	lastSentPDPIOAt   time.Time
	raApplyFn         func([]*config.RAInterfaceConfig) error
	// raStatusFn supplies live sender source addresses so ownership changes can
	// silently stop a sender even after its RA config was removed. Nil means
	// use d.ra.Status.
	raStatusFn func() []ra.SenderInfo
	// raClearInterfacesFn is the per-interface silent-stop entry point used
	// when a shared cluster router identity becomes inactive. Nil means use
	// d.ra.ClearInterfacesWithoutGoodbye.
	raClearInterfacesFn func([]string) error

	// raHasDeadSendersFn overrides the dead-sender probe (#6793). Nil means use
	// d.ra.HasDeadSenders. It exists because the reassert loop's contract —
	// "re-drive the apply if and only if a sender is DEAD" — cannot be
	// exercised against a real ra.Manager without an interface whose ndp.Listen
	// genuinely fails, and a fixture that manufactured that would be asserting
	// the bind failure rather than the retry ownership.
	raHasDeadSendersFn func() bool

	// svcReloadDebt retains the runtime reload still owed for an xpf-managed
	// service configuration file whose reload failed after the file itself
	// converged (#6800). The managed-file appliers gate their reload on "did
	// the on-disk set change", which is what keeps a steady-state commit from
	// bouncing rsyslog/chrony — but it also meant a FAILED reload was erased by
	// the very convergence that preceded it. See daemon_service_reload_debt.go.
	svcReloadDebt serviceReloadDebt
	// chronyAcqStartRestarted: chrony has been restarted by this process
	// since it first rendered a `bindacqdevice` (#18584). Read and written
	// only by applySystemNTP, which runs under applySem. See there for why
	// the first binding apply of every process restarts chrony.
	chronyAcqStartRestarted bool
	// routingDebt is the #9693 routing reconcile debt (routing_reconcile_debt_9693.go).
	routingDebt routingReconcileDebt
	// #11497: a day-2 real+gap nft failure leaves the newcomer without a
	// protecting table. A scoped retry owner re-drives the active config until
	// the real host-inbound install converges.
	hostInboundGapDebt hostInboundGapDebt
	// hostInboundGapWakeCh wakes hostInboundGapReassertLoop promptly on an
	// unchanged-lease renewal while gap debt is owed (#16559). Depth 1,
	// coalescing; see nudgeHostInboundGapReassert for why the send must stay
	// non-blocking. Nil on a Daemon built without New, which the nudge tolerates.
	hostInboundGapWakeCh chan struct{}
	// #16773: wakes the standalone RA renew loop promptly when a
	// content-identical PD renewal moves the absolute expiry the live
	// sender holds. Depth 1, coalescing, non-blocking for the same
	// #16559 client-goroutine reason as hostInboundGapWakeCh. Nil on a
	// Daemon built without New, which the nudge tolerates.
	raRenewWakeCh chan struct{}
	// #9811: the caller-less auto-rollback apply's retry owner. Zero value
	// owes nothing.
	configDebt configApplyDebt

	// directAnnounceSeq cancels and supersedes scheduled direct-mode
	// post-failover re-announcement bursts per RG. A new schedule bumps
	// the sequence; in-flight goroutines exit when their generation is
	// no longer current or the RG is no longer active locally.
	directAnnounceMu       sync.Mutex
	directAnnounceSeq      map[int]uint64
	directAnnounceSchedule []time.Duration
	directSendGARPsFn      func(int)
	// directVIPOwned tracks the last direct-mode ownership state applied
	// for each RG so reconciliation can trigger one-shot side effects
	// (service start/stop, announce bursts) while still reasserting
	// VIP presence/removal idempotently every pass.
	//
	// directVIPShuttingDown latches non-blockingly once runShutdownSequence
	// enters Tier 2 (before cluster-resign / ra-stop) and again inside
	// directShutdownRemoveVIPs (#19357). Stored as atomic.Bool so
	// beginDirectVIPShutdown is strictly lock-free (0s, #19108) and lock-free
	// readers (shouldOwnDirectVIPs, directAnnounceActive,
	// scheduleDirectAnnounce, directBurstStillValid, reconcileClusterRAServices)
	// observe shutdown immediately without nested locking.
	directVIPMu           sync.Mutex
	directVIPOwned        map[int]bool
	directVIPShuttingDown atomic.Bool
	// frrStaticNHTReevalFn is a #19083 test seam that replaces the launch of
	// the static-NHT re-evaluation after a VIP removal.
	frrStaticNHTReevalFn func(rgID int)
	// #19050 B: per-RG ownership epoch, bumped (under directVIPMu, then this
	// leaf lock) only on a real ownership edge. The fast FRR install captures
	// it at the promotion edge and re-checks it under the FRR manager's
	// reloadMu. frrFastInstallFn is a test seam that replaces the launch;
	// frrFastInstallHook is a test seam called at named points of the
	// install (fastInstallTestHook19050).
	directVIPEpochMu   sync.Mutex
	directVIPEpoch     map[int]uint64
	frrFastInstallFn   func(rgID int, epoch uint64)
	frrFastInstallHook func(stage string)
	// garpClampWarned dedups the #5695 per-RG "gratuitous-arp-count clamped"
	// warning so directSendGARPs (per-failover path) logs it at most once per
	// RG, not per send. Guarded by garpClampWarnMu.
	garpClampWarnMu sync.Mutex
	garpClampWarned map[int]bool
	// poolTruncWarned dedups the #8405/#19475 pool-truncation warning per RG
	// and address family bitmask (bit 0 = v4, bit 1 = v6) so repeated
	// failovers stay quiet while a newly truncated second family still logs
	// once (#17052: split from garpClampWarned). Guarded by garpClampWarnMu.
	poolTruncWarned map[int]uint8
	// localFailoverCommitReady tracks whether this node has already
	// applied the local side of a freshly committed transfer request for
	// each RG. The cluster manager waits on this before telling the peer
	// to finalize demotion, so the old owner does not stand down before
	// the target daemon has processed the promotion edge.
	localFailoverCommitMu      sync.Mutex
	localFailoverCommitReady   map[int]bool
	localFailoverCommitTimeout time.Duration
	// localFailoverCommitDelay adds one short post-ready dwell after the
	// readiness bit flips so the VRRP/direct-ownership side effects that set
	// the bit have a chance to propagate before the peer finalizes demotion.
	localFailoverCommitDelay time.Duration
	// frrHA coalesces RG-edge FRR reconciles (#18561); see daemon_frr_ha_coalesce.go.
	frrHA frrHACoalescer
	// ipmonGateHA coalesces RG-edge ip-monitoring gating reconciles behind
	// the same debounce (#18561): the reconcile holds applySem across an FRR
	// reload and a snapshot publish.
	ipmonGateHA frrHACoalescer
	// frrApplySeq orders HA FRR renders (#18561): every HA render (under
	// applySem) and every RG ownership edge bumps it, and an HA render is
	// applied, after applySem is released, only while it is unchanged and
	// the FRR manager's WriteGeneration has not moved (see
	// applyFRRConfigIfCurrent), so it can never overwrite a newer config.
	frrApplySeq atomic.Uint64
	// fibHashMu serializes reconcileFibMultipathHashPolicy, which the HA
	// reconcile now reaches outside applySem (#18561).
	fibHashMu sync.Mutex
	// failoverActuations owns the failover fence barriers (#16124): the
	// wait map watchClusterEvents resolves once it has finished ACTUATING
	// a demotion (VRRP resign to priority-0 / rg_active clear), the
	// consumed-verdict ledger, and the wait timeout, under one mutex.
	// armFailoverActuation registers a fresh barrier BEFORE ManualFailover
	// enqueues the demotion event, so the resolution can never be missed;
	// waitFailoverActuated blocks the remote-failover applied-ack on it.
	// This closes the #5640 two-owner window where the peer promoted off
	// an ack sent before this (old-owner) node had actually resigned.
	// The barrier carries a verdict, not just a completion: a demotion
	// whose rg_active clear was REJECTED by the dataplane resolves with
	// that error so the ack is downgraded rather than reported applied
	// (#6371). See daemon_ha_actuation_registry.go.
	failoverActuations failoverActuationRegistry
	// rethVIPReleaseTimeout bounds awaitRethVIPRelease — the #6177 item 1 wait
	// for the RETH VRRP instances to physically remove their virtual addresses
	// before the remote-failover applied-ack releases. Zero ⇒ the package
	// default (rethVIPReleaseTimeout); tests shorten it.
	rethVIPReleaseTimeout time.Duration
	// resignRethRGFn overrides the RETH VRRP resignation performed on a
	// demotion (#6177 item 1). Production leaves it nil and the demotion calls
	// vrrpMgr.ResignRG directly; unit tests inject a barrier they control so
	// the deferred fence verdict is drivable without real VRRP instances.
	resignRethRGFn func(rgID int) vipReleaseBarrier
	// directVIPDumpFailing latches the direct-VIP ownership dump failure so
	// its warning fires once per failure streak, not per 2s reconcile tick
	// (#18573).
	directVIPDumpFailing atomic.Bool
	// directVIPStampUnsupported latches, for the process lifetime, a kernel
	// that accepted a stamped VIP but read it back with IFA_PROTO 0 (review
	// Z1 on #18579). Set once by verifyDirectVIPStamps; adoption stops.
	directVIPStampUnsupported atomic.Bool
	// directVIPStampVerified latches the first stamp that read back with
	// vipstamp.Proto, so the capability read-back costs one dump per
	// process, not one per writing pass (review Z2 on #18579).
	directVIPStampVerified atomic.Bool
	// directVIPLogged latches the per-(netdev, VIP) direct-VIP reconcile
	// diagnostics (bad address, failed add/remove/stamp, adoption) so each
	// logs once per commit, not per 2s tick (#18573). Guarded by
	// vipWarnedMu and cleared by resetVIPWarnings with vipWarnedIfaces.
	directVIPLogged map[string]bool
	// interfaceLinkRefreshWake is the debounced interface-link snapshot
	// refresher's wake channel, published by startTransitGateLinkWatch so
	// the direct-VIP reconcile can republish the userspace interface rows
	// after it changes a RETH address outside a commit (#18573). nil until
	// the refresher starts.
	interfaceLinkRefreshWake atomic.Pointer[chan string]
	// Test hooks for direct-mode VIP ownership reconciliation.
	directAddVIPsFn    func(int) int
	directRemoveVIPsFn func(int) int
	// tryPrepareDemotionFn replaces tryPrepareUserspaceRGDemotion in tests (#18701).
	tryPrepareDemotionFn func(int)
	// directVIPsConfirmAbsentFn replaces directVIPsConfirmedAbsent in tests
	// (#18715).
	directVIPsConfirmAbsentFn func(int) error
	// raSendersFn replaces the RA manager's Status in tests (#18715).
	raSendersFn func() []ra.SenderInfo
	// rgActiveWrites is the single-flight set of helper-down rg_active writes,
	// one per RG (#18715); rgActiveLateFail latches the late-failure log per
	// RG. Both under rgActiveWriteMu.
	rgActiveWriteMu        sync.Mutex
	rgActiveWrites         map[int]*inflightRGActiveWrite
	rgActiveLateFail       map[int]bool
	directAddStableLLFn    func(int)
	directRemoveStableLLFn func(int)
	// #18716 unit-test seams for the legacy helper-down handover:
	// removeStableRethLLFn replaces removeStableRethLinkLocal,
	// clearRethServicesFn replaces clearRethServicesForRG, and
	// stableLLConfirmAbsentFn replaces stableLinkLocalConfirmedAbsent.
	// Production leaves all three nil.
	removeStableRethLLFn    func(int)
	clearRethServicesFn     func(int)
	stableLLConfirmAbsentFn func(int) error
	// #18716 fold 3: stableLL serializes every add and remove of the
	// stable router link-local and fences a resign's delayed removal
	// against a newer tenure (stable_ll_tenure_18716.go). Seams:
	// addStableRethLLFn replaces the add after the tenure bump;
	// stableLLReleaseHoldFn parks a resign's release before its check.
	stableLL              stableLLTenure
	addStableRethLLFn     func(int)
	stableLLReleaseHoldFn func(int)
	// rg0OwnershipSnapshotHook is a unit-test seam: it runs right after
	// reconcileRG0ConfigOwnership samples RG0's state and before its #12171
	// recheck, so a cell can land a concurrent ownership event in exactly
	// that window. Before #19169 the cells used the transfer-readiness
	// callback, which GroupState ran at that point; the sample no longer runs
	// it. Production leaves it nil.
	rg0OwnershipSnapshotHook func()

	// linkDelFn removes a network interface. Defaults to netlink.LinkDel;
	// overridden in tests so the #8372 fabric-overlay reaper can be driven
	// without netlink. nil in production.
	linkDelFn func(netlink.Link) error

	// linkByNameFn resolves a network interface by name. Defaults to
	// netlink.LinkByName; overridden in tests.
	linkByNameFn func(string) (netlink.Link, error)

	// neighListFn dumps the kernel neighbour table for an (ifindex, family).
	// Defaults to netlink.NeighList; overridden in tests (#6554) so the
	// fabric peer-MAC resolution can be driven against a synthetic
	// neighbour table.
	neighListFn func(int, int) ([]netlink.Neigh, error)

	// fabricRetryAfterFn supplies the fast-retry timer. Production uses
	// time.After; tests can synchronize cancellation with the timer arm.
	fabricRetryAfterFn func(time.Duration) <-chan time.Time

	// fabricPeerIncarnationFn supplies the current peer incarnation for fabric
	// peer MAC rotation checks (#19489). Production reads d.cluster.PeerBootEpoch
	// and d.sessionSync.PeerBootIncarnation; tests may override it.
	fabricPeerIncarnationFn func() fabricPeerIncarnation

	// eventStreamConnected is set when the helper's binary event stream
	// is live. The polling fallback loop uses this to decide its cadence:
	// 5s reconciliation when connected, 100ms fast-poll when disconnected.
	eventStreamConnected atomic.Bool

	// userspaceDeltaSyncMu serializes every helper delta producer — the
	// event-stream callback and fallback drain — and holds both off a
	// FullResync's export-and-queue transaction (#9766). The callback takes it
	// at the queue boundary, so repayment cannot snapshot live session K and
	// then enqueue its stale install behind K's stream close. If a close is
	// observed before the snapshot, convergence instead relies on the helper's
	// snapshot/event coherence; this mutex does not supply that premise.
	userspaceDeltaSyncMu sync.Mutex
	// userspaceStreamFallbackFence orders/fences StreamSeq == 0 fallback copies
	// against newer streamed events (#19045). Guarded by userspaceDeltaSyncMu.
	userspaceStreamFallbackFence userspaceStreamFallbackFence
	// userspaceZoneIDs caches the stable zone-id map across event-stream
	// deltas (#9905, F-152): the map is a pure function of the active
	// config, so it is rebuilt only when the store's active generation
	// moves. The warm path is one atomic generation load plus one atomic
	// pointer load — no store RLock, no map build. Misses serialize on
	// userspaceZoneIDsMu (leaf lock: only cachedUserspaceZoneIDs takes it).
	// The published map is immutable: misses always build fresh and swap
	// the pointer, never mutate in place.
	userspaceZoneIDs   atomic.Pointer[userspaceZoneIDsCache]
	userspaceZoneIDsMu sync.Mutex
	// userspaceDeltaBeforeLockForTest, userspaceDeltaAfterLockForTest, and
	// userspaceDeltaAfterQueueForTest are test-only seams for the deterministic
	// #9766 stream-vs-repayment ordering cell. The cell wires the real
	// installEventStreamCallbacks callback; its AST companion enforces this
	// mutex's lock/queue/unlock bracket, so the seams cannot make an unbound
	// helper look serialized. They are nil in production.
	userspaceDeltaBeforeLockForTest func()
	userspaceDeltaAfterLockForTest  func()
	userspaceDeltaAfterQueueForTest func()
	// fullResyncRetryArmedAt and fullResyncInstallWaitForTest: see
	// full_resync_transaction_9767.go.
	fullResyncRetryArmedAt       atomic.Pointer[time.Time]
	fullResyncInstallWaitForTest time.Duration
	// userspaceDemotionPrepUntil suppresses duplicate demotion prep for the
	// same RG during a single failover transition. Manual failover can now
	// stage prep before ownership changes; the later cluster/VRRP edges must
	// not rerun the same barrier sequence immediately afterward.
	userspaceDemotionPrepMu    sync.Mutex
	userspaceDemotionPrepUntil map[int]time.Time

	// Compile health (#758). If dataplane compile fails and never
	// succeeds, the daemon is in a degraded state: config is accepted
	// but the forwarding path may be partial or absent. Track this so
	// /health can surface it and operators aren't left staring at a
	// single pre-existing WARN line with no other signal.
	compileHealthMu         sync.Mutex
	compileFailureCount     uint64 // total failed compiles since daemon start
	compileEverSucceeded    bool   // true once any compile completed cleanly
	compileLastError        string // text of the most recent compile error
	compileLastErrorUnixSec int64  // timestamp of the most recent compile error

	// #4184: the day-0 / bootstrap config-import outcome. A successful text
	// import remains pending until the initial host-credential reconciliation
	// completes; import and credential failures are surfaced via /health and
	// `show system bootstrap-import`.
	bootstrapMu            sync.Mutex
	bootstrapImportStatus  string // "" until recorded; then a bootstrapImport* constant
	bootstrapImportError   string // safe failure detail
	bootstrapImportUnixSec int64  // Unix seconds the latest outcome transition was recorded

	// priorTunables stores the pre-xpfd values of every host-scope
	// tunable xpfd has touched, so that restore-on-disable (B2) can
	// revert to what the operator had before xpfd claimed the host.
	// Populated lazily on first apply. Restored when claim-host-tunables
	// transitions from true → false, or on daemon shutdown. See
	// pkg/daemon/host_tunables.go for capture/restore implementation.
	priorTunablesMu     sync.Mutex
	priorTunables       *priorHostTunables
	priorTunablesActive bool // true once the current config has applied host tunables

	// bootstrapMode is the #1922 explicit bootstrap-mode flag. When set, the
	// daemon runs gRPC/REST/CLI as normal but suppresses ALL interface
	// takeover ACTIONS (rename loop beyond the lifeline path, link cycles,
	// networkd takeover writes beyond the lifeline .network, dataplane arm,
	// FRR managed-section, boot-time applyConfig, VRRP instance creation).
	// Set once at startup from the five-case boot predicate (computeBootClass)
	// and cleared one-way on the first non-empty config apply (local confirmed
	// commit or cluster SyncApply). Read on every commit gate / reconcile, so
	// an atomic avoids a lock on the hot read path. Managers are still
	// constructed unconditionally (C1) so the bootstrap-exit reconcile wires
	// every subsystem.
	bootstrapMode atomic.Bool
	// bootstrapFromRefusedRollback is set only when bootstrap was
	// entered from the #9615 refused-target branch (#16665): the
	// refused target has already been promoted and persisted as the
	// committed active config, so the #1922 first-takeover rationale
	// for refusing a plain commit does not apply. Plain commits are
	// allowed in that bootstrap provenance so a corrected candidate
	// can be made permanent without a reboot. Generic bootstrap
	// (factory / fail-closed / first-commit rollback) leaves it false.
	bootstrapFromRefusedRollback atomic.Bool
	// failClosedBootstrapConfirmGen records the confirmGen of a pending
	// commit-confirmed window armed out of fail-closed bootstrap (#1960 /
	// #10297 / #6538), where everCommitted is true and no compiled active
	// config exists (#19261). Applying that commit can exit bootstrapMode
	// while the window is still unconfirmed with a nil retained target;
	// binding the exact armed generation (and re-hydrating it on restart
	// from Store.RecoveredUncompiledConfirmGen) lets a nested
	// commit-confirmed extend that window while keeping #17695's nil
	// non-first target refusal fail-closed for every other non-bootstrap
	// arm. Invalidated monotonically on confirmation via Store.confirmGen++,
	// and explicitly zeroed on plain commit, HA sync, rollback promotion,
	// and bootstrap entry.
	failClosedBootstrapConfirmGen atomic.Uint64

	// bootstrapLifelineMu protects the pre-takeover snapshot from an explicit
	// commit-confirm resolving the first-commit window outside applySem.
	bootstrapLifelineMu sync.Mutex
	// bootstrapLifelineCaptured distinguishes "never existed" from a lost
	// snapshot; bootstrapLifelinePresent distinguishes an absent pre-takeover
	// file from an empty file. The first-commit rollback alone may restore it.
	// Live-path only: the durable crash record is #12155's.
	bootstrapLifelineCaptured bool
	bootstrapLifelinePresent  bool
	bootstrapLifelineNetwork  []byte
	// bootstrapLifelineKernelName/LogicalName is the #16675 pre-takeover
	// kernel name and bootstrap-exit logical name of a non-index-0
	// lifeline renamed positionally at exit. Empty unless that shape was
	// captured; the first-commit rollback renames back and removes the
	// takeover .link. Guarded by bootstrapLifelineMu.
	bootstrapLifelineKernelName  string
	bootstrapLifelineLogicalName string

	// bootstrapLifelineGeneration binds the persisted network snapshot to the
	// config that took over the bootstrap lifeline.
	bootstrapLifelineGeneration string
	// bootstrapLifelineRenameGeneration independently binds the early #17755
	// sidecar to the config that captured the rename pair. It must not stand
	// in for the network snapshot generation: repeated FIRST windows rebind
	// the network snapshot even when rename provenance was just persisted.
	bootstrapLifelineRenameGeneration string

	// firstCommitNetworkdReloadOwed records downstream networkd reload debt
	// independently of the filesystem scan. The durable store teardown marker
	// re-arms it on every startup retry until networkctl acknowledges reload.
	firstCommitNetworkdReloadOwed bool

	// emptyHANamingPending is the #4179 one-shot flag for the HA-guard
	// EMPTY-config takeover. A node with /etc/xpf/node-id but no committed
	// config resolves NOT-bootstrap (computeBootClass HA-node guard) and names
	// its NICs with STANDALONE names at boot because the nil active config
	// carries no cluster stanza. Set here so the first accepted standalone
	// config can re-run naming with any interface mappings or naming settings
	// it provides before reconcile. A clustered config cannot be accepted live
	// without the boot-constructed HA runtime and requires restarting xpfd into
	// the clustered configuration. Consumed after naming succeeds.
	emptyHANamingPending atomic.Bool

	// deviceMapNamingConverged records positive evidence that mapped startup
	// naming (enumerateAndRenameMapped) actually converged in this process
	// (#19414). Defaults to false (fail-closed): while false — on a positional
	// boot, on an xpfd restart before reboot after a positional boot, or after
	// a #5490 strand refusal / transient mapped-naming error — live
	// managed->unmapped teardown is suppressed so NICs are never live-renamed
	// at commit time and commit-confirmed rollback stays intact.
	deviceMapNamingConverged atomic.Bool

	// proxyARPEnabled tracks the (interface name → enabled families) set the
	// proxy-ARP/NDP responder sysctl was last enabled for (#2475). On each
	// reconcile the daemon diffs the new desired set against this remembered
	// set and disables net.ipv4.conf.<if>.proxy_arp /
	// net.ipv6.conf.<if>.proxy_ndp on any (interface, family) that dropped out
	// — a day-2 commit removing proxy-arp must drive the leaked sysctl back to
	// 0 (the dataplane reconcile is stateless across commits, so the daemon
	// owns this teardown state). Guarded by proxyARPEnabledMu; both callers of
	// the reconcile run under applySem — the apply path directly, and the
	// always-on re-assert loop via reassertProxyARPOnce (#4001) — so a re-assert
	// can never interleave with a commit reconcile and re-add a removed
	// responder from a stale config snapshot.
	// proxyARPOpMu serializes the kernel netlink/sysctl/state-update phase of
	// reconcileProxyARPWithCommitGARP against withdrawKernelProxyARPOnShutdown
	// (#19324). Strict lock ordering: applySem -> proxyARPOpMu ->
	// proxyARPEnabledMu. Neither syncProxyARPResponders (arpResponders.mu) nor
	// applySem is ever acquired while holding proxyARPOpMu.
	proxyARPOpMu      sync.Mutex
	proxyARPEnabledMu sync.Mutex
	proxyARPEnabled   map[string]map[int]struct{}

	// proxyARPShuttingDown is latched true in Tier 0 of runShutdownSequence so
	// no unjoined apply or re-assert tick can restart userspace ARP responders
	// or re-install kernel NTF_PROXY entries / proxy_ndp=1 during teardown
	// (#19324).
	proxyARPShuttingDown atomic.Bool

	// #8621: per-interface ARP responders for source-NAT pool addresses. The
	// kernel's NTF_PROXY entries and `proxy_arp` sysctl above cannot answer for
	// a pool address inside its own egress interface's connected subnet — every
	// arm of arp_process's proxy branch is gated on the route egressing a
	// DIFFERENT device than the request arrived on. See
	// pkg/cluster/arp_responder_8621.go.
	//
	// Set once at construction and never reassigned, so the field itself needs
	// no lock; the set has its own mutex. Lock order is
	// applySem -> arpResponders.mu (syncProxyARPResponders runs inside
	// reconcileProxyARP, which the commit path calls under applySem), and the
	// responder goroutines never take arpResponders.mu, so there is no cycle.
	arpResponders *proxyARPResponders

	// proxyARPUnresolved is the set of CONFIGURED proxy-arp interfaces whose
	// Linux netdev did not resolve on the most recent reconcile (#7685). The
	// reconcile already treats these as debt — it carries their prior responder
	// state forward rather than tearing it down (#6536,
	// retainUnresolvedProxyResponders) — but nothing published it, so a node
	// whose proxy-arp responder is silently not answering looked identical to a
	// healthy one on a commit that reported success.
	//
	// This is the SAME value the reconcile acts on, stored rather than
	// recomputed, so the gauge and the reconcile cannot disagree about whether
	// anything is owed. Rebuilt on every reconcile pass and cleared when the
	// config no longer asks for proxy-arp, so a resolved interface stops being
	// reported — a signal that keeps firing after the fix gets muted. Guarded
	// by proxyARPEnabledMu.
	proxyARPUnresolved []string

	// proxyARPNudgeCh wakes proxyARPReassertLoop on an RG ownership change
	// (#9087). Depth 1, coalescing; see nudgeProxyARPReassert for why the send
	// must stay non-blocking. Nil on a Daemon built without the loop, which the
	// nudge tolerates.
	proxyARPNudgeCh chan struct{}

	// syslogWarmFn overrides the asynchronous syslog connect-warm (#9326).
	// Test seam only; nil in production, where the warm runs in a goroutine.
	// A cell that has to observe the warm cannot race a goroutine, and a cell
	// that must observe that the COMMIT PATH does not dial needs the warm to be
	// suppressible — the seam serves both.
	syslogWarmFn func(clients []*logging.SyslogClient)

	// syslogHash / syslogHashSet gate the syslog CLIENT REBUILD on a config
	// change (#9326), mirroring the SNMP reconcile's hash gate. Written only
	// from applySyslogConfig, which runs under applySem. The hash latches
	// only after a build in which EVERY configured stream produced a
	// client (#14597): latching before a partial/failed build pinned a
	// UDP stream skipped on a source-bind failure dead for the life of
	// the config, because the next identical apply hash-matched.
	syslogHash    string
	syslogHashSet bool

	// syslogRetryDebt records that the last stream-mode build skipped at
	// least one stream (#14597). It is the debt the always-on
	// syslogStreamRetryLoop re-drives until a build completes in full.
	// Atomic because the loop's cheap gate reads it without applySem;
	// writes happen under applySem (apply / retry tick).
	syslogRetryDebt atomic.Bool

	// systemSyslogRetryDebt records that the last applySystemSyslog skipped
	// at least one system syslog host (#15231 A47-04). Re-driven by the same
	// 30s retry loop as stream debt.
	systemSyslogRetryDebt atomic.Bool

	// syslogBuiltByName15231 caches successfully built security-log stream
	// clients by stream name so a partial-build retry can preserve healthy
	// clients instead of replacing the whole set (#15231 A47-06). Guarded
	// by syslogBuiltMu; entries are removed when a stream disappears or its
	// per-stream fingerprint changes.
	syslogBuiltMu          sync.Mutex
	syslogBuiltByName15231 map[string]*logging.SyslogClient
	syslogBuiltFP15231     map[string]string
	// systemSyslogHash / systemSyslogHashSet gate the applySystemSyslog
	// client rebuild (#16767): the system-syslog twin of the stream gate
	// above. Written only from applySystemSyslog and the test-only
	// client-construction seam, which run under applySem on the
	// apply/retry path; a stream apply that closes the shared client's
	// writer can observe it through the seam's Close hook (known narrow
	// race, see docs/log/16767.md). Seeded from
	// d.slogHandler.Clients() on the first vetted apply as
	// association bookkeeping only: seeded entries carry empty
	// fingerprints, never match a real construction fingerprint,
	// and are always re-dialed and superseded by that same apply
	// (a failed re-dial closes the seeded client via the preserving
	// swap; no survival is guaranteed).
	systemSyslogHash       string
	systemSyslogHashSet    bool
	systemSyslogBuiltMu    sync.Mutex
	systemSyslogBuiltByKey map[string]*logging.SyslogClient
	systemSyslogBuiltFP    map[string]string

	// archiveTransfer performs one upload from a serialized active-config file.
	// The commit, periodic-timer, and retained-debt paths share this transport;
	// nil selects the default scpArchiveTransfer implementation. Overridable
	// so tests can capture uploaded bytes and assert they match the active config
	// rather than the stale boot file d.opts.ConfigFile (#3867).
	archiveTransfer func(ctx context.Context, srcPath, dest string) error
	// archiveQueueMu serializes lightweight archive control transitions
	// (site retention, active-config debt checks, and per-site lane dispatch)
	// without blocking on remote transfers (#11806/#19264). Per-site upload
	// ordering is enforced by per-site single-flight lanes inside archiveDebt.
	archiveQueueMu sync.Mutex
	// archiveDebt retains current-config remote archive copies owed after a
	// failed staging or site transfer (#11806). It is independent of the timer
	// lifecycle: transfer-on-commit and periodic attempts share the same debt.
	archiveDebt remoteArchiveDebt
	// --- periodic configuration-archival timer (#4078) ---
	// archiveTimer groups the periodic-archival timer supervision state: the
	// (interval|sites) hash-gate key, the per-generation stop channel, their
	// guarding mutex, and the tick-source seam. See archiveTimerState in
	// daemon_archive_timer.go, the file that owns the reconcile/run/stop
	// lifecycle. This is increment 3 of the #4407 Daemon god-struct
	// decomposition — pure field grouping, no behavior/locking change; the
	// fields keep their exact types and are reached as d.archiveTimer.<field>.
	// A named sub-field (not an embed) matches increments 1 and 2: every access
	// site is bounded to daemon_archive_timer.go (plus its test), and the
	// d.archiveTimer.key qualifier also removes the prior confusing collision
	// with the package-level archiveTimerKey(interval, sites) helper function.
	// The transfer-on-commit archiveTransfer seam above stays a flat Daemon
	// field — it is the one-shot upload transport (used by archiveConfig in
	// daemon_flow.go), a different mechanism from the periodic timer grouped
	// here (mirroring how increments 1 and 2 kept ipsecSANudgeCh /
	// lastStandbyNeighborRefresh flat).
	archiveTimer archiveTimerState

	// --- SNMP link-state monitor seams (#3950) ---
	// linkStateSubscribe starts a netlink link-update subscription for the
	// SNMP link-state monitor. It MUST stream updates to ch and close ch when
	// the subscription ends (a receive error — including a recoverable
	// ENOBUFS receive-buffer overflow — or done being closed), invoking onErr
	// with the terminating receive error first (mirroring the
	// netlink.LinkSubscribeOptions.ErrorCallback contract). nil ⇒ the real
	// netlink subscription (defaultLinkStateSubscribe). Overridable so tests
	// can drive the resilient resubscribe/re-sync loop with an injected
	// ENOBUFS (#3950).
	linkStateSubscribe func(ch chan<- netlink.LinkUpdate, done <-chan struct{}, onErr func(error)) error
	// linkStateList enumerates current links for the boot seed and the
	// post-ENOBUFS catch-up re-sync. nil ⇒ netlink.LinkList (#3950).
	linkStateList func() ([]netlink.Link, error)
	// linkStateEmit is invoked for every observed up/down transition (from a
	// streamed event OR a post-resubscribe catch-up re-sync), with the
	// interface's admin (IFF_UP) state for ifAdminStatus (#16778). nil ⇒ an
	// SNMP linkUp/linkDown trap via d.snmpAgent. Overridable so tests can
	// capture transitions without wiring an SNMP agent (#3950).
	linkStateEmit func(index int, name string, up, adminUp bool)
	// linkStateResubBackoff is the delay between a subscription close and the
	// resubscribe attempt. Zero ⇒ nlWatchBackoffDefault (#3950).
	linkStateResubBackoff time.Duration

	// --- fabric-state monitor seams (#4031, #17064: 3-arg nlWatch shape) ---
	fabricLinkSubscribe func(ch chan<- netlink.LinkUpdate, done <-chan struct{}, onErr func(error)) error
	// daemonLockLease holds the host-wide singleton flock for the lifetime
	// of Run (#15085). Set only by New; a Daemon constructed as a struct
	// literal in tests owns no lease, and Run refuses it before any startup
	// mutation. Nil after Run releases it on return.
	daemonLockLease      *daemonLockLease
	fabricNeighSubscribe func(ch chan<- netlink.NeighUpdate, done <-chan struct{}, onErr func(error)) error
	// fabricStateResubBackoff: Zero ⇒ nlWatchBackoffDefault (#4031).
	fabricStateResubBackoff time.Duration

	// #19108 shutdown-budget seams (zero/nil in production).
	// shutdownBudgetOverride replaces shutdownTotalBudget (17s) with a short
	// test budget so hang/priority tests finish in milliseconds.
	// shutdownStepObserver records each bounded step's name and completion.
	// shutdownSchedulerBudgetArmed / shutdownSchedulerJoinBudget bound
	// stopPolicySchedulerLoopWithContext's schedulerWg.Wait inside
	// runShutdownSequence even when the remaining budget is 0.
	shutdownBudgetOverride       time.Duration
	shutdownStepObserver         func(step string, completed bool)
	shutdownSchedulerBudgetArmed atomic.Bool
	shutdownSchedulerJoinBudget  atomic.Int64
	shutdownSchedulerJoined      atomic.Bool
}

// grpcReadyChan returns the lazily initialized notification channel for
// gRPC-server publication. Both waiters and publishers use this accessor so
// a waiter created before the server never snapshots a nil channel.
func (d *Daemon) grpcReadyChan() chan struct{} {
	d.grpcReadyInit.Do(func() {
		d.grpcReady = make(chan struct{})
	})
	return d.grpcReady
}

// publishGRPCSrv publishes srv and wakes waiters. A nil server is not a
// publication. Store must precede close so observing readiness synchronizes
// with the pointer load in awaitGRPCSrv.
func (d *Daemon) publishGRPCSrv(srv *grpcapi.Server) {
	if srv == nil {
		return
	}
	ready := d.grpcReadyChan()
	d.grpcSrv.Store(srv)
	d.grpcReadyOnce.Do(func() {
		close(ready)
	})
}

// loadGRPCSrv returns the currently published gRPC server, or nil.
func (d *Daemon) loadGRPCSrv() *grpcapi.Server {
	return d.grpcSrv.Load()
}

// awaitGRPCSrv waits until a server is published or ctx is cancelled.
func (d *Daemon) awaitGRPCSrv(ctx context.Context) (*grpcapi.Server, bool) {
	select {
	case <-d.grpcReadyChan():
		srv := d.loadGRPCSrv()
		return srv, srv != nil
	case <-ctx.Done():
		return nil, false
	}
}

// dataplane returns the currently published runtime dataplane, or nil.
// One atomic load; safe from any goroutine. Callers that nil-check AND use
// the value must load ONCE into a local (the #2114 plan's §5.3 snapshot
// boundaries) — a second load may observe a different publication.
func (d *Daemon) dataplane() dataplane.RuntimeDataPlane {
	if s := d.dpCell.Load(); s != nil {
		return s.v
	}
	return nil
}

// setDataplane publishes dp; a nil argument clears the cell. The
// kind-gated typed-nil check keeps a non-nil interface wrapping a nil
// value out of the cell WITHOUT panicking on non-nillable kinds
// (reflect.Value.IsNil panics on struct values) and WITHOUT missing
// non-pointer nillable kinds (named Chan/Func/Map/Slice types can carry
// methods — in-repo precedent:
// pkg/dataplane/userspace/wire_uint8list.go). RuntimeDataPlane has no
// pointer-only constraint and the backend registry
// (pkg/dataplane/dataplane.go) returns arbitrary constructor results
// unchecked, so the guard covers every nillable kind.
func (d *Daemon) setDataplane(dp dataplane.RuntimeDataPlane) {
	// Publication and the gate census share this exclusion: otherwise a gate
	// read could count the old runtime while a concurrent replacement was
	// already publishing a new one, and briefly open from stale proof.
	d.transitGateMu.Lock()
	defer d.transitGateMu.Unlock()

	// The wake callback follows the published runtime. Clear both observers
	// before replacement so a retired runtime cannot keep signalling this daemon.
	d.clearAttachedLinksObserver()
	d.clearHelperSupervisorObserver()
	if dp == nil {
		d.dpCell.Store(nil)
		return
	}
	v := reflect.ValueOf(dp)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Map,
		reflect.Pointer, reflect.Slice, reflect.UnsafePointer:
		if v.IsNil() {
			d.dpCell.Store(nil)
			return
		}
	}
	d.dpCell.Store(&dpSlot{v: dp})
	d.attachNICJournalToDataplane(dp)
	d.registerAttachedLinksObserver()
	d.registerHelperSupervisorObserver()
}

func (d *Daemon) applyResult() *dataplane.ApplyResult {
	if d == nil {
		return nil
	}
	return dataplane.LastApplyResultOf(d.dataplane())
}

// CompileHealth is a snapshot of dataplane compile health (#758).
// Consumed by /health to surface a degraded state instead of returning
// OK when the dataplane never compiled successfully.
type CompileHealth struct {
	EverSucceeded    bool
	FailureCount     uint64
	LastError        string
	LastErrorUnixSec int64
}

const standbyNeighborRefreshMinInterval = time.Second

// parseNodeIDFileContent parses /etc/xpf/node-id content to the SAME strict
// contract every other node-id consumer enforces (#4185): a trimmed, whole
// integer restricted to 0|1. It returns ok=false for empty, non-integer,
// trailing-garbage ("1garbage"), or out-of-range ("2", "-1") input — all
// forms the historical fmt.Sscanf("%d") silently accepted (it would parse
// "1garbage" as 1). The `-node-id` flag on `xpfd check-config` and the day-0
// loader already enforce 0|1|-1; this brings the daemon's file reader in line.
func parseNodeIDFileContent(s string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 0 || n > 1 {
		return 0, false
	}
	return n, true
}

// signalFatal reports a condition that must end the daemon. Non-blocking and
// single-shot: a full channel means a fatal is already in flight, and the
// shutdown it triggers is the same one this call wanted (#8233).
func (d *Daemon) signalFatal(err error) {
	if err == nil || d.fatalCh == nil {
		return
	}
	select {
	case d.fatalCh <- err:
	default:
	}
}

// New creates a new Daemon. It fails when the config store cannot be
// constructed (#1893 — the store is fail-closed on an unusable
// .configdb): a daemon that cannot persist configuration must not
// boot pretending otherwise.
func New(opts Options) (*Daemon, error) {
	if opts.ConfigFile == "" {
		opts.ConfigFile = defaultConfigFile
	}

	// #15085 A54-02: take the host-wide singleton BEFORE the config store
	// can create or migrate anything under the config root. A second full
	// daemon (a bare `xpfd`, exactly what the old cmdUnknown text used to
	// suggest) is refused here, before Run can clear the live owner's
	// first-apply marker, close its transit gate, or re-attach XDP.
	// systemd restarts overlap only across the old process's exit, which
	// closes this fd (TimeoutStopSec bounds that wait), so a legitimate
	// restart acquires as soon as the predecessor is actually gone.
	lease, err := acquireDaemonLock()
	if err != nil {
		return nil, err
	}

	store, err := configstore.New(opts.ConfigFile)
	if err != nil {
		lease.release()
		return nil, fmt.Errorf("config store: %w", err)
	}

	if opts.APIAuthArchiveMigrationDir != "" {
		store.SetAPIAuthArchiveMigrationDir(opts.APIAuthArchiveMigrationDir)
	}

	// Stamp the build version into the config-DB compatibility envelope on
	// write (#1917 increment B, plan §6.4 / D1). The envelope's magic header
	// makes a future format bump fail closed on an old reader instead of
	// silently empty-loading.
	store.SetConfigDBWriterVersion(opts.Version)

	d11ArmEnabled := os.Getenv("XPF_ATTEST_10484_ARM") == "1"
	neighborProbeMaxTargets := readNeighborProbeMaxTargets()
	// The D11 ledger key must distinguish the two HA nodes even when they
	// process identical request/lease tuples.
	d11NodeID, hostErr := os.Hostname()
	if hostErr != nil || strings.TrimSpace(d11NodeID) == "" {
		d11NodeID = "standalone"
	}
	if data, err := os.ReadFile(nodeIDFile); err == nil {
		// #4185: parse to the SAME strict contract every other node-id
		// consumer enforces — a trimmed, whole-string Atoi restricted to
		// 0|1. The historical fmt.Sscanf("%d") accepted "1garbage" and any
		// integer, laxer than `xpfd check-config -node-id` (0|1|-1) and the
		// day-0 loader. A present-but-unparseable/out-of-range file leaves
		// the store at nodeID=-1 while hasNodeIDFile() (stat-only) still
		// forces the HA boot class, so ${node} silently expands with the
		// node-0 fallback — log LOUDLY instead of going half-standalone.
		s := strings.TrimSpace(string(data))
		if nodeID, ok := parseNodeIDFileContent(s); ok {
			store.SetNodeID(nodeID)
			d11NodeID = fmt.Sprintf("node-%d", nodeID)
			slog.Info("cluster node ID loaded from file", "node", nodeID, "file", nodeIDFile)
		} else {
			slog.Error("cluster node-id file is present but not a valid node id (must be exactly "+
				"0 or 1); the node will boot in the HA class but ${node} expansion falls back to "+
				"node0 and heartbeat/FPC identity may diverge — FIX the file",
				"file", nodeIDFile, "content", s)
		}
	}

	backgroundApplyContext, backgroundApplyCancel := context.WithCancel(context.Background())
	d := &Daemon{
		daemonLockLease:        lease,
		opts:                   opts,
		startTime:              time.Now(),
		store:                  store,
		fabricSlots:            [2]fabricSlot{{name: "fabric"}, {name: "fabric1"}},
		arpResponders:          newProxyARPResponders(),
		rgStates:               make(map[int]*rgStateMachine),
		blackholeRoutes:        make(map[int][]netlink.Route),
		reconcileNowCh:         make(chan struct{}, 1),
		fatalCh:                make(chan error, 1),
		backgroundApplyContext: backgroundApplyContext,
		backgroundApplyCancel:  backgroundApplyCancel,
		ddnsReconcileNowCh:     make(chan struct{}, 1),
		surfaceA:               surfaceAState{reconcileNowCh: make(chan struct{}, 1)},
		dhcpLeaseSync:          dhcpLeaseSyncState{nowCh: make(chan struct{}, 1)},
		rethNeighSync: rethNeighborSyncState{
			nudgeCh:     make(chan struct{}, 1),
			immediateCh: make(chan struct{}, 1),
			recvCh:      make(chan struct{}, 1),
		},
		ipsecSANudgeCh:             make(chan struct{}, 1),
		proxyARPNudgeCh:            make(chan struct{}, 1),
		hostInboundGapWakeCh:       make(chan struct{}, 1),
		raRenewWakeCh:              make(chan struct{}, 1),
		syncReadyTimeout:           5 * time.Second,
		linkByNameFn:               netlink.LinkByName,
		neighListFn:                netlink.NeighList,
		directAnnounceSchedule:     []time.Duration{0, 250 * time.Millisecond, 1 * time.Second, 2 * time.Second, 4 * time.Second, 6 * time.Second},
		directVIPOwned:             make(map[int]bool),
		rethServices:               make(map[int]rethServicesEdgeStatus),
		localFailoverCommitReady:   make(map[int]bool),
		localFailoverCommitTimeout: clusterfailover.DefaultCommitSettle,
		nonVIPAnnounced:            make(map[int]uint64),
		localFailoverCommitDelay:   200 * time.Millisecond,
		failoverActuations:         *newFailoverActuationRegistry(),
		userspaceDemotionPrepUntil: make(map[int]time.Time),
		applySem:                   semaphore.NewWeighted(1),
		neighborProbeMaxTargets:    neighborProbeMaxTargets,
	}
	d.flowFamilies = newFlowFamilies(d)
	store.SetConfirmRecoveryClockSkewCheck(d.confirmRecoveryClockSkewActive)
	d.d11Ledger = nfqueue.NewD11AttestationLedger()
	d.d11Armer = nfqueue.NewD11AttestationArmer(d11NodeID, d.d11Ledger, func(runID string, permitEpoch uint64) error {
		// Serialize D11 publication with runtime swaps, but do not hold
		// ipsecCaptureMu while entering runtime authorityMu: reconciliation
		// samples in the opposite order.
		d.ipsecCapturePublishMu.Lock()
		defer d.ipsecCapturePublishMu.Unlock()
		d.ipsecCaptureMu.Lock()
		runtime := d.ipsecCapture
		d.ipsecCaptureMu.Unlock()
		if runtime == nil {
			return fmt.Errorf("D11 capture runtime unavailable")
		}
		if err := runtime.installD11AuthorityOverride(runID, permitEpoch); err != nil {
			return err
		}
		d.ipsecCaptureMu.Lock()
		current := d.ipsecCapture
		d.ipsecCaptureMu.Unlock()
		if current != runtime {
			if clearErr := runtime.clearD11AuthorityOverride(); clearErr != nil {
				return fmt.Errorf("D11 capture runtime rotated during arm: %w", clearErr)
			}
			return fmt.Errorf("D11 capture runtime rotated during arm")
		}
		return nil
	})
	d.d11Armer.SetEnvironmentGate(func() bool { return d11ArmEnabled })
	return d, nil

}

func (d *Daemon) rssKeyReapplier() *dataplane.RSSKeyReapplier {
	if d == nil {
		return nil
	}
	d.rssKeyReapplierOnce.Do(func() {
		d.rssKeyReapplierInst = dataplane.NewRSSKeyReapplier()
	})
	return d.rssKeyReapplierInst
}

// NOTE (#1519, sub-#1451 S4): the (*Daemon).legacyDP() escape hatch
// previously declared here was removed when every daemon-internal
// consumer migrated to a narrow typed probe in runtime_probes.go.
// A regression-guard AST canary in legacy_dataplane_canary_test.go
// keeps the symbol from being reintroduced without explicit review.
