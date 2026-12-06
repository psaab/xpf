// Package frr generates FRR configuration and queries routing state via vtysh.
//
// The package is split across sibling files:
//   - manager.go:        Manager lifecycle + top-level types + ApplyFull
//     orchestration + writeManagedSection + reload.
//   - config_render.go:  Non-protocol config rendering (interface settings,
//     static routes, generate-routes, DHCP defaults,
//     backup-router, cluster-mode defaults, ECMP).
//   - policy_render.go:  Policy-statement -> route-map rendering
//     (generatePolicyOptions), per-protocol redistribute map compilation,
//     community classification, and renderComposedRouteMap.
//     #6424 split the protocol/redistribute/BFD/
//     prefix-list/chain/validation aspects into the
//     sibling files below.
//   - protocols_render.go: generateProtocols for OSPF/OSPFv3/BGP/RIP/ISIS.
//   - redistribute.go:   export -> FRR redistribute (resolveRedistribute).
//   - bgp_policy_chain.go: #5277 ordered export/import composed-chain
//     resolution (bgpNeighborExportChain/ImportChain,
//     bgpComposedChainCollision).
//   - bfd.go:            #2550 single-block BFD profile/peer accumulator
//     (bfdSection, newBFDSection, addProfile/addPeer,
//     bfdProfileName).
//   - prefix_list_render.go: route-filter / from-prefix-list rendering
//     (renderRouteFilterEntry, renderFromPrefixListACL,
//     partitionRouteFiltersByFamily, fromPrefixListRefs).
//   - render_validate.go: sanitizeFRRValue + the FRR value-validation
//     belt (validRouterID / validClusterID / validBGPOrigin).
//   - naming.go:         FRR identifier naming for xpf-generated objects
//     (#5872 routeFilterACLName + collision precheck).
//   - vtysh.go:          frrExecutor interface + realExecutor + thin raw
//     Get* shells.
//   - status_parse.go:   Parsed Get* methods + their public types +
//     parseRouteJSON / FormatRouteDetail.
package frr

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/fsatomic"
	"sort"
)

const (
	// DefaultFRRConf is the main FRR config file.
	DefaultFRRConf = "/etc/frr/frr.conf"

	markerBegin = "! BEGIN BPFRX MANAGED CONFIG - do not edit this section"
	markerEnd   = "! END BPFRX MANAGED CONFIG"

	// reloadTimeout bounds EACH reload shell-out independently: the
	// primary `frr-reload.py --reload` gets its own 15s context and the
	// `vtysh -f` fallback, when taken, gets a FRESH 15s context (a
	// timed-out primary must not hand the fallback a dead context).
	// Worst case on the apply path is therefore 30s plus up to two 5s
	// WaitDelay teardown windows (≤40s). reload() runs on the apply path
	// only — the daemon's shutdown sequence never reloads FRR (#1880
	// measurement: the deploy-window reload came from `xpfd cleanup`,
	// not the unit stop), so xpfd.service's TimeoutStopSec=20 is not in
	// tension with this bound.
	reloadTimeout = 15 * time.Second

	// degradedRetrySlowDelay is the steady-state cadence of the
	// degraded-retry loop once the initial backoff rungs are exhausted
	// (and the immediate cadence when frr-pythontools is missing, where
	// fast retries cannot succeed until the package is installed).
	degradedRetrySlowDelay = 5 * time.Minute
)

// degradedRetryDelays are the initial backoff rungs of the
// degraded-retry loop (#1880); after these, degradedRetrySlowDelay
// applies forever (until convergence, supersession, or Stop).
var degradedRetryDelays = []time.Duration{
	15 * time.Second,
	30 * time.Second,
	60 * time.Second,
}

// ErrFRRReloadDegraded marks a reload that converged only via the
// ADDITIVE `vtysh -f` fallback: every desired line was (re)applied but
// stale config removal did not happen (the full frr-reload.py diff
// failed). The manager's degraded-retry loop keeps re-running the
// primary until a full diff converges; callers branch with errors.Is
// to distinguish degraded from hard failure. (#1880)
var ErrFRRReloadDegraded = errors.New("frr reload degraded: additive vtysh -f fallback applied, stale-config removal deferred")

// Manager handles FRR config generation and state queries.
type Manager struct {
	frrConf string
	// exec drives every vtysh / frr-reload.py shell-out. Initialized in
	// New(). Tests inject a fake. A nil exec is tolerated via the
	// executor() accessor — see executor() below.
	exec frrExecutor

	// reloadMu is the single-writer serialization point for FRR config
	// (#1880): it covers the FULL write+reload critical section in
	// ApplyFull/Clear (managed-section write, confGen bump, reload) AND
	// every degraded-retry reload. confGen increments under reloadMu on
	// every managed-section write; the retry captures it before the
	// primary reload and refuses to clear the degraded state if it
	// changed (a structural impossibility while the exec stays under
	// reloadMu — kept as a fail-safe invariant against refactors that
	// move the exec outside the lock).
	// buildMu serializes whole applies (#18561): the managed-section build
	// mutates manager-wide render state (the quarantine set, the #16625 RIP
	// group index, the narrowed-chain set) and must not interleave with
	// another build. Before #18561 every ApplyFull ran under the daemon's
	// applySem, which provided this; the HA reconcile now applies after
	// releasing applySem. Order: buildMu -> reloadMu (never the reverse).
	buildMu  sync.Mutex
	reloadMu sync.Mutex
	confGen  uint64
	// staticNHTRestorePending19083 (under reloadMu): zebra's static NHT
	// binding may be the #19083 ALTERNATE map, so the next diff reload must
	// first restore the primary by direct replacement
	// (restoreStaticNHTBindingLocked19083). Set from before a rebind batch
	// until it fully applies, and by New (a previous xpfd may have been killed
	// mid-rebind).
	staticNHTRestorePending19083 bool
	// staticNHTHeldAttempts19083 / staticNHTHeldLastLog19083 (under reloadMu)
	// rate-limit the held-apply log of one episode
	// (heldStaticNHTRestoreLocked19083).
	staticNHTHeldAttempts19083 int
	staticNHTHeldLastLog19083  time.Time
	// authSecrets retains cleartext routing-auth tokens rendered into the
	// current (and any unconverged prior) generation of frr.conf for Layer-2
	// output/error scrubbing (#19295). Guarded by reloadMu.
	authSecrets       []string
	authSecretsLoaded bool
	// hardReloadFail19137 rate-limits the "FRR reload failed" WARN per
	// hard-failure episode (#19137), resetting when reload converges or drops
	// back to additive fallback. Guarded by reloadMu.
	hardReloadFail19137 ReloadFailLogEpisode19137
	// nowFn optionally overrides time.Now for deterministic reload-failure
	// rate-limit tests (#19137).
	nowFn func() time.Time
	// nhtRebindMu (a leaf, after reloadMu) guards the coalesced #19083
	// re-evaluation: nhtRebindOwed = a request is outstanding;
	// nhtRebindScheduled = a drain is scheduled and has not taken reloadMu yet
	// (RequestStaticNHTReeval19083).
	nhtRebindMu        sync.Mutex
	nhtRebindOwed      bool
	nhtRebindScheduled bool
	nhtRebindRunning   bool // a drain is rebinding (Stop's settle then waits for reloadMu)
	// writeGen mirrors confGen for lock-free readers (#18561): a caller
	// rendering under its own lock captures it and passes a predicate to
	// ApplyFullIfCurrent, so only a write that actually happened (not a
	// refused render) supersedes the render.
	writeGen atomic.Uint64
	// unconditionalWriteGen counts only the writes made WITHOUT a staleness
	// predicate: ApplyFull (the commit path) and Clear. A conditional
	// ApplyFullIfCurrent caller (the daemon's HA reconcile) orders its own
	// renders by its own sequence, so an older HA render that is still
	// writing must not supersede a newer one (seat T, #18565). Lock-free.
	unconditionalWriteGen atomic.Uint64
	// Desired QNH metric actions and the exact previously emitted QNH
	// sequences to clear are protected by reloadMu. frr.conf stays
	// metric-free; overlays are replayed after each integrated reload.
	qnhMetricOverlays                map[string]string
	qnhMetricOverlayCleanup          qnhMetricSequenceSet11447
	qnhMetricOverlayBroadcastCleanup qnhMetricSequenceSet11447

	// degraded is 1 while the last APPLIED reload fell back to the
	// additive vtysh -f path and the retry loop has not yet converged a
	// full diff. Exported via ReloadDegraded() for the
	// xpf_frr_reload_degraded Prometheus gauge.
	degraded atomic.Bool

	// quarantinedMu guards quarantined. Leaf lock: never taken while any
	// other manager lock is held, and never held across an exec.
	quarantinedMu sync.Mutex
	// quarantined is the set of route-map names the LAST rendered managed
	// section replaced with the #6807 bounded explicit deny, because their
	// real expansion would overflow FRR's sequence ceiling (#5701/#5732).
	//
	// It exists because the outage this fix makes deliberate is still an
	// OUTAGE: every route on a neighbor carrying one of these attachments is
	// withdrawn until the policy is reduced. R68's invariant note is the
	// reason it is a gauge and not only a log line — "operators also need
	// apply failure/health rather than silent accepted outage". A single
	// slog.Warn at render time is not something anyone alerts on.
	//
	// Rebuilt from scratch on every buildManagedSection so it always
	// describes the CURRENT rendered section: a commit that reduces the
	// policy clears it without needing a separate clear path.
	quarantined map[string]struct{}
	// #8363/#10129: narrowed-chain state is rebuilt on every render. Eligible
	// suffix-narrowed fall-through and empty survivors attach a private
	// deny-terminated alias; non-suffix and deny-inert shapes stay on the
	// surviving shared map per the #10129 discriminator.
	narrowedMu sync.Mutex
	narrowed   []narrowedChainSite
	// ripGroupIdx16625 counts grouped RIP renders within one
	// managed-section build so prefix-list names are unique
	// across the global and per-VRF stanzas (#16625). Reset in
	// buildManagedSectionWithQNH11447.
	ripGroupIdx16625 int

	// retryMu guards the degraded-retry episode fields below. Lock
	// order: reloadMu → retryMu (retryMu is a leaf).
	retryMu      sync.Mutex
	retryEnabled bool
	retryCtx     context.Context
	retryCancel  context.CancelFunc
	retryDone    chan struct{}
	retryWG      sync.WaitGroup

	// retryDelays/retrySlow allow tests to compress the backoff; nil/0
	// means the production degradedRetryDelays/degradedRetrySlowDelay.
	retryDelays []time.Duration
	retrySlow   time.Duration

	// pytoolsWarnOnce gates the frr-pythontools-missing warning to one
	// emission per manager lifetime (sync.Once — no extra lock
	// traffic; AGY code-r1 f3).
	pytoolsWarnOnce sync.Once

	// mgrCtx is the manager lifetime: parent of every reload exec
	// context and every retry episode, so Stop() kills in-flight
	// frr-reload.py process groups and terminates the retry goroutine.
	mgrCtx    context.Context
	mgrCancel context.CancelFunc

	// #19050 B (fast_install_19050.go). fastInDoubt is guarded by reloadMu:
	// non-nil while fast-installed lines await verification; only a barrier
	// plus a --test naming none of them clears it. fastStopped and the
	// fastWG.Add are guarded by retryMu, the same pattern as retryEnabled,
	// so Stop's Wait never races an install starting.
	fastInDoubt *fastInDoubtState19050
	fastStopped bool
	fastWG      sync.WaitGroup
	// fastJoined counts installs that entered fastWG. A cell pins that no
	// install enters it once Stop began: the WaitGroup contract must not rest
	// on the cancelled context alone (review R14).
	fastJoined atomic.Int64
}

// New creates a new FRR manager with the degraded-retry loop enabled
// (the daemon configuration). One-shot consumers (`xpfd cleanup`) must
// call DisableDegradedRetry; everyone constructing via New should
// arrange for Stop() at teardown.
func New() *Manager {
	ctx, cancel := context.WithCancel(context.Background())
	return &Manager{
		frrConf:                      DefaultFRRConf,
		exec:                         realExecutor{},
		retryEnabled:                 true,
		mgrCtx:                       ctx,
		mgrCancel:                    cancel,
		staticNHTRestorePending19083: true,
	}
}

// DisableDegradedRetry marks this manager as one-shot: a degraded
// reload outcome is reported to the caller but never schedules the
// background retry loop. Used by `xpfd cleanup`, whose process exits
// immediately after Clear(); its bounded-convergence story is the
// deploy flow itself (the new daemon's first ApplyFull full-diffs any
// residue). (#1880)
func (m *Manager) DisableDegradedRetry() {
	m.retryMu.Lock()
	m.retryEnabled = false
	m.retryMu.Unlock()
}

// ReloadDegraded reports whether the last applied FRR reload is still
// in the degraded (additive-fallback) state. Backs the
// xpf_frr_reload_degraded Prometheus gauge (0/1, no labels).
func (m *Manager) ReloadDegraded() bool {
	return m.degraded.Load()
}

// QuarantinedRouteMaps returns the sorted names of route-maps the last rendered
// managed section replaced with the #6807 bounded explicit deny. Non-empty means
// a policy is too large to render and every route on the neighbors carrying its
// attachments is being DENIED. Exported for the xpf_frr_route_maps_quarantined
// Prometheus gauge so the withdrawal is alertable rather than a single log line.
func (m *Manager) QuarantinedRouteMaps() []string {
	m.quarantinedMu.Lock()
	defer m.quarantinedMu.Unlock()
	out := make([]string, 0, len(m.quarantined))
	for n := range m.quarantined {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// resetQuarantined clears the quarantine set at the start of a render so the
// set always describes the section actually produced.
func (m *Manager) resetQuarantined() {
	m.quarantinedMu.Lock()
	m.quarantined = nil
	m.quarantinedMu.Unlock()
}

// noteQuarantined records that name was replaced by the bounded explicit deny.
// narrowedMu guards narrowed. Leaf lock, same discipline as quarantinedMu:
// never taken while any other manager lock is held.
//
// narrowed is the set of BGP policy-chain attachments whose resolved chain is a
// strict, non-empty subset of what the operator authored, as of the LAST
// rendered managed section (#8363). Unlike quarantined this is NOT a
// withdrawal: those neighbors still forward, they are simply filtered by less
// than was configured. It is deliberately a separate set from quarantined,
// whose documented meaning ("every route on the neighbors carrying those
// attachments is being WITHDRAWN — alert on > 0") a narrowing would falsify.

// resetNarrowed clears the narrowing set at the start of a render so an
// operator who defines the missing policy-statements and reloads stops being
// reported — a signal that keeps firing after the fix gets muted.
func (m *Manager) resetNarrowed() {
	m.narrowedMu.Lock()
	m.narrowed = nil
	m.narrowedMu.Unlock()
}

// recordNarrowed replaces the narrowing set with this render's findings.
func (m *Manager) recordNarrowed(sites []narrowedChainSite) {
	m.narrowedMu.Lock()
	m.narrowed = append([]narrowedChainSite(nil), sites...)
	m.narrowedMu.Unlock()
}

// NarrowedPolicyChains returns the attachments whose applied chain is narrower
// than authored, as "<where> (<applied>|<discarded>)" descriptors sorted for
// deterministic output. Exported for the xpf_frr_policy_chains_narrowed gauges.
func (m *Manager) NarrowedPolicyChains() []string {
	return m.narrowedDescriptors(func(narrowedChainSite) bool { return true })
}

// NarrowedPolicyChainsSuffixShape returns only those narrowed attachments whose
// undefined members form a SUFFIX of the authored chain — the subset for which
// a synthesized deny would be safe (#8363). Its complement is the subset for
// which a deny would delete surviving members and cause a routing outage, so the
// two counts together size that decision on measurement rather than argument.
func (m *Manager) NarrowedPolicyChainsSuffixShape() []string {
	return m.narrowedDescriptors(func(s narrowedChainSite) bool { return s.GhostsAreSuffix })
}

func (m *Manager) narrowedDescriptors(keep func(narrowedChainSite) bool) []string {
	m.narrowedMu.Lock()
	defer m.narrowedMu.Unlock()
	out := make([]string, 0, len(m.narrowed))
	for _, s := range m.narrowed {
		if !keep(s) {
			continue
		}
		out = append(out, fmt.Sprintf("%s (applied=%s discarded=%s)",
			s.Where, strings.Join(s.Kept, ","), strings.Join(s.Dropped, ",")))
	}
	sort.Strings(out)
	return out
}

// NarrowedPolicyChainShapes returns the survivor-body shape counts for the
// narrowed attachments in the last rendered managed section (#10129). The
// shape dimension is intentionally additive to the existing total and
// suffix gauges so existing alerts/history keep their meaning.
func (m *Manager) NarrowedPolicyChainShapes() map[string]int {
	m.narrowedMu.Lock()
	defer m.narrowedMu.Unlock()
	out := make(map[string]int)
	for _, site := range m.narrowed {
		shape := site.SurvivorShape
		if shape == "" {
			shape = "unknown"
		}
		out[shape]++
	}
	return out
}

func (m *Manager) noteQuarantined(name string) {
	m.quarantinedMu.Lock()
	if m.quarantined == nil {
		m.quarantined = make(map[string]struct{})
	}
	m.quarantined[name] = struct{}{}
	m.quarantinedMu.Unlock()
}

// Stop cancels the manager lifetime context — killing any in-flight
// frr-reload.py process group via its derived exec context — and waits
// for the degraded-retry goroutine to exit. Wired into the daemon
// shutdown sequence; safe to call multiple times and on managers that
// never went degraded.
func (m *Manager) Stop() {
	// Disable BEFORE waiting (Codex code-r1 M1): an in-flight commit
	// reaching its degraded handling after Stop() starts must not
	// retryWG.Add a new episode behind the Wait (WaitGroup Add/Wait
	// misuse + a leaked goroutine). retryEnabled is read and Add(1)
	// happens under the same retryMu, so any ensure either completed
	// its Add before this disable or observes it and spawns nothing.
	m.retryMu.Lock()
	m.retryEnabled = false
	m.fastStopped = true // #19050: no fast install starts behind the Wait below
	m.retryMu.Unlock()
	if m.mgrCancel != nil {
		m.mgrCancel()
	}
	m.retryWG.Wait()
	// The cancel above kills an in-flight fast vtysh at once, so this join is
	// bounded by process teardown, not by reloadTimeout.
	m.fastWG.Wait()
	// #19083: a requested static-NHT rebind no drain completed is settled
	// here, after the workers above exited, with its own bounded context. It
	// runs AFTER the fast-install join, so a line a just-finished batch
	// registered is covered.
	m.settleOwedStaticNHTRebind19083()
}

// lifetimeCtx returns the manager lifetime context, tolerating
// zero-value Managers (same contract as executor()).
func (m *Manager) lifetimeCtx() context.Context {
	if m.mgrCtx != nil {
		return m.mgrCtx
	}
	return context.Background()
}

// executor returns m.exec if set, or a default realExecutor otherwise.
// This preserves the contract that `var m frr.Manager; m.ExecVtysh(...)`
// (a zero-value Manager) does not panic — useful for same-package tests
// and historical callers that constructed a literal Manager.
func (m *Manager) executor() frrExecutor {
	if m.exec == nil {
		return realExecutor{}
	}
	return m.exec
}

// InstanceConfig pairs routing config with a VRF name for per-instance generation.
//
// Two rendering modes (#1827 PR-2):
//   - VRFName != "": a `virtual-router` instance backed by a kernel VRF
//     device — statics render with a trailing `vrf <name>`.
//   - VRFName == "" with TableID > 0: an `instance-type forwarding`
//     instance — no VRF device exists; statics render with a trailing
//     `table <id>` so the kernel table matches the FBF/PBR `ip rule`
//     target and the userspace dataplane's `<ri>.inet.0` snapshot table
//     (the FRR-vs-dataplane divergence fixed in #1827 PR-2).
type InstanceConfig struct {
	// Name is the routing-instance name (without the "vrf-" prefix),
	// used by renderPreferredRoutes to resolve an overlay entry's
	// target instance. May be empty on legacy callers; lookup misses
	// fall back to the historical "vrf-<name>" rendering.
	Name string
	// VRFName is the kernel VRF device name ("vrf-<name>"), or "" for
	// forwarding instances (and, historically, the master table).
	VRFName string
	// TableID is the instance's kernel routing table; only consumed
	// when VRFName == "" (forwarding instances).
	TableID           int
	OSPF              *config.OSPFConfig
	OSPFv3            *config.OSPFv3Config
	BGP               *config.BGPConfig
	RIP               *config.RIPConfig
	ISIS              *config.ISISConfig
	StaticRoutes      []*config.StaticRoute
	Inet6StaticRoutes []*config.StaticRoute
}

// DHCPRoute represents a learned route emitted by the DHCP route renderer. An
// empty Destination means the default route (0.0.0.0/0 or ::/0), learned as an
// IPv4 option-3 gateway, an option-121 default, or an IPv6 RIO default. A
// non-empty Destination (e.g. "10.0.0.0/8") is an IPv4 RFC 3442 classless
// route (option 121 / legacy option 249) or an IPv6 Router Advertisement Route
// Information Option (RIO).
type DHCPRoute struct {
	Destination string // "" = default route; else a classless-route prefix
	Gateway     string // "10.0.2.1" or "fe80::1"
	Interface   string // needed for IPv6 link-local gateways
	IsIPv6      bool
	// VRF is the routing instance the LEARNING interface belongs to, or "" for
	// the default context (#8963).
	//
	// Without it a DHCP-learned route was emitted once, in the default FRR
	// context, even when the interface that learned it sat inside a routing
	// instance -- so the instance did not get the route it learned and the
	// default context got one it should not have. Static routes in the same
	// file have threaded a `vrf <name>` clause since #5557; DHCP-learned ones
	// did not, which is the asymmetry that identifies this as a defect rather
	// than a design choice.
	//
	// The combination is REACHABLE: `interfaces ge-0/0/1 unit 0 family inet
	// dhcp` together with `routing-instances vrf1 interface ge-0/0/1.0`
	// commits clean -- measured at CheckText, with both single-sided controls
	// accepted, so the rejection is not what was keeping this latent.
	VRF string
}

// RIBRoute is a live same-table route that can protect an existing path from
// being replaced by a DHCP classless route. Static routes are handled from
// config separately so an already-installed DHCP classless route cannot
// suppress itself on the next FRR apply.
type RIBRoute struct {
	Destination string
	VRF         string
}

// FullConfig holds the complete routing config for a single FRR apply.
type FullConfig struct {
	OSPF              *config.OSPFConfig
	OSPFv3            *config.OSPFv3Config
	BGP               *config.BGPConfig
	RIP               *config.RIPConfig
	ISIS              *config.ISISConfig
	StaticRoutes      []*config.StaticRoute
	Inet6StaticRoutes []*config.StaticRoute // rib inet6.0 static routes
	GenerateRoutes    []*config.GenerateRoute
	DHCPRoutes        []DHCPRoute
	// ConnectedRoutes carries optional same-VRF connected subnets for the
	// shared classless route admission evaluator (#17329). Production currently
	// enforces ClasslessGateConnected upstream in Daemon.collectDHCPRoutes;
	// callers must not populate ConnectedRoutes alongside that upstream gate
	// without deduplicating trust-override warnings.
	ConnectedRoutes []RIBRoute
	RIBRoutes       []RIBRoute
	// RIBRouteInventoryFailed makes classless routes fail closed after an
	// incomplete live-RIB read; DHCP defaults retain their independent path.
	RIBRouteInventoryFailed bool
	Instances               []InstanceConfig
	PolicyOptions           *config.PolicyOptionsConfig

	// ForwardingTableExport is the export policy for the forwarding table (ECMP).
	ForwardingTableExport string

	// InterfaceBandwidths maps interface names to bandwidth in bits per second.
	// FRR emits "bandwidth <mbps>" (range 1..1000000) in interface blocks (used by OSPF auto-cost).
	InterfaceBandwidths map[string]uint64

	// InterfacePointToPoint maps per-unit KERNEL device names (e.g.
	// "ge-0-0-1.50") to the point-to-point flag of that unit.
	// When true and no explicit OSPF network-type is set (global or any
	// routing instance), emits "ip ospf network point-to-point".
	InterfacePointToPoint map[string]bool

	// RethMap maps reth name → physical member name (e.g. "reth0" → "ge-0-0-1").
	// Used to translate RETH interface names in static routes to kernel names.
	RethMap map[string]string

	// DeclaredNetdevs maps every declared interface name in BOTH spellings
	// (authored Junos + Linux) to its kernel device (#9821), plus every
	// resolver-owned secure-tunnel route reference (#9942). Static-route
	// rendering probes it before the legacy `.0` strip, so an authored
	// `bind-interface st0.0` route names its real `st0.0` device. Ordinary
	// undeclared unit refs retain the legacy behavior.
	DeclaredNetdevs map[string]string

	// IPv6NextHopInterfaces maps VRF name -> IPv6 next-hop -> interface for
	// global and per-instance static routes that omit an explicit interface.
	// Values may still be logical interface names (for example, "reth0.50");
	// any later translation to kernel/physical names is handled separately via
	// RethMap. The global table uses the empty-string VRF key.
	IPv6NextHopInterfaces map[string]map[string]string

	// ConsistentHash is set when the forwarding-table export policy uses
	// "load-balance consistent-hash". The daemon should set
	// net.ipv4.fib_multipath_hash_policy=1 for L4 ECMP hashing.
	//
	// NOTE: ApplyFull mutates this field as a side effect of resolveECMP().
	// See resolveECMP() in config_render.go.
	ConsistentHash bool

	// ClusterMode adds a blackhole default route with high admin distance
	// (250) as a safety net for active/active per-RG failover.  When the
	// WAN VIP moves to the peer, FRR withdraws the real default route
	// (next-hop unreachable).  The blackhole default makes bpf_fib_lookup
	// return BPF_FIB_LKUP_RET_BLACKHOLE instead of NOT_FWDED, triggering
	// zone-encoded fabric redirect for new connections.  The real default
	// route (AD 5 or 200) always takes priority when present.
	ClusterMode bool

	// IfNameResolver resolves an AUTHORED protocol interface reference
	// (`ge-0/0/1.0`, `reth0.50`) to the kernel netdev name the managed
	// section must emit (#9405). The daemon wires it to
	// Config.ResolveKernelIfName — the canonical resolver, which owns the
	// slash->dash rewrite, the RETH->local-member map, the unit-0 collapse
	// and the `.<vlan-id>` arm (#5107).
	//
	// nil means IDENTITY, which is the pre-#9405 rendering: it keeps every
	// direct generateProtocols caller and any FullConfig built without a
	// *config.Config in hand byte-identical. The token belt
	// (validFRRInterfaceOperand) is applied either way — see
	// protocol_ifname_9405.go.
	IfNameResolver func(string) string

	// PreferredRoutes is the ip-monitoring effective-route overlay
	// (#1827 PR-1b): winner-resolved injected routes rendered as
	// DISTANCE-1 statics (Static/1 — beats static AD 5 and DHCP AD
	// 200; that is what makes them "preferred"). Runtime state from
	// pkg/ipmon, supplied by the daemon's assembleFRRConfig for BOTH
	// the full apply path and the routes-only actuator, so an
	// unrelated operator commit can never wipe an active failover
	// route.
	PreferredRoutes []config.RouteOverlayEntry
}

// NOTE (#1827, AGY review on PR #1843 F1): the legacy Apply(ospf, bgp)
// and ApplyWithInstances(...) convenience constructors were DELETED
// here. They built a partial FullConfig inline, bypassing the daemon's
// assembleFRRConfig — the sole production FullConfig constructor — so
// any caller reaching them would have wiped an active ip-monitoring
// failover overlay (PreferredRoutes) from the managed section. They
// had zero callers (production or test) at removal time. New callers
// must go through the daemon's assembleFRRConfig; pkg/daemon's
// TestFRRFullConfigConstructedOnlyByAssembler guard enforces this.

// ApplyFull generates the complete FRR config including static routes,
// DHCP-learned defaults, per-VRF routes, and dynamic protocols, then
// reloads FRR.
//
// Emission order (preserved as a contract — many FRR parsers depend on
// it; in particular, interface bandwidth must precede OSPF so auto-cost
// picks it up):
//
//  1. global static routes
//  2. generate-routes (blackhole)
//  3. inet6 static routes
//  4. DHCP-learned defaults (admin distance 200)
//  5. cluster-mode blackhole defaults (admin distance 250)
//  6. ip-monitoring preferred routes (admin distance 1, #1827)
//  7. per-VRF static routes
//  8. policy-options (prefix-lists, route-maps, communities)
//  9. interface settings (bandwidth, point-to-point)
//  10. global dynamic protocols (OSPF/OSPFv3/BGP/RIP/ISIS)
//  11. per-VRF dynamic protocols
func (m *Manager) ApplyFull(fc *FullConfig) error {
	m.buildMu.Lock()
	defer m.buildMu.Unlock()
	return m.applyFull(fc, nil)
}

// ErrFRRApplySuperseded is returned by ApplyFullIfCurrent when its
// staleness predicate reports that a newer render exists (#18561). Nothing
// was written or reloaded.
var ErrFRRApplySuperseded = errors.New("frr: apply superseded by a newer render")

// ApplyFullIfCurrent is ApplyFull for a config rendered before the caller
// gave up the lock that orders renders (#18561: the HA reconcile renders
// under the daemon's apply semaphore and reloads after releasing it, so an
// RG activation never waits on frr-reload.py). current is evaluated inside
// the write+reload critical section (reloadMu), immediately before the
// managed-section write; when it reports false the apply is skipped and
// ErrFRRApplySuperseded is returned. A caller that renders later bumps the
// state current reads before it applies, so an older render can never
// overwrite a newer one.
func (m *Manager) ApplyFullIfCurrent(fc *FullConfig, current func() bool) error {
	if current == nil {
		return errors.New("frr: ApplyFullIfCurrent needs a staleness predicate")
	}
	m.buildMu.Lock()
	defer m.buildMu.Unlock()
	// Judge staleness BEFORE the build, so a superseded render never touches
	// the build state or the gauges it publishes (quarantined route-maps,
	// narrowed chains). The predicate is re-checked under reloadMu right
	// before the write; a render overtaken while it was building is then
	// skipped, and the writer that overtook it rebuilds after us (it waits on
	// buildMu), so the gauges end on its render.
	if !current() {
		return ErrFRRApplySuperseded
	}
	return m.applyFull(fc, current)
}

// WriteGeneration is the number of managed-section writes so far (#18561).
// Lock-free; it moves only when a write actually happens, never for a
// render that was refused or superseded.
func (m *Manager) WriteGeneration() uint64 { return m.writeGen.Load() }

// UnconditionalWriteGeneration is the number of managed-section writes made
// without a staleness predicate (ApplyFull, Clear) so far (#18565). A caller
// that sequences its own conditional renders compares this, not
// WriteGeneration, so its own older render's write does not drop its newer
// one. Lock-free; moves only when such a write actually happens.
func (m *Manager) UnconditionalWriteGeneration() uint64 { return m.unconditionalWriteGen.Load() }

// BuildBarrier waits for any in-flight apply or clear to finish (#18561).
// A caller that has already set the state its ApplyFullIfCurrent predicates
// read (the daemon's factory-reset flag) then knows no apply that could still
// write is running: a later one judges the predicate under buildMu and sees
// the new state. The factory-reset wipe strips frr.conf without this
// manager's locks, so it calls BuildBarrier first.
func (m *Manager) BuildBarrier() {
	m.buildMu.Lock()
	m.buildMu.Unlock()
}

// applyFull is ApplyFull's body. Caller must hold buildMu.
func (m *Manager) applyFull(fc *FullConfig, current func() bool) error {
	if fc == nil {
		return m.clearIf(current)
	}

	hasContent := fc.OSPF != nil || fc.OSPFv3 != nil || fc.BGP != nil || fc.RIP != nil || fc.ISIS != nil ||
		len(fc.StaticRoutes) > 0 || len(fc.Inet6StaticRoutes) > 0 || len(fc.GenerateRoutes) > 0 || len(fc.DHCPRoutes) > 0 || fc.ClusterMode ||
		len(fc.PreferredRoutes) > 0
	for _, inst := range fc.Instances {
		if inst.OSPF != nil || inst.OSPFv3 != nil || inst.BGP != nil || inst.RIP != nil || inst.ISIS != nil || len(inst.StaticRoutes) > 0 || len(inst.Inet6StaticRoutes) > 0 {
			hasContent = true
			break
		}
	}
	if !hasContent {
		return m.clearIf(current)
	}

	// #11399 render-side belt: tolerant load / HA-sync / rollback can still
	// supply a cross-group BGP address duplicate that strict commit rejects.
	// FRR stores one neighbor object per address, so the later group's
	// remote-as, policy, or other peer settings would silently take effect.
	// Reject it before any managed-section build or write; same-group
	// fragments retain their renderer behavior.
	checkBGPDuplicates := func(bgp *config.BGPConfig) error {
		if bgp == nil {
			return nil
		}
		firstByAddress := make(map[string]*config.BGPNeighbor, len(bgp.Neighbors))
		for _, n := range bgp.Neighbors {
			if n == nil || !validBGPNeighborAddress(n.Address) {
				continue
			}
			first, exists := firstByAddress[n.Address]
			if !exists {
				firstByAddress[n.Address] = n
				continue
			}
			if first.GroupName == n.GroupName {
				continue
			}
			return fmt.Errorf("BGP neighbor %q is configured in multiple groups (%q and %q); FRR keeps one neighbor object per address", n.Address, first.GroupName, n.GroupName)
		}
		return nil
	}
	if err := checkBGPDuplicates(fc.BGP); err != nil {
		return err
	}
	for _, inst := range fc.Instances {
		if err := checkBGPDuplicates(inst.BGP); err != nil {
			return fmt.Errorf("routing instance %q: %w", inst.Name, err)
		}
	}

	// #12065 render-side belt: each source protocol gets a derived route-map
	// name ending in the reserved suffix. Refuse tolerant-load collisions with
	// an operator policy-statement before FRR can merge their sequences.
	if fc.PolicyOptions != nil {
		// #10129: run the narrowed-alias collision belt on every render path.
		// Tolerant load, peer-sync, and rollback must fail closed rather than
		// let FRR merge an alias with an operator or generated route-map.
		if err := narrowedAliasCollision10129(fc); err != nil {
			return err
		}
		if err := redistChainMapCollision15156(fc); err != nil {
			return err
		}
		if err := redistProtocolMapCollision(fc.PolicyOptions); err != nil {
			return err
		}
		if err := redistVariantMapCollision16864(fc); err != nil {
			return err
		}
		// #15158: the cluster bare-redistribute guard map shares FRR's
		// flat route-map namespace; an operator policy-statement with
		// that exact name would fuse with it on a tolerant load.
		if fc.ClusterMode {
			if _, ok := fc.PolicyOptions.PolicyStatements[clusterNull0DenyRouteMap15158]; ok {
				return fmt.Errorf("policy-statement %q collides with the generated cluster Null0 guard route-map; FRR merges same-named route-maps — refusing to render", clusterNull0DenyRouteMap15158)
			}
			for name := range fc.PolicyOptions.PolicyStatements {
				if frrName(name) == clusterNull0DenyRouteMap15158 && name != clusterNull0DenyRouteMap15158 {
					return fmt.Errorf("policy-statement %q renders as %q, colliding with the generated cluster Null0 guard route-map; FRR merges same-named route-maps — refusing to render", name, clusterNull0DenyRouteMap15158)
				}
			}
		}
		// expanded node-fitting set; guard those names too.
		referencedNodes := redistReferencedNodes14380(fc)
		for _, nodes := range referencedNodes {
			for _, nd := range nodes {
				if err := redistProtocolMapCollisionForNodes(fc.PolicyOptions, nd[0], nd[1]); err != nil {
					return err
				}
			}
		}
		if err := qualifiedNextHopMetricCollision11447(fc.PolicyOptions, buildQNHMetricSet11447(fc, fc.PolicyOptions), referencedNodes); err != nil {
			return err
		}
		// #5277 render-side belt: refuse to render when a composed BGP
		// policy-chain route-map name collides with an operator policy-statement
		// or another chain (FRR merges same-named route-maps → silent filter
		// change). Fail the whole apply CLOSED on the tolerant load / peer-sync
		// / rollback path, matching the redistProtocolMapCollision posture above.
		if err := bgpComposedChainCollision(fc); err != nil {
			return err
		}
		// #19329 render-side belt: refuse to render when a direction-aware BGP
		// import route-map alias collides with an operator policy-statement,
		// reserved generated map, distinct import chain, composed chain, or
		// narrowed alias in final frrName space.
		if err := bgpImportAliasCollision19329(fc); err != nil {
			return err
		}
		// #5872 render-side belt: refuse to render when the route-filter
		// access-list names xpf generates for a `from prefix-list` materialized
		// beside a same-family route-filter (renderFromPrefixListACL) would
		// collide — a reserved-namespace intrusion or a final-name hash collision.
		// FRR merges same-named access-lists → a silent routing-policy
		// widen/narrow, so fail the whole apply CLOSED (FRR keeps its last-good
		// config), mirroring the two collision guards above.
		if err := routeFilterACLNameCollision(fc.PolicyOptions); err != nil {
			return err
		}
		// #16866 gate5 R1 belt, same posture: operator
		// prefix-lists in the reserved generated-RIP-gate
		// namespace would merge with a gate list.
		if err := ripGateNameCollision16866(fc.PolicyOptions); err != nil {
			return err
		}
		// #7625 render-side belt, same posture: the reserved emptied-chain deny
		// route-map must not fuse with an operator policy-statement of that exact
		// name — a merge could pull permit sequences into the deny and reopen the
		// unfiltered-direction hole the deny exists to close.
		if err := emptiedChainDenyCollision(fc); err != nil {
			return err
		}
		// #15157 render-side belt, same posture: the generated Junos
		// default-export map must not fuse with an operator policy of
		// that exact name.
		if err := bgpDefaultExportCollision15157(fc); err != nil {
			return err
		}
		// #15008 render-side belt, same posture: community-lists share
		// FRR's flat namespace, so two operator names normalizing to one
		// FRR name — or an operator name forging a generated delete
		// backing — would fuse lists and silently alter a policy.
		if err := communityListCollision(fc.PolicyOptions); err != nil {
			return err
		}
		// #16867 render-side belt, same posture: frrName aliases unsafe
		// and overlong (>128-byte) names, so a literal alias spelling and
		// its raw source name would render as one FRR object and silently
		// fuse two distinct policies. The commit gate reserves the alias
		// marker; a tolerant-path pair fails the apply CLOSED here.
		if err := frrNameAliasCollision(fc.PolicyOptions); err != nil {
			return err
		}
		// #16867 Gate5 cross-family belt, same posture: the bounded
		// alias erases generated-family suffix separation, so a composed
		// BGP chain final and a per-source redist final (and narrowed /
		// QNH / fixed generated finals) can coincide across families —
		// a collision no per-family guard compares. Refuse before any
		// write or reload; FRR keeps its last-good config.
		if err := emittedRouteMapFinalCollision16867(fc); err != nil {
			return err
		}
	}

	section, overlays := m.buildManagedSectionWithQNH11447(fc)
	return m.commitManagedSectionIf(section, overlays, current)
}

// collectAllBGPAcceptDefault builds the GLOBAL union (default instance + every
// VRF) of policy-statement names applied as a BGP `route-map in`/`out`. It
// drives the #2998 trailing-permit default in base BGP policy route-maps.
func collectAllBGPAcceptDefault(fc *FullConfig) map[string]bool {
	bgpAcceptDefault := make(map[string]bool)
	if fc == nil || fc.PolicyOptions == nil {
		return bgpAcceptDefault
	}
	collectBGPRouteMapPolicies(fc.BGP, fc.PolicyOptions, bgpAcceptDefault)
	for _, inst := range fc.Instances {
		collectBGPRouteMapPolicies(inst.BGP, fc.PolicyOptions, bgpAcceptDefault)
	}
	return bgpAcceptDefault
}

// collectAllBGPExportCarved15157 builds the GLOBAL union (default
// instance + every VRF) of single-policy BGP export names whose tail
// must carve under #15157. Only originating instances contribute.
func collectAllBGPExportCarved15157(fc *FullConfig) map[string]bool {
	carved := make(map[string]bool)
	if fc == nil || fc.PolicyOptions == nil {
		return carved
	}
	collectBGPExportCarved15157(fc.BGP, fc.PolicyOptions, carved)
	for _, inst := range fc.Instances {
		collectBGPExportCarved15157(inst.BGP, fc.PolicyOptions, carved)
	}
	return carved
}

// WITHOUT writing or reloading. It is the pure assembly half of ApplyFull,
// split out so the consolidated single-`bfd`-block invariant (#2550) and
// other whole-section properties can be asserted in unit tests via the
// real assemble path rather than a hand-rebuilt string. resolveECMP's
// fc.ConsistentHash side effect still happens here (ApplyFull's only
// caller invokes it before commit).
func (m *Manager) buildManagedSection(fc *FullConfig) string {
	section, _ := m.buildManagedSectionWithQNH11447(fc)
	return section
}

func (m *Manager) buildManagedSectionWithQNH11447(fc *FullConfig) (string, map[string]string) {
	// #6807: the quarantine set describes the section this call produces, so
	// clear it before rendering rather than accumulating across applies.
	m.resetQuarantined()
	m.ripGroupIdx16625 = 0
	var b strings.Builder
	b.WriteString("! xpf managed config - do not edit\n")
	b.WriteString("!\n")

	// 1. Global static routes
	if len(fc.StaticRoutes) > 0 {
		for _, sr := range fc.StaticRoutes {
			b.WriteString(renderStaticRouteWithISISDistanceGuard17735(m, sr, "", 0, fc.RethMap, fc.IPv6NextHopInterfaces, fc.DeclaredNetdevs, fc.ISIS))
		}
		b.WriteString("!\n")
	}

	// 2. Generate (aggregate) routes — rendered as blackhole static routes
	renderGenerateRoutes(&b, fc)

	// 3. IPv6 RIB static routes (rib inet6.0)
	if len(fc.Inet6StaticRoutes) > 0 {
		for _, sr := range fc.Inet6StaticRoutes {
			b.WriteString(renderStaticRouteWithISISDistanceGuard17735(m, sr, "", 0, fc.RethMap, fc.IPv6NextHopInterfaces, fc.DeclaredNetdevs, fc.ISIS))
		}
		b.WriteString("!\n")
	}

	// 4. DHCP-learned default routes (admin distance 200).
	renderDHCPDefaults(&b, fc)

	// 5. Cluster mode: blackhole default route as fallback for fabric redirect.
	renderClusterModeDefaults(&b, fc)
	// 5b. #19083: in cluster mode staticd may not resolve a next hop through a
	// blackhole (the cluster default above included), so an owned static
	// goes inactive when its VIP leaves (cluster_static_nht_19083.go).
	b.WriteString(renderClusterStaticNHT19083(fc))

	// 6. ip-monitoring preferred routes (admin distance 1, #1827).
	m.renderPreferredRoutes(&b, fc)

	// 7. Per-VRF static routes. Forwarding instances (VRFName == "",
	// TableID > 0) render into their dedicated kernel table instead of
	// the default one (#1827 PR-2 divergence fix).
	for _, inst := range fc.Instances {
		isis := inst.ISIS
		if inst.VRFName == "" && inst.TableID > 0 {
			isis = nil
		}
		if len(inst.StaticRoutes) > 0 || len(inst.Inet6StaticRoutes) > 0 {
			for _, sr := range inst.StaticRoutes {
				b.WriteString(renderStaticRouteWithISISDistanceGuard17735(m, sr, inst.VRFName, inst.TableID, fc.RethMap, fc.IPv6NextHopInterfaces, fc.DeclaredNetdevs, isis))
			}
			for _, sr := range inst.Inet6StaticRoutes {
				b.WriteString(renderStaticRouteWithISISDistanceGuard17735(m, sr, inst.VRFName, inst.TableID, fc.RethMap, fc.IPv6NextHopInterfaces, fc.DeclaredNetdevs, isis))
			}
			b.WriteString("!\n")
		}
	}

	// 8. Policy options: prefix-lists and route-maps. Collect the set of
	// policy-statements applied as a BGP route-map in/out (default instance
	// + every VRF) so a BGP policy with no explicit default action renders a
	// terminating `permit` (Junos BGP default-accept) rather than FRR's
	// implicit deny — preventing a non-matching-route blackhole (#2998).
	bgpAcceptDefault := collectAllBGPAcceptDefault(fc)
	// #15157: single-policy and composed export maps in originating instances
	// carve their no-default tail to permit-BGP-only.
	bgpCarvedExport15157 := collectAllBGPExportCarved15157(fc)
	bgpCarvedComposed15157 := collectAllBGPComposedExportCarved15157(fc)
	qnhMetrics := buildQNHMetricSet11447(fc, fc.PolicyOptions)
	policyOptions := fc.PolicyOptions
	if policyOptions == nil && qnhMetrics != nil {
		policyOptions = &config.PolicyOptionsConfig{}
	}
	if policyOptions != nil {
		// #14380: referenced no-from policies get their expanded
		// per-source maps defined at exactly the referencing nodes.
		// #15158: in cluster mode those maps (and the QNH metric maps)
		// lead with the cluster tag deny, and the bare-redistribute
		// guard map is defined.
		if fc.ClusterMode {
			b.WriteString(m.generatePolicyOptionsForSectionCluster15158(policyOptions, bgpAcceptDefault, qnhMetrics, redistReferencedNodes14380(fc), bgpCarvedExport15157, fc))
			b.WriteString(renderClusterNull0DenyRouteMap15158(fc))
		} else {
			b.WriteString(m.generatePolicyOptionsForSection15157(policyOptions, bgpAcceptDefault, qnhMetrics, redistReferencedNodes14380(fc), bgpCarvedExport15157, fc))
		}
		if fc.PolicyOptions != nil {
			// Composed BGP policy-chain route-maps: an ordered `import`/`export
			// [ A B C ]` list of >= 2 defined policy-statements is composed into a
			// single route-map preserving Junos chain semantics (#5277). Emitted
			// here beside the per-policy route-maps; FRR resolves the neighbor's
			// `route-map <name>` reference regardless of definition order.
			b.WriteString(m.renderComposedBGPChains(fc))
			// #19329: direction-aware BGP import aliases specialize `from protocol`
			// terms (dropping tautological `bgp`, omitting non-`bgp` terms) and
			// keep inbound attachments off #15157/#16869 carved export tails.
			b.WriteString(m.renderBGPImportAliases19329(fc))
			b.WriteString(m.renderRedistComposedMaps15156(fc))
			// #10129: suffix-narrowed fall-through and empty chains use a private
			// alias with a trailing deny, preserving the kept member order and
			// leaving standalone/composed maps shared by intact attachments.
			// Non-suffix sites are refused by the collision belt (#14700).
			b.WriteString(m.renderNarrowedAliases10129(fc))
		}
	} else if fc.ClusterMode {
		// #15158: the bare-redistribute guard map must be defined even
		// with no policy-options at all — a bare `redistribute static`
		// under RIP/OSPF/IS-IS/BGP references it in cluster mode.
		b.WriteString(renderClusterNull0DenyRouteMap15158(fc))
	}
	// #15157: the generated Junos default-export map for neighbours with
	// an empty effective export in an originating instance. Emitted
	// alongside the emptied-chain deny; "" when unreferenced.
	b.WriteString(m.renderBGPDefaultExport15157(fc))
	// #7625: the bounded deny an EMPTIED policy chain attaches. Emitted OUTSIDE
	// the PolicyOptions guard above — a nil PolicyOptions makes every authored
	// policy name a ghost, which is exactly when the deny is referenced and when
	// skipping its definition would leave that reference dangling.
	b.WriteString(m.renderEmptiedChainDeny(fc))
	// #8363/#10129: narrowed chains record warnings and shape gauges.
	// Suffix fall-through/empty survivors attach trailing-deny aliases;
	// non-suffix sites fail closed unless every ghost follows a provable
	// terminator (#14700). Deny-inert shapes retain their shared map.
	m.warnNarrowedChains(fc)

	// Resolve forwarding-table export policy for ECMP. Sets fc.ConsistentHash
	// as a side effect when the policy uses "load-balance consistent-hash".
	ecmpMaxPaths := resolveECMP(fc)

	// #9405: resolve every protocol interface reference to its kernel netdev
	// name and belt it as a single FRR token BEFORE anything renders it. The
	// compiled value is the AUTHORED Junos reference (`ge-0/0/1.0`), which
	// Linux dev_valid_name() rejects, so the pre-#9405 managed section carried
	// `interface ge-0/0/1.0` blocks no IGP could ever attach to. Copies, never
	// in-place: these pointers are the daemon's ACTIVE compiled config (#9141).
	resolveIfName := fc.ifNameResolver()
	rOSPF := resolveOSPFIfNames(resolveIfName, fc.OSPF)
	rOSPFv3 := resolveOSPFv3IfNames(resolveIfName, fc.OSPFv3)
	rRIP := resolveRIPIfNames(resolveIfName, fc.RIP)
	rISIS := resolveISISIfNames(resolveIfName, fc.ISIS)

	// 9. Interface-level settings (bandwidth, point-to-point).
	//
	// Fed the RESOLVED OSPF sets: their ospfNetworkType suppression keys on
	// the OSPF interface name and compares it against InterfaceBandwidths /
	// InterfacePointToPoint, which the daemon keys by KERNEL name. Before
	// #9405 a slash-spelled OSPF interface could never match, so the
	// suppression silently did nothing; now that both sides name the same
	// netdev, feeding the raw set would emit `ip ospf network point-to-point`
	// here AND the operator's explicit network-type in the OSPF block, on one
	// interface. #14138: a routing-instance OSPF area's explicit type is the
	// same authority, so every instance's resolved OSPF set feeds the same
	// suppression.
	ifSettings := *fc
	ifSettings.OSPF = rOSPF
	ifSettings.Instances = make([]InstanceConfig, len(fc.Instances))
	for i, inst := range fc.Instances {
		inst.OSPF = resolveOSPFIfNames(resolveIfName, inst.OSPF)
		ifSettings.Instances[i] = inst
	}
	b.WriteString(m.generateInterfaceSettings(&ifSettings))

	// BFD profiles/peers are accumulated across the default instance AND
	// every VRF into ONE section, then emitted as a single top-level `bfd`
	// block after all instances render (#2550). FRR's bfdd is a single
	// global daemon, so one consolidated block replaces the per-instance
	// blocks that previously produced redundant / repeated profile defs.
	bfdSec := newBFDSection()

	var globalMetrics *qnhMetricScope11447
	if qnhMetrics != nil {
		globalMetrics = qnhMetrics.global
	}
	if fc.OSPF != nil || fc.OSPFv3 != nil || fc.BGP != nil || fc.RIP != nil || fc.ISIS != nil {
		b.WriteString(m.generateProtocolsSection19329(rOSPF, rOSPFv3, fc.BGP, rRIP, rISIS, "", ecmpMaxPaths, policyOptions, bgpAcceptDefault, bgpCarvedExport15157, bgpCarvedComposed15157, globalMetrics, fc.ClusterMode, bfdSec))
	}

	// 11. Per-VRF dynamic protocols
	for i, inst := range fc.Instances {
		// #16204: forwarding-only belt — a forwarding instance
		// (VRFName=="" && TableID>0) has no VRF device, so its
		// protocols must never render as unscoped/global stanzas.
		if inst.VRFName == "" && inst.TableID > 0 {
			continue
		}
		if inst.OSPF != nil || inst.OSPFv3 != nil || inst.BGP != nil || inst.RIP != nil || inst.ISIS != nil {
			var instanceMetrics *qnhMetricScope11447
			if qnhMetrics != nil && i < len(qnhMetrics.instances) {
				instanceMetrics = qnhMetrics.instances[i]
			}
			b.WriteString(m.generateProtocolsSection19329(
				resolveOSPFIfNames(resolveIfName, inst.OSPF),
				resolveOSPFv3IfNames(resolveIfName, inst.OSPFv3),
				inst.BGP,
				resolveRIPIfNames(resolveIfName, inst.RIP),
				resolveISISIfNames(resolveIfName, inst.ISIS),
				inst.VRFName, ecmpMaxPaths, policyOptions, bgpAcceptDefault, bgpCarvedExport15157, bgpCarvedComposed15157, instanceMetrics, fc.ClusterMode, bfdSec))
		}
	}

	// 12. Single consolidated top-level BFD block (profiles + peers),
	// emitted exactly once outside any router/instance scope.
	b.WriteString(bfdSec.render())

	return b.String(), m.qnhMetricDaemonOverlays11447(fc, qnhMetrics)
}

// commitManagedSection is the single write+reload critical section
// (#1880). It signal-cancels any pending degraded-retry episode FIRST
// (an in-flight retry's frr-reload.py process group dies within one
// WaitDelay window, so the apply waits at most ~5s behind it), then
// holds reloadMu across the managed-section write, the confGen bump,
// and the reload — preserving single-writer semantics against the
// retry goroutine.
//
// Return contract: nil = full diff convergence; ErrFRRReloadDegraded
// (errors.Is) = additive fallback applied, retry scheduled when
// enabled; other errors = HARD failure and the generation is marked
// degraded with retry scheduled when enabled. A rejected load does not
// pre-clear the previous QNH metrics, but frr-reload.py deletes the
// memory-only overlay before it fails, so the reconcile also runs on
// the failure returns (#15183). FRR loads are not transactional:
// commands accepted before a later rejection may already have taken effect.
func (m *Manager) commitManagedSection(section string, overlays map[string]string) error {
	return m.commitManagedSectionIf(section, overlays, nil)
}

// commitManagedSectionIf is commitManagedSection with the #18561 staleness
// predicate (nil = unconditional). A superseded apply returns before the
// retry pre-cancel when it can, and re-checks under reloadMu, where the
// decision is ordered against every other writer.
func (m *Manager) commitManagedSectionIf(section string, overlays map[string]string, current func() bool) error {
	if current != nil && !current() {
		return ErrFRRApplySuperseded
	}
	m.signalRetryCancel()
	m.reloadMu.Lock()
	defer m.reloadMu.Unlock()
	// Re-arm guard (Codex code-r1 H1, runs BEFORE the unlock above by
	// LIFO order): the pre-cancel assumed this commit supersedes the
	// degraded state, but a failed write (early return below) or a
	// hard reload failure leaves degraded=true with the old episode
	// already cancelled — without this, stale-config removal would
	// never retry until the next commit or restart. ensureRetryLocked
	// is idempotent against the episode the degraded outcome itself
	// may have just scheduled.
	defer func() {
		// #19050 (R4 F1): the pre-cancel above also cancels an in-doubt
		// fast-install retry; re-arm it too.
		if m.degraded.Load() || m.fastInDoubt != nil {
			m.ensureRetryLocked(false)
		}
	}()
	if current != nil && !current() {
		return ErrFRRApplySuperseded
	}

	cleanup, broadcast, err := m.previousQNHMetricSequences11447()
	if err != nil {
		return err
	}
	prevContent, unmanagedContent, err := m.writeManagedSectionWithPrior(section)
	if err != nil {
		return err
	}
	sectionSecrets := extractFRRAuthSecrets(section)
	unmanagedSecrets := extractFRRAuthSecrets(unmanagedContent)
	m.updateAuthSecretsLocked(sectionSecrets, unmanagedSecrets, extractFRRAuthSecrets(prevContent))
	m.qnhMetricOverlayCleanup = cleanup
	m.qnhMetricOverlayBroadcastCleanup = broadcast
	m.qnhMetricOverlays = cloneQNHMetricOverlays11447(overlays)
	m.confGen++
	m.writeGen.Store(m.confGen)
	if current == nil {
		m.unconditionalWriteGen.Add(1)
	}
	slog.Info("FRR config written", "path", m.frrConf, "generation", m.confGen)

	err = m.reloadLocked()
	if err == nil {
		m.finalizeAuthSecretsLocked(sectionSecrets, unmanagedSecrets)
	}
	m.noteReloadOutcomeLocked(err)
	if err != nil && !errors.Is(err, ErrFRRReloadDegraded) {
		m.logHardReloadFailureLocked19137(err)
	}
	return err
}

func cloneQNHMetricOverlays11447(overlays map[string]string) map[string]string {
	if len(overlays) == 0 {
		return nil
	}
	cloned := make(map[string]string, len(overlays))
	for daemon, overlay := range overlays {
		cloned[daemon] = overlay
	}
	return cloned
}

// previousQNHMetricSequences11447 selects route-map sequences emitted by the
// prior managed section or held by this Manager. It separately records
// metric-bearing legacy config: those actions may have been broadcast to
// unsupported daemons and must be cleared even when OSPFD still targets the
// same route-map sequence.
func (m *Manager) previousQNHMetricSequences11447() (
	qnhMetricSequenceSet11447,
	qnhMetricSequenceSet11447,
	error,
) {
	sequences := mergeQNHMetricSequenceSets11447(
		m.qnhMetricOverlayCleanup,
		m.qnhMetricOverlayBroadcastCleanup,
		qnhMetricSequencesFromOverlay11447(m.qnhMetricOverlays),
	)
	broadcast := mergeQNHMetricSequenceSets11447(m.qnhMetricOverlayBroadcastCleanup)
	content, err := os.ReadFile(m.frrConf)
	if err != nil {
		if os.IsNotExist(err) {
			return sequences, broadcast, nil
		}
		return nil, nil, fmt.Errorf("read frr.conf before QNH overlay cleanup: %w", err)
	}
	return mergeQNHMetricSequenceSets11447(
			sequences,
			qnhMetricSequencesFromManagedConfig11447(string(content)),
		), mergeQNHMetricSequenceSets11447(
			broadcast,
			qnhMetricSequencesWithSetMetricFromManagedConfig11447(string(content)),
		), nil
}

func writeQNHMetricConfig11447(daemon, contents string) (string, error) {
	file, err := os.CreateTemp("", "xpf-frr-qnh-"+daemon+"-*.conf")
	if err != nil {
		return "", fmt.Errorf("create temporary QNH config for %s: %w", daemon, err)
	}
	path := file.Name()
	if _, err := file.WriteString(contents); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", fmt.Errorf("write temporary QNH config for %s: %w", daemon, err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return "", fmt.Errorf("close temporary QNH config for %s: %w", daemon, err)
	}
	return path, nil
}

func (m *Manager) loadQNHMetricConfig11447(parent context.Context, daemon, contents string) error {
	path, err := writeQNHMetricConfig11447(daemon, contents)
	if err != nil {
		return err
	}
	defer os.Remove(path)
	ctx, cancel := context.WithTimeout(parent, reloadTimeout)
	defer cancel()
	output, err := m.executor().VtyshLoadDaemon(ctx, daemon, path)
	if err != nil {
		unavailable := ctx.Err() == nil && strings.Contains(strings.ToLower(string(output)), "failed to connect to any daemons")
		failure := fmt.Errorf("vtysh -d %s -f QNH config: %w: %s", daemon, m.scrubErrorLocked(err), m.scrubOutputLocked(string(output)))
		if unavailable {
			return fmt.Errorf("%w: %w", errQNHMetricDaemonUnavailable11447, failure)
		}
		return failure
	}
	return nil
}

func (m *Manager) loadQNHMetricIntegratedConfig11447(parent context.Context, contents string) error {
	path, err := writeQNHMetricConfig11447("integrated", contents)
	if err != nil {
		return err
	}
	defer os.Remove(path)
	ctx, cancel := context.WithTimeout(parent, reloadTimeout)
	defer cancel()
	output, err := m.executor().VtyshLoad(ctx, path)
	if err != nil {
		unavailable := ctx.Err() == nil && strings.Contains(strings.ToLower(string(output)), "failed to connect to any daemons")
		failure := fmt.Errorf("vtysh -f integrated QNH config: %w: %s", m.scrubErrorLocked(err), m.scrubOutputLocked(string(output)))
		if unavailable {
			return fmt.Errorf("%w: %w", errQNHMetricDaemonUnavailable11447, failure)
		}
		return failure
	}
	return nil
}

func (m *Manager) qnhMetricDaemonCommand11447(parent context.Context, daemon, command string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, reloadTimeout)
	defer cancel()
	output, err := m.executor().VtyshDaemon(ctx, daemon, command)
	if err == nil {
		return output, nil
	}
	unavailable := ctx.Err() == nil && strings.Contains(strings.ToLower(string(output)), "failed to connect to any daemons")
	failure := fmt.Errorf("vtysh -d %s -c %q: %w: %s", daemon, scrubFRRAuthDirectives(command), m.scrubErrorLocked(err), m.scrubOutputLocked(string(output)))
	if unavailable {
		return nil, fmt.Errorf("%w: %w", errQNHMetricDaemonUnavailable11447, failure)
	}
	return nil, failure
}

func (m *Manager) verifyQNHMetricOverlay11447(parent context.Context, daemon, overlay string) error {
	expected := qnhMetricOverlayActions11447(overlay)
	if len(expected) == 0 {
		return fmt.Errorf("%s QNH metric overlay contains no verifiable metric actions", daemon)
	}
	for routeMap, sequences := range expected {
		output, err := m.qnhMetricDaemonCommand11447(parent, daemon, "show route-map "+routeMap)
		if err != nil {
			return err
		}
		actual := qnhMetricActionsFromShow11447(output)
		for sequence, wantMetric := range sequences {
			metrics := actual[sequence]
			if len(metrics) != 1 || metrics[0] != wantMetric {
				return fmt.Errorf("%s route-map %s sequence %d has metrics %v, want exactly [%d]:\n%s",
					daemon, routeMap, sequence, metrics, wantMetric, string(output))
			}
		}
	}
	return nil
}

func (m *Manager) verifyQNHMetricSequencesReconciled11447(
	parent context.Context,
	daemon string,
	sequences, configured qnhMetricSequenceSet11447,
) error {
	routeMaps := make([]string, 0, len(sequences))
	for routeMap := range sequences {
		routeMaps = append(routeMaps, routeMap)
	}
	sort.Strings(routeMaps)
	for _, routeMap := range routeMaps {
		output, err := m.qnhMetricDaemonCommand11447(parent, daemon, "show route-map "+routeMap)
		if err != nil {
			return err
		}
		metrics := qnhMetricActionsFromShow11447(output)
		present := qnhMetricSequencesPresentFromShow11447(output)
		for sequence := range sequences[routeMap] {
			if actions := metrics[sequence]; len(actions) != 0 {
				return fmt.Errorf("%s route-map %s sequence %d still has metric actions %v after reconciliation:\n%s",
					daemon, routeMap, sequence, actions, string(output))
			}
			if _, retained := configured[routeMap][sequence]; !retained {
				if _, found := present[sequence]; found {
					return fmt.Errorf("%s route-map %s stale sequence %d still exists after reconciliation:\n%s",
						daemon, routeMap, sequence, string(output))
				}
			}
		}
	}
	return nil
}

// clearQNHMetricOverlaysLocked reconciles prior generated QNH sequences only
// after an integrated reload has succeeded. The integrated clear reaches
// every daemon copy because daemon-scoped `vtysh -f` silently no-ops for
// several FRR 10.7 daemons; readback verifies every known copy before the
// cleanup identity is discarded.
func (m *Manager) clearQNHMetricOverlaysLocked(
	ctx context.Context,
	configured qnhMetricSequenceSet11447,
) error {
	if len(m.qnhMetricOverlayCleanup) == 0 {
		m.qnhMetricOverlayCleanup = nil
		m.qnhMetricOverlayBroadcastCleanup = nil
		return nil
	}
	config := renderQNHMetricSequenceReconciliation11447(m.qnhMetricOverlayCleanup, configured)
	if config == "" {
		m.qnhMetricOverlayCleanup = nil
		m.qnhMetricOverlayBroadcastCleanup = nil
		return nil
	}
	if err := m.loadQNHMetricIntegratedConfig11447(ctx, config); err != nil &&
		!errors.Is(err, errQNHMetricDaemonUnavailable11447) {
		return fmt.Errorf("clear stale QNH metric sequences via integrated vtysh: %w", err)
	}
	for _, daemon := range qnhMetricCleanupDaemons11447 {
		if err := m.verifyQNHMetricSequencesReconciled11447(ctx, daemon, m.qnhMetricOverlayCleanup, configured); err != nil {
			if errors.Is(err, errQNHMetricDaemonUnavailable11447) {
				slog.Info("skipping QNH metric cleanup verification for unavailable FRR daemon", "daemon", daemon)
				continue
			}
			return fmt.Errorf("verify stale QNH metric sequences reconciled on %s: %w", daemon, err)
		}
	}
	slog.Info("reconciled prior QNH metric actions on reachable FRR daemons",
		"route_maps", len(m.qnhMetricOverlayCleanup))
	m.qnhMetricOverlayCleanup = nil
	m.qnhMetricOverlayBroadcastCleanup = nil
	return nil
}

func (m *Manager) reconcileQNHMetricOverlaysLocked(ctx context.Context) error {
	targets := qnhMetricSequencesFromOverlay11447(m.qnhMetricOverlays)
	configured := newQNHMetricSequenceSet11447()
	nonQNH := newQNHMetricSequenceSet11447()
	if len(m.qnhMetricOverlayCleanup) > 0 {
		contentBytes, err := os.ReadFile(m.frrConf)
		if err != nil {
			return fmt.Errorf("read frr.conf for QNH metric reconciliation: %w", err)
		}
		managedConfig := string(contentBytes)
		configured = qnhMetricRouteMapSequencesFromManagedConfig11447(managedConfig)
		nonQNH = qnhMetricNonQNHSequencesFromManagedConfig11447(managedConfig)
	}
	stale := newQNHMetricSequenceSet11447()
	for routeMap, sequences := range m.qnhMetricOverlayCleanup {
		for sequence := range sequences {
			if _, preserved := nonQNH[routeMap][sequence]; preserved {
				continue
			}
			_, retained := targets[routeMap][sequence]
			_, broadcast := m.qnhMetricOverlayBroadcastCleanup[routeMap][sequence]
			if !retained || broadcast {
				stale.add(routeMap, sequence)
			}
		}
	}
	m.qnhMetricOverlayCleanup = stale
	if err := m.clearQNHMetricOverlaysLocked(ctx, configured); err != nil {
		return err
	}
	return m.applyQNHMetricOverlaysLocked(ctx)
}

// applyQNHMetricOverlaysLocked restores QNH set actions only to ospfd, whose
// daemon-scoped loader confines the action to the daemon with both match
// discriminators. RIP needs no overlay (#12531): its QNH metric rides
// ripd-native offset-lists in the integrated router rip stanza.
// Overlays are memory-only; a restart loads the metric-free config until Apply.
func (m *Manager) applyQNHMetricOverlaysLocked(ctx context.Context) error {
	daemons := make([]string, 0, len(m.qnhMetricOverlays))
	for daemon := range m.qnhMetricOverlays {
		daemons = append(daemons, daemon)
	}
	sort.Strings(daemons)
	sequences := qnhMetricSequencesFromOverlay11447(m.qnhMetricOverlays)
	if len(sequences) == 0 {
		return nil
	}
	m.qnhMetricOverlayCleanup = mergeQNHMetricSequenceSets11447(m.qnhMetricOverlayCleanup, sequences)
	for _, daemon := range daemons {
		if daemon != "ospfd" {
			return fmt.Errorf("refusing QNH metric overlay for unsupported daemon %q", daemon)
		}
		if err := m.loadQNHMetricConfig11447(ctx, daemon, m.qnhMetricOverlays[daemon]); err != nil {
			return fmt.Errorf("apply QNH metric overlay to %s: %w", daemon, err)
		}
		if err := m.verifyQNHMetricOverlay11447(ctx, daemon, m.qnhMetricOverlays[daemon]); err != nil {
			return fmt.Errorf("verify QNH metric overlay on %s: %w", daemon, err)
		}
		slog.Info("applied and verified daemon-scoped QNH metric overlay",
			"daemon", daemon,
			"sequences", len(qnhMetricSequencesFromOverlay11447(map[string]string{daemon: m.qnhMetricOverlays[daemon]})))
	}
	m.qnhMetricOverlayCleanup = nil
	return nil
}

// Clear removes the xpf managed section from frr.conf and reloads FRR.
// Unlike the historical version it PROPAGATES the reload outcome
// (including ErrFRRReloadDegraded) instead of discarding it — `xpfd
// cleanup` logs it loudly while still exiting 0 (#1880).
func (m *Manager) Clear() error {
	m.buildMu.Lock()
	defer m.buildMu.Unlock()
	return m.clearIf(nil)
}

// clearIf is Clear's body. Caller must hold buildMu.
func (m *Manager) clearIf(current func() bool) error {
	err := m.commitManagedSectionIf("", nil, current)
	if errors.Is(err, ErrFRRApplySuperseded) {
		return err
	}
	// A clear attempt removes the managed section from the desired
	// configuration. Reset the narrowing gauges even when reload reports a
	// degraded outcome: its retry may later remove the section, and leaving
	// the old survivor set would make the telemetry permanently stale.
	m.resetNarrowed()
	return err
}

// writeManagedSection replaces the xpf-managed section in frr.conf.
// If section is empty, the managed block is removed entirely.
func (m *Manager) writeManagedSection(section string) error {
	_, _, err := m.writeManagedSectionWithPrior(section)
	return err
}

// writeManagedSectionWithPrior writes the managed section and returns the
// pre-write file text and its stripped unmanaged outside-marker content so
// commitManagedSectionIf can update auth-secret scrubbing without an extra
// disk read (#19295).
func (m *Manager) writeManagedSectionWithPrior(section string) (prevContent, unmanagedContent string, err error) {
	existing, err := os.ReadFile(m.frrConf)
	if err != nil {
		if os.IsNotExist(err) {
			existing = []byte("log syslog informational\n")
		} else {
			return "", "", fmt.Errorf("read frr.conf: %w", err)
		}
	} else {
		prevContent = string(existing)
	}

	// Strip any existing managed section (see stripManagedSection for the
	// torn-write / stale-marker invariants that logic protects).
	unmanagedContent, _ = stripManagedSection(string(existing))
	content := unmanagedContent

	// Append new managed section
	if section != "" {
		content = strings.TrimRight(content, "\n") + "\n"
		content += markerBegin + "\n"
		content += section
		content += markerEnd + "\n"
	}

	// Write atomically: a temp file in the same directory followed by rename,
	// so a crash or disk-full can never leave frr.conf half-written (which is
	// what creates the orphaned-begin-marker state handled above in the first
	// place). rename(2) within a filesystem is atomic.
	if err := atomicWriteFile(m.frrConf, []byte(content), 0640, true); err != nil {
		return "", "", fmt.Errorf("write frr.conf: %w", err)
	}
	return prevContent, unmanagedContent, nil
}

// stripManagedSection removes the xpf-managed block (markerBegin..markerEnd)
// from content, returning the stripped content and whether anything was
// removed (changed=false means content had no managed section and is returned
// verbatim). It is the pure core shared by writeManagedSection (which strips
// before appending the new section) and StripManagedSectionFile.
//
// A correct file has a begin marker followed by an end marker. But a prior
// torn write (the pre-#1894 os.WriteFile was not atomic — a crash or disk-full
// mid-write can truncate after the begin marker) can leave an orphaned
// markerBegin with no markerEnd. If we only stripped on the both-found case,
// the orphan would survive: a caller appending a second managed block would
// leave two begin markers, and the next write's strings.Index(markerEnd) would
// match the new block's end while content[:start] cuts from the orphaned begin
// — deleting everything between them, which may include unrelated FRR config
// the operator appended. So a begin with no end is treated as a corrupt tail
// and discarded to EOF.
//
// The end-marker search is anchored AFTER the begin marker (#2908). A stale
// end-marker positioned *before* the begin marker (an operator hand-edit, an
// interleaved partial copy, or external tooling) must not be matched: an
// unanchored strings.Index(content, markerEnd) would return end < start, and
// the strip content[:start] + content[end:] would then DUPLICATE the text
// between end and start while leaving the live begin marker in place —
// corrupting the file with two begin markers and breaking FRR reload.
// Anchoring the search keeps the end >= start invariant, so the slice can
// never duplicate. (This is distinct from the #1646 orphaned-begin case
// handled by the else branch.)
func stripManagedSection(content string) (string, bool) {
	start := strings.Index(content, markerBegin)
	if start < 0 {
		return content, false
	}
	// Search for the end marker strictly after the begin marker, then map the
	// relative index back to an absolute offset.
	searchFrom := start + len(markerBegin)
	if rel := strings.Index(content[searchFrom:], markerEnd); rel >= 0 {
		end := searchFrom + rel + len(markerEnd)
		// Also consume the trailing newline.
		if end < len(content) && content[end] == '\n' {
			end++
		}
		return content[:start] + content[end:], true
	}
	// Orphaned begin marker (torn write): discard from the begin marker to EOF.
	// Whatever followed an unterminated managed block is xpf-generated partial
	// config that must not be preserved, and keeping the orphan begin would
	// cause the next write to over-cut.
	return content[:start], true
}

// StripManagedSectionFile removes the xpf-managed section from the frr.conf at
// path WITHOUT reloading FRR — the disk-only half of Clear(). It exists so a
// factory-reset zeroize (#4585) can erase the routing-authentication secrets
// (BGP MD5 / OSPF / IS-IS keys) that the managed section carries in a
// world-readable (0644) /etc/frr/frr.conf, without a running FRR or a
// constructed Manager. A post-zeroize boot enters #1922 bootstrap mode (or, on
// an HA node, normal boot with a nil active config) and SKIPS the boot-time
// applyConfig that would otherwise reconcile FRR to empty, so the managed
// section — and its routing-auth secrets — would otherwise be a PERSISTENT
// residual on the re-tenanted box, not a transient one.
//
// Scope: xpf-owned content only. The managed markers bound the xpf section;
// operator content outside them is preserved (the same marker-anchored strip
// writeManagedSection uses). A file with NO managed section is left
// byte-for-byte untouched (changed=false ⇒ no rewrite), so a purely
// operator-managed frr.conf is never modified. An absent file is not an error
// (nothing to strip). The rewrite goes through atomicWriteFile's single
// #16046 decision (mode capped at 0640, service-readable or rejected
// before publication; no-resolve on this path), so a crash mid-strip
// cannot leave a half-written frr.conf.
//
// #10100 R-2: a symlinked path is REFUSED (non-nil, no read-through, no write)
// — ReadFile+WithResolveSymlinks would otherwise replace content AT THE TARGET,
// a privileged modification of a victim file carrying managed markers. The
// factoryreset wipe pre-check reports the typed Skipped entry; this Lstat guard
// is defense-in-depth for direct callers (plain error naming path+target).
// Re-Lstat after ReadFile so a swap between the checks still refuses without
// writing victim-derived content over the link.
//
// Residual window, stated in full: the re-Lstat is NOT atomic with the write.
// A namespace swap after the second Lstat and before the rename publishes —
// spanning strip, tempfile create, write, chmod/chown, fsync, close, rename,
// and the parent-dir fsync — still races. No-resolve stops VICTIM
// WRITE-THROUGH (the rename replaces the link, never the target), but a swap
// in this window can still leave the erasure INCOMPLETE (the swapped-aside
// original keeps its secrets, unreported). Closing it needs O_NOFOLLOW /
// descriptor-relative publication. What it takes is write permission on the
// frr.conf PARENT dir (/etc/frr, root-only in production) during the strip —
// accepted, like #9013 Lstat-then-act. Deterministic plants (link in place
// when the strip runs) ARE closed above.
func StripManagedSectionFile(path string) error {
	if fi, lerr := os.Lstat(path); lerr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			target, rerr := os.Readlink(path)
			if rerr != nil {
				target = "<unreadable link target>"
			}
			return fmt.Errorf("frr.conf is a symlink; refusing to strip through it (would modify the target): %s -> %s", path, target)
		}
	} else if !os.IsNotExist(lerr) {
		return fmt.Errorf("lstat frr.conf: %w", lerr)
	}
	existing, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read frr.conf: %w", err)
	}
	// Re-check: a regular-to-symlink swap after the first Lstat made ReadFile
	// follow the link. Refuse without writing — never publish victim-derived
	// text over the link path while the victim keeps its secrets.
	if fi, lerr := os.Lstat(path); lerr != nil {
		if os.IsNotExist(lerr) {
			return nil
		}
		return fmt.Errorf("lstat frr.conf: %w", lerr)
	} else if fi.Mode()&os.ModeSymlink != 0 {
		target, rerr := os.Readlink(path)
		if rerr != nil {
			target = "<unreadable link target>"
		}
		return fmt.Errorf("frr.conf became a symlink during strip; refusing to write: %s -> %s", path, target)
	}
	stripped, changed := stripManagedSection(string(existing))
	if !changed {
		return nil
	}
	if err := atomicWriteFile(path, []byte(stripped), 0640, false); err != nil {
		return fmt.Errorf("strip frr.conf managed section: %w", err)
	}
	return nil
}

// atomicWriteFile durably replaces path via pkg/fsatomic (#1894,
// DurableState class: frr.conf carries operator content outside the
// managed section, so losing it to a power cut is data loss — and a
// half-written file is what creates the orphaned-begin-marker state
// handled in writeManagedSection).
//
// The fsatomic options are built by planFRRWrite (one stat + one frr-group
// resolution per write; see frrWritePlan for the full decision table):
//   - WithPreserveExisting (preserve plans only): an existing target's
//     ownership (and mode, capped at the caller's perm, #16046) is
//     reapplied on the temp fd (fchmod/fchown before rename, no
//     path race; chown only when the owner differs, failure surfaced),
//     falling back to perm for a new file.
//   - WithResolveSymlinks (resolveSymlinks=true only): a symlinked frr.conf
//     is resolved and replaced at its target, preserving the operator's
//     symlink. The normal apply path (writeManagedSection) keeps this; the
//     zeroize strip path (#10100 R-2) passes false so a TOCTOU-swapped link
//     is replaced, never followed to modify a victim file.
//
// On top of the previous behavior the durable writer adds the
// parent-directory fsync that was missing here, making the rename
// itself crash-safe.
//
// #4484 L-6 / #16046: the managed section carries routing-authentication
// secrets (BGP TCP-MD5, OSPF/IS-IS/RIP keys), so frr.conf must not be
// world-readable. Callers pass perm 0640 instead of the old 0644 — a
// FRESH write always lands exactly 0640 (root:frr when the group
// resolves, root:root otherwise; the residual in fold review was never
// the fresh path, it was the existing-file floor below).
//
// Invariant for every SUCCESSFUL write through here (both callers:
// writeManagedSection, which adds secrets, and StripManagedSectionFile,
// which removes them): the published file (a) grants no other-read/
// write (mode subset of caller's perm, bit-wise) and (b) does not drop
// a reader the service principal (frr uid/gid, groups frr+frrvty —
// Debian frrcommon FRR_USER/FRR_GROUP=frr) had on the prior inode via
// the owner, group, or other arm. When both cannot be established the
// write FAILS before publication and the old inode is left untouched:
// an apply that cannot be made safe is an error, never an insecure or
// unreadable success.
func atomicWriteFile(path string, data []byte, perm os.FileMode, resolveSymlinks bool) error {
	plan, err := planFRRWrite(path, perm)
	if err != nil {
		return err
	}
	opts := plan.options()
	if resolveSymlinks {
		opts = append(opts, fsatomic.WithResolveSymlinks())
	}
	return fsatomic.WriteFileDurable(path, data, plan.writePerm, opts...)
}

// frrWritePlan is the SINGLE mode/owner decision for one frr.conf write
// (#16046 folds 1+2). planFRRWrite makes it from ONE os.Stat snapshot
// and ONE resolveFRRGroup result, both carried in the plan — the mode
// and owner arms can never disagree mid-write (fold-2 claim 4: the old
// preserveFloorPerm+atomicWriteOwnerOpt pair re-statted and re-resolved
// independently, so a resolver flip between them could publish 0640
// without migration or 0644 with it).
type frrWritePlan struct {
	// writePerm is the perm handed to fsatomic: the capped result for
	// preserve plans, the grant-adjusted result for explicit plans.
	writePerm os.FileMode
	// preserve selects fsatomic.WithPreserveExisting; false means the
	// plan pins mode+owner explicitly (fresh create, group migration,
	// or a group-read grant).
	preserve bool
	// owner, when non-nil, is installed via fsatomic.WithOwner.
	owner *frrWriteOwner
}

type frrWriteOwner struct{ uid, gid int }

func (p frrWritePlan) options() []fsatomic.Option {
	var opts []fsatomic.Option
	if p.preserve {
		opts = append(opts, fsatomic.WithPreserveExisting())
	}
	if p.owner != nil {
		opts = append(opts, fsatomic.WithOwner(p.owner.uid, p.owner.gid))
	}
	return opts
}

// planFRRWrite decides mode+owner for one write from one stat + one
// group resolution. perm is the caller's request (0640 at both call
// sites). Decision table (existing = prior inode's mode/uid/gid):
//
//   - Fresh (no existing file): writePerm=perm, explicit owner
//     (0, frr-gid) when the group resolves (root:frr, group-readable
//     from first install); else plain perm (root:root — harmless, no
//     FRR is installed to read it). Always subset of perm.
//   - Existing, mode subset of perm (nothing to tighten): pure
//     preserve — operator mode+ownership untouched, even if already
//     unreadable to the service (0600 root:root was already so; not
//     this write's regression to fix or worsen).
//   - Existing, wider than perm, group unresolved: ERROR. Publishing
//     new content at the floored (world-readable) mode was the
//     original #16046 failure (fold-2 claim 2); tightening without a
//     known service group could strand the reader. Fail closed,
//     old inode untouched, retry when resolution recovers.
//   - Existing, wider, group resolved, final gid == service gid and
//     capped mode keeps group-read: pure preserve (cap via fsatomic).
//   - Existing, wider, group resolved, otherwise (gid must migrate,
//     and/or capped mode lacks group-read — e.g. 0604, whose only
//     service access was other-read): explicit plan — gid is PINNED to
//     the service gid (uid preserved; pinning even when the file
//     already carries that gid, because without preserve fsatomic
//     would install the temp inode's root/process group instead —
//     fold-3) and group-read is GRANTED if the capped mode lacks it.
//     Granting 0040 is the one deliberate
//     exception to strict bitwise preservation: without it the capped
//     file drops the service reader (fold-2 claim 3); the result is
//     still subset of perm (0640 has the group-read bit), never wider
//     than the caller asked.
//
// A non-Stat_t platform cannot prove ownership; wider files fail
// closed there rather than guess (Linux appliance always has Stat_t).
func planFRRWrite(path string, perm os.FileMode) (frrWritePlan, error) {
	// ONE resolution for the whole write.
	frrGID, groupOK := resolveFRRGroup()
	// Installability annotates that one resolution (it does not
	// re-resolve): a non-root process can only chown to its egid or a
	// supplementary group. Production resolveFRRGroup already gates
	// root, so in production groupOK implies installable; injected
	// test resolvers may resolve to a foreign gid, in which case no
	// ownership can be installed here — mode decisions then treat the
	// group as unknown except where no chown is needed at all.
	installable := false
	if groupOK {
		installable = os.Geteuid() == 0 || gidInstallable(frrGID)
	}
	fi, err := os.Stat(path) // ONE snapshot (follows symlinks, as before)
	if err != nil {
		// Fresh create. Pin the service group only when it differs
		// from what the temp inode already carries (process egid):
		// pinning (0, egid) on a non-root process would attempt a
		// uid-changing fchown fsatomic cannot skip (uid differs) and
		// fail EPERM. Root (production) always pins (0, frr-gid).
		plan := frrWritePlan{writePerm: perm}
		if groupOK && installable && (os.Geteuid() == 0 || frrGID != os.Getegid()) {
			// uid 0: root owns/writes; the frr group needs only the
			// group-read bit of 0640 (daemons load at startup).
			plan.owner = &frrWriteOwner{uid: 0, gid: frrGID}
		}
		return plan, nil
	}
	existing := fi.Mode().Perm()
	if existing&^perm == 0 {
		return frrWritePlan{writePerm: perm, preserve: true}, nil
	}
	// Tightening required from here. Ownership must be provable.
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return frrWritePlan{}, fmt.Errorf("frr.conf %s: cannot determine existing ownership (no Stat_t); refusing to tighten mode %04o past %04o without a proven service group (#16046)", path, existing, perm)
	}
	if groupOK && int(st.Gid) == frrGID {
		// Already the service group. If the capped mode keeps
		// group-read, pure preserve suffices (no chown). If not
		// (0604-class: service read via other only), group-read is
		// granted via an explicit plan — which MUST also pin the
		// owner to (existing uid, service gid): a non-preserve write
		// without WithOwner installs the temp inode's group
		// (root/process), silently dropping the service group the
		// grant was meant for (fold-3).
		capped := existing & perm
		if capped&0o040 != 0 {
			return frrWritePlan{writePerm: perm, preserve: true}, nil
		}
		return frrWritePlan{writePerm: capped | 0o040, owner: &frrWriteOwner{uid: int(st.Uid), gid: frrGID}}, nil
	}
	if !groupOK || !installable {
		// Cannot name (or cannot install) the service group: tightening
		// would either publish new content world-readable at the
		// floored mode (original #16046 failure) or strand the reader
		// at 0640 <other-group>. Fail closed, old inode untouched.
		return frrWritePlan{}, fmt.Errorf("frr.conf %s: mode %04o is wider than %04o but the %s group cannot be resolved and installed; refusing to publish new content world-readable or tighten into a service-unreadable file - resolve the group (run as root with FRR installed) and retry (#16046)", path, existing, perm, frrGroupName)
	}
	// Migrate: service gid, operator uid, group-read granted if lost.
	capped := existing & perm
	if capped&0o040 == 0 {
		capped |= 0o040
	}
	return frrWritePlan{writePerm: capped, owner: &frrWriteOwner{uid: int(st.Uid), gid: frrGID}}, nil
}

// gidInstallable reports whether this process may chgrp a file to gid:
// root, own egid, or a supplementary group.
func gidInstallable(gid int) bool {
	if gid == os.Getegid() {
		return true
	}
	groups, err := os.Getgroups()
	if err != nil {
		return false
	}
	for _, g := range groups {
		if g == gid {
			return true
		}
	}
	return false
}

// frrGroupName is the unprivileged group the FRR daemons run under (Debian/
// Ubuntu appliance base: the `frr` package creates user+group `frr`, and
// /etc/frr/frr.conf ships mode 0640 owned frr:frr). frr.conf must be readable
// by this group.
const frrGroupName = "frr"

// resolveFRRGroup resolves the frr group's numeric gid, and ok=false when no
// fresh-file chown should be attempted. It is a package var so a test can
// inject a deterministic gid (or an absent group) without depending on the
// host's /etc/group. Production uses the real OS group database. The frr.conf
// write path is the config-apply path (not hot), so resolving per write rather
// than caching keeps the seam trivially test-injectable at negligible cost.
//
// It returns ok=false when the process is not root: only root can chown a
// fresh frr.conf to root:frr, so a non-root xpf (unit tests, dev hosts) must
// not attempt the chown (fsatomic would surface the EPERM and fail the write).
// Production xpfd runs as root, so this gate is a no-op there — and it keeps
// the frr suite deterministic and portable regardless of whether the test host
// happens to have an `frr` group.
var resolveFRRGroup = func() (gid int, ok bool) {
	if os.Geteuid() != 0 {
		return 0, false
	}
	g, err := user.LookupGroup(frrGroupName)
	if err != nil {
		return 0, false
	}
	gi, err := strconv.Atoi(g.Gid)
	if err != nil {
		return 0, false
	}
	return gi, true
}

// reloadLocked reloads FRR. Caller must hold reloadMu.
//
// Primary: a DIRECT bounded `frr-reload.py --reload` — never
// `systemctl reload frr`. On FRR 10.6 the unit's ExecReload restarts
// watchfrr (the Type=forking MainPID), so every systemd-mediated
// reload cancels its own job, parks frr.service in stop-sigterm for 2
// minutes, and ends with systemd SIGKILLing all FRR daemons. That
// poison window was queueing harness reboots behind the 2-minute
// timer (#1880) and meant the systemctl branch had been 100%-failing —
// every reload silently ran the additive fallback, breaking
// stale-config removal on commit.
//
// Fallback: `vtysh -f` under a FRESH 15s context (never the primary's
// possibly-dead one). The fallback is additive-convergent — desired
// lines are (re)applied, only stale removals can be missed — which the
// degraded-retry loop then converges. Fallback success returns
// ErrFRRReloadDegraded (wrapping the primary cause, so errors.Is can
// still see exec.ErrNotFound / fs ENOENT for the pythontools-missing
// classification).
func (m *Manager) reloadLocked() error {
	// #19083 (Codex P1): frr-reload.py deletes before it adds, so a running
	// ALTERNATE static NHT binding must become the primary by direct
	// replacement first, or the reload opens an unbound window.
	if err := m.restoreStaticNHTBindingLocked19083(); err != nil {
		return fmt.Errorf("FRR reload not started: %w", err)
	}
	pctx, pcancel := context.WithTimeout(m.lifetimeCtx(), reloadTimeout)
	perr := m.scrubErrorLocked(m.executor().FrrReloadPy(pctx, m.frrConf))
	pcancel()
	if perr == nil {
		slog.Info("FRR reloaded via frr-reload.py (full diff)")
		if err := m.reconcileQNHMetricOverlaysLocked(m.lifetimeCtx()); err != nil {
			return fmt.Errorf("reconcile QNH metric overlays after full FRR reload: %w", err)
		}
		return nil
	}
	// #15203 (A12-06): a failed --reload is not always a non-convergence.
	// Removing IS-IS from an interface makes frr-reload.py delete
	// `ip router isis` before the per-interface `no isis circuit-type`;
	// isisd rejects the dependent removal (YANG area-tag missing) and the
	// script exits non-zero even though the running end state already
	// matches frr.conf. Re-check with `frr-reload.py --test`: an empty
	// diff proves the failure benign — certify convergence instead of
	// reporting a degraded reload for a correct end state. Any doubt
	// (pythontools missing, a remaining diff, a failed re-check) falls
	// through to the additive fallback below: fail closed, never certify
	// on an unproven re-check.
	pytoolsMissing := isFrrReloadPyMissing(perr)
	if pytoolsMissing {
		m.warnPytoolsOnce(perr)
	} else if m.reloadTestConverged15203() {
		slog.Info("FRR reload converged on re-check: primary frr-reload.py failed but frr-reload.py --test shows no diff (#15203)", "primary_err", perr)
		if err := m.reconcileQNHMetricOverlaysLocked(m.lifetimeCtx()); err != nil {
			return fmt.Errorf("reconcile QNH metric overlays after benign FRR reload: %w (primary frr-reload.py failed: %w)", err, perr)
		}
		return nil
	} else {
		// #19137: log at Debug before attempting the fallback. If the
		// fallback succeeds we emit the degraded WARN below; if the fallback
		// also fails, commitManagedSectionIf emits the rate-limited hard
		// failure WARN carrying BOTH errors — avoiding a second unthrottled
		// WARN on every 3 s ip-monitoring retry.
		slog.Debug("frr-reload.py reload failed; falling back to additive vtysh -f", "err", perr)
	}

	fctx, fcancel := context.WithTimeout(m.lifetimeCtx(), reloadTimeout)
	defer fcancel()
	output, err := m.executor().VtyshLoad(fctx, m.frrConf)
	if err != nil {
		// Preserve BOTH causes: dropping perr would hide a pytools-missing
		// primary behind the fallback error, defeating IsFRRReloadPyMissing
		// (slow-cadence retry + the daemon's persistent-cause message, #9947).
		var loadErr error = &vtyshReloadHardError19137{
			vtyshErr: m.scrubErrorLocked(err),
			primary:  perr,
			output:   m.scrubOutputLocked(string(output)),
		}
		// #15183: frr-reload.py deletes lines absent from frr.conf —
		// including the memory-only QNH `set metric` overlay — BEFORE it
		// reaches the line FRR rejects, and the failed additive load may
		// have partially applied too. Restore the overlay (with readback)
		// even on this hard failure, joining any reconcile error to the
		// original instead of replacing it.
		if rerr := m.reconcileQNHMetricOverlaysLocked(m.lifetimeCtx()); rerr != nil {
			return fmt.Errorf("%w (additionally, reconciling QNH metric overlays after the failed reload: %w)", loadErr, rerr)
		}
		return loadErr
	}
	if err := m.reconcileQNHMetricOverlaysLocked(m.lifetimeCtx()); err != nil {
		return fmt.Errorf("reconcile QNH metric overlays after additive reload: %w (primary frr-reload.py failed: %w)", err, perr)
	}
	if !pytoolsMissing {
		slog.Warn("frr-reload.py reload failed; fell back to additive vtysh -f", "err", perr)
	}
	return fmt.Errorf("%w: %w", ErrFRRReloadDegraded, perr)
}

// reloadTestConverged15203 reports whether `frr-reload.py --test` against
// the on-disk frr.conf finds no diff to the live running config (#15203).
// A non-nil executor result — a remaining diff or a failed re-check —
// reports false: the caller must fall back, never certify. Executors that
// predate the re-check seam report false via the interface assertion.
func (m *Manager) reloadTestConverged15203() bool {
	tester, ok := m.executor().(interface {
		FrrReloadPyTest(ctx context.Context, conf string) error
	})
	if !ok {
		return false
	}
	tctx, tcancel := context.WithTimeout(m.lifetimeCtx(), reloadTimeout)
	defer tcancel()
	return tester.FrrReloadPyTest(tctx, m.frrConf) == nil
}

// isFrrReloadPyMissing classifies a primary-reload error as
// "frr-reload.py is not installed" (frr-pythontools absent).
// exec.CommandContext with an absolute path surfaces fs ENOENT;
// exec.ErrNotFound covers the LookPath shape for completeness.
func isFrrReloadPyMissing(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, exec.ErrNotFound)
}

// IsFRRReloadPyMissing reports whether err (usually an ErrFRRReloadDegraded
// wrap from ApplyFull/Clear, or a hard-failure wrap whose primary cause is
// preserved) is caused by a missing frr-reload.py (frr-pythontools absent)
// rather than a transient reload failure. Exported for the daemon commit
// path (#9947 F-007), which fails the commit closed in both cases but
// names the persistent cause (install frr-pythontools) distinctly: without
// the script the fallback cannot remove anything and the retry re-invokes
// the missing program forever, so the unenforced removal is indefinite.
func IsFRRReloadPyMissing(err error) bool {
	return isFrrReloadPyMissing(err)
}

// warnPytoolsOnce logs the frr-pythontools-missing warning once per
// manager lifetime (the degraded retry would otherwise repeat it every
// 5 minutes forever).
func (m *Manager) warnPytoolsOnce(err error) {
	m.pytoolsWarnOnce.Do(func() {
		slog.Warn("frr-pythontools not installed — FRR reload degraded to additive vtysh -f until it is",
			"script", frrReloadScript, "err", err)
	})
}

// noteReloadOutcomeLocked updates the degraded state machine after a
// reload. Caller must hold reloadMu.
//
//   - nil: full diff converged — clear the gauge and signal-cancel any
//     pending retry episode (AGY r3 f2: a woken redundant retry must
//     exit without exec'ing, so its own transient failure can never
//     spuriously re-set the gauge).
//   - ErrFRRReloadDegraded: the additive vtysh -f fallback applied every
//     desired line but deferred stale-config removal — set the gauge and
//     ensure a retry episode (when enabled). A pythontools-missing cause
//     starts the retry at the slow cadence directly.
//   - other errors (HARD failure, #5109): both frr-reload.py AND the
//     additive vtysh -f fallback failed. No pre-clear runs before the
//     load, but frr-reload.py deletes the memory-only QNH overlay before
//     it fails, so reloadLocked reconciles (restores) the overlay on the
//     failure return too (#15183); the FRR load itself is not
//     transactional and earlier accepted commands may still have taken
//     effect. Treat it like degraded for recovery: set the
//     gauge and arm a retry against the on-disk managed section. The error
//     still propagates to the caller. Before #5109 a hard failure from a
//     non-degraded state hit no case here: the gauge stayed 0, no retry debt
//     was armed, and stale forwarding state persisted until another commit
//     or daemon restart while the operator's commit reported success.
func (m *Manager) noteReloadOutcomeLocked(err error) {
	switch {
	case err == nil:
		m.degraded.Store(false)
		m.logHardReloadRecoveredLocked19137("full diff converged")
		// #19050 (R4 B1): a successful reload proves nothing about a fast
		// line FRR may still apply after this reload read the running
		// config. While lines are in doubt the retry keeps running.
		if m.fastInDoubt == nil {
			m.signalRetryCancel()
		}
	case errors.Is(err, ErrFRRReloadDegraded):
		m.degraded.Store(true)
		m.logHardReloadRecoveredLocked19137("degraded additive fallback applied")
		m.ensureRetryLocked(isFrrReloadPyMissing(err))
	default:
		// Hard reload failure: nothing converged, but frr.conf on disk is
		// the SSOT the retry loop reloads, so arming retry debt (mirroring
		// the degraded case) lets a later primary reload self-heal.
		m.degraded.Store(true)
		m.ensureRetryLocked(isFrrReloadPyMissing(err))
	}
}

// signalRetryCancel cancels the current retry episode WITHOUT waiting
// for the goroutine to exit (it may be blocked on reloadMu, which the
// caller can hold — waiting here would deadlock). The cancelled
// goroutine self-cleans its episode fields and is reaped by retryWG at
// Stop(). Idempotent.
func (m *Manager) signalRetryCancel() {
	m.retryMu.Lock()
	cancel := m.retryCancel
	m.retryMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// ensureRetryLocked spawns the single-flight degraded-retry episode if
// none is live. Caller must hold reloadMu (lock order reloadMu →
// retryMu). slowStart skips the fast backoff rungs (pythontools
// missing — fast retries cannot succeed).
func (m *Manager) ensureRetryLocked(slowStart bool) {
	m.retryMu.Lock()
	defer m.retryMu.Unlock()
	if !m.retryEnabled {
		return
	}
	// No manager lifetime context (zero-value / legacy literal
	// Managers) means no Stop() can ever cancel or reap an episode —
	// never spawn one (AGY code-r1 f2). Only New() managers, which own
	// mgrCtx/mgrCancel, run the background retry.
	if m.mgrCtx == nil {
		return
	}
	// A live (non-cancelled) episode already covers us. A
	// cancelled-but-draining episode does not — spawn a fresh one; the
	// drainer's self-clean is identity-guarded so it cannot clobber the
	// new episode's fields.
	if m.retryDone != nil && m.retryCtx != nil && m.retryCtx.Err() == nil {
		return
	}
	ctx, cancel := context.WithCancel(m.lifetimeCtx())
	done := make(chan struct{})
	m.retryCtx, m.retryCancel, m.retryDone = ctx, cancel, done
	start := 0
	if slowStart {
		start = len(m.retryDelaysOrDefault())
	}
	m.retryWG.Add(1)
	go func() {
		defer m.retryWG.Done()
		m.degradedRetryLoop(ctx, done, start)
	}()
}

func (m *Manager) retryDelaysOrDefault() []time.Duration {
	if m.retryDelays != nil {
		return m.retryDelays
	}
	return degradedRetryDelays
}

func (m *Manager) retrySlowOrDefault() time.Duration {
	if m.retrySlow > 0 {
		return m.retrySlow
	}
	return degradedRetrySlowDelay
}

// degradedRetryLoop re-runs the PRIMARY reload (no nested fallback)
// until a full diff converges, the episode is superseded/cancelled, or
// the manager stops. frr.conf on disk is the SSOT: every attempt
// reloads the file as it stands, so a newer ApplyFull/Clear supersedes
// automatically.
func (m *Manager) degradedRetryLoop(ctx context.Context, myDone chan struct{}, attempt int) {
	defer close(myDone)
	defer m.clearEpisodeIfMine(myDone)
	delays := m.retryDelaysOrDefault()
	for {
		var d time.Duration
		if attempt < len(delays) {
			d = delays[attempt]
		} else {
			d = m.retrySlowOrDefault()
		}
		timer := time.NewTimer(d)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		stop, notFound := m.retryReloadOnce(ctx)
		if stop {
			return
		}
		if notFound {
			attempt = len(delays) // jump to the slow cadence
		} else {
			attempt++
		}
	}
}

// retryReloadOnce performs one degraded-retry attempt under reloadMu.
// Returns stop=true when the episode is finished (converged, cancelled,
// or superseded by an apply that already cleared the degraded state).
func (m *Manager) retryReloadOnce(ctx context.Context) (stop, notFound bool) {
	m.reloadMu.Lock()
	defer m.reloadMu.Unlock()
	// Both checks run INSIDE the critical section: a commit that
	// cancelled/converged while we were waiting for reloadMu must win
	// (no TOCTOU between gauge state and exec).
	if ctx.Err() != nil {
		return true, false
	}
	if !m.degraded.Load() {
		// #19050: a plain reload success is not verification of in-doubt
		// fast lines; resolve them (barrier + --test) before stopping.
		if m.fastInDoubt == nil {
			return true, false
		}
		return m.resolveFastInDoubtLocked(ctx)
	}
	gen := m.confGen
	if err := m.restoreStaticNHTBindingLocked19083(); err != nil {
		slog.Warn("FRR degraded-retry reload not started", "err", err)
		return false, false
	}
	rctx, rcancel := context.WithTimeout(ctx, reloadTimeout)
	defer rcancel()
	if err := m.executor().FrrReloadPy(rctx, m.frrConf); err != nil {
		err = m.scrubErrorLocked(err)
		nf := isFrrReloadPyMissing(err)
		if nf {
			m.warnPytoolsOnce(err)
		} else {
			slog.Warn("FRR degraded-retry reload failed", "err", err)
		}
		// #15183: the failed reload already deleted the memory-only QNH
		// `set metric` overlay from ospfd before hitting the rejected
		// line. Restore it (with readback) even though this episode has
		// not converged; the attempt still counts as failed.
		if rerr := m.reconcileQNHMetricOverlaysLocked(ctx); rerr != nil {
			slog.Warn("FRR degraded-retry could not reconcile QNH metric overlays after failed reload", "err", rerr)
		}
		return false, nf
	}
	if err := m.reconcileQNHMetricOverlaysLocked(ctx); err != nil {
		slog.Warn("FRR degraded-retry could not reconcile QNH metric overlays", "err", err)
		return false, false
	}
	if m.confGen != gen {
		// Invariant assertion (#1880 plan r4): confGen cannot change
		// while reloadMu is held — writes bump it under the same mutex.
		// Kept so a refactor that moves the exec outside the lock fails
		// SAFE: a stale success must never clear the degraded state.
		slog.Warn("FRR degraded-retry succeeded against a stale generation; retrying",
			"have", gen, "latest", m.confGen)
		return false, false
	}
	m.degraded.Store(false)
	m.refreshDiskAuthSecretsLocked()
	m.logHardReloadRecoveredLocked19137("degraded retry converged")
	slog.Info("FRR reload converged after degraded fallback", "generation", gen)
	// #19050: in-doubt fast lines still need their own verification.
	return m.fastInDoubt == nil, false
}

// clearEpisodeIfMine nils the episode fields iff they still belong to
// this goroutine (identity via the done channel) — a drainer from a
// superseded episode must not clobber its successor's fields.
func (m *Manager) clearEpisodeIfMine(myDone chan struct{}) {
	m.retryMu.Lock()
	defer m.retryMu.Unlock()
	if m.retryDone == myDone {
		if m.retryCancel != nil {
			m.retryCancel() // release the ctx's resources
		}
		m.retryCtx, m.retryCancel, m.retryDone = nil, nil, nil
	}
}
