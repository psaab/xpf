package dataplane

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/fsatomic"
	"github.com/psaab/xpf/pkg/netname"
	"github.com/psaab/xpf/pkg/networkd"
	"github.com/vishvananda/netlink"
)

const rssHashKeySize = 40

var (
	rssHashKeyOnce sync.Once
	rssHashKey     [rssHashKeySize]byte
	rssHashKeyErr  error
)

// ethtoolForcedLive records netdevs xpf has successfully forced a link mode
// on (#16787). The state survives compile results and daemon restarts so a
// later auto-shaped commit can return a previously-forced interface to
// autonegotiation. Persistence is advisory: any read/write failure is warned
// and the current process continues with the same in-memory behavior.
var (
	ethtoolForcedMu     sync.Mutex
	ethtoolForcedLive   = make(map[string]bool)
	ethtoolForcedLoaded bool
)

func readEthtoolForcedRegistry() map[string]bool {
	live := make(map[string]bool)
	data, err := os.ReadFile(configstore.EthtoolForcedRegistryPath)
	if errors.Is(err, os.ErrNotExist) {
		return live
	}
	if err != nil {
		slog.Warn("failed to read persisted ethtool forced-interface registry",
			"path", configstore.EthtoolForcedRegistryPath, "err", err)
		return live
	}
	var interfaces []string
	if err := json.Unmarshal(data, &interfaces); err != nil {
		slog.Warn("invalid persisted ethtool forced-interface registry",
			"path", configstore.EthtoolForcedRegistryPath, "err", err)
		return live
	}
	for _, ifaceName := range interfaces {
		if ifaceName != "" {
			live[ifaceName] = true
		}
	}
	return live
}

// loadEthtoolForcedLocked reads the registry once, on first use. Lazy loading
// lets tests redirect the durable path before any registry access.
func loadEthtoolForcedLocked() {
	if ethtoolForcedLoaded {
		return
	}
	ethtoolForcedLive = readEthtoolForcedRegistry()
	ethtoolForcedLoaded = true
}

// persistEthtoolForcedLocked saves a deterministic snapshot. The caller holds
// ethtoolForcedMu; persistence errors never change the caller's in-memory
// update or prevent the dataplane from applying the requested interface mode.
func persistEthtoolForcedLocked() {
	interfaces := make([]string, 0, len(ethtoolForcedLive))
	for ifaceName := range ethtoolForcedLive {
		interfaces = append(interfaces, ifaceName)
	}
	sort.Strings(interfaces)
	data, err := json.Marshal(interfaces)
	if err != nil {
		slog.Warn("failed to encode ethtool forced-interface registry",
			"path", configstore.EthtoolForcedRegistryPath, "err", err)
		return
	}
	data = append(data, '\n')
	if err := fsatomic.MkdirAllDurable(filepath.Dir(configstore.EthtoolForcedRegistryPath), 0o700); err != nil {
		slog.Warn("failed to create ethtool forced-interface registry directory",
			"path", configstore.EthtoolForcedRegistryPath, "err", err)
		return
	}
	if err := fsatomic.WriteFileDurable(configstore.EthtoolForcedRegistryPath, data, 0o600); err != nil {
		slog.Warn("failed to persist ethtool forced-interface registry",
			"path", configstore.EthtoolForcedRegistryPath, "err", err)
	}
}

func markEthtoolForced(ifaceName string) {
	ethtoolForcedMu.Lock()
	defer ethtoolForcedMu.Unlock()
	loadEthtoolForcedLocked()
	ethtoolForcedLive[ifaceName] = true
	persistEthtoolForcedLocked()
}

func forgetEthtoolForced(ifaceName string) {
	ethtoolForcedMu.Lock()
	defer ethtoolForcedMu.Unlock()
	loadEthtoolForcedLocked()
	delete(ethtoolForcedLive, ifaceName)
	persistEthtoolForcedLocked()
}

func ethtoolForcedContains(ifaceName string) bool {
	ethtoolForcedMu.Lock()
	defer ethtoolForcedMu.Unlock()
	loadEthtoolForcedLocked()
	return ethtoolForcedLive[ifaceName]
}

// resetEthtoolForcedForTest clears the #16787 forced registry. Tests that
// drive applyEthtool through successive compiles must start from a clean set;
// production code never calls this.
func resetEthtoolForcedForTest() {
	ethtoolForcedMu.Lock()
	defer ethtoolForcedMu.Unlock()
	ethtoolForcedLive = make(map[string]bool)
	ethtoolForcedLoaded = true
}

// readRSSHashKey is separated from the CSPRNG source so tests can supply a
// deterministic reader without pinning production's per-boot key.
func readRSSHashKey(source io.Reader) ([rssHashKeySize]byte, error) {
	var key [rssHashKeySize]byte
	if _, err := io.ReadFull(source, key[:]); err != nil {
		return [rssHashKeySize]byte{}, err
	}
	return key, nil
}

// rssHashKeyForBoot returns one cryptographically random key shared by every
// interface for the current BOOT: the first xpfd process of a boot draws it
// and stores it on /run, and later processes in that boot reuse it, so an
// xpfd restart, deploy or upgrade no longer moves flows between workers
// (#19072; loadOrCreateBootRSSKey has the security argument). Before #19072
// it was drawn per process. Production callers cannot configure a
// deterministic key; tests inject their fixed vector into
// configureRSSHashKeyWithKey where deterministic command/output assertions are
// needed.
func rssHashKeyForBoot() ([rssHashKeySize]byte, error) {
	rssHashKeyOnce.Do(func() {
		rssHashKey, rssHashKeyErr = loadOrCreateBootRSSKey(rssBootKeyPath, rssBootIDPath, cryptorand.Reader)
	})
	return rssHashKey, rssHashKeyErr
}

func formatRSSHashKey(key [rssHashKeySize]byte) string {
	const digits = "0123456789abcdef"
	var encoded [rssHashKeySize*3 - 1]byte
	for i, b := range key {
		offset := i * 3
		encoded[offset] = digits[b>>4]
		encoded[offset+1] = digits[b&0x0f]
		if i+1 < len(key) {
			encoded[offset+2] = ':'
		}
	}
	return string(encoded[:])
}

// runEthtool runs `ethtool <args...>` bounded by a 15s timeout. Every
// caller in this file executes during dp.ApplyConfig under the daemon's
// applySem, so an unbounded ethtool wedged in NIC driver/firmware ioctls
// (offload toggles, ring resizes, RSS key writes on mlx5) would hang every
// commit and HA config sync (#1794/#1800 U3, AGY r2). WaitDelay caps the
// post-SIGKILL pipe-drain window.
// A package var (not a plain func) so the #5268 fail-closed activation gate can
// be unit-tested by substituting a fake ethtool without a real NIC.
var runEthtool = defaultRunEthtool

func defaultRunEthtool(args ...string) ([]byte, error) {
	return execEthtoolContext(context.Background(), args...)
}

func execEthtoolContext(ctx context.Context, args ...string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	tctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(tctx, "ethtool", args...)
	cmd.WaitDelay = 5 * time.Second
	return cmd.CombinedOutput()
}

// CompileResult holds the result of a config compilation for reference.
type CompileResult struct {
	ZoneIDs     map[string]uint32               // zone name -> zone ID
	ScreenIDs   map[string]uint16               // screen profile name -> profile ID (1-based)
	AddrIDs     map[string]uint32               // address name -> address ID
	AppIDs      map[string]config.AssignedAppID // application name -> assigned app ID
	PoolIDs     map[string]uint8                // NAT pool name -> pool ID (0-based)
	NextPoolID  uint8                           // next available pool ID (after SNAT assignment)
	PolicyNames map[uint32]string               // rule_id -> "from-zone/to-zone/policy-name" (or "global/policy-name")
	AppNames    map[config.AssignedAppID]string // app_id -> application name (for structured logging)
	PolicySets  int                             // number of policy sets created
	FilterIDs   map[string]uint32               // "inet:name" or "inet6:name" -> filter_id
	FilterSpans map[string]FilterCounterSpan

	PolicyScheduleRuleSlots []PolicyScheduleRuleSlot
	Lo0FilterV4             uint32 // lo0 inet filter ID (0=none), set by compileFirewallFilters
	Lo0FilterV6             uint32 // lo0 inet6 filter ID (0=none), set by compileFirewallFilters

	// hostMutations records the CLASSES of live host state this compile
	// actually changed (#4960), so an abort after the Phase-2 mutation point can
	// tell the operator the host has moved. Keyed by action rather than counted,
	// so N reconciled interfaces produce one entry. Set only on a real change —
	// a converged re-apply records nothing. See compiler_hostmutation_4960.go.
	hostMutations map[string]bool

	nextAddrID         uint32            // next available address ID (after address book)
	implicitSets       map[string]uint32 // cache of implicit set key -> set ID
	literalAddrIDs     map[string]uint32 // CIDR/IP tokens materialized from policy matches
	policyFamilySetIDs map[bool]uint32   // compiled family-wildcard implicit sets
	// NATCounterIDs maps a type-namespaced NAT rule key (NATCounterKey →
	// "natType/rulesetName/ruleName") to its per-rule translation hit counter
	// ID. The ID is DERIVED from the key by a stable hash (assignNATCounterID),
	// not a sequential position counter, so a rule keeps the same ID across a
	// config reorder/removal — the cumulative helper counter store stays
	// correctly attributed by construction (#2255). A rare distinct-key hash
	// collision is resolved by finalizeNATCounterIDs in a stable sorted order
	// after all NAT phases, so the assignment is independent of compile order
	// even on a collision (#5099). 0 = no counter.
	NATCounterIDs map[string]uint32

	// SnapshotPublishDeferred reports that this successful compile did NOT
	// publish its snapshot to the helper: the pendingXSKStartup branch
	// advanced the retained authority and returns nil while the status loop
	// lands the publish later. Consumers gating on "the dataplane runs this
	// snapshot" (e.g. the #9637 reinject-accept freshness gate) must treat
	// deferred success as NOT running it. Set ONLY on that branch; the
	// normal tail publishes synchronously before returning success.
	SnapshotPublishDeferred bool
	// DetachedWithErrors records ifindexes whose obsolete XDP or TC
	// attachment reconciliation failed after the accepted snapshot advanced.
	// ApplyResult copies this stable operator surface.
	DetachedWithErrors []int
	// pendingXDP/TC collect interface indexes for deferred program attachment.
	// Attachment happens AFTER all compilation phases so that link.Update()
	// atomically switches to programs with fully-populated maps.
	pendingXDP          []int
	pendingTC           []int
	tunnelIfindexes     map[int]bool // tunnel interfaces: XDP ingress only, no redirect
	genericXDPIfindexes map[int]bool // interfaces that must use generic XDP only

	// unarmedSurfaces records attach points the CONFIG required but the
	// compiler DECLINED to arm while still returning success (#5275) — the
	// three soft skips in compiler_iface.go (interface not found, VLAN child
	// create failed, administratively disabled). They are absent from
	// pendingXDP, so without this record the observe-only arm-coverage proof
	// (armproof.go) cannot tell a declined surface from one armed
	// successfully. Appended lazily; nil is a valid empty state.
	unarmedSurfaces []UnarmedSurface
	// unappliedFilterBindings records firewall-filter bindings the config
	// declared but the compiler could not assign (#6893). The CAUSE of such a
	// miss is already an unarmedSurfaces entry; this is its consequence.
	unappliedFilterBindings []UnappliedFilterBinding

	// mtuUnconverged records configured MTUs this apply left unrealized
	// (#9841) — the per-phys write and the VLAN-child write/read that used
	// to fail journal-only. A host-convergence record, never an arm-coverage
	// input: the proof ignores it (see MTUUnconverged). Appended lazily; nil
	// is a valid empty state. Carried to ApplyResult by
	// ApplyResultFromCompileResult for the commit warning and show field.
	mtuUnconverged []MTUUnconverged

	// ManagedInterfaces describes all interfaces managed by the firewall,
	// used by the networkd manager to generate .link and .network files.
	ManagedInterfaces []networkd.InterfaceConfig

	// rethRecoveryExclusions carries the daemon's previous RETH member
	// identities into compiler recovery so a pending former member cannot be
	// claimed as a replacement for a missing current member.
	rethRecoveryExclusions map[string]struct{}

	// ifCache avoids redundant net.InterfaceByName and netlink.LinkByName
	// syscalls across compile phases. Lazily populated on first access.
	ifCache    map[string]*net.Interface
	linkCache  map[string]netlink.Link // by name
	linkIdxMap map[int]netlink.Link

	// rxTagStripOffCache caches interfaces where both XDP-invisible VLAN RX
	// strip offloads are confirmed disabled or absent. The checks are shared
	// so a cache hit cannot skip either the 802.1Q or S-tag precondition.
	rxTagStripOffCache map[string]bool
	// ethtoolApplied tracks which interfaces have already had speed/duplex
	// settings applied via ethtool -s, keyed by "iface:speed:duplex".
	ethtoolApplied map[string]bool

	// rssHashKeyIfaces records each data interface (linux name -> ifindex)
	// whose per-boot RSS hash key was programmed in tuneInterfaceBuffers (#19097),
	// rssHashKeyPending marks interfaces whose initial ethtool -X hit a
	// transient error so RSSKeyReapplier retries them immediately, and
	// rssHashKey holds the exact per-boot key programmed so re-application
	// replays that same key.
	rssHashKeyIfaces  map[string]int
	rssHashKeyPending map[string]bool
	rssHashKey        [rssHashKeySize]byte
	rssHashKeySet     bool
}

// PolicyScheduleRuleSlot records the exact compiled policy_rules map slot for a
// scheduled policy. A single policy can compile into multiple dense app-term
// slots; runtime scheduler updates must toggle those compiled slots rather than
// recomputing indexes from the original config policy position.
type PolicyScheduleRuleSlot struct {
	PolicySetID   uint32
	RuleIndex     uint32
	RuleID        uint32
	PolicyName    string
	SchedulerName string
}

// cachedInterfaceByName returns a cached *net.Interface, performing the
// syscall only on the first lookup for each name.
func (r *CompileResult) cachedInterfaceByName(name string) (*net.Interface, error) {
	if iface, ok := r.ifCache[name]; ok {
		return iface, nil
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	r.ifCache[name] = iface
	return iface, nil
}

// linkByNameSeam is the RTM_GETLINK-by-name surface behind cachedLinkByName
// and fetchLinkByName. A package var so the #9841 uncached-retry tests can
// script first-fail-then-succeed through the same seam the first attempt
// uses. Production leaves it pointing at the real function.
//
// It is deliberately NOT vlanLinkByNameSeam (compiler_iface.go): that one
// is ensureVLANSubInterface's scoped seam with adoption fixtures stubbing
// it, and coupling the general cache fetch to those fixtures would make
// MTU-retry behavior change under VLAN tests.
var linkByNameSeam = netlink.LinkByName

// cachedLinkByName returns a cached netlink.Link, performing the
// RTM_GETLINK syscall only on the first lookup for each name.
func (r *CompileResult) cachedLinkByName(name string) (netlink.Link, error) {
	if link, ok := r.linkCache[name]; ok {
		return link, nil
	}
	return r.fetchLinkByName(name)
}

// fetchLinkByName resolves name unconditionally and memoizes the hit into
// both link caches. It is the single fetch+memoize path shared by the
// first attempt (cachedLinkByName) and the #9841 uncached retry, so the
// retry cannot maintain the maps differently from the path it stands in
// for. Failures memoize nothing — a retry after a failure can never
// overwrite a good entry, because a cached hit never fails.
func (r *CompileResult) fetchLinkByName(name string) (netlink.Link, error) {
	link, err := linkByNameSeam(name)
	if err != nil {
		return nil, err
	}
	r.linkCache[name] = link
	r.linkIdxMap[link.Attrs().Index] = link
	return link, nil
}

// cachedLinkByIndex returns a cached netlink.Link, performing the
// RTM_GETLINK syscall only on the first lookup for each index.
func (r *CompileResult) cachedLinkByIndex(idx int) (netlink.Link, error) {
	if link, ok := r.linkIdxMap[idx]; ok {
		return link, nil
	}
	return r.fetchLinkByIndex(idx)
}

// fetchLinkByIndex resolves idx unconditionally and memoizes the hit into
// both link caches: the by-index half of fetchLinkByName's contract. The
// fetch runs through linkByIndexSeam (proxyarp.go) so first attempt and
// #9841 retry share one scriptable seam.
func (r *CompileResult) fetchLinkByIndex(idx int) (netlink.Link, error) {
	link, err := linkByIndexSeam(idx)
	if err != nil {
		return nil, err
	}
	r.linkIdxMap[idx] = link
	if name := link.Attrs().Name; name != "" {
		r.linkCache[name] = link
	}
	return link, nil
}

// skipGenericAttachForVLANChild reports whether the generic-attach loop should
// SKIP ifidx entirely because the VLAN parent it delegates to already fell back
// to generic XDP. Attaching generic XDP to the child as well can raise EEXIST on
// the parent, since the parent's generic hook already sees the tagged frames
// (netif_receive_generic_xdp runs before kernel VLAN demuxing in
// __netif_receive_skb_core).
//
// #6917: the parent is read from LinkAttrs.ParentIndex, which is only a VLAN
// delegation once the KIND and the NAMESPACE are proven — see
// vlanDelegationDefect. vishvananda/netlink folds IFLA_LINK into that field for
// every link kind, so on an unproven device it can be a veth's peer or an
// ifindex belonging to another namespace, free to alias a local interface
// numerically. Read blind, an aliased value that happens to name a locally
// failed interface returns true here and the interface gets NO XDP attach at
// all: a live forwarding surface with no program on it.
//
// So an unproven device NEVER skips. Falling through to the generic attach is
// the direction that cannot hide a surface, and the WARN names why.
//
// SECOND BELT, and labelled as one. The only production writer of
// genericXDPIfindexes is the VLAN-child append in compiler_iface.go, whose
// ifindex now comes from an adoption that refuses a wrong-kind or foreign
// device (#6916) — so this is not independently reachable in first-order
// production and is not claimed to be. What it covers is the distance between
// check and use: the adoption runs in compile phase 2 through
// netlink.LinkByName, this runs in the attach loop after program load through
// cachedLinkByIndex, and the cache holds this child only when a unit MTU
// happened to be configured. The two are not guaranteed to be looking at the
// same device.
func (r *CompileResult) skipGenericAttachForVLANChild(ifidx int, failedNativeXDP map[int]bool) bool {
	link, err := r.cachedLinkByIndex(ifidx)
	if err != nil {
		return false
	}
	if why := vlanDelegationDefect(link); why != "" {
		slog.Warn("VLAN child is not a local 802.1Q delegation; not skipping its "+
			"XDP attach on an unverifiable parent", "ifindex", ifidx, "why", why)
		return false
	}
	parentIfindex := link.Attrs().ParentIndex
	return parentIfindex > 0 && failedNativeXDP[parentIfindex]
}

// peekLinkByIndex resolves idx WITHOUT writing to the result's link caches.
//
// cachedLinkByIndex memoises into linkIdxMap and linkCache. The observe-only
// arm-coverage proof (armproof.go) must not mutate the CompileResult it is
// proving: a diagnostic that writes into the object it observes cannot honestly
// call itself observe-only, and a CompileResult reachable by another goroutine
// would take a concurrent map write for a measurement nobody asked to persist.
func (r *CompileResult) peekLinkByIndex(idx int) (netlink.Link, error) {
	if r == nil {
		return nil, fmt.Errorf("nil compile result")
	}
	if link, ok := r.linkIdxMap[idx]; ok {
		return link, nil
	}
	return netlink.LinkByIndex(idx)
}

// recordUnarmedSurface notes an attach point the compiler declined to arm while
// still returning success (#5275). See UnarmedSurface.
//
// One record per surface. mapZoneInterface runs once per ZONE REFERENCE, and
// the per-phys dedup (st.attached) sits far below the soft skips, so an
// interface named by two zones reaches the skip twice — and the count is the
// deliverable of this phase, so a double count is a wrong number rather than a
// cosmetic wart. A repeat sighting never downgrades the forwarding
// classification: if either one could not prove the netdev down, the surface
// keeps the conservative reading. The Unshimmable disposition is stricter:
// duplicate sightings are ANDed, so any non-unshimmable sighting remains
// uncovered.
// recordUnappliedFilterBinding records a filter binding the compiler could not
// assign (#6893). Deduped on (Interface, Reason) so one unresolvable interface
// with several units does not fan out into near-identical rows.
func (r *CompileResult) recordUnappliedFilterBinding(b UnappliedFilterBinding) {
	if r == nil || len(b.Filters) == 0 {
		return
	}
	for i := range r.unappliedFilterBindings {
		if r.unappliedFilterBindings[i].Interface != b.Interface ||
			r.unappliedFilterBindings[i].Reason != b.Reason {
			continue
		}
		r.unappliedFilterBindings[i].Filters = append(r.unappliedFilterBindings[i].Filters, b.Filters...)
		return
	}
	r.unappliedFilterBindings = append(r.unappliedFilterBindings, b)
}

// UnappliedFilterBindings reports the filter bindings this compile declined to
// assign (#6893). See UnappliedFilterBinding for what a non-empty slice means.
func (r *CompileResult) UnappliedFilterBindings() []UnappliedFilterBinding {
	if r == nil {
		return nil
	}
	return r.unappliedFilterBindings
}

func (r *CompileResult) recordUnarmedSurface(u UnarmedSurface) {
	if r == nil {
		return
	}
	for i := range r.unarmedSurfaces {
		if r.unarmedSurfaces[i].Name != u.Name || r.unarmedSurfaces[i].Ifindex != u.Ifindex {
			continue
		}
		existing := &r.unarmedSurfaces[i]
		if u.StillForwarding && !existing.StillForwarding {
			previousUnshimmable := existing.Unshimmable
			*existing = u
			existing.Unshimmable = previousUnshimmable && u.Unshimmable
			return
		}
		existing.Unshimmable = existing.Unshimmable && u.Unshimmable
		return
	}
	r.unarmedSurfaces = append(r.unarmedSurfaces, u)
}

// assignZoneIDs populates result.ZoneIDs with a STABLE, name-derived id for
// every configured security zone (#3075). The id is config.StableZoneID(name)
// — a pure FNV-1a fold of the zone NAME into [1, ZoneIDReservedMin-1], never a
// function of the zone set or compile order — so adding, renaming, or removing
// a zone can never renumber another zone. This replaces the legacy sorted
// 1..N positional assignment, whose ids shifted whenever an earlier-sorting
// zone was added/removed and mis-mapped in-flight session/HA/status metadata
// carrying an old numeric id (#3075). Both HA nodes and a cold-booting node
// compute identical ids by construction with zero synced/persisted state, and
// pkg/daemon/daemon_ha_userspace.go:buildZoneIDs MUST stay byte-identical to
// this (enforced by an HA-symmetry test). Special policy-context names are
// resolved by compilePolicies, not installed as configured zones here.
func assignZoneIDs(result *CompileResult, cfg *config.Config) {
	for name := range cfg.Security.Zones {
		result.ZoneIDs[name] = config.StableZoneID(name)
	}
}

// assignScreenIDs populates result.ScreenIDs with 1-based ids for every
// configured screen profile, in sorted-name order so the assignment is
// deterministic. Id 0 is reserved for "no profile", which is why the counter
// starts at 1.
//
// This is a single site DELIBERATELY. Three verbatim copies of this loop used
// to exist — here, in validateBeforeMutateWithResult, and in the ID-stability
// probe's own driver (compiler_idprobe_4960_test.go) — and the third copy is
// what made TestPrePassDoesNotPerturbIDAssignment_4960's ScreenIDs column
// unable to observe a CROSS-PASS drift: the probe re-implemented the
// assignment instead of calling it, so that column compared the test's own
// loop against itself. Measured at the time: seeding this assignment from a
// package-level counter, at EITHER production site, left the whole package
// green. Keep every caller on this function; a fourth copy re-opens the hole.
//
// Note the limit of what that column can bind, which is narrower than "the ids
// are right" — see compileIDsOnce's doc. The probe compares two passes, so a
// change applied identically to both (a different seed, a different sort key)
// leaves pass 1 == pass 2 and stays green by construction. What it detects is
// state outliving a CompileResult. Correctness of the assignment itself is not
// measured here.
func assignScreenIDs(result *CompileResult, cfg *config.Config) {
	screenID := uint16(1)
	screenNames := make([]string, 0, len(cfg.Security.Screen))
	for name := range cfg.Security.Screen {
		screenNames = append(screenNames, name)
	}
	sort.Strings(screenNames)
	for _, name := range screenNames {
		result.ScreenIDs[name] = screenID
		screenID++
	}
}

// CompileConfig translates a typed Config into dataplane table entries.
// It works with any DataPlane backend (eBPF or DPDK) via the interface.
// The isRecompile flag triggers FIB generation bump for hitless restarts.
// Optional beforeMutation callbacks run after the host-pure validation pass
// with its result and before Phase 2 touches the host.
//
// #15943 (H11-01): failures at or after Phase 2 return the partial
// *CompileResult alongside the error, never nil. Phase 2 is the first host
// mutation and later phases have no undo, so the caller needs the result --
// its hostMutations and pending attach state -- to run divergence accounting
// (inherit/recordHostDivergence, abortAfterHostMutation, arm-coverage proof)
// instead of silently dropping the split state. Pre-Phase-2 failures
// (nil config, dataplane not loaded, the #4960 validation pre-pass, the
// pre-mutation callback) still return nil: nothing has mutated, so there is
// nothing to account for. Callers must check err first and only consume the
// result for accounting on the post-mutation path.
type rethRecoveryExclusionProvider interface {
	rethRecoveryExclusionsSnapshot() map[string]struct{}
}

func rethRecoveryExclusionsFor(dp DataPlane) map[string]struct{} {
	if provider, ok := dp.(rethRecoveryExclusionProvider); ok {
		return provider.rethRecoveryExclusionsSnapshot()
	}
	return nil
}

func CompileConfig(dp DataPlane, cfg *config.Config, isRecompile bool, beforeMutation ...func(*CompileResult) error) (*CompileResult, error) {
	if len(beforeMutation) > 1 {
		return nil, fmt.Errorf("CompileConfig accepts at most one pre-mutation callback")
	}
	if cfg == nil {
		return nil, fmt.Errorf("nil config")
	}
	if !dp.IsLoaded() {
		return nil, fmt.Errorf("dataplane not loaded")
	}

	rethRecoveryExclusions := rethRecoveryExclusionsFor(dp)
	result := newValidationResult()
	result.rethRecoveryExclusions = rethRecoveryExclusions

	// Phase 1: Assign STABLE zone IDs (#3075).
	assignZoneIDs(result, cfg)

	// Phase 1.5: Assign screen profile IDs (1-based; 0 = no profile).
	assignScreenIDs(result, cfg)

	// #4960: validate every fallible HOST-PURE phase against a discarding
	// dataplane BEFORE Phase 2 touches the host. compileZones below is the
	// first and only destructive netlink mutation in this function -- VLAN
	// create/link-up and address delete/add, AND netlink.LinkDel /
	// LinkSetDown on unmanaged interfaces via stripUnmanagedInterfaces
	// (compiler_iface.go, stripUnmanagedInterfaces' netlink.LinkDel / LinkSetDown), plus ethtool and /proc/sys writes
	// (#6894 r1 F5: the earlier parenthetical understated this) -- and
	// nothing after it has an undo path, so a config that trips a later phase must be rejected here rather
	// than half-applied. See compiler_validate_4960.go for what is and is not
	// covered, and why this is additive rather than a reordering.
	preflightResult := newValidationResult()
	preflightResult.rethRecoveryExclusions = rethRecoveryExclusions
	if err := validateBeforeMutateWithResult(discardingDataPlane{}, cfg, preflightResult); err != nil {
		return nil, err
	}
	finalizeNATCounterIDs(preflightResult)
	if len(beforeMutation) == 1 && beforeMutation[0] != nil {
		if err := beforeMutation[0](preflightResult); err != nil {
			return nil, fmt.Errorf("pre-mutation check: %w", err)
		}
	}

	// Phase 2: Compile zones — FIRST HOST MUTATION. Everything above this line
	// must be non-destructive.
	if err := compileZones(dp, cfg, result); err != nil {
		// #14680: compileZones is the first host mutation (Phase 2). On a
		// mid-loop abort the partial result already carries hostMutations
		// (VLAN create, address reconcile, MTU) and the deferred XDP set
		// queued before the abort. Return the partial result so
		// CompileUserspaceShim can run its post-mutation accounting
		// (#4960 annotation / #8285 retention / #7289 live proof) instead
		// of discarding exactly the evidence those mechanisms need.
		// Callers that only check err are unaffected (they already
		// discarded the result on error).
		return result, fmt.Errorf("compile zones: %w", err)
	}

	// Phase 3: Compile address book
	if err := compileAddressBook(dp, cfg, result); err != nil {
		return result, fmt.Errorf("compile address book: %w", err)
	}

	// Phase 4: Compile applications
	if err := compileApplications(dp, cfg, result); err != nil {
		return result, fmt.Errorf("compile applications: %w", err)
	}

	// Phase 5: Compile policies
	if err := compilePolicies(dp, cfg, result); err != nil {
		return result, fmt.Errorf("compile policies: %w", err)
	}

	// Phase 6: Compile NAT (#14679: persistent registrations staged across
	// NAT+NAT64 and swapped atomically only after both succeed). #15943:
	// a failure here is post-Phase-2, so return the partial result (the
	// staging swap is correctly skipped on error by construction).
	natStaging := newNATPersistentStaging(dp)
	if err := compileNATWithStaging(dp, cfg, result, natStaging); err != nil {
		return result, fmt.Errorf("compile nat: %w", err)
	}

	// Phase 6.5: Compile static NAT
	if err := compileStaticNAT(dp, cfg, result); err != nil {
		return result, fmt.Errorf("compile static nat: %w", err)
	}

	// SNAT, DNAT, and static NAT have now recorded every per-rule counter key.
	// Re-derive the authoritative counter IDs in a stable order so a distinct-
	// key hash collision resolves the same way regardless of the order the rules
	// compiled in — the streaming assignment alone is compile-order dependent
	// on a collision (#5099).
	finalizeNATCounterIDs(result)

	// Phase 6.6: Compile NAT64 prefixes
	if err := compileNAT64WithStaging(dp, cfg, result, natStaging); err != nil {
		return result, fmt.Errorf("compile nat64: %w", err)
	}
	natStaging.commit()

	// Phase 6.7: Compile NPTv6 (RFC 6296) prefix translation rules
	if err := compileNPTv6(dp, cfg); err != nil {
		return result, fmt.Errorf("compile nptv6: %w", err)
	}

	// Phase 7: Compile screen profiles
	if err := compileScreenProfiles(dp, cfg, result); err != nil {
		return result, fmt.Errorf("compile screen profiles: %w", err)
	}

	// Phase 8: Compile default policy
	if err := compileDefaultPolicy(dp, cfg); err != nil {
		return result, fmt.Errorf("compile default policy: %w", err)
	}

	// Phase 9: Compile flow timeouts
	if err := compileFlowTimeouts(dp, cfg); err != nil {
		return result, fmt.Errorf("compile flow timeouts: %w", err)
	}

	// Phase 10: Compile firewall filters (before flow config so lo0 IDs are available)
	if err := compileFirewallFilters(dp, cfg, result); err != nil {
		return result, fmt.Errorf("compile firewall filters: %w", err)
	}

	// Phase 10b: Compile flow config (TCP MSS clamp, lo0 filter IDs, etc.)
	if err := compileFlowConfig(dp, cfg, result); err != nil {
		return result, fmt.Errorf("compile flow config: %w", err)
	}

	// Phase 11: Compile port mirroring
	if err := compilePortMirroring(dp, cfg, result); err != nil {
		return result, fmt.Errorf("compile port mirroring: %w", err)
	}

	// Bump FIB generation counter on recompile so sessions re-run
	// bpf_fib_lookup with potentially changed interface indices or MAC
	// addresses. BPF checks session.fib_gen != fib_gen_map[0] and
	// treats cached entries as stale — no session write-back needed.
	//
	// #7149 (split from #4960): this was a bare `dp.BumpFIBGeneration()`,
	// dropping both results. On the live userspace path it is the only
	// compiler dataplane call that is NOT a shim no-op, so it is the only one
	// that can really fail, and a failure silently leaves the snapshot the
	// helper is about to receive on the previous generation. See
	// compiler_fibgen.go for why the error is reported rather than returned.
	if isRecompile {
		bumpFIBGenerationAfterRecompile(dp)
	}

	slog.Info("config compiled to dataplane",
		"zones", len(result.ZoneIDs),
		"addresses", len(result.AddrIDs),
		"applications", len(result.AppIDs),
		"policy_sets", result.PolicySets)

	return result, nil
}

// SetRethRecoveryExclusions records prior RETH member identities that the
// compiler must protect from missing-member recovery until permanent-MAC
// restoration completes.
func SetRethRecoveryExclusions(m *Manager, names map[string]struct{}) {
	if m == nil {
		return
	}
	var copied map[string]struct{}
	if len(names) > 0 {
		copied = make(map[string]struct{}, len(names))
		for name := range names {
			copied[name] = struct{}{}
		}
	}
	m.mu.Lock()
	m.rethRecoveryExclusions = copied
	m.mu.Unlock()
}

func (m *Manager) rethRecoveryExclusionsSnapshot() map[string]struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.rethRecoveryExclusions) == 0 {
		return nil
	}
	copied := make(map[string]struct{}, len(m.rethRecoveryExclusions))
	for name := range m.rethRecoveryExclusions {
		copied[name] = struct{}{}
	}
	return copied
}

func (m *Manager) Compile(cfg *config.Config) (*CompileResult, error) {
	result, err := CompileConfig(m, cfg, m.lastCompile != nil)
	if err != nil {
		return nil, err
	}

	// Scoped early-warning gate (#5836): if an interface XPF actually
	// references (result.pendingXDP) exceeds MaxInterfaces, fail with a
	// named-interface error. Scoping to the compiled port set means an
	// unrelated high-ifindex host link no longer aborts every compile. See
	// issue #814 — the call-site cap checks in loader.go's AddTxPort and
	// userspace/maps_sync.go remain the real fail-closed guardrails since
	// interfaces can appear via netlink at any time; this preflight just
	// makes the first-compile failure legible.
	if err := m.preflightCheckIfindexCaps(ifindexSet(result.pendingXDP)); err != nil {
		return nil, err
	}

	// eBPF-specific: attach XDP/TC programs AFTER all maps are populated.
	// link.Update() atomically switches to programs with complete config.
	for _, ifidx := range result.pendingTC {
		// Skip TC egress for tunnel interfaces — kernel forwards the
		// inner packet to the tunnel device before encapsulation, and
		// TC egress would see it with ingress_ifindex != 0 and drop it.
		if result.tunnelIfindexes[ifidx] {
			m.DetachTC(ifidx)
			slog.Info("skipping TC for tunnel interface", "ifindex", ifidx)
			continue
		}
		if err := m.AttachTC(ifidx); err != nil {
			if !strings.Contains(err.Error(), "already attached") {
				return nil, fmt.Errorf("attach TC to ifindex %d: %w", ifidx, err)
			}
		}
	}

	if len(result.pendingXDP) > 0 {
		// #2114 A3: OPTIONAL access — an absent redirect_capable SKIPS the
		// redirect-map population and CONTINUES into the attachment work
		// (master's exact outcome; this path is CompileConfig-gated to the
		// armed state upstream).
		rcMap, _, _ := m.lookupMapLocked("redirect_capable")

		// Populate redirect_capable BEFORE link.Update() swaps programs.
		// Skip tunnel interfaces — bpf_redirect_map sends Ethernet frames
		// but POINTOPOINT tunnels (GRE, ip6gre, XFRM) expect raw IP.
		// Those interfaces still get XDP for ingress decapsulated traffic.
		if rcMap != nil {
			for _, ifidx := range result.pendingXDP {
				if result.tunnelIfindexes[ifidx] {
					continue
				}
				// #6959 DELIBERATE DISCARD (allowlisted in
				// discarded_map_update_6959_test.go). redirect_capable is
				// a per-interface OPTIMISATION HINT, not policy: an unset
				// flag makes xdp_forward take XDP_PASS and hand the packet
				// to the kernel forwarding path instead of
				// bpf_redirect_map, which is slower but forwards
				// correctly. The default is unset, so a rejected write
				// fails SAFE. This is also the config-commit path, not an
				// operator clear — a hard error here aborts a commit over
				// a lost performance hint. The absent-map skip above is
				// the matching #2114 A3 optional-access contract.
				rcMap.Update(uint32(ifidx), uint8(1), ebpf.UpdateAny)
			}
		}

		// Try native XDP first on non-tunnel interfaces.
		// Tunnel interfaces (GRE, ip6gre, XFRM) lack native XDP support
		// and must always use generic mode. A native attach failure on one
		// interface should not force unrelated interfaces into generic mode.
		failedNativeXDP := make(map[int]bool)
		for _, ifidx := range result.pendingXDP {
			if result.tunnelIfindexes[ifidx] || result.genericXDPIfindexes[ifidx] {
				continue // tunnels always get generic below
			}
			if err := m.AttachXDP(ifidx, false); err != nil {
				if strings.Contains(err.Error(), "already attached") {
					continue
				}
				// #864: raise to WARN so operators at default log level
				// see the demotion.  Generic XDP runs in skb-mode with
				// significantly higher CPU cost and a ~6 Gbps cap.
				slog.Warn("native XDP unavailable; falling back to generic (skb-mode)",
					"ifindex", ifidx, "err", err,
					"impact", "higher CPU, ~6 Gbps cap; fix driver/firmware to restore driver-mode XDP")
				m.DetachXDP(ifidx)
				failedNativeXDP[ifidx] = true
			}
		}

		if len(failedNativeXDP) > 0 {
			failed := make([]int, 0, len(failedNativeXDP))
			for ifidx := range failedNativeXDP {
				failed = append(failed, ifidx)
			}
			// Clear IFACE_FLAG_NATIVE_XDP only for interfaces that actually
			// fell back to generic mode.
			m.clearNativeXDPFlagsForIfindexes(failed)
		}
		// Attach remaining interfaces: generic-only for tunnels,
		// VLAN child subinterfaces, or interfaces whose native attach failed.
		// Skip VLAN sub-interfaces when the userspace shim is active or when
		// their parent physical interface already fell back to generic mode.
		// In that case the parent's generic XDP sees VLAN-tagged frames before
		// kernel VLAN demuxing (netif_receive_generic_xdp runs first in
		// __netif_receive_skb_core), and attaching generic XDP to the child
		// can create a kernel-level conflict on the parent (EEXIST).
		// Also skip with the userspace XDP shim — XDP_PASS on generic mode
		// doesn't properly deliver NDP to kernel on VLAN devices.
		isUserspaceShim := m.UsingUserspaceXDPShimEntryProgram()
		for _, ifidx := range result.pendingXDP {
			forceGeneric := failedNativeXDP[ifidx] || result.tunnelIfindexes[ifidx] || result.genericXDPIfindexes[ifidx]
			if !forceGeneric {
				continue // already attached native above
			}
			if result.genericXDPIfindexes[ifidx] && !result.tunnelIfindexes[ifidx] {
				if isUserspaceShim {
					continue // skip VLAN sub-interfaces — parent handles VLAN traffic
				}
				if result.skipGenericAttachForVLANChild(ifidx, failedNativeXDP) {
					continue
				}
			}
			if err := m.AttachXDP(ifidx, true); err != nil {
				if !strings.Contains(err.Error(), "already attached") {
					return nil, fmt.Errorf("attach XDP generic to ifindex %d: %w", ifidx, err)
				}
			}
		}
	}

	// Record VLAN sub-interfaces so userspace-shim swaps can skip them.
	// The shim on VLAN sub-interfaces breaks NDP because generic XDP
	// + XDP_PASS doesn't deliver properly to kernel NDP on VLAN devices.
	m.markVLANSubInterfaces(result)
	m.lastCompile = result
	m.recordApplyResult(ApplyResultFromCompileResult(result))
	return result, nil
}

// resolveInterfaceRef parses an interface reference like "enp6s0" or "enp6s0.100"
// and returns the physical interface name, unit number, and VLAN ID from config.
// For RETH interfaces, configName stays as "reth0" (for config lookups) while
// physName resolves to the local physical member's Linux name.

func compileAddressBook(dp DataPlane, cfg *config.Config, result *CompileResult) error {
	// Clear stale address book entries before repopulating.
	if err := dp.ClearAddressBookV4(); err != nil {
		return fmt.Errorf("clear address_book_v4: %w", err)
	}
	if err := dp.ClearAddressBookV6(); err != nil {
		return fmt.Errorf("clear address_book_v6: %w", err)
	}
	if err := dp.ClearAddressMembership(); err != nil {
		return fmt.Errorf("clear address_membership: %w", err)
	}

	// Collect every book this compiler must materialize: the global book
	// plus each zone-local book (#3061), keyed by its folded global name
	// (zone-local/<zone>/<name>) so a zone-local entry wins for policies in
	// its zone without shadowing the same-named global entry. Zone-local
	// address-set members that are also defined in that zone are qualified
	// the same way resolveZoneLocalAddressBooks qualifies them.
	type bookDef struct {
		addr    *config.Address
		set     *config.AddressSet
		setZone string // zone whose book defined set, "" for global
	}
	books := make(map[string]*bookDef)
	bookNames := make([]string, 0)
	addBook := func(name string, def *bookDef) {
		if _, dup := books[name]; !dup {
			bookNames = append(bookNames, name)
		}
		books[name] = def
	}
	collect := func(ab *config.AddressBook, zone string) {
		if ab == nil {
			return
		}
		for name, addr := range ab.Addresses {
			key := name
			if zone != "" {
				key = config.ZoneLocalQualify(zone, name)
			}
			addBook(key, &bookDef{addr: addr, setZone: zone})
		}
		for name, set := range ab.AddressSets {
			key := name
			if zone != "" {
				key = config.ZoneLocalQualify(zone, name)
			}
			addBook(key, &bookDef{set: set, setZone: zone})
		}
	}
	collect(cfg.Security.AddressBook, "")
	if cfg.Security.Zones != nil {
		zoneNames := make([]string, 0, len(cfg.Security.Zones))
		for zn := range cfg.Security.Zones {
			zoneNames = append(zoneNames, zn)
		}
		sort.Strings(zoneNames)
		for _, zn := range zoneNames {
			if z := cfg.Security.Zones[zn]; z != nil {
				collect(z.AddressBook, zn)
			}
		}
	}
	if len(books) == 0 {
		result.nextAddrID = 1 // start from 1 for implicit entries
		return nil
	}
	sort.Strings(bookNames)

	// qualifies a set member against the book that defined the set:
	// zone-local first (mirroring resolveZoneLocalAddressBooks), then
	// the name as authored (global book or an already-qualified token).
	qualifyMember := func(def *bookDef, member string) string {
		if def.setZone != "" {
			if q := config.ZoneLocalQualify(def.setZone, member); books[q] != nil {
				return q
			}
		}
		return member
	}
	expandSet := func(def *bookDef, set *config.AddressSet) ([]string, error) {
		seen := make(map[string]bool)
		var out []string
		var expand func(s *config.AddressSet, d *bookDef, depth int) error
		expand = func(s *config.AddressSet, d *bookDef, depth int) error {
			if depth > 5 {
				return fmt.Errorf("address-set nesting too deep (max 5)")
			}
			if s == nil {
				return fmt.Errorf("address-set is nil")
			}
			if len(s.UnknownMembers) > 0 {
				return fmt.Errorf("address-set has unknown member statement %q", s.UnknownMembers[0])
			}
			for _, m := range s.Addresses {
				q := qualifyMember(d, m)
				// Cross-kind member (an Addresses entry naming a set):
				// keep the set NAME, matching config.ExpandAddressSet's
				// non-cross-kind mode — the membership loop then writes
				// (setID(member), setID(this)) plus, via the nested-set
				// recursion below, that set's own leaf memberships.
				if !seen[q] {
					seen[q] = true
					out = append(out, q)
				}
			}
			for _, m := range s.AddressSets {
				q := qualifyMember(d, m)
				md := books[q]
				if md == nil || md.set == nil {
					return fmt.Errorf("address-set %q not found", m)
				}
				if err := expand(md.set, md, depth+1); err != nil {
					return err
				}
			}
			return nil
		}
		if err := expand(set, def, 0); err != nil {
			return nil, err
		}
		return out, nil
	}

	// Assign address IDs (1-based; 0 = "any")
	addrID := uint32(1)

	// Process individual addresses (bookNames sorted for deterministic IDs).
	for _, name := range bookNames {
		def := books[name]
		if def.addr == nil {
			continue
		}
		addr := def.addr
		result.AddrIDs[name] = addrID

		cidr := addr.Value
		if !strings.Contains(cidr, "/") {
			if strings.Contains(cidr, ":") {
				cidr = cidr + "/128"
			} else {
				cidr = cidr + "/32"
			}
		}

		if err := dp.SetAddressBookEntry(cidr, addrID); err != nil {
			return fmt.Errorf("set address %s (%s): %w", name, cidr, err)
		}
		if err := dp.SetAddressMembership(addrID, addrID); err != nil {
			return fmt.Errorf("set self-membership for %s: %w", name, err)
		}

		slog.Debug("address compiled", "name", name, "cidr", cidr, "id", addrID)
		addrID++
	}

	// Process address sets. Register every set ID before resolving members,
	// since an address member may legally name another set.
	for _, setName := range bookNames {
		if books[setName].set != nil {
			result.AddrIDs[setName] = addrID
			addrID++
		}
	}
	for _, setName := range bookNames {
		def := books[setName]
		if def.set == nil {
			continue
		}
		setID := result.AddrIDs[setName]

		// Legacy membership semantics (pre-#14335 ExpandAddressSet parity):
		// every expanded ADDRESS name gets a membership, and a member that
		// names another SET also keeps a direct set->set membership when
		// both IDs exist (the #12233 cross-kind graph). Expand the set to
		// leaf addresses for the address memberships, then add the direct
		// cross-kind edges separately.
		allAddresses, err := expandSet(def, def.set)
		if err != nil {
			return fmt.Errorf("address set %q: %w", setName, err)
		}
		writeMember := func(memberName string) error {
			memberID, ok := result.AddrIDs[memberName]
			if !ok {
				cidr := memberName
				if !strings.Contains(cidr, "/") {
					if ip := net.ParseIP(cidr); ip != nil {
						if ip.To4() != nil {
							cidr += "/32"
						} else {
							cidr += "/128"
						}
					}
				}
				if _, _, err := net.ParseCIDR(cidr); err != nil {
					return fmt.Errorf("address set %q: member %q not found",
						setName, memberName)
				}
				if result.literalAddrIDs == nil {
					result.literalAddrIDs = make(map[string]uint32)
				}
				if existing, ok := result.literalAddrIDs[cidr]; ok {
					memberID = existing
				} else {
					memberID = addrID
					addrID++
					if err := dp.SetAddressBookEntry(cidr, memberID); err != nil {
						return fmt.Errorf("set address %s (%s): %w", memberName, cidr, err)
					}
					if err := dp.SetAddressMembership(memberID, memberID); err != nil {
						return fmt.Errorf("set self-membership for %s: %w", memberName, err)
					}
					result.literalAddrIDs[cidr] = memberID
				}
			}
			if err := dp.SetAddressMembership(memberID, setID); err != nil {
				return fmt.Errorf("set membership %s in %s: %w",
					memberName, setName, err)
			}
			return nil
		}
		for _, memberName := range allAddresses {
			if err := writeMember(memberName); err != nil {
				return err
			}
		}
		slog.Debug("address set compiled", "name", setName, "id", setID,
			"members", len(allAddresses))
	}

	result.nextAddrID = addrID
	return nil
}
func compileApplications(dp DataPlane, cfg *config.Config, result *CompileResult) error {
	// Track written keys for populate-before-clear.
	writtenApps := make(map[AppKey]bool)
	result.AppNames = make(map[config.AssignedAppID]string)
	var rangeIdx uint32 // next free slot in app_ranges ARRAY

	userApps := cfg.Applications.Applications

	refNames, err := appid.CatalogNames(cfg, cfg.Services.ApplicationIdentification)
	if err != nil {
		return err
	}
	// #5296: assign a STABLE, name-derived app_id to every catalog name through
	// the shared config.AssignStableAppIDs SSOT — the SAME helper appid.Build
	// Catalog uses, so the two AppNames maps stay byte-identical (appid_catalog_
	// parity_test.go). This replaces the legacy sorted 1..N positional counter,
	// whose ids shifted on an ordinary catalog edit and mis-resolved a retained
	// session's frozen app_id. The #3438 H4 uint16-overflow fail-closed boundary
	// (a config needing more than 65535 ids aborts the apply so the daemon keeps
	// the previous-good snapshot) now lives inside AssignStableAppIDs.
	idByName, err := config.AssignStableAppIDs(refNames)
	if err != nil {
		return err
	}
	for _, appName := range refNames {
		appID := idByName[appName]

		app, found := config.ResolveApplication(appName, userApps)
		if !found {
			return fmt.Errorf("application %q not found", appName)
		}

		// #4887: honor ProtocolNumber's ok bit so an EXPLICIT but unrepresentable
		// protocol token (surviving a tolerant/HA-sync load) does not record a
		// stampable AppNames name. protocolNumber (still used for the retired eBPF
		// port writes and by compiler_nat.go) drops ok; read it here to gate the
		// AppNames row identically to appid.BuildCatalog and keep the two AppNames
		// maps byte-identical (appid_catalog_parity_test.go).
		proto, protoOK := appid.ProtocolNumber(app.Protocol)

		result.AppIDs[appName] = appID

		// Parse destination port range boundaries.
		dstLow, dstHigh, err := parsePortRange(app.DestinationPort)
		if err != nil {
			compileWarn(dp, "bad port for application",
				"name", appName, "port", app.DestinationPort, "err", err)
			continue
		}
		// #5194 A3-b1-F2: sanitize an EXPLICIT destination port so a literal
		// 0/0-0 (the (0,0) "no constraint" sentinel) does not record a
		// stampable AppNames row for an over-matching app. Mirrors
		// appid.BuildCatalog exactly to keep the two AppNames maps
		// byte-identical (appid_catalog_parity_test.go).
		dstOK := true
		if app.DestinationPort != "" {
			dstLow, dstHigh, dstOK = appid.NormalizeExplicitPortRange(dstLow, dstHigh)
		}

		// Parse source port range (stored in BPF app_value, not expanded)
		srcOK := true
		var srcLow, srcHigh uint16
		if app.SourcePort != "" {
			var srcErr error
			srcLow, srcHigh, srcErr = parsePortRange(app.SourcePort)
			if srcErr != nil {
				compileWarn(dp, "bad source-port for application",
					"name", appName, "port", app.SourcePort, "err", srcErr)
				srcOK = false
			} else {
				// #5194 A3-b1-F2: same sanitization for an explicit source port.
				srcLow, srcHigh, srcOK = appid.NormalizeExplicitPortRange(srcLow, srcHigh)
			}
		}

		// #3725 M04: record the app_id -> name mapping — the LIVE map the show
		// path (appid.ResolveSessionName) resolves a stamped app_id through —
		// ONLY for an EMITTABLE application. Recording it BEFORE the port parse
		// (the old placement) left AppNames holding a name at an id no session
		// can legitimately carry when the malformed app sorted last (no later
		// good app overwrote the id), so a skewed/stale app_id from a helper
		// catalog skew resolved to the malformed name instead of UNKNOWN.
		// "Emittable" mirrors appid.BuildCatalog exactly (non-inverted dst
		// range, parseable source-port, non-inverted src range) so the two
		// AppNames maps stay byte-identical (appid_catalog_parity_test.go). The
		// id is still consumed (loop-tail appID++) because BuildCatalog also
		// consumes it here; only the dest-port `continue` above skips the id.
		// #4887: an OMITTED protocol (empty spec) fans out to TCP+UDP below and
		// stays emittable even though ProtocolNumber("") reports ok=false; an
		// EXPLICIT but unrepresentable protocol records no AppNames name (gated
		// identically to appid.BuildCatalog for parity).
		// #14355: a widened dropped-constraint application
		// (config.ApplicationMatchWidened) is unemittable in
		// appid.BuildCatalog, so it must not record an AppNames name here
		// either — the two maps stay byte-identical.
		dropped := config.ApplicationMatchWidened(app)
		protoEmittable := protoOK || strings.TrimSpace(app.Protocol) == ""
		if !dropped && protoEmittable && srcOK && dstOK && dstLow <= dstHigh && srcLow <= srcHigh {
			result.AppNames[appID] = appName
		}

		appTimeout := config.AppTimeoutWireSecs(app)

		algType := algTypeFromString(app.ALG)

		// When no protocol is specified, install entries for both TCP and UDP
		// (matching Junos behavior where omitted protocol means any L4). An
		// EXPLICIT protocol — including `protocol 0` (HOPOPT) — matches that
		// single protocol only. #4008: keying the fan-out on the resolved number
		// being 0 conflated an explicit `protocol 0` (and an unrepresentable
		// token) with the omitted case, fanning a single-protocol app out to
		// TCP+UDP → over-broad match. Key on the protocol being ABSENT instead.
		// This mirrors appid.BuildCatalog (the LIVE catalog shipped to the
		// helper); the SetApplication / SetAppRange writes below are the retired
		// eBPF path (#1476), so this parity keeps the documented invariant true.
		protos := []uint8{proto}
		if strings.TrimSpace(app.Protocol) == "" {
			protos = []uint8{6, 17} // TCP + UDP
		}

		// Large ranges (>256 ports) go into app_ranges ARRAY to avoid
		// expanding thousands of per-port HASH entries.
		rangeSize := int(dstHigh) - int(dstLow) + 1
		if rangeSize > 256 && rangeIdx < MaxAppRanges {
			for _, p := range protos {
				if rangeIdx >= MaxAppRanges {
					compileWarn(dp, "app_ranges full, falling back to HASH expansion",
						"name", appName)
					break
				}
				entry := AppRangeEntry{
					Protocol:    p,
					ALGType:     algType,
					PortLow:     dstLow,
					PortHigh:    dstHigh,
					SrcPortLow:  srcLow,
					SrcPortHigh: srcHigh,
					AppID:       uint32(appID),
					Timeout:     appTimeout,
				}
				if err := dp.SetAppRange(rangeIdx, entry); err != nil {
					return fmt.Errorf("set app range %s: %w", appName, err)
				}
				rangeIdx++
			}
		} else {
			// Small range or single port — expand into per-port HASH entries.
			for _, p := range protos {
				for port := dstLow; port <= dstHigh; port++ {
					if err := dp.SetApplication(p, port, uint32(appID), appTimeout, algType, srcLow, srcHigh); err != nil {
						return fmt.Errorf("set application %s port %d: %w",
							appName, port, err)
					}
					writtenApps[AppKey{Protocol: p, DstPort: htons(port)}] = true
					if port == 65535 {
						break // prevent uint16 overflow
					}
				}
			}
		}

		slog.Debug("application compiled", "name", appName, "id", appID,
			"proto", proto, "dstPort", app.DestinationPort, "srcPort", app.SourcePort, "timeout", appTimeout)
	}

	// Zero remaining app_ranges slots (sentinel for BPF iteration).
	zeroRange := AppRangeEntry{}
	for i := rangeIdx; i < MaxAppRanges; i++ {
		dp.SetAppRange(i, zeroRange)
	}

	// Delete stale application entries no longer referenced.
	dp.DeleteStaleApplications(writtenApps)

	return nil
}

// resolveAddrList resolves a list of address names to a single address ID.
// If the list has one entry, returns that entry's ID directly.
// If the list has multiple entries, creates an implicit address-set containing
// all referenced addresses and returns the set's ID.
// resolveAddrList resolves address-book names and policy address tokens to one
// address ID. ID 0 is the match-any sentinel; dynamic bindings without feed
// contents cannot be represented by this compiler and are rejected rather
// than widened to match-any, except on the userspace shim path whose setters
// are no-ops and whose real enforcement comes from the userspace snapshot.
// zone selects the zone-local book consulted ahead of the global book (""
// = global only, used for unscoped global policies).
func resolveAddrList(dp DataPlane, cfg *config.Config, names []string, result *CompileResult, zone ...string) (uint32, error) {
	if len(names) == 0 {
		return 0, nil
	}
	var filtered []string
	for _, name := range names {
		if name == "any" {
			return 0, nil
		}
		filtered = append(filtered, name)
	}
	resolveFamily := func(keyword string) (uint32, error) {
		v4, v6, ok := config.PolicyAddressWildcardFamilies(keyword)
		if !ok || v4 == v6 {
			return 0, fmt.Errorf("unsupported policy address wildcard %q", keyword)
		}
		isV4 := v4
		if id, ok := result.policyFamilySetIDs[isV4]; ok {
			return id, nil
		}
		if result.policyFamilySetIDs == nil {
			result.policyFamilySetIDs = make(map[bool]uint32)
		}
		setID := result.nextAddrID
		result.nextAddrID++
		fallbackID := result.nextAddrID
		result.nextAddrID++
		cidr := config.PolicyAddressKeywordLiteral(keyword)
		if err := dp.SetAddressBookEntry(cidr, fallbackID); err != nil {
			return 0, fmt.Errorf("set implicit address %s: %w", cidr, err)
		}
		if err := dp.SetAddressMembership(fallbackID, fallbackID); err != nil {
			return 0, fmt.Errorf("set self-membership for implicit %s: %w", cidr, err)
		}
		if err := dp.SetAddressMembership(fallbackID, setID); err != nil {
			return 0, fmt.Errorf("set family wildcard membership %s: %w", cidr, err)
		}
		books := make([]*config.AddressBook, 0, 2)
		if cfg != nil {
			if cfg.Security.AddressBook != nil {
				books = append(books, cfg.Security.AddressBook)
			}
			for _, z := range cfg.Security.Zones {
				if z != nil && z.AddressBook != nil {
					books = append(books, z.AddressBook)
				}
			}
		}
		seenAddr := make(map[string]bool)
		for _, book := range books {
			for name, addr := range book.Addresses {
				idName := name
				if _, found := result.AddrIDs[idName]; !found || seenAddr[idName] {
					for zn, z := range cfg.Security.Zones {
						if z == nil || z.AddressBook == nil {
							continue
						}
						if _, isLocal := z.AddressBook.Addresses[name]; isLocal {
							if q := config.ZoneLocalQualify(zn, name); q != idName {
								if _, qfound := result.AddrIDs[q]; qfound && !seenAddr[q] {
									idName = q
								}
							}
						}
					}
				}
				if seenAddr[idName] {
					continue
				}
				seenAddr[idName] = true
				familyV4, valid := policyAddressTokenFamily(addr.Value)
				if !valid || familyV4 != isV4 {
					continue
				}
				id, found := result.AddrIDs[idName]
				if !found {
					continue
				}
				if err := dp.SetAddressMembership(id, setID); err != nil {
					return 0, fmt.Errorf("set family wildcard membership %s: %w", name, err)
				}
			}
		}
		result.policyFamilySetIDs[isV4] = setID
		return setID, nil
	}
	zoneName := ""
	if len(zone) > 0 {
		zoneName = zone[0]
	}
	allocSyntheticID := func(name string) (uint32, error) {
		if id, ok := result.AddrIDs[name]; ok {
			return id, nil
		}
		id := result.nextAddrID
		result.nextAddrID++
		result.AddrIDs[name] = id
		if err := dp.SetAddressMembership(id, id); err != nil {
			return 0, fmt.Errorf("set self-membership for implicit %s: %w", name, err)
		}
		return id, nil
	}
	isShim := false
	if _, ok := dp.(userspaceShimCompileDataplane); ok {
		isShim = true
	}
	resolve := func(name string) (uint32, error) {
		if v4, v6, ok := config.PolicyAddressWildcardFamilies(name); ok && v4 != v6 {
			return resolveFamily(name)
		}
		// Policy wildcard keywords precede any same-named book object;
		// ordinary CIDR/IP-shaped names retain name-before-literal resolution.
		if config.IsPolicyAddressWildcardKeyword(name) {
			name = config.PolicyAddressKeywordLiteral(name)
		} else if cfg != nil && zoneName != "" && !config.IsWildcardZone(zoneName) {
			lookup := name
			if qz, qn, ok := config.ZoneLocalUnqualify(name); ok {
				if qz == zoneName {
					lookup = qn
				} else {
					return 0, fmt.Errorf("address %q not found", name)
				}
			}
			if id, ok := result.AddrIDs[config.ZoneLocalQualify(zoneName, lookup)]; ok {
				return id, nil
			}
			if id, ok := result.AddrIDs[name]; ok {
				return id, nil
			}
		} else if id, ok := result.AddrIDs[name]; ok {
			return id, nil
		}
		cidr := name
		if !strings.Contains(cidr, "/") {
			if ip := net.ParseIP(cidr); ip != nil {
				if ip.To4() != nil {
					cidr += "/32"
				} else {
					cidr += "/128"
				}
			}
		}
		if _, _, err := net.ParseCIDR(cidr); err == nil {
			if result.literalAddrIDs == nil {
				result.literalAddrIDs = make(map[string]uint32)
			}
			if id, ok := result.literalAddrIDs[cidr]; ok {
				return id, nil
			}
			id := result.nextAddrID
			result.nextAddrID++
			if err := dp.SetAddressBookEntry(cidr, id); err != nil {
				return 0, fmt.Errorf("set implicit address %s: %w", cidr, err)
			}
			if err := dp.SetAddressMembership(id, id); err != nil {
				return 0, fmt.Errorf("set self-membership for implicit %s: %w", cidr, err)
			}
			result.literalAddrIDs[cidr] = id
			if familyV4, valid := policyAddressTokenFamily(cidr); valid {
				if setID, hasWildcard := result.policyFamilySetIDs[familyV4]; hasWildcard {
					if err := dp.SetAddressMembership(id, setID); err != nil {
						return 0, fmt.Errorf("set family wildcard membership %s: %w", cidr, err)
					}
				}
			}
			return id, nil
		}
		if cfg != nil && cfg.Security.DynamicAddress.AddressBindings[name] != nil {
			if isShim || isValidationPass(dp) {
				return allocSyntheticID(name)
			}
			return 0, fmt.Errorf("dynamic address %q has no feed prefixes in the legacy dataplane compiler", name)
		}
		if cfg != nil {
			if _, authored, ok := config.ZoneLocalUnqualify(name); ok {
				if cfg.Security.DynamicAddress.AddressBindings[authored] != nil {
					if isShim || isValidationPass(dp) {
						return allocSyntheticID(name)
					}
					return 0, fmt.Errorf("dynamic address %q has no feed prefixes in the legacy dataplane compiler", authored)
				}
			}
		}
		return 0, fmt.Errorf("address %q not found", name)
	}
	if len(filtered) == 1 {
		return resolve(filtered[0])
	}
	sorted := append([]string(nil), filtered...)
	sort.Strings(sorted)
	cacheKey := strings.Join(sorted, ",")
	if setID, ok := result.implicitSets[cacheKey]; ok {
		return setID, nil
	}
	setID := result.nextAddrID
	result.nextAddrID++
	for _, name := range sorted {
		memberID, err := resolve(name)
		if err != nil {
			return 0, err
		}
		if err := dp.SetAddressMembership(memberID, setID); err != nil {
			return 0, fmt.Errorf("set implicit membership %s in set %d: %w", name, setID, err)
		}
	}
	result.implicitSets[cacheKey] = setID
	slog.Debug("implicit address-set created", "id", setID, "members", sorted)
	return setID, nil
}
func policyAddressTokenFamily(token string) (ipv4, ok bool) {
	if !strings.Contains(token, "/") {
		if ip := net.ParseIP(token); ip != nil {
			return ip.To4() != nil, true
		}
	}
	ip, _, err := net.ParseCIDR(token)
	if err != nil {
		return false, false
	}
	return ip.To4() != nil, true
}

func compilePolicies(dp DataPlane, cfg *config.Config, result *CompileResult) error {
	// Track written keys for populate-before-clear.
	writtenPolicySets := make(map[ZonePairKey]bool)
	result.PolicyNames = make(map[uint32]string)
	// #3057: seed the reserved implicit default-policy sentinel so a
	// default-deny/reject RT_FLOW event (policy_id = DefaultPolicySentinelID,
	// emitted by the Rust dataplane when no configured policy matched) resolves
	// to "default-policy" instead of mis-attributing to the first configured
	// policy (real ID 0). Seeded unconditionally — the implicit default fires
	// even when zero policies are configured.
	result.PolicyNames[DefaultPolicySentinelID] = DefaultPolicyName

	policySetID := uint32(0)
	// #16560: contiguous runtime-ID allocation. nextPolicyID is the
	// cumulative expanded-rule offset of earlier non-quarantined sets;
	// totalExpanded/policySets enforce the same bounds as
	// walkPolicyRuleSlots (MaxTotalPolicyRuleExpansion / MaxPolicySets).
	var nextPolicyID uint32
	var totalExpanded int
	var policySets int
	// #14336: exclude quarantined zone stanzas (collision losers / poisoned
	// zones, #13168) exactly as walkPolicyRuleSlots does: discarded rules
	// must neither abort the compile (>MaxRulesPerPolicy), clobber the
	// survivor's shared ZonePairKey slot, nor leak into PolicyNames/schedule
	// slots. Reserved sentinels are never policy-quarantine members
	// (#14329) — defined-`any`/junos-host/junos-global go through their
	// dedicated paths — so delete them unconditionally, even when poisoned.
	quarantined := config.ZoneQuarantineExclusionsForConfig(cfg)
	for _, name := range []string{config.JunosGlobalZoneName, config.ReservedWildcardZoneName, "junos-host"} {
		delete(quarantined, name)
	}

	for _, zpp := range cfg.Security.Policies {
		if zpp == nil {
			policySetID++
			continue
		}
		// Keep the raw set index stable for survivors (walkPolicyRuleSlots
		// parity): a skipped stanza still consumes its policySetID.
		if _, drop := quarantined[zpp.FromZone]; drop {
			policySetID++
			continue
		}
		if _, drop := quarantined[zpp.ToZone]; drop {
			policySetID++
			continue
		}
		// Zone-pair policies may use Junos' reserved host context and wildcard
		// context. Keep a defined legacy `any` zone bound to its configured ID;
		// only treat `any` as a wildcard when it is not a zone definition.
		fromZone, ok := result.ZoneIDs[zpp.FromZone]
		if !ok && zpp.FromZone == config.ReservedWildcardZoneName {
			if _, defined := cfg.Security.Zones[config.ReservedWildcardZoneName]; !defined {
				fromZone, ok = 0, true
			}
		}
		if !ok {
			// #16422: warn-and-skip on BOTH passes. The tolerant path
			// downgrades the undefined-zone gate (#2401) to a warning.
			// The userspace helper rejects a snapshot carrying an
			// unresolvable zone reference whole — fail-closed,
			// previous-good retained (#9410) — so skipping this
			// zone-pair here cannot install anything the helper would
			// accept piecemeal; it only stops the Go compile from
			// aborting after Phase 2 has mutated the host, before
			// that scoped rejection. policySetID stays consumed so
			// survivor IDs do not shift between passes.
			compileWarn(dp, "policy from-zone not found, skipping zone-pair",
				"from-zone", zpp.FromZone, "to-zone", zpp.ToZone)
			policySetID++
			continue
		}
		toZone, ok := result.ZoneIDs[zpp.ToZone]
		if !ok && zpp.ToZone == config.ReservedWildcardZoneName {
			if _, defined := cfg.Security.Zones[config.ReservedWildcardZoneName]; !defined {
				toZone, ok = 0, true
			}
		}
		if !ok && zpp.ToZone == "junos-host" {
			toZone, ok = config.ZoneIDReservedMin, true
		}
		if !ok {
			// #16422: warn-and-skip on BOTH passes (see from-zone).
			compileWarn(dp, "policy to-zone not found, skipping zone-pair",
				"from-zone", zpp.FromZone, "to-zone", zpp.ToZone)
			policySetID++
			continue
		}

		// Expand rules: each config rule with N applications becomes N BPF rules.
		// Collect expanded rules first to know the total count.
		type expandedRule struct {
			pol   *config.Policy
			appID config.AssignedAppID
		}
		var expanded []expandedRule

		for _, pol := range zpp.Policies {
			// Resolve application list, expanding application-sets
			var appIDs []config.AssignedAppID
			hasAny := false
			for _, appName := range pol.Match.Applications {
				if appName == "any" {
					hasAny = true
					break
				}
			}
			if hasAny || len(pol.Match.Applications) == 0 {
				appIDs = []config.AssignedAppID{0} // single rule with app_id=0 (any)
			} else {
				seen := make(map[config.AssignedAppID]bool)
				for _, appName := range pol.Match.Applications {
					// Expand application-sets
					if _, isSet := config.ResolveApplicationSet(appName, cfg.Applications.ApplicationSets); isSet {
						expanded, err := config.ExpandApplicationSet(appName, &cfg.Applications)
						if err != nil {
							return fmt.Errorf("policy %s expand app-set %q: %w", pol.Name, appName, err)
						}
						for _, a := range expanded {
							if id, ok := result.AppIDs[a]; ok && !seen[id] {
								seen[id] = true
								appIDs = append(appIDs, id)
							}
						}
					} else if id, ok := result.AppIDs[appName]; ok && !seen[id] {
						seen[id] = true
						appIDs = append(appIDs, id)
					}
				}
				if len(appIDs) == 0 {
					appIDs = []config.AssignedAppID{0}
				}
			}

			for _, aid := range appIDs {
				expanded = append(expanded, expandedRule{pol: pol, appID: aid})
			}
		}

		if len(expanded) > 65535 {
			return fmt.Errorf("policy %s->%s: %d expanded rules exceeds the legacy policy-set rule count (65535)",
				zpp.FromZone, zpp.ToZone, len(expanded))
		}
		totalExpanded += len(expanded)
		if totalExpanded > config.MaxTotalPolicyRuleExpansion {
			return fmt.Errorf("policy: total expanded rules %d exceed MaxTotalPolicyRuleExpansion (%d)", totalExpanded, config.MaxTotalPolicyRuleExpansion)
		}
		policySets++
		if policySets > MaxPolicySets {
			return fmt.Errorf("policy: %d policy sets exceed MaxPolicySets (%d)", policySets, MaxPolicySets)
		}
		setBaseID := nextPolicyID
		nextPolicyID += uint32(len(expanded))

		ps := PolicySet{
			PolicySetID:   policySetID,
			NumRules:      uint16(len(expanded)),
			DefaultAction: ActionDeny,
		}
		zpKey := ZonePairKey{FromZone: fromZone, ToZone: toZone}
		if err := dp.SetZonePairPolicy(fromZone, toZone, ps); err != nil {
			return fmt.Errorf("set zone pair policy %s->%s: %w",
				zpp.FromZone, zpp.ToZone, err)
		}
		writtenPolicySets[zpKey] = true

		for i, er := range expanded {
			pol := er.pol
			rule := PolicyRule{
				RuleID:      setBaseID + uint32(i),
				PolicySetID: policySetID,
				Sequence:    uint16(i),
				AppID:       uint32(er.appID),
				Active:      1, // default active; scheduler may toggle to 0
			}

			// Map action
			switch pol.Action {
			case config.PolicyPermit:
				rule.Action = ActionPermit
			case config.PolicyDeny:
				rule.Action = ActionDeny
			case config.PolicyReject:
				rule.Action = ActionReject
			}

			// Logging
			if pol.Log != nil {
				if pol.Log.SessionInit {
					rule.Log |= LogFlagSessionInit
				}
				if pol.Log.SessionClose {
					rule.Log |= LogFlagSessionClose
				}
			}

			// Source address (supports multiple via implicit address-set)
			srcID, err := resolveAddrList(dp, cfg, pol.Match.SourceAddresses, result, zpp.FromZone)
			if err != nil {
				return fmt.Errorf("policy %s source address: %w", pol.Name, err)
			}
			rule.SrcAddrID = srcID

			// Destination address (supports multiple via implicit address-set)
			dstID, err := resolveAddrList(dp, cfg, pol.Match.DestinationAddresses, result, zpp.ToZone)
			if err != nil {
				return fmt.Errorf("policy %s destination address: %w", pol.Name, err)
			}
			rule.DstAddrID = dstID

			if err := dp.SetPolicyRule(policySetID, uint32(i), rule); err != nil {
				return fmt.Errorf("set policy rule %s[%d]: %w",
					pol.Name, i, err)
			}

			result.PolicyNames[rule.RuleID] = pol.Name
			if pol.SchedulerName != "" {
				result.PolicyScheduleRuleSlots = append(result.PolicyScheduleRuleSlots, PolicyScheduleRuleSlot{
					PolicySetID:   policySetID,
					RuleIndex:     uint32(i),
					RuleID:        rule.RuleID,
					PolicyName:    pol.Name,
					SchedulerName: pol.SchedulerName,
				})
			}

			slog.Debug("policy rule compiled",
				"from", zpp.FromZone, "to", zpp.ToZone,
				"policy", pol.Name, "action", rule.Action,
				"index", i, "app_id", er.appID)
		}

		result.PolicySets++
		policySetID++
	}

	// Global policies (apply to all zone pairs, evaluated as fallback).
	// Uses special key {0, 0} which BPF checks when no zone-pair-specific match.
	if len(cfg.Security.GlobalPolicies) > 0 {
		type expandedRule struct {
			pol   *config.Policy
			appID config.AssignedAppID
		}
		var expanded []expandedRule

		for _, pol := range cfg.Security.GlobalPolicies {
			var appIDs []config.AssignedAppID
			hasAny := false
			for _, appName := range pol.Match.Applications {
				if appName == "any" {
					hasAny = true
					break
				}
			}
			if hasAny || len(pol.Match.Applications) == 0 {
				appIDs = []config.AssignedAppID{0}
			} else {
				seen := make(map[config.AssignedAppID]bool)
				for _, appName := range pol.Match.Applications {
					if _, isSet := config.ResolveApplicationSet(appName, cfg.Applications.ApplicationSets); isSet {
						exp, err := config.ExpandApplicationSet(appName, &cfg.Applications)
						if err != nil {
							return fmt.Errorf("global policy expand app-set %q: %w", appName, err)
						}
						for _, a := range exp {
							if id, ok := result.AppIDs[a]; ok && !seen[id] {
								seen[id] = true
								appIDs = append(appIDs, id)
							}
						}
					} else if id, ok := result.AppIDs[appName]; ok && !seen[id] {
						seen[id] = true
						appIDs = append(appIDs, id)
					}
				}
				if len(appIDs) == 0 {
					appIDs = []config.AssignedAppID{0}
				}
			}

			for _, aid := range appIDs {
				expanded = append(expanded, expandedRule{pol: pol, appID: aid})
			}
		}

		if len(expanded) > 65535 {
			return fmt.Errorf("global policy: %d expanded rules exceeds the legacy policy-set rule count (65535)", len(expanded))
		}
		totalExpanded += len(expanded)
		if totalExpanded > config.MaxTotalPolicyRuleExpansion {
			return fmt.Errorf("policy: total expanded rules %d exceed MaxTotalPolicyRuleExpansion (%d)", totalExpanded, config.MaxTotalPolicyRuleExpansion)
		}
		policySets++
		if policySets > MaxPolicySets {
			return fmt.Errorf("policy: %d policy sets exceed MaxPolicySets (%d)", policySets, MaxPolicySets)
		}
		setBaseID := nextPolicyID
		nextPolicyID += uint32(len(expanded))

		ps := PolicySet{
			PolicySetID:   policySetID,
			NumRules:      uint16(len(expanded)),
			DefaultAction: ActionDeny,
		}
		// Global policy key: from_zone=0, to_zone=0
		if err := dp.SetZonePairPolicy(0, 0, ps); err != nil {
			return fmt.Errorf("set global policy: %w", err)
		}
		writtenPolicySets[ZonePairKey{FromZone: 0, ToZone: 0}] = true

		for i, er := range expanded {
			pol := er.pol
			rule := PolicyRule{
				RuleID:      setBaseID + uint32(i),
				PolicySetID: policySetID,
				Sequence:    uint16(i),
				AppID:       uint32(er.appID),
				Active:      1,
			}

			switch pol.Action {
			case config.PolicyPermit:
				rule.Action = ActionPermit
			case config.PolicyDeny:
				rule.Action = ActionDeny
			case config.PolicyReject:
				rule.Action = ActionReject
			}

			if pol.Log != nil {
				if pol.Log.SessionInit {
					rule.Log |= LogFlagSessionInit
				}
				if pol.Log.SessionClose {
					rule.Log |= LogFlagSessionClose
				}
			}

			srcZone, dstZone := "", ""
			if len(pol.Match.FromZones) == 1 {
				srcZone = pol.Match.FromZones[0]
			}
			if len(pol.Match.ToZones) == 1 {
				dstZone = pol.Match.ToZones[0]
			}
			srcID, err := resolveAddrList(dp, cfg, pol.Match.SourceAddresses, result, srcZone)
			if err != nil {
				return fmt.Errorf("global policy %s source address: %w", pol.Name, err)
			}
			rule.SrcAddrID = srcID

			dstID, err := resolveAddrList(dp, cfg, pol.Match.DestinationAddresses, result, dstZone)
			if err != nil {
				return fmt.Errorf("global policy %s destination address: %w", pol.Name, err)
			}
			rule.DstAddrID = dstID

			if err := dp.SetPolicyRule(policySetID, uint32(i), rule); err != nil {
				return fmt.Errorf("set global policy rule %s[%d]: %w", pol.Name, i, err)
			}

			result.PolicyNames[rule.RuleID] = pol.Name
			if pol.SchedulerName != "" {
				result.PolicyScheduleRuleSlots = append(result.PolicyScheduleRuleSlots, PolicyScheduleRuleSlot{
					PolicySetID:   policySetID,
					RuleIndex:     uint32(i),
					RuleID:        rule.RuleID,
					PolicyName:    pol.Name,
					SchedulerName: pol.SchedulerName,
				})
			}

			slog.Debug("global policy rule compiled",
				"policy", pol.Name, "action", rule.Action,
				"index", i, "app_id", er.appID)
		}

		result.PolicySets++
		policySetID++
	}

	// Delete stale zone-pair policy entries no longer in the config.
	dp.DeleteStaleZonePairPolicies(writtenPolicySets)

	return nil
}

func compileDefaultPolicy(dp DataPlane, cfg *config.Config) error {
	action := uint8(ActionDeny) // default deny
	if cfg.Security.DefaultPolicy == config.PolicyPermit {
		action = ActionPermit
	}
	if err := dp.SetDefaultPolicy(action); err != nil {
		return fmt.Errorf("set default policy: %w", err)
	}
	if action == ActionPermit {
		compileInfo(dp, "default policy compiled", "action", "permit-all")
	} else {
		compileInfo(dp, "default policy compiled", "action", "deny-all")
	}
	return nil
}

func compileFlowTimeouts(dp DataPlane, cfg *config.Config) error {
	flow := &cfg.Security.Flow

	// Write all timeout slots; 0 means "use BPF default".
	timeouts := [FlowTimeoutMax]uint32{}

	if flow.TCPSession != nil {
		timeouts[FlowTimeoutTCPEstablished] = uint32(flow.TCPSession.EstablishedTimeout)
		timeouts[FlowTimeoutTCPInitial] = uint32(flow.TCPSession.InitialTimeout)
		timeouts[FlowTimeoutTCPClosing] = uint32(flow.TCPSession.ClosingTimeout)
		timeouts[FlowTimeoutTCPTimeWait] = uint32(flow.TCPSession.TimeWaitTimeout)
	}
	timeouts[FlowTimeoutUDP] = uint32(flow.UDPSessionTimeout)
	timeouts[FlowTimeoutICMP] = uint32(flow.ICMPSessionTimeout)

	for idx := uint32(0); idx < FlowTimeoutMax; idx++ {
		if err := dp.SetFlowTimeout(idx, timeouts[idx]); err != nil {
			return fmt.Errorf("set flow timeout %d: %w", idx, err)
		}
	}

	// Log only if any non-default value was set, and only on the REAL pass:
	// the pre-pass's SetFlowTimeout is a no-op, so logging here records
	// "compiled" for a write that never happened and an operator reading the
	// journal of a FAILED apply sees success followed by failure, for a
	// compile whose result was thrown away (#6894 r8 F6).
	for _, v := range timeouts {
		if v > 0 {
			compileInfo(dp, "flow timeouts compiled",
				"tcp_established", timeouts[FlowTimeoutTCPEstablished],
				"tcp_initial", timeouts[FlowTimeoutTCPInitial],
				"tcp_closing", timeouts[FlowTimeoutTCPClosing],
				"tcp_time_wait", timeouts[FlowTimeoutTCPTimeWait],
				"udp", timeouts[FlowTimeoutUDP],
				"icmp", timeouts[FlowTimeoutICMP])
			break
		}
	}

	return nil
}

func compileFlowConfig(dp DataPlane, cfg *config.Config, result *CompileResult) error {
	flow := &cfg.Security.Flow
	fc := FlowConfigValue{
		TCPMSSIPsec:  uint16(flow.TCPMSSIPsecVPN),
		TCPMSSGreIn:  uint16(flow.TCPMSSGreIn),
		TCPMSSGreOut: uint16(flow.TCPMSSGreOut),
	}
	if flow.AllowDNSReply {
		fc.AllowDNSReply = 1
	}
	if flow.AllowEmbeddedICMP {
		fc.AllowEmbeddedICMP = 1
	}
	if flow.GREPerformanceAcceleration {
		fc.GREAccel = 1
	}

	// ALG disable flags (bitfield)
	alg := &cfg.Security.ALG
	if alg.DNSDisable {
		fc.ALGFlags |= 0x01
	}
	if alg.FTPDisable {
		fc.ALGFlags |= 0x02
	}
	if alg.SIPDisable {
		fc.ALGFlags |= 0x04
	}
	if alg.TFTPDisable {
		fc.ALGFlags |= 0x08
	}
	if alg.PPTPDisable {
		fc.ALGFlags |= 0x10
	}

	// #2078: the `security flow tcp-session` presence flags (no-syn-check /
	// rst-invalidate-session / no-syn-check-in-tunnel) used to be packed into
	// FlowConfigValue.TCPFlags here and written to the legacy flow_config_map
	// eBPF map. That map and its reader were retired with the eBPF dataplane
	// (#1373/#1476); on the userspace path SetFlowConfig is a no-op stub
	// (pkg/dataplane/loader.go userspaceShimCompileDataplane.SetFlowConfig).
	// The packing was therefore a dead write to a retired map. The knobs are
	// accepted-but-not-enforced on the userspace dataplane (config-only
	// parity); the operator is warned at commit time (pkg/config/compiler.go,
	// #2078). The TCPFlags field is retained on FlowConfigValue to keep the
	// struct mirroring xpf_common.h, but it is no longer populated.

	if cfg.Services.ApplicationIdentification {
		fc.AppFlags |= 0x01
	}
	if cfg.Security.PreIDDefaultPolicy != nil {
		if cfg.Security.PreIDDefaultPolicy.LogSessionInit {
			fc.AppFlags |= 0x02
		}
		if cfg.Security.PreIDDefaultPolicy.LogSessionClose {
			fc.AppFlags |= 0x04
		}
	}

	// Lo0 filter IDs for host-bound traffic filtering (0xFFFF = none)
	if result.Lo0FilterV4 != 0xFFFFFFFF {
		fc.Lo0FilterV4 = uint16(result.Lo0FilterV4)
	} else {
		fc.Lo0FilterV4 = Lo0FilterNone
	}
	if result.Lo0FilterV6 != 0xFFFFFFFF {
		fc.Lo0FilterV6 = uint16(result.Lo0FilterV6)
	} else {
		fc.Lo0FilterV6 = Lo0FilterNone
	}

	if err := dp.SetFlowConfig(fc); err != nil {
		return err
	}

	compileInfo(dp, "flow config compiled",
		"tcp_mss_ipsec", fc.TCPMSSIPsec,
		"tcp_mss_gre_in", fc.TCPMSSGreIn,
		"tcp_mss_gre_out", fc.TCPMSSGreOut,
		"allow_dns_reply", fc.AllowDNSReply,
		"allow_embedded_icmp", fc.AllowEmbeddedICMP,
		"app_flags", fc.AppFlags,
		"lo0_filter_v4", fc.Lo0FilterV4,
		"lo0_filter_v6", fc.Lo0FilterV6)

	return nil
}

// getInterfaceIPFn / getInterfaceIPv6Fn are the test seams for the SNAT
// egress-IP live queries (#9821 R6-5): same signature, defaulting to the
// funcs below (tree-idiom package vars, restored via defer). The cell seeds
// distinct parent/child addresses through them and asserts pool-ID
// consumption + selected v4/v6 + warn-iff-empty on the observable outputs.
var getInterfaceIPFn = getInterfaceIP
var getInterfaceIPv6Fn = getInterfaceIPv6

// getInterfaceIP returns the first IPv4 address of a network interface.
// Uses the compile-pass cache to avoid redundant syscalls.
func getInterfaceIP(ifaceName string, result *CompileResult) (net.IP, error) {
	name := config.LinuxIfName(ifaceName)
	iface, err := result.cachedInterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("interface %s: %w", ifaceName, err)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, fmt.Errorf("interface %s addrs: %w", ifaceName, err)
	}
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		ip4 := ipNet.IP.To4()
		if ip4 != nil {
			return ip4, nil
		}
	}
	return nil, fmt.Errorf("no IPv4 address on interface %s", ifaceName)
}

// getInterfaceIPv6 returns the first global unicast IPv6 address of a network interface.
// Uses the compile-pass cache to avoid redundant syscalls.
func getInterfaceIPv6(ifaceName string, result *CompileResult) (net.IP, error) {
	name := config.LinuxIfName(ifaceName)
	iface, err := result.cachedInterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("interface %s: %w", ifaceName, err)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, fmt.Errorf("interface %s addrs: %w", ifaceName, err)
	}
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		if ipNet.IP.To4() != nil {
			continue // skip IPv4
		}
		if ipNet.IP.IsGlobalUnicast() {
			return ipNet.IP, nil
		}
	}
	return nil, fmt.Errorf("no global unicast IPv6 address on interface %s", ifaceName)
}

// rethConfigAddrs extracts IPv4 and IPv6 addresses from a RETH interface's config
// units. Used for interface-mode SNAT when the VIP may not be on this node.
func rethConfigAddrs(ifCfg *config.InterfaceConfig) (v4, v6 []net.IP) {
	for _, unit := range ifCfg.Units {
		for _, addr := range unit.Addresses {
			ip, _, err := net.ParseCIDR(addr)
			if err != nil {
				continue
			}
			if ip4 := ip.To4(); ip4 != nil {
				v4 = append(v4, ip4)
			} else if ip.IsGlobalUnicast() {
				v6 = append(v6, ip)
			}
		}
	}
	return
}

// protocolNumber converts a protocol name to its IANA number.
// Handles standard names (tcp, udp, icmp), Junos predefined protocol
// aliases (junos-icmp-all, junos-tcp-any, etc.), and numeric values.
//
// #2124: delegates to the centralized appid.ProtocolNumber so the legacy
// compiler, the app-identification catalog, and the userspace policy
// capability gate share one source of truth. Returns 0 for an
// unrepresentable token (the legacy "unknown -> 0" behavior).
func protocolNumber(name string) uint8 {
	n, _ := appid.ProtocolNumber(name)
	return n
}

// algTypeFromString maps an ALG name to its BPF constant (0=none, 1=FTP, 2=SIP, 3=DNS).
func algTypeFromString(alg string) uint8 {
	switch strings.ToLower(alg) {
	case "ftp":
		return 1
	case "sip":
		return 2
	case "dns":
		return 3
	default:
		return 0
	}
}

// parsePorts parses a port specification like "80", "8080-8090", or "".
// Returns a list of individual ports. For ranges, returns all ports in range.
func parsePorts(spec string) ([]uint16, error) {
	if spec == "" {
		return []uint16{0}, nil
	}

	if strings.Contains(spec, "-") {
		parts := strings.SplitN(spec, "-", 2)
		low, err := strconv.ParseUint(parts[0], 10, 16)
		if err != nil {
			return nil, err
		}
		high, err := strconv.ParseUint(parts[1], 10, 16)
		if err != nil {
			return nil, err
		}
		var ports []uint16
		for p := low; p <= high; p++ {
			ports = append(ports, uint16(p))
		}
		return ports, nil
	}

	port, err := strconv.ParseUint(spec, 10, 16)
	if err != nil {
		return nil, err
	}
	return []uint16{uint16(port)}, nil
}

// parsePortRange parses a port spec like "80", "1024-65535", or "" into (low, high).
// Unlike parsePorts, it does NOT expand ranges — returns the range boundaries.
//
// The bounds are uint16, so they MUST NOT be used directly as an ascending loop
// counter to expand the range: at high == 65535 the counter wraps to 0 after the
// final iteration, `p <= high` is true again, and the loop never terminates
// (#6783). Callers that expand must widen to int/uint64 first, or carry an
// explicit ceiling break the way the per-port application writer above does
// ("prevent uint16 overflow"). Every current caller keeps the bounds AS bounds;
// the one expander that did not was `appPortsFromSpec`, removed in #6783 after
// ad31711e3 dropped its last production caller. pkg/dataplane/userspace owns the
// surviving port-expansion helpers and parses into uint64 for exactly this
// reason.
func parsePortRange(spec string) (uint16, uint16, error) {
	if spec == "" {
		return 0, 0, nil
	}
	if strings.Contains(spec, "-") {
		parts := strings.SplitN(spec, "-", 2)
		low, err := strconv.ParseUint(parts[0], 10, 16)
		if err != nil {
			return 0, 0, err
		}
		high, err := strconv.ParseUint(parts[1], 10, 16)
		if err != nil {
			return 0, 0, err
		}
		return uint16(low), uint16(high), nil
	}
	port, err := strconv.ParseUint(spec, 10, 16)
	if err != nil {
		return 0, 0, err
	}
	return uint16(port), uint16(port), nil
}

// parentHasVlanSubinterface resolves cfgName in cfg and checks its configured
// VLAN units. For physical RETH members it also checks the logical RETH parent,
// where the VLAN units are configured. #5268 gates the fail-closed RX-VLAN
// offload activation check on this.
//
// The predicate itself moved to pkg/config in #9946 because the post-link-cycle
// re-disable in pkg/daemon must use the SAME scope — it holds an
// *config.InterfaceConfig directly (the RETH's) and has no cfg/cfgName pair to
// look up, so the shared half is the one that takes the interface.
func parentHasVlanSubinterface(cfg *config.Config, cfgName string) bool {
	if cfg == nil {
		return false
	}
	ifCfg := cfg.Interfaces.Interfaces[cfgName]
	if ifCfg == nil {
		return false
	}
	if config.InterfaceHasVlanSubinterface(ifCfg) {
		return true
	}
	// RETH VLAN units are configured on the logical parent, while the
	// RX-VLAN offload is disabled on each physical member. Apply the same
	// fail-closed check to the member's physical NIC.
	if ifCfg.RedundantParent == "" {
		return false
	}
	return config.InterfaceHasVlanSubinterface(
		cfg.Interfaces.Interfaces[ifCfg.RedundantParent])
}

// rxVlanOffloadActivationError decides whether a failure to disable RX-VLAN
// hardware offload on physName must FAIL ACTIVATION CLOSED (#5268). It returns
// a non-nil error ONLY when `ensureErr != nil` AND the parent config interface
// cfgName carries ≥1 configured 802.1Q VLAN subinterface.
//
// Security rationale: the XDP dataplane derives VLAN (security-domain) identity
// SOLELY from the in-frame 802.1Q tag. If a NIC's RX-VLAN offload strips the tag
// into skb->vlan_tci (which XDP cannot read) and xpf cannot disable it, every
// tagged frame parses as vlan_id=0 and `resolve_ingress_logical_ifindex` falls
// back to the PHYSICAL parent ifindex, which maps to the parent's / first
// subinterface's zone — so untrusted VLAN traffic is classified into a TRUSTED
// zone (a screen/policy bypass). Pre-#5268 this degraded to a single warning and
// activation continued into shim attachment. Now it is an activation
// precondition. A parent with no VLAN subinterfaces does not classify by tag, so
// the offload state is irrelevant and the failure is tolerated (nil) — plain-
// interface deploys and NICs that legitimately lack the offload knob are
// unaffected.
func rxVlanOffloadActivationError(cfg *config.Config, cfgName, physName string, ensureErr error) error {
	if ensureErr == nil {
		return nil
	}
	if !parentHasVlanSubinterface(cfg, cfgName) {
		return nil
	}
	return fmt.Errorf(
		"interface %s carries configured VLAN subinterface(s) but RX-VLAN hardware "+
			"offload could not be disabled (%w): XDP reads 802.1Q identity only from "+
			"in-frame tags, so HW-stripped tagged traffic would fall back to the parent "+
			"ifindex and be classified into the parent's zone (cross-zone security "+
			"bypass) — failing activation closed",
		physName, ensureErr)
}

// applyEthtool applies speed and duplex settings via ethtool if configured.
// Results are cached to skip redundant calls for the same settings.
// Errors are logged as warnings since virtual interfaces (virtio-net) don't
// support ethtool speed/duplex changes.
//
// #16787: when the committed config carries no explicit speed/duplex (both
// deleted, or `duplex auto` with no explicit speed), a netdev xpf previously
// forced must be returned to autonegotiation with `ethtool -s <if> autoneg
// on` once. The .link rewrite to AutoNegotiation=yes is not applied by
// networkd reload/reconfigure, so without this write the NIC stays forced
// until reboot. A netdev never forced gets no write. The revert is issued
// only for the previously-forced set; live-autoneg probing is deliberately
// not used — a forced write that restricted advertised modes leaves autoneg
// on, so a probe would miss exactly the restricted-advertisement state,
// while an unconditional revert on every auto interface would ethtool-write
// interfaces xpf never touched.
func (r *CompileResult) applyEthtool(ifaceName string, ifCfg *config.InterfaceConfig) {
	speed := parseSpeed(ifCfg.Speed)
	duplex := parseDuplex(ifCfg.Duplex)
	if speed == "" && duplex == "" {
		if !ethtoolForcedContains(ifaceName) {
			return
		}
		if out, err := runEthtool("-s", ifaceName, "autoneg", "on"); err != nil {
			slog.Warn("failed to restore ethtool autonegotiation",
				"name", ifaceName,
				"err", fmt.Sprintf("%v: %s", err, strings.TrimSpace(string(out))))
			// Keep the forced mark: the NIC is still forced, so a later
			// auto compile must retry rather than assume convergence.
			return
		}
		forgetEthtoolForced(ifaceName)
		slog.Info("restored ethtool autonegotiation", "name", ifaceName)
		return
	}
	cacheKey := ifaceName + ":" + speed + ":" + duplex
	if r.ethtoolApplied[cacheKey] {
		return
	}
	args := []string{"-s", ifaceName}
	if speed != "" {
		args = append(args, "speed", speed)
	}
	if duplex != "" {
		args = append(args, "duplex", duplex)
	}
	if out, err := runEthtool(args...); err != nil {
		slog.Warn("failed to apply ethtool settings",
			"name", ifaceName, "speed", ifCfg.Speed, "duplex", ifCfg.Duplex,
			"err", fmt.Sprintf("%v: %s", err, strings.TrimSpace(string(out))))
	} else {
		r.ethtoolApplied[cacheKey] = true
		markEthtoolForced(ifaceName)
		slog.Info("applied ethtool settings", "name", ifaceName,
			"speed", ifCfg.Speed, "duplex", ifCfg.Duplex)
	}
}

// parseSpeed converts a configured Junos speed to ethtool Mbps through the
// shared interface-speed table. Unsupported and automatic speeds are unset.
func parseSpeed(s string) string {
	mbps, ok := config.InterfaceSpeedMbps(s)
	if !ok {
		return ""
	}
	return strconv.FormatUint(mbps, 10)
}

// parseDuplex returns only explicit ethtool overrides; auto and invalid values
// leave the device's negotiated setting untouched.
func parseDuplex(d string) string {
	switch d {
	case "full":
		return "full"
	case "half":
		return "half"
	default:
		return ""
	}
}

// tuneInterfaceBuffers increases txqueuelen and TX/RX ring buffer sizes on
// data-plane interfaces to reduce packet drops from XDP redirect overflow.
// Must be called BEFORE XDP attachment since ethtool -G can reset the NIC.
// Results are cached to skip redundant calls across recompilations.
func (r *CompileResult) tuneInterfaceBuffers(link netlink.Link) {
	name := link.Attrs().Name
	if r.ethtoolApplied["buffers:"+name] {
		return
	}

	const desiredTxQLen = 10000
	if link.Attrs().TxQLen < desiredTxQLen {
		if err := netlink.LinkSetTxQLen(link, desiredTxQLen); err != nil {
			slog.Debug("failed to set txqueuelen", "interface", name, "err", err)
		}
	}

	// Increase ring buffers via ethtool -G. Query current/max first.
	out, err := runEthtool("-g", name)
	if err != nil {
		// A failed ring query does not prevent RSS programming. No subsequent
		// ethtool -G reset can erase this key because the query failed.
		r.applyAndRecordRSSHashKey(link)
		r.ethtoolApplied["buffers:"+name] = true
		return
	}

	maxTX, curTX := parseRingParams(string(out))
	if maxTX > 0 && curTX < maxTX {
		if out, err := runEthtool("-G", name,
			"tx", strconv.Itoa(maxTX),
			"rx", strconv.Itoa(maxTX),
		); err != nil {
			slog.Debug("failed to increase ring buffers",
				"interface", name, "err", fmt.Sprintf("%v: %s", err, strings.TrimSpace(string(out))))
		} else {
			slog.Info("increased ring buffers",
				"interface", name, "tx", maxTX)
		}
	}

	// Enable RPS on all RX queues to spread softirq processing across CPUs.
	// Without this, generic XDP redirect concentrates TX on whichever CPU
	// received the packet, causing ksoftirqd imbalance.
	numCPU := runtime.NumCPU()
	cpuMask := allCPUMask(numCPU)
	// Global RFS flow table (set once, idempotent).
	os.WriteFile("/proc/sys/net/core/rps_sock_flow_entries", []byte("32768"), 0644)
	rxQueues, _ := filepath.Glob(fmt.Sprintf("/sys/class/net/%s/queues/rx-*/rps_cpus", name))
	for _, path := range rxQueues {
		os.WriteFile(path, []byte(cpuMask), 0644)
	}
	// Set per-queue flow count for RFS (Receive Flow Steering) consistent hashing.
	flowCnt := 32768 / max(len(rxQueues), 1)
	for _, path := range rxQueues {
		fcPath := strings.Replace(path, "rps_cpus", "rps_flow_cnt", 1)
		os.WriteFile(fcPath, []byte(strconv.Itoa(flowCnt)), 0644)
	}

	// Enable XPS: pin each TX queue to its corresponding CPU for locality.
	txQueues, _ := filepath.Glob(fmt.Sprintf("/sys/class/net/%s/queues/tx-*/xps_cpus", name))
	for i, path := range txQueues {
		cpu := i % numCPU
		os.WriteFile(path, []byte(singleCPUMask(cpu)), 0644)
	}

	// Set RSS hash key for better queue distribution with AF_XDP.
	// The default Toeplitz hash key can concentrate flows with similar
	// 5-tuples onto the same queues. This key provides better spread.
	r.applyAndRecordRSSHashKey(link)

	r.ethtoolApplied["buffers:"+name] = true
}

// applyAndRecordRSSHashKey programs the per-boot Toeplitz RSS key on eligible
// data interfaces and records the interface's current ifindex + key on the
// CompileResult so the link watcher can re-apply the same key after a VF reset
// or driver reload (#19097).
func (r *CompileResult) applyAndRecordRSSHashKey(link netlink.Link) {
	if !isRSSHashKeyLink(link) {
		return
	}
	attrs := link.Attrs()
	key, err := rssHashKeyForBoot()
	if err != nil {
		slog.Warn("failed to generate per-boot RSS hash key",
			"interface", attrs.Name, "err", err)
		return
	}
	out, err := applyRSSHashKeyWithKey(attrs.Name, key)
	transientErr := false
	if err != nil {
		slog.Debug("failed to set RSS hash key",
			"interface", attrs.Name, "err", fmt.Sprintf("%v: %s", err, strings.TrimSpace(string(out))))
		if isRSSUnsupported(out, err) {
			return
		}
		transientErr = true
	}
	if attrs.Index > 0 && isRSSHashKeyTrackableLink(link) {
		if r.rssHashKeyIfaces == nil {
			r.rssHashKeyIfaces = make(map[string]int)
		}
		r.rssHashKeyIfaces[attrs.Name] = attrs.Index
		if transientErr {
			if r.rssHashKeyPending == nil {
				r.rssHashKeyPending = make(map[string]bool)
			}
			r.rssHashKeyPending[attrs.Name] = true
		}
		r.rssHashKey = key
		r.rssHashKeySet = true
	}
}

// configureRSSHashKey sets the per-boot Toeplitz key via ethtool -X. Sharing a
// CSPRNG key across interfaces keeps each box's tuple-to-worker mapping stable
// for the whole boot (#19072) without exposing a fleet-wide precomputable key.
// It runs on every CompileConfig, so it also puts this boot's key back over a
// key set by hand.
func configureRSSHashKey(name string) {
	key, err := rssHashKeyForBoot()
	if err != nil {
		slog.Warn("failed to generate per-boot RSS hash key",
			"interface", name, "err", err)
		return
	}
	configureRSSHashKeyWithKey(name, key)
}

// configureRSSHashKeyWithKey is the deterministic seam for tests: production
// always supplies rssHashKeyForBoot(), while tests can pin known tuples/key
// vectors without making the deployed RSS key predictable.
func configureRSSHashKeyWithKey(name string, key [rssHashKeySize]byte) {
	out, err := applyRSSHashKeyWithKey(name, key)
	if err != nil {
		slog.Debug("failed to set RSS hash key",
			"interface", name, "err", fmt.Sprintf("%v: %s", err, strings.TrimSpace(string(out))))
	}
}

// parseRingParams extracts max and current TX ring sizes from ethtool -g output.
func parseRingParams(output string) (maxTX, curTX int) {
	lines := strings.Split(output, "\n")
	inMax := false
	inCur := false
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Pre-set maximums:") {
			inMax = true
			inCur = false
			continue
		}
		if strings.HasPrefix(line, "Current hardware settings:") {
			inCur = true
			inMax = false
			continue
		}
		if strings.HasPrefix(line, "TX:") {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				val, _ := strconv.Atoi(parts[1])
				if inMax {
					maxTX = val
				} else if inCur {
					curTX = val
				}
			}
		}
	}
	return
}

// mirrorKernelName resolves a port-mirroring interface reference to the
// kernel device name (#15651). A plain LinuxIfName only slash-translates,
// so a Junos unit ref (`ge-0/0/0.0`) names no device, a VLAN unit names
// the parent instead of its `<parent>.<vid>` child, and a RETH ref names
// the logical interface instead of its member. resolveInterfaceRef
// supplies the physical base; a tagged unit's child is that base plus the
// VLAN id, mirroring how the zone/filter phases name the same device.
// ResolveKernelIfName covers the spellings resolveInterfaceRef declines
// (per-unit tunnels, secure tunnels, IRB).
func mirrorKernelName(cfg *config.Config, ref string) string {
	physName, _, _, vlanID := resolveInterfaceRef(ref, cfg)
	if vlanID > 0 {
		return fmt.Sprintf("%s.%d", physName, vlanID)
	}
	if resolved := cfg.ResolveKernelIfName(ref); resolved != "" {
		// Prefer the config resolver when it names a dotted unit/tunnel
		// device the bare physName cannot express (e.g. a per-unit tunnel
		// `gr-0-0-0u1` or a VLAN child spelled by unit number).
		if resolved != physName && physName != "" && strings.HasPrefix(resolved, physName+".") {
			return resolved
		}
		if physName == "" {
			return resolved
		}
	}
	if physName != "" {
		return physName
	}
	return cfg.ResolveKernelIfName(ref)
}

// compilePortMirroring populates the mirror_config BPF map from
// forwarding-options { port-mirroring { instance ... } }.
func compilePortMirroring(dp DataPlane, cfg *config.Config, result *CompileResult) error {
	dp.ClearMirrorConfigs()

	pm := cfg.ForwardingOptions.PortMirroring
	if pm == nil || len(pm.Instances) == 0 {
		return nil
	}

	for name, inst := range pm.Instances {
		if inst.Output == "" {
			slog.Warn("port-mirroring instance has no output interface", "name", name)
			continue
		}

		outIface, err := result.cachedInterfaceByName(mirrorKernelName(cfg, inst.Output))
		if err != nil {
			slog.Warn("port-mirroring output interface not found",
				"name", name, "interface", inst.Output, "err", err)
			continue
		}

		rate := uint32(inst.InputRate)

		for _, inputIface := range inst.Input {
			inIface, err := result.cachedInterfaceByName(mirrorKernelName(cfg, inputIface))
			if err != nil {
				slog.Warn("port-mirroring input interface not found",
					"name", name, "interface", inputIface, "err", err)
				continue
			}

			if err := dp.SetMirrorConfig(inIface.Index, outIface.Index, rate); err != nil {
				return fmt.Errorf("set mirror config for %s: %w", inputIface, err)
			}

			slog.Info("port-mirroring compiled",
				"instance", name,
				"input", inputIface,
				"output", inst.Output,
				"rate", rate)
		}
	}

	return nil
}

// isVirtualRethMAC returns true if the MAC matches the virtual RETH pattern (02:bf:72:...).
func isVirtualRethMAC(mac net.HardwareAddr) bool {
	return len(mac) == 6 && mac[0] == 0x02 && mac[1] == 0xbf && mac[2] == 0x72
}

// getPermAddr returns the permanent (factory) MAC address for an interface
// via netlink IFLA_PERM_ADDRESS. Uses the compile-pass cache when available.
func getPermAddr(ifName string, result *CompileResult) string {
	var link netlink.Link
	var err error
	if result != nil {
		link, err = result.cachedLinkByName(ifName)
	} else {
		link, err = netlink.LinkByName(ifName)
	}
	if err != nil {
		return ""
	}
	perm := link.Attrs().PermHWAddr
	if len(perm) == 0 {
		return ""
	}
	return perm.String()
}

// findInterfaceByMAC returns the unique interface with mac, excluding names
// already assigned to configured RETH members. A count greater than one is
// ambiguous and must not be resolved by host interface enumeration order.
func findInterfaceByMAC(mac net.HardwareAddr, ifaces []net.Interface,
	excludedNames map[string]struct{}) (*net.Interface, int) {
	var found *net.Interface
	matches := 0
	for i := range ifaces {
		if _, excluded := excludedNames[ifaces[i].Name]; excluded {
			continue
		}
		if bytes.Equal(ifaces[i].HardwareAddr, mac) {
			found = &ifaces[i]
			matches++
		}
	}
	return found, matches
}

func findRethMemberByMAC(expectedMAC, legacyMAC net.HardwareAddr,
	ifaces []net.Interface, excludedNames map[string]struct{}) *net.Interface {
	found, matches := findInterfaceByMAC(expectedMAC, ifaces, excludedNames)
	if matches > 1 {
		slog.Warn("skipping ambiguous indexed-MAC RETH member recovery",
			"mac", expectedMAC, "matches", matches)
		return nil
	}
	if found != nil || bytes.Equal(expectedMAC, legacyMAC) {
		return found
	}
	found, matches = findInterfaceByMAC(legacyMAC, ifaces, excludedNames)
	if matches > 1 {
		slog.Warn("skipping ambiguous legacy-MAC RETH member recovery",
			"mac", legacyMAC, "matches", matches)
		return nil
	}
	return found
}

// readOriginalNameFromLink reads the OriginalName= value from an existing
// .link file for the given interface. Preserves previously-written kernel
// names across DHCP recompiles.
func readOriginalNameFromLink(ifName string) string {
	path := fmt.Sprintf("/etc/systemd/network/10-xpf-%s.link", ifName)
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "OriginalName=") {
			return strings.TrimPrefix(line, "OriginalName=")
		}
	}
	return ""
}

// getOriginalKernelName returns the predictable kernel name (e.g. enp9s0f0)
// for a renamed interface. Tries altnames first, then derives from PCI sysfs.
// Uses the compile-pass cache when available.
// originalKernelNameFn is the seam for getOriginalKernelName. It exists so a
// test can bind the PRODUCTION CALL SITE (compiler_iface.go's networkd
// `.link` generation) rather than only the helper: a test that exercises the
// helper while production bypasses it proves nothing, and #7420's own merge
// gate used exactly this shape — bypassing the production call while leaving
// the callee intact must RED (#7426).
var originalKernelNameFn = getOriginalKernelName

func getOriginalKernelName(ifName string, result *CompileResult) string {
	var link netlink.Link
	var err error
	if result != nil {
		link, err = result.cachedLinkByName(ifName)
	} else {
		link, err = netlink.LinkByName(ifName)
	}
	if err != nil {
		return ""
	}
	// #7426: the altname ORDER and the PCI derivation both come from
	// pkg/netname now. This copy took the first altname matching any of four
	// prefixes, in whatever order the kernel listed them — a coin flip on a NIC
	// carrying several at once — and its PCI fallback had no domain handling
	// and parsed the function base 10. The daemon copy had the ordering and the
	// domain but under-emitted the `f0` suffix this copy got right in #4795.
	// Two copies wrong in opposite directions on the same field is what makes
	// this single-source rather than agreement-test material.
	if name := netname.FromAltNames(link.Attrs().AltNames); name != "" {
		return name
	}
	// Derive from PCI device path via sysfs (#17119: the shared
	// netname extractor, so a virtio netdev resolves to its parent PCI
	// function and a non-PCI tail yields "" instead of a basename
	// FromPCIAddr would reject anyway).
	// /sys/class/net/<name>/device -> .../0000:09:00.0
	pciAddr := netname.PCIAddrForNetdev(ifName)
	return netname.FromPCIAddr(pciAddr, netname.Multifunction(pciAddr))
}
