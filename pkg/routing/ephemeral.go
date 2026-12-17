package routing

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	// DefaultEphemeralPreference is the default Junos-style route preference
	// (lower wins) assigned to ephemeral RIB sources when none is specified.
	// Static routes (5) and OSPF (10) outrank it; BGP (170) yields to it by default.
	DefaultEphemeralPreference = 150

	// MinEphemeralTTL and MaxEphemeralTTL bound operator-supplied lease TTLs.
	MinEphemeralTTL = 5 * time.Second
	MaxEphemeralTTL = 3600 * time.Second

	// RTProtoEphemeral is the dedicated Linux rtnetlink protocol number
	// (0x59, registered in config.RouteProtocolEphemeral) stamped on kernel
	// routes programmed by the ephemeral RIB so they never collide with
	// kernel, static, or FRR/BGP-owned routes (RTPROT_BGP is 186).
	RTProtoEphemeral = config.RouteProtocolEphemeral

	// DefaultEphemeralMaxSources and DefaultEphemeralMaxRoutes bound memory
	// and FIB fanout from external ephemeral RIB controllers.
	DefaultEphemeralMaxSources = 64
	DefaultEphemeralMaxRoutes  = 10000

	// MaxEphemeralNextHopWeight bounds Linux ECMP RTA_MULTIPATH Hops (uint8+1).
	MaxEphemeralNextHopWeight = 256

	defaultEphemeralSweepInterval = time.Second
	maxEphemeralSourceNameLen     = 64
)

var (
	// ErrEphemeralSourceNotFound is returned when operating on an unregistered source.
	ErrEphemeralSourceNotFound = errors.New("ephemeral RIB source not found")
	// ErrEphemeralSourceInvalid is returned for reserved or malformed source names.
	ErrEphemeralSourceInvalid = errors.New("invalid ephemeral RIB source name")
	// ErrEphemeralSourceDaemonOwned is returned when an external API client
	// attempts to register, renew, mutate, or withdraw a daemon-owned source (#20355).
	ErrEphemeralSourceDaemonOwned = errors.New("ephemeral RIB source is daemon-owned")
	// ErrEphemeralCapacityExceeded is returned when source or total route limits are reached.
	ErrEphemeralCapacityExceeded = errors.New("ephemeral RIB capacity limit exceeded")
	// ErrEphemeralFIBApply wraps kernel/dataplane FIB programming errors (5xx class).
	ErrEphemeralFIBApply = errors.New("ephemeral RIB FIB apply failed")
	// ErrEphemeralClosed is returned when mutating a closed EphemeralRIB.
	ErrEphemeralClosed = errors.New("ephemeral RIB is closed")
)

var reservedEphemeralSources = map[string]bool{
	"static":    true,
	"direct":    true,
	"connected": true,
	"local":     true,
	"kernel":    true,
	"frr":       true,
	"bgp":       true,
	"ospf":      true,
}

// ValidateEphemeralSourceName enforces a safe, non-reserved identifier for
// ephemeral RIB route sources.
func ValidateEphemeralSourceName(name string) error {
	if name == "" {
		return fmt.Errorf("%w: source name is required", ErrEphemeralSourceInvalid)
	}
	if len(name) > maxEphemeralSourceNameLen {
		return fmt.Errorf("%w: source name %q exceeds %d characters", ErrEphemeralSourceInvalid, name, maxEphemeralSourceNameLen)
	}
	if reservedEphemeralSources[strings.ToLower(name)] {
		return fmt.Errorf("%w: source name %q is reserved", ErrEphemeralSourceInvalid, name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return fmt.Errorf("%w: source name %q contains disallowed character %q", ErrEphemeralSourceInvalid, name, c)
		}
	}
	if name == "." || name == ".." {
		return fmt.Errorf("%w: source name %q is reserved", ErrEphemeralSourceInvalid, name)
	}
	return nil
}

// IsDaemonOwnedEphemeralSource reports whether name belongs to an internal
// daemon-managed producer (CNI pod routing or Tailscale) that external API
// clients must not register, re-lease, mutate, or withdraw (#20355).
func IsDaemonOwnedEphemeralSource(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	return lower == "xpf-cni" || strings.HasPrefix(lower, "tailscale-")
}

// ValidateExternalEphemeralSourceName validates a source name supplied by an
// external API client, rejecting both reserved routing-protocol names and
// daemon-owned internal producer names (#20355).
func ValidateExternalEphemeralSourceName(name string) error {
	if err := ValidateEphemeralSourceName(name); err != nil {
		return err
	}
	if IsDaemonOwnedEphemeralSource(name) {
		return fmt.Errorf("%w: %q", ErrEphemeralSourceDaemonOwned, name)
	}
	return nil
}

// EphemeralNextHop describes one forwarding path of an ephemeral route.
type EphemeralNextHop struct {
	Address   netip.Addr
	Interface string
	Weight    uint16 // 0 or 1 = equal-cost ECMP weight 1; max MaxEphemeralNextHopWeight (256)
}

// EphemeralRoute is one route submitted by an external ephemeral RIB source.
type EphemeralRoute struct {
	Table      string // "" or "main" / "inet.0" / "inet6.0" -> main table; else VRF/table name
	Prefix     netip.Prefix
	NextHops   []EphemeralNextHop
	Discard    bool
	Preference int // 0 = inherit source preference; else 1..255 (lower wins)
	Metric     uint32
	Tag        uint32
}

// EphemeralSource is a snapshot of one registered external route source.
type EphemeralSource struct {
	Name       string
	Preference int
	TTL        time.Duration
	ExpiresAt  time.Time
	UpdatedAt  time.Time
	RouteCount int
}

// EphemeralRouteCandidate represents one source's route stored in the ephemeral
// RIB, annotated with whether it is the currently selected active winner.
type EphemeralRouteCandidate struct {
	Source     string
	Table      string
	TableID    int
	Prefix     netip.Prefix
	NextHops   []EphemeralNextHop
	Discard    bool
	Preference int
	Metric     uint32
	Tag        uint32
	Active     bool
	// explicitPreference records whether Preference was explicitly set per-route
	// rather than inherited from the source's default preference.
	explicitPreference bool
}

// EphemeralOpKind describes a FIB mutation emitted by the ephemeral RIB.
type EphemeralOpKind string

const (
	EphemeralOpInstall  EphemeralOpKind = "install"
	EphemeralOpWithdraw EphemeralOpKind = "withdraw"
)

// EphemeralFIBOp is one atomic FIB install or withdraw generated when the
// winning ephemeral route for (TableID, Prefix) changes.
type EphemeralFIBOp struct {
	Kind    EphemeralOpKind
	Table   string
	TableID int
	Route   EphemeralRouteCandidate
}

// EphemeralApplySummary summarizes the result of a route upsert or sync.
type EphemeralApplySummary struct {
	Source     string
	Installed  int
	Withdrawn  int
	RouteCount int
	ExpiresAt  time.Time
}

// EphemeralFIBApplier programs winning ephemeral RIB deltas into a dataplane
// or kernel FIB.
type EphemeralFIBApplier interface {
	ApplyEphemeralRoute(op EphemeralFIBOp) error
}

// EphemeralFIBApplierFunc adapts a function to EphemeralFIBApplier.
type EphemeralFIBApplierFunc func(op EphemeralFIBOp) error

func (f EphemeralFIBApplierFunc) ApplyEphemeralRoute(op EphemeralFIBOp) error {
	return f(op)
}

// EphemeralTableResolver resolves a table / VRF name to a Linux routing table ID.
type EphemeralTableResolver func(table string) (int, error)

// EphemeralRIBOptions configures NewEphemeralRIB.
type EphemeralRIBOptions struct {
	MinTTL        time.Duration
	MaxTTL        time.Duration
	MaxSources    int
	MaxRoutes     int
	SweepInterval time.Duration
	Now           func() time.Time
	TableResolver EphemeralTableResolver
	Applier       EphemeralFIBApplier
	OnChange      func(source string, ops []EphemeralFIBOp)
}

// ephRouteKey canonically identifies a destination by resolved Linux TableID
// and masked Prefix so aliases like "main", "inet.0", "254" or "vrf-blue" and
// "vrf-blue.inet.0" always arbitrate against one another cleanly.
type ephRouteKey struct {
	tableID int
	prefix  netip.Prefix
}

type ephSourceState struct {
	name       string
	preference int
	ttl        time.Duration
	expiresAt  time.Time
	updatedAt  time.Time
	routes     map[ephRouteKey]*EphemeralRouteCandidate
}

// EphemeralRIB is an in-memory, non-persistent, TTL-leased routing information
// base for external dynamic route controllers. Routes are merged by
// deterministic preference/metric/source tie-breaking and programmed as minimal
// FIB deltas; if a source stops renewing its lease before TTL expiry, all its
// routes are automatically withdrawn.
type EphemeralRIB struct {
	// applyMu serializes all state+FIB mutation transactions (including lease
	// expiry and Close) so FIB ops never execute out of order across goroutines.
	// Lock ordering: applyMu -> mu (never reversed).
	applyMu sync.Mutex
	mu      sync.Mutex

	minTTL        time.Duration
	maxTTL        time.Duration
	maxSources    int
	maxRoutes     int
	sweepInterval time.Duration
	nowFn         func() time.Time
	tableResolver EphemeralTableResolver
	applier       EphemeralFIBApplier
	onChange      func(source string, ops []EphemeralFIBOp)

	sources map[string]*ephSourceState
	// byKey indexes all candidates for a (tableID, prefix) by source name.
	byKey map[ephRouteKey]map[string]*EphemeralRouteCandidate
	// winners holds the currently confirmed active FIB winner per (tableID, prefix).
	winners map[ephRouteKey]EphemeralRouteCandidate
	// programmed holds the exact route currently confirmed installed in the
	// FIB/applier per (tableID, prefix). Updated op-by-op only as individual
	// applier calls succeed (#19594).
	programmed map[ephRouteKey]EphemeralRouteCandidate
	// dirty records keys whose programmed FIB state diverges from desired RIB
	// state due to a failed rollback compensation or expiry reconciliation.
	dirty map[ephRouteKey]*ephRepairEntry
	// residualDirty tracks exact (tableID, prefix, priority) startup residual
	// routes whose withdrawal failed transiently, preserving multiple or
	// out-of-band priorities independently of r.programmed (#19596).
	residualDirty map[ephResidualKey]*ephRepairEntry
	// residualSweepDirty tracks address families (FAMILY_V4 / FAMILY_V6) whose
	// startup residual route dump failed and must be retried by the reaper (#20276).
	residualSweepDirty map[int]*ephRepairEntry
	// kernelVerifyFull tracks per-family full readback requests (e.g. after a
	// route-listener gap/overflow) with bounded retry on dump failure (#20055/#20769).
	kernelVerifyFull map[int]*ephVerifyEntry
	// kernelVerifyKeys coalesces per-key RTM_DELROUTE events so a burst of
	// deletes performs one kernel dump per touched family per batch (#20796).
	kernelVerifyKeys map[ephRouteKey]*ephVerifyEntry
	kernelVerifyGen  uint64
	verifyKick       chan struct{}

	closed       bool
	shuttingDown bool
	closeDone    chan struct{}
	closeErr     error
	stopCh       chan struct{}
	loopDone     chan struct{}
}

// NewEphemeralRIB constructs a new ephemeral RIB manager.
func NewEphemeralRIB(opts EphemeralRIBOptions) *EphemeralRIB {
	minTTL := opts.MinTTL
	if minTTL <= 0 {
		minTTL = MinEphemeralTTL
	}
	maxTTL := opts.MaxTTL
	if maxTTL <= 0 {
		maxTTL = MaxEphemeralTTL
	}
	maxSources := opts.MaxSources
	if maxSources <= 0 {
		maxSources = DefaultEphemeralMaxSources
	}
	maxRoutes := opts.MaxRoutes
	if maxRoutes <= 0 {
		maxRoutes = DefaultEphemeralMaxRoutes
	}
	sweep := opts.SweepInterval
	if sweep <= 0 {
		sweep = defaultEphemeralSweepInterval
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	resolver := opts.TableResolver
	if resolver == nil {
		resolver = DefaultEphemeralTableResolver
	}
	return &EphemeralRIB{
		minTTL:             minTTL,
		maxTTL:             maxTTL,
		maxSources:         maxSources,
		maxRoutes:          maxRoutes,
		sweepInterval:      sweep,
		nowFn:              nowFn,
		tableResolver:      resolver,
		applier:            opts.Applier,
		onChange:           opts.OnChange,
		sources:            make(map[string]*ephSourceState),
		byKey:              make(map[ephRouteKey]map[string]*EphemeralRouteCandidate),
		winners:            make(map[ephRouteKey]EphemeralRouteCandidate),
		programmed:         make(map[ephRouteKey]EphemeralRouteCandidate),
		dirty:              make(map[ephRouteKey]*ephRepairEntry),
		residualDirty:      make(map[ephResidualKey]*ephRepairEntry),
		residualSweepDirty: make(map[int]*ephRepairEntry),
		kernelVerifyFull:   make(map[int]*ephVerifyEntry),
		kernelVerifyKeys:   make(map[ephRouteKey]*ephVerifyEntry),
		verifyKick:         make(chan struct{}, 1),
	}
}

// reservedKernelTableIDs lists kernel/management routing tables that external
// ephemeral RIB controllers may never program into.
func isReservedEphemeralTableID(id int) bool {
	switch id {
	case unix.RT_TABLE_UNSPEC, unix.RT_TABLE_DEFAULT, unix.RT_TABLE_LOCAL, 999:
		return true
	default:
		return id <= 0 || id > 0x7fffffff
	}
}

// DefaultEphemeralTableResolver resolves standard table aliases and numeric
// table IDs to Linux rtnetlink table IDs, rejecting reserved kernel/management
// tables (0, 253 default, 255 local, 999 mgmt VRF).
func DefaultEphemeralTableResolver(table string) (int, error) {
	t := strings.TrimSpace(table)
	switch t {
	case "", "main", "inet.0", "inet6.0", "default":
		return unix.RT_TABLE_MAIN, nil
	}
	if id, err := strconv.Atoi(t); err == nil {
		if isReservedEphemeralTableID(id) {
			return 0, fmt.Errorf("routing table id %d is reserved", id)
		}
		return id, nil
	}
	return 0, fmt.Errorf("unknown routing table/VRF %q", table)
}

func normalizeEphemeralTable(table string) string {
	t := strings.TrimSpace(table)
	switch t {
	case "", "main", "default", "inet.0", "inet6.0", "254":
		return "main"
	default:
		return t
	}
}

// EphemeralRoutePriority maps a route's Junos-style Preference (1..255, lower
// wins) and Metric into a strictly non-zero Linux kernel route priority
// (>= 1000) so ephemeral routes never use priority 0 (which would clobber
// kernel connected/static routes) and preserve preference ordering in the FIB.
func EphemeralRoutePriority(preference int, metric uint32) int {
	if preference < 1 {
		preference = DefaultEphemeralPreference
	}
	if preference > 255 {
		preference = 255
	}
	m := int(metric)
	if m < 0 || m > 999 {
		m = 999
	}
	return preference*1000 + m
}

// EphemeralPreferenceFromPriority decodes the Junos-style route preference
// (1..255) encoded by EphemeralRoutePriority into a Linux kernel route priority
// (preference*1000 + metric). Returns (0, false) when priority lies outside the
// [1000, 255999] ephemeral priority band.
func EphemeralPreferenceFromPriority(priority int) (int, bool) {
	if priority < 1000 || priority > 255999 {
		return 0, false
	}
	return priority / 1000, true
}

// SetFIBApplier replaces the FIB applier callback.
func (r *EphemeralRIB) SetFIBApplier(applier EphemeralFIBApplier) {
	r.applyMu.Lock()
	defer r.applyMu.Unlock()
	r.mu.Lock()
	r.applier = applier
	r.mu.Unlock()
}

// HasApplier reports whether the ephemeral RIB is backed by a usable FIB
// applier (#19597). A *netlinkEphemeralApplier with a nil handle is treated as
// unavailable.
func (r *EphemeralRIB) HasApplier() bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.applier == nil {
		return false
	}
	if nl, ok := r.applier.(*netlinkEphemeralApplier); ok {
		return nl != nil && nl.handle != nil
	}
	return true
}

// SetTableResolver replaces the VRF/table-name to Linux table-ID resolver.
func (r *EphemeralRIB) SetTableResolver(resolver EphemeralTableResolver) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if resolver == nil {
		r.tableResolver = DefaultEphemeralTableResolver
	} else {
		r.tableResolver = resolver
	}
}

// SetOnChange registers a notification callback invoked after FIB ops settle.
func (r *EphemeralRIB) SetOnChange(fn func(source string, ops []EphemeralFIBOp)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onChange = fn
}

// BeginShutdown non-blockingly fences all subsequent ephemeral RIB mutations
// and lease-reaper sweeps with ErrEphemeralClosed so no new API mutations or
// fallback installs can run while the daemon drains listeners ahead of Close
// (#19596).
func (r *EphemeralRIB) BeginShutdown() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.shuttingDown = true
	stop := r.stopCh
	r.stopCh = nil
	r.mu.Unlock()
	if stop != nil {
		close(stop)
	}
}

// Close stops the background lease expiration goroutine and withdraws all
// currently installed ephemeral FIB routes so no orphaned kernel routes survive
// daemon shutdown.
func (r *EphemeralRIB) Close() {
	_ = r.CloseWithError()
}

// CloseWithError stops the background lease expiration goroutine, withdraws all
// programmed and residual ephemeral FIB routes, and returns any netlink
// withdrawal errors aggregated across keys (#19596). Concurrent callers block
// until the active close completes and observe the same result.
func (r *EphemeralRIB) CloseWithError() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	if r.closed {
		done := r.closeDone
		r.mu.Unlock()
		if done != nil {
			<-done
		}
		r.mu.Lock()
		err := r.closeErr
		r.mu.Unlock()
		return err
	}
	r.closed = true
	r.shuttingDown = true
	closeDone := make(chan struct{})
	r.closeDone = closeDone
	stop := r.stopCh
	done := r.loopDone
	r.stopCh = nil
	r.loopDone = nil
	r.mu.Unlock()

	var closeErr error
	defer func() {
		r.mu.Lock()
		r.closeErr = closeErr
		r.mu.Unlock()
		close(closeDone)
	}()

	if stop != nil {
		close(stop)
	}
	if done != nil {
		<-done
	}

	var (
		onChange func(string, []EphemeralFIBOp)
		ops      []EphemeralFIBOp
	)
	func() {
		r.applyMu.Lock()
		defer r.applyMu.Unlock()

		r.mu.Lock()
		keys := make([]ephRouteKey, 0, len(r.programmed))
		for k := range r.programmed {
			keys = append(keys, k)
		}
		sortRouteKeys(keys)
		for _, k := range keys {
			w := cloneCandidate(r.programmed[k])
			w.Active = false
			ops = append(ops, EphemeralFIBOp{
				Kind:    EphemeralOpWithdraw,
				Table:   w.Table,
				TableID: w.TableID,
				Route:   w,
			})
		}
		residuals := make([]ephemeralResidualRoute, 0, len(r.residualDirty))
		for rk := range r.residualDirty {
			residuals = append(residuals, ephemeralResidualRoute{
				tableID:  rk.tableID,
				prefix:   rk.prefix,
				priority: rk.priority,
			})
		}
		sortResidualRoutes(residuals)
		unsweptFamilies := make([]int, 0, len(r.residualSweepDirty))
		for fam := range r.residualSweepDirty {
			unsweptFamilies = append(unsweptFamilies, fam)
		}
		sort.Ints(unsweptFamilies)
		r.sources = make(map[string]*ephSourceState)
		r.byKey = make(map[ephRouteKey]map[string]*EphemeralRouteCandidate)
		r.winners = make(map[ephRouteKey]EphemeralRouteCandidate)
		r.programmed = make(map[ephRouteKey]EphemeralRouteCandidate)
		r.dirty = make(map[ephRouteKey]*ephRepairEntry)
		r.residualDirty = make(map[ephResidualKey]*ephRepairEntry)
		r.residualSweepDirty = make(map[int]*ephRepairEntry)
		applier := r.applier
		onChange = r.onChange
		r.mu.Unlock()

		closeErr = applyFIBOps(applier, ops)
		if residualApplier, ok := applier.(ephemeralResidualApplier); ok {
			for _, rt := range residuals {
				if err := residualApplier.deleteResidualEphemeralRoute(rt); err != nil {
					closeErr = errors.Join(closeErr, fmt.Errorf("%w: %w", ErrEphemeralFIBApply, err))
				} else {
					ops = append(ops, residualWithdrawOp(rt))
				}
			}
			for _, fam := range unsweptFamilies {
				routes, err := residualApplier.listResidualEphemeralRoutesByFamily(fam)
				if err != nil {
					closeErr = errors.Join(closeErr, fmt.Errorf("%w: %w", ErrEphemeralFIBApply, err))
					continue
				}
				for _, rt := range routes {
					if err := residualApplier.deleteResidualEphemeralRoute(rt); err != nil {
						closeErr = errors.Join(closeErr, fmt.Errorf("%w: %w", ErrEphemeralFIBApply, err))
					} else {
						ops = append(ops, residualWithdrawOp(rt))
					}
				}
			}
		}
	}()

	if onChange != nil && len(ops) > 0 {
		onChange("shutdown", ops)
	}
	return closeErr
}

func (r *EphemeralRIB) ensureReaperLocked() {
	if r.closed || r.shuttingDown || r.stopCh != nil {
		return
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	r.stopCh = stop
	r.loopDone = done
	interval := r.sweepInterval
	kickCh := r.verifyKick
	go func() {
		defer close(done)
		t := time.NewTicker(interval)
		defer t.Stop()
		var debounceCh <-chan time.Time
		var debounceTimer *time.Timer
		defer func() {
			if debounceTimer != nil {
				debounceTimer.Stop()
			}
		}()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				r.ExpireNow(r.nowFn())
			case <-kickCh:
				// Coalesce bursty RTM_DELROUTE callbacks over a short window
				// in live runs; skip background kick when sweepInterval is long
				// (deterministic test clocks drive ExpireNow directly).
				if interval > 10*time.Second {
					continue
				}
				d := 50 * time.Millisecond
				if interval > 0 && interval < d {
					d = interval
				}
				if debounceTimer == nil {
					debounceTimer = time.NewTimer(d)
					debounceCh = debounceTimer.C
				}
			case <-debounceCh:
				debounceTimer = nil
				debounceCh = nil
				r.ExpireNow(r.nowFn())
			}
		}
	}()
}

// stateSnapshot captures a deep copy of RIB maps so a failed FIB apply rolls
// back in-memory state cleanly without leaving RIB and FIB out of sync.
type ribStateSnapshot struct {
	sources map[string]*ephSourceState
	byKey   map[ephRouteKey]map[string]*EphemeralRouteCandidate
	winners map[ephRouteKey]EphemeralRouteCandidate
}

func (r *EphemeralRIB) snapshotLocked() ribStateSnapshot {
	snap := ribStateSnapshot{
		sources: make(map[string]*ephSourceState, len(r.sources)),
		byKey:   make(map[ephRouteKey]map[string]*EphemeralRouteCandidate, len(r.byKey)),
		winners: make(map[ephRouteKey]EphemeralRouteCandidate, len(r.winners)),
	}
	for name, s := range r.sources {
		sc := &ephSourceState{
			name:       s.name,
			preference: s.preference,
			ttl:        s.ttl,
			expiresAt:  s.expiresAt,
			updatedAt:  s.updatedAt,
			routes:     make(map[ephRouteKey]*EphemeralRouteCandidate, len(s.routes)),
		}
		for k, c := range s.routes {
			cc := cloneCandidate(*c)
			sc.routes[k] = &cc
			if snap.byKey[k] == nil {
				snap.byKey[k] = make(map[string]*EphemeralRouteCandidate)
			}
			snap.byKey[k][name] = &cc
		}
		snap.sources[name] = sc
	}
	for k, w := range r.winners {
		snap.winners[k] = cloneCandidate(w)
	}
	return snap
}

func (r *EphemeralRIB) restoreLocked(snap ribStateSnapshot) {
	r.sources = snap.sources
	r.byKey = snap.byKey
	r.winners = snap.winners
}

func (r *EphemeralRIB) totalRouteCountLocked() int {
	total := 0
	for _, s := range r.sources {
		total += len(s.routes)
	}
	for k := range r.programmed {
		if len(r.byKey[k]) == 0 {
			total++
		}
	}
	total += len(r.residualDirty)
	return total
}

// RegisterSource creates or updates an ephemeral route source and refreshes its
// lease deadline. Changing preference immediately re-evaluates best paths for
// routes that inherit the source preference (preserving explicit per-route
// preference overrides).
func (r *EphemeralRIB) RegisterSource(name string, preference int, ttl time.Duration) (EphemeralSource, error) {
	if err := ValidateEphemeralSourceName(name); err != nil {
		return EphemeralSource{}, err
	}
	if preference == 0 {
		preference = DefaultEphemeralPreference
	}
	if preference < 1 || preference > 255 {
		return EphemeralSource{}, fmt.Errorf("preference %d out of range (1..255)", preference)
	}
	if ttl < r.minTTL || ttl > r.maxTTL {
		return EphemeralSource{}, fmt.Errorf("ttl %s out of range (%s..%s)", ttl, r.minTTL, r.maxTTL)
	}

	var (
		notifyFn  func(string, []EphemeralFIBOp)
		notifyOps []EphemeralFIBOp
	)
	defer func() {
		if notifyFn != nil && len(notifyOps) > 0 {
			notifyFn(name, notifyOps)
		}
	}()

	r.applyMu.Lock()
	defer r.applyMu.Unlock()

	r.mu.Lock()
	if r.closed || r.shuttingDown {
		r.mu.Unlock()
		return EphemeralSource{}, ErrEphemeralClosed
	}
	if r.sources[name] == nil && len(r.sources) >= r.maxSources {
		r.mu.Unlock()
		return EphemeralSource{}, fmt.Errorf("%w: maximum %d sources reached", ErrEphemeralCapacityExceeded, r.maxSources)
	}

	var rollback *ribStateSnapshot
	if r.applier != nil {
		s := r.snapshotLocked()
		rollback = &s
	}

	now := r.nowFn()
	s := r.sources[name]
	var touched []ephRouteKey
	if s == nil {
		s = &ephSourceState{
			name:       name,
			preference: preference,
			ttl:        ttl,
			updatedAt:  now,
			expiresAt:  now.Add(ttl),
			routes:     make(map[ephRouteKey]*EphemeralRouteCandidate),
		}
		r.sources[name] = s
	} else {
		prefChanged := s.preference != preference
		s.preference = preference
		s.ttl = ttl
		s.updatedAt = now
		s.expiresAt = now.Add(ttl)
		if prefChanged {
			for k, cand := range s.routes {
				if !cand.explicitPreference {
					cand.Preference = preference
					touched = append(touched, k)
				}
			}
		}
	}
	snap := sourceSnapshotLocked(s)
	notifyFn = r.onChange
	if len(touched) == 0 {
		hasRoutes := len(s.routes) > 0
		r.ensureReaperLocked()
		r.mu.Unlock()
		if hasRoutes {
			// Best-effort kernel readback & reinstall for this source's routes
			// on unchanged renewal (#20055). Never fails the lease renewal on
			// transient apply errors (preserves #19594 isolation).
			notifyOps = r.reconcileSourceMissingProgrammed(name, now)
		}
		return snap, nil
	}
	r.mu.Unlock()

	ops, err := r.executeTransaction(name, touched, false, rollback, now)
	notifyOps = ops
	if err != nil {
		return EphemeralSource{}, err
	}

	r.mu.Lock()
	r.ensureReaperLocked()
	r.mu.Unlock()
	return snap, nil
}

// UnregisterSource removes a source and withdraws all routes it installed.
func (r *EphemeralRIB) UnregisterSource(name string) (int, error) {
	var (
		notifyFn  func(string, []EphemeralFIBOp)
		notifyOps []EphemeralFIBOp
	)
	defer func() {
		if notifyFn != nil && len(notifyOps) > 0 {
			notifyFn(name, notifyOps)
		}
	}()

	r.applyMu.Lock()
	defer r.applyMu.Unlock()

	r.mu.Lock()
	if r.closed || r.shuttingDown {
		r.mu.Unlock()
		return 0, ErrEphemeralClosed
	}
	s := r.sources[name]
	if s == nil {
		r.mu.Unlock()
		return 0, fmt.Errorf("%w: %q", ErrEphemeralSourceNotFound, name)
	}
	var rollback *ribStateSnapshot
	if r.applier != nil {
		rs := r.snapshotLocked()
		rollback = &rs
	}
	now := r.nowFn()
	count, touched := r.removeSourceKeysLocked(name, s)
	notifyFn = r.onChange
	r.mu.Unlock()

	ops, err := r.executeTransaction(name, touched, true, rollback, now)
	notifyOps = ops
	if err != nil {
		return 0, err
	}
	return count, nil
}

// UpsertRoutes installs or replaces the supplied routes for source (all-or-nothing
// validation) and refreshes the source's lease.
func (r *EphemeralRIB) UpsertRoutes(source string, routes []EphemeralRoute) (EphemeralApplySummary, error) {
	return r.applyRoutes(source, routes, false)
}

// SyncRoutes declaratively replaces source's entire route set with routes
// (all-or-nothing validation) and refreshes the source's lease.
func (r *EphemeralRIB) SyncRoutes(source string, routes []EphemeralRoute) (EphemeralApplySummary, error) {
	return r.applyRoutes(source, routes, true)
}

func (r *EphemeralRIB) applyRoutes(source string, routes []EphemeralRoute, syncAll bool) (EphemeralApplySummary, error) {
	var (
		notifyFn  func(string, []EphemeralFIBOp)
		notifyOps []EphemeralFIBOp
	)
	defer func() {
		if notifyFn != nil && len(notifyOps) > 0 {
			notifyFn(source, notifyOps)
		}
	}()

	r.applyMu.Lock()
	defer r.applyMu.Unlock()

	r.mu.Lock()
	if r.closed || r.shuttingDown {
		r.mu.Unlock()
		return EphemeralApplySummary{}, ErrEphemeralClosed
	}
	s := r.sources[source]
	if s == nil {
		r.mu.Unlock()
		return EphemeralApplySummary{}, fmt.Errorf("%w: %q (register it first)", ErrEphemeralSourceNotFound, source)
	}

	// Validate entire batch before mutating state (all-or-nothing).
	validated := make(map[ephRouteKey]*EphemeralRouteCandidate, len(routes))
	for _, rt := range routes {
		cand, key, err := r.validateRouteLocked(source, s.preference, rt)
		if err != nil {
			r.mu.Unlock()
			return EphemeralApplySummary{}, err
		}
		validated[key] = cand
	}

	// Enforce total route capacity cap (including orphaned programmed and
	// startup-residual debt) before mutation.
	projectedTotal := r.totalRouteCountLocked()
	if syncAll {
		projectedTotal -= len(s.routes)
		for k := range validated {
			if _, orphan := r.programmed[k]; !orphan || len(r.byKey[k]) > 0 {
				projectedTotal++
			}
		}
	} else {
		for k := range validated {
			if _, exists := s.routes[k]; !exists {
				if _, orphan := r.programmed[k]; !orphan || len(r.byKey[k]) > 0 {
					projectedTotal++
				}
			}
		}
	}
	if projectedTotal > r.maxRoutes {
		r.mu.Unlock()
		return EphemeralApplySummary{}, fmt.Errorf("%w: projected %d routes exceeds maximum %d", ErrEphemeralCapacityExceeded, projectedTotal, r.maxRoutes)
	}

	var rollback *ribStateSnapshot
	if r.applier != nil {
		rs := r.snapshotLocked()
		rollback = &rs
	}

	touchedSet := make(map[ephRouteKey]struct{}, len(validated)+len(s.routes))
	if syncAll {
		for k := range s.routes {
			if _, keep := validated[k]; !keep {
				delete(s.routes, k)
				if m := r.byKey[k]; m != nil {
					delete(m, source)
					if len(m) == 0 {
						delete(r.byKey, k)
					}
				}
				touchedSet[k] = struct{}{}
			}
		}
	}

	for k, cand := range validated {
		s.routes[k] = cand
		if r.byKey[k] == nil {
			r.byKey[k] = make(map[string]*EphemeralRouteCandidate)
		}
		r.byKey[k][source] = cand
		touchedSet[k] = struct{}{}
	}

	now := r.nowFn()
	s.updatedAt = now
	s.expiresAt = now.Add(s.ttl)

	touched := make([]ephRouteKey, 0, len(touchedSet))
	for k := range touchedSet {
		touched = append(touched, k)
	}
	summary := EphemeralApplySummary{
		Source:     source,
		RouteCount: len(s.routes),
		ExpiresAt:  s.expiresAt,
	}
	notifyFn = r.onChange
	r.mu.Unlock()

	r.invalidateMissingKernelRoutesForKeys(touched)
	ops, err := r.executeTransaction(source, touched, syncAll, rollback, now)
	notifyOps = ops
	if err != nil {
		return EphemeralApplySummary{}, err
	}
	for _, op := range ops {
		if op.Kind == EphemeralOpInstall {
			summary.Installed++
		} else {
			summary.Withdrawn++
		}
	}
	return summary, nil
}

// DeleteRoute withdraws a single prefix owned by source and refreshes the lease.
func (r *EphemeralRIB) DeleteRoute(source, table string, prefix netip.Prefix) error {
	if !prefix.IsValid() || prefix.Addr().Is4In6() {
		return errors.New("valid IPv4 or IPv6 prefix is required")
	}

	var (
		notifyFn  func(string, []EphemeralFIBOp)
		notifyOps []EphemeralFIBOp
	)
	defer func() {
		if notifyFn != nil && len(notifyOps) > 0 {
			notifyFn(source, notifyOps)
		}
	}()

	r.applyMu.Lock()
	defer r.applyMu.Unlock()

	r.mu.Lock()
	if r.closed || r.shuttingDown {
		r.mu.Unlock()
		return ErrEphemeralClosed
	}
	s := r.sources[source]
	if s == nil {
		r.mu.Unlock()
		return fmt.Errorf("%w: %q", ErrEphemeralSourceNotFound, source)
	}
	normTable := normalizeEphemeralTable(table)
	tableID, err := r.tableResolver(normTable)
	if err != nil {
		r.mu.Unlock()
		return fmt.Errorf("route %s: %w", prefix.Masked(), err)
	}
	key := ephRouteKey{tableID: tableID, prefix: prefix.Masked()}

	var rollback *ribStateSnapshot
	if r.applier != nil {
		rs := r.snapshotLocked()
		rollback = &rs
	}

	now := r.nowFn()
	s.updatedAt = now
	s.expiresAt = now.Add(s.ttl)

	var touched []ephRouteKey
	if _, existed := s.routes[key]; existed {
		delete(s.routes, key)
		if m := r.byKey[key]; m != nil {
			delete(m, source)
			if len(m) == 0 {
				delete(r.byKey, key)
			}
		}
		touched = []ephRouteKey{key}
	} else if entry, dirty := r.dirty[key]; dirty && entry.originSource == source {
		touched = []ephRouteKey{key}
	}
	notifyFn = r.onChange
	if len(touched) == 0 {
		r.mu.Unlock()
		return nil
	}
	r.mu.Unlock()

	ops, err := r.executeTransaction(source, touched, false, rollback, now)
	notifyOps = ops
	return err
}

// ExpireNow sweeps all sources whose lease deadline has passed at now,
// withdrawing their routes, re-selecting fallback candidates, and retrying any
// due FIB repair debt with bounded backoff (#19595). Returns the sorted names
// of expired sources.
func (r *EphemeralRIB) ExpireNow(now time.Time) []string {
	var (
		notifyFn  func(string, []EphemeralFIBOp)
		notifySrc string
		notifyOps []EphemeralFIBOp
	)
	defer func() {
		if notifyFn != nil && len(notifyOps) > 0 {
			notifyFn(notifySrc, notifyOps)
		}
	}()

	r.applyMu.Lock()
	defer r.applyMu.Unlock()

	r.mu.Lock()
	if r.closed || r.shuttingDown {
		r.mu.Unlock()
		return nil
	}
	var expiredNames []string
	for name, s := range r.sources {
		if !s.expiresAt.IsZero() && now.After(s.expiresAt) {
			expiredNames = append(expiredNames, name)
		}
	}
	sort.Strings(expiredNames)
	expiredKeyOrigin := make(map[ephRouteKey]string)
	for _, name := range expiredNames {
		s := r.sources[name]
		if s == nil {
			continue
		}
		_, touched := r.removeSourceKeysLocked(name, s)
		for _, k := range touched {
			expiredKeyOrigin[k] = name
		}
	}
	r.mu.Unlock()

	notifyFn, notifySrc, notifyOps = r.reconcileExpiryAndDirty(now, expiredNames, expiredKeyOrigin)
	return expiredNames
}

// Sources returns a deterministic sorted snapshot of all registered sources.
func (r *EphemeralRIB) Sources() []EphemeralSource {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]EphemeralSource, 0, len(r.sources))
	for _, s := range r.sources {
		out = append(out, sourceSnapshotLocked(s))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Source returns one source's metadata and its installed routes.
func (r *EphemeralRIB) Source(name string) (EphemeralSource, []EphemeralRouteCandidate, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.sources[name]
	if s == nil {
		return EphemeralSource{}, nil, false
	}
	routes := make([]EphemeralRouteCandidate, 0, len(s.routes))
	for _, cand := range s.routes {
		routes = append(routes, cloneCandidate(*cand))
	}
	sortCandidates(routes)
	return sourceSnapshotLocked(s), routes, true
}

// Routes returns all ephemeral RIB candidates (optionally filtered by table or
// resolved table ID).
func (r *EphemeralRIB) Routes(table string) []EphemeralRouteCandidate {
	r.mu.Lock()
	defer r.mu.Unlock()
	filterID, hasFilter := r.resolveFilterTableLocked(table)
	if strings.TrimSpace(table) != "" && !hasFilter {
		return nil
	}
	var out []EphemeralRouteCandidate
	for k, bySource := range r.byKey {
		if hasFilter && k.tableID != filterID {
			continue
		}
		for _, cand := range bySource {
			out = append(out, cloneCandidate(*cand))
		}
	}
	sortCandidates(out)
	return out
}

// ActiveRoutes returns only the currently winning FIB routes (optionally
// filtered by table or resolved table ID).
func (r *EphemeralRIB) ActiveRoutes(table string) []EphemeralRouteCandidate {
	r.mu.Lock()
	defer r.mu.Unlock()
	filterID, hasFilter := r.resolveFilterTableLocked(table)
	if strings.TrimSpace(table) != "" && !hasFilter {
		return nil
	}
	var out []EphemeralRouteCandidate
	for k, w := range r.winners {
		if hasFilter && k.tableID != filterID {
			continue
		}
		out = append(out, cloneCandidate(w))
	}
	sortCandidates(out)
	return out
}

func (r *EphemeralRIB) resolveFilterTableLocked(table string) (int, bool) {
	if strings.TrimSpace(table) == "" {
		return 0, false
	}
	id, err := r.tableResolver(normalizeEphemeralTable(table))
	if err != nil {
		return 0, false
	}
	return id, true
}

func (r *EphemeralRIB) validateRouteLocked(source string, sourcePref int, rt EphemeralRoute) (*EphemeralRouteCandidate, ephRouteKey, error) {
	if !rt.Prefix.IsValid() || rt.Prefix.Addr().Is4In6() {
		return nil, ephRouteKey{}, errors.New("route prefix is required and must be valid IPv4 or IPv6 CIDR (no IPv4-mapped IPv6)")
	}
	pfx := rt.Prefix.Masked()
	normTable := normalizeEphemeralTable(rt.Table)
	tableID, err := r.tableResolver(normTable)
	if err != nil {
		return nil, ephRouteKey{}, fmt.Errorf("route %s: %w", pfx, err)
	}
	if isReservedEphemeralTableID(tableID) {
		return nil, ephRouteKey{}, fmt.Errorf("route %s: routing table id %d is reserved", pfx, tableID)
	}

	explicitPref := rt.Preference != 0
	pref := rt.Preference
	if !explicitPref {
		pref = sourcePref
	}
	if pref < 1 || pref > 255 {
		return nil, ephRouteKey{}, fmt.Errorf("route %s: preference %d out of range (1..255)", pfx, pref)
	}

	var hops []EphemeralNextHop
	if rt.Discard {
		if len(rt.NextHops) > 0 {
			return nil, ephRouteKey{}, fmt.Errorf("route %s: discard route must not specify next-hops", pfx)
		}
	} else {
		if len(rt.NextHops) == 0 {
			return nil, ephRouteKey{}, fmt.Errorf("route %s: at least one next-hop is required (or set discard=true)", pfx)
		}
		hops = make([]EphemeralNextHop, 0, len(rt.NextHops))
		for _, nh := range rt.NextHops {
			if !nh.Address.IsValid() && strings.TrimSpace(nh.Interface) == "" {
				return nil, ephRouteKey{}, fmt.Errorf("route %s: next-hop requires address or interface", pfx)
			}
			if nh.Address.IsValid() {
				if nh.Address.Is4In6() {
					return nil, ephRouteKey{}, fmt.Errorf("route %s: IPv4-mapped IPv6 next-hop %s is forbidden", pfx, nh.Address)
				}
				if nh.Address.IsUnspecified() {
					return nil, ephRouteKey{}, fmt.Errorf("route %s: next-hop must not be unspecified address", pfx)
				}
				if pfx.Addr().Is4() != nh.Address.Is4() {
					return nil, ephRouteKey{}, fmt.Errorf("route %s: next-hop %s address family mismatch", pfx, nh.Address)
				}
			}
			if nh.Weight > MaxEphemeralNextHopWeight {
				return nil, ephRouteKey{}, fmt.Errorf("route %s: next-hop weight %d exceeds maximum %d", pfx, nh.Weight, MaxEphemeralNextHopWeight)
			}
			w := nh.Weight
			if w == 0 {
				w = 1
			}
			hops = append(hops, EphemeralNextHop{
				Address:   nh.Address,
				Interface: strings.TrimSpace(nh.Interface),
				Weight:    w,
			})
		}
	}

	cand := &EphemeralRouteCandidate{
		Source:             source,
		Table:              normTable,
		TableID:            tableID,
		Prefix:             pfx,
		NextHops:           hops,
		Discard:            rt.Discard,
		Preference:         pref,
		Metric:             rt.Metric,
		Tag:                rt.Tag,
		explicitPreference: explicitPref,
	}
	return cand, ephRouteKey{tableID: tableID, prefix: pfx}, nil
}

func (r *EphemeralRIB) removeSourceKeysLocked(name string, s *ephSourceState) (int, []ephRouteKey) {
	delete(r.sources, name)
	count := len(s.routes)
	touched := make([]ephRouteKey, 0, count)
	for k := range s.routes {
		if m := r.byKey[k]; m != nil {
			delete(m, name)
			if len(m) == 0 {
				delete(r.byKey, k)
			}
		}
		touched = append(touched, k)
	}
	return count, touched
}

func sortRouteKeys(keys []ephRouteKey) {
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].tableID != keys[j].tableID {
			return keys[i].tableID < keys[j].tableID
		}
		return keys[i].prefix.String() < keys[j].prefix.String()
	})
}

func candidateBeats(a, b *EphemeralRouteCandidate) bool {
	if a.Preference != b.Preference {
		return a.Preference < b.Preference
	}
	if a.Metric != b.Metric {
		return a.Metric < b.Metric
	}
	return a.Source < b.Source
}

func candidatesFIBEqual(a, b EphemeralRouteCandidate) bool {
	if a.Source != b.Source || a.TableID != b.TableID || a.Discard != b.Discard ||
		a.Preference != b.Preference || a.Metric != b.Metric || a.Tag != b.Tag ||
		len(a.NextHops) != len(b.NextHops) {
		return false
	}
	for i := range a.NextHops {
		if a.NextHops[i] != b.NextHops[i] {
			return false
		}
	}
	return true
}

func cloneCandidate(c EphemeralRouteCandidate) EphemeralRouteCandidate {
	if len(c.NextHops) > 0 {
		hops := make([]EphemeralNextHop, len(c.NextHops))
		copy(hops, c.NextHops)
		c.NextHops = hops
	}
	return c
}

func sourceSnapshotLocked(s *ephSourceState) EphemeralSource {
	return EphemeralSource{
		Name:       s.name,
		Preference: s.preference,
		TTL:        s.ttl,
		ExpiresAt:  s.expiresAt,
		UpdatedAt:  s.updatedAt,
		RouteCount: len(s.routes),
	}
}

func sortCandidates(cands []EphemeralRouteCandidate) {
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].TableID != cands[j].TableID {
			return cands[i].TableID < cands[j].TableID
		}
		if cands[i].Prefix != cands[j].Prefix {
			return cands[i].Prefix.String() < cands[j].Prefix.String()
		}
		if cands[i].Preference != cands[j].Preference {
			return cands[i].Preference < cands[j].Preference
		}
		if cands[i].Metric != cands[j].Metric {
			return cands[i].Metric < cands[j].Metric
		}
		return cands[i].Source < cands[j].Source
	})
}

func applyFIBOps(applier EphemeralFIBApplier, ops []EphemeralFIBOp) error {
	if applier == nil || len(ops) == 0 {
		return nil
	}
	var errs error
	for _, op := range ops {
		if err := applier.ApplyEphemeralRoute(op); err != nil {
			errs = errors.Join(errs, fmt.Errorf("%w: %w", ErrEphemeralFIBApply, err))
		}
	}
	return errs
}

// ephemeralNetlinkOps is the narrow netlink surface used by netlinkEphemeralApplier.
// Satisfied by *netlink.Handle in production and fake spies in unit tests.
type ephemeralNetlinkOps interface {
	RouteReplace(route *netlink.Route) error
	RouteDel(route *netlink.Route) error
	LinkByName(name string) (netlink.Link, error)
	RouteListFiltered(family int, filter *netlink.Route, filterMask uint64) ([]netlink.Route, error)
}

// netlinkEphemeralApplier programs winning ephemeral routes directly into the
// Linux kernel routing table using RTProtoEphemeral (0x59) and non-zero
// preference-derived route priorities so userspace-dp's netlink FIB monitor
// converges immediately without clobbering connected/static/FRR routes.
type netlinkEphemeralApplier struct {
	handle ephemeralNetlinkOps
}

func (a *netlinkEphemeralApplier) ApplyEphemeralRoute(op EphemeralFIBOp) error {
	if a == nil || a.handle == nil {
		return fmt.Errorf("%w: netlink handle unavailable", ErrEphemeralFIBApply)
	}
	dst := prefixToIPNet(op.Route.Prefix)
	nlRoute := &netlink.Route{
		Dst:      dst,
		Table:    op.TableID,
		Protocol: netlink.RouteProtocol(RTProtoEphemeral),
		Priority: EphemeralRoutePriority(op.Route.Preference, op.Route.Metric),
	}
	if op.Kind == EphemeralOpWithdraw {
		if err := a.handle.RouteDel(nlRoute); err != nil && !errors.Is(err, unix.ESRCH) && !errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("withdraw ephemeral route %s (table %d): %w", op.Route.Prefix, op.TableID, err)
		}
		return nil
	}
	if op.Route.Discard {
		nlRoute.Type = unix.RTN_BLACKHOLE
	} else if len(op.Route.NextHops) == 1 {
		nh := op.Route.NextHops[0]
		if nh.Address.IsValid() {
			nlRoute.Gw = net.IP(nh.Address.AsSlice())
		}
		if nh.Interface != "" {
			link, err := a.handle.LinkByName(nh.Interface)
			if err != nil {
				return fmt.Errorf("ephemeral route %s interface %q: %w", op.Route.Prefix, nh.Interface, err)
			}
			nlRoute.LinkIndex = link.Attrs().Index
		}
	} else if len(op.Route.NextHops) > 1 {
		mp := make([]*netlink.NexthopInfo, 0, len(op.Route.NextHops))
		for _, nh := range op.Route.NextHops {
			info := &netlink.NexthopInfo{Hops: int(nh.Weight)}
			if info.Hops > 0 {
				info.Hops--
			}
			if nh.Address.IsValid() {
				info.Gw = net.IP(nh.Address.AsSlice())
			}
			if nh.Interface != "" {
				link, err := a.handle.LinkByName(nh.Interface)
				if err != nil {
					return fmt.Errorf("ephemeral route %s interface %q: %w", op.Route.Prefix, nh.Interface, err)
				}
				info.LinkIndex = link.Attrs().Index
			}
			mp = append(mp, info)
		}
		nlRoute.MultiPath = mp
	}
	if err := a.handle.RouteReplace(nlRoute); err != nil {
		return fmt.Errorf("install ephemeral route %s (table %d): %w", op.Route.Prefix, op.TableID, err)
	}
	return nil
}

func prefixToIPNet(p netip.Prefix) *net.IPNet {
	p = p.Masked()
	bits := 32
	if p.Addr().Is6() {
		bits = 128
	}
	return &net.IPNet{
		IP:   net.IP(p.Addr().AsSlice()),
		Mask: net.CIDRMask(p.Bits(), bits),
	}
}
