package forwarding

// Intent-Based Weighted Forwarding Groups control plane.
//
// Models named weighted forwarding groups, per-member admin/health/eligibility
// state, forwarding policies matching 5-tuples (+ optional L7 application),
// largest-remainder weighted bucket apportionment, per-destination BMP/BGP
// eligibility filtering, automatic fallback (fib vs drop), and dataplane sync.

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Member ID space constants (identical to userspace-dp/src/forwarding_groups).
const (
	DecisionUndecided   uint16 = 0
	DecisionUseFIB      uint16 = 1
	DecisionUseDrop     uint16 = 2
	DecisionFallbackFIB uint16 = 3
	MemberBaseID        uint16 = 4
	DecisionAppBound    uint16 = 0x8000
	MemberMaxID         uint16 = DecisionAppBound - 1

	DefaultTable       = "inet.0"
	DefaultDegradedPct = 50
	defaultBuckets     = 64
	maxBuckets         = 4096
)

// AdminState is the operator's administrative state for a forwarding member.
type AdminState uint8

const (
	AdminEnabled AdminState = iota
	AdminDrain
	AdminDisabled
)

func (a AdminState) String() string {
	switch a {
	case AdminDrain:
		return "drain"
	case AdminDisabled:
		return "disabled"
	default:
		return "enabled"
	}
}

// ParseAdminState parses "enabled", "drain", or "disabled"/"down".
func ParseAdminState(s string) (AdminState, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "enabled":
		return AdminEnabled, nil
	case "drain", "drained":
		return AdminDrain, nil
	case "disabled", "down":
		return AdminDisabled, nil
	default:
		return AdminEnabled, fmt.Errorf("admin must be enabled, drain, or disabled (got %q)", s)
	}
}

// HealthState is the measured or operator-asserted path health of a member.
type HealthState uint8

const (
	HealthHealthy HealthState = iota
	HealthDegraded
	HealthDown
)

func (h HealthState) String() string {
	switch h {
	case HealthDegraded:
		return "degraded"
	case HealthDown:
		return "down"
	default:
		return "healthy"
	}
}

// EffectiveState is the combined operational state of a member.
type EffectiveState uint8

const (
	StateActive EffectiveState = iota
	StateDegraded
	StateDraining
	StateDisabled
	StateDown
)

func (s EffectiveState) String() string {
	switch s {
	case StateDegraded:
		return "degraded"
	case StateDraining:
		return "draining"
	case StateDisabled:
		return "disabled"
	case StateDown:
		return "down"
	default:
		return "active"
	}
}

// MemberRef uniquely identifies a member within a forwarding group.
type MemberRef struct {
	Group  string
	Member string
}

// ErrConfigDrain is returned when an operator tries to enable a member that is
// permanently drained by committed configuration.
type ErrConfigDrain struct {
	Group   string
	Member  string
	Cleared bool
}

func (e ErrConfigDrain) Error() string {
	lead := ""
	if e.Cleared {
		lead = "operator state cleared, but "
	}
	return fmt.Sprintf("%sforwarding group %s member %s is still draining: `drain` is set in configuration",
		lead, e.Group, e.Member)
}

// FallbackAction specifies what happens when a forwarding group has zero eligible members.
type FallbackAction string

const (
	FallbackFIB  FallbackAction = "fib"
	FallbackDrop FallbackAction = "drop"
)

// MemberSpec describes one configured egress member of a forwarding group.
type MemberSpec struct {
	Name        string
	NextHop     netip.Addr // optional when Interface is a tunnel/point-to-point egress
	Interface   string
	Weight      uint16 // default 1 if 0
	Drain       bool   // config-level drain floor
	BGPNeighbor netip.Addr
}

// GroupSpec describes one configured named forwarding group.
type GroupSpec struct {
	Name              string
	RoutingTable      string // default "inet.0"
	Fallback          FallbackAction
	BGPEligibility    bool
	DegradedWeightPct uint8 // 1..100, default 50
	Members           []MemberSpec
}

// PortRange is an inclusive L4 port range [Min, Max]. Zero means wildcard.
type PortRange struct {
	Min uint16
	Max uint16
}

func (pr PortRange) matches(port uint16) bool {
	if pr.Min == 0 && pr.Max == 0 {
		return true
	}
	hi := pr.Max
	if hi == 0 {
		hi = pr.Min
	}
	return port >= pr.Min && port <= hi
}

// UnmatchedAppIDSentinel is emitted on the dataplane wire when a forwarding
// policy term specifies application names but none resolve to a known AppID
// (#19645). Because runtime packet AppIDs are u16 (<= 65535), this sentinel
// keeps the predicate non-empty and unmatchable rather than degrading the term
// into an application-agnostic wildcard.
const UnmatchedAppIDSentinel uint32 = 0xFFFF_FFFF

// TermSpec describes one match-and-action term in a forwarding policy.
type TermSpec struct {
	Name         string
	SrcPrefixes  []netip.Prefix
	DstPrefixes  []netip.Prefix
	Protocols    []uint8 // empty = any
	SrcPorts     []PortRange
	DstPorts     []PortRange
	Applications []string // L7/DPI application names (case-insensitive)
	AppIDs       []uint32 // resolved stable AppIDs for dataplane wire (#19645)
	Unmatched    bool     // fail-closed sentinel when an authored match criterion failed validation (#20042)
	Group        string   // "" means explicit `then fib`
}

// PolicySpec describes one named forwarding policy attached to ingress interfaces.
type PolicySpec struct {
	Name       string
	Interfaces []string
	Terms      []TermSpec
}

// ProgramConfig is the complete desired forwarding-group and policy program.
type ProgramConfig struct {
	Groups   []GroupSpec
	Policies []PolicySpec
}

type adminOverride struct {
	Admin        AdminState
	Degraded     bool
	Since        time.Time
	Note         string
	DegradedNote string
}

// FlowHash4 computes a deterministic 32-bit 5-tuple hash for IPv4 flows.
// Matches userspace-dp/src/forwarding_groups/policy.rs bit-for-bit.
func FlowHash4(src, dst uint32, proto uint8, hasL4 bool, sport, dport uint16) uint32 {
	h := uint32(0x9e3779b9)
	h = mix32(h ^ src)
	h = mix32(h ^ dst)
	var ports uint32
	if hasL4 {
		ports = uint32(sport)<<16 | uint32(dport)
	}
	h = mix32(h ^ ports)
	h = mix32(h ^ uint32(proto))
	return h
}

// FlowHash6 computes a deterministic 32-bit 5-tuple hash for IPv6 flows.
// Matches userspace-dp/src/forwarding_groups/policy.rs bit-for-bit.
func FlowHash6(src, dst [16]byte, proto uint8, hasL4 bool, sport, dport uint16) uint32 {
	h := uint32(0x9e3779b9)
	for i := 0; i < 16; i += 4 {
		w := uint32(src[i])<<24 | uint32(src[i+1])<<16 | uint32(src[i+2])<<8 | uint32(src[i+3])
		h = mix32(h ^ w)
	}
	for i := 0; i < 16; i += 4 {
		w := uint32(dst[i])<<24 | uint32(dst[i+1])<<16 | uint32(dst[i+2])<<8 | uint32(dst[i+3])
		h = mix32(h ^ w)
	}
	var ports uint32
	if hasL4 {
		ports = uint32(sport)<<16 | uint32(dport)
	}
	h = mix32(h ^ ports)
	h = mix32(h ^ uint32(proto))
	return h
}

func mix32(x uint32) uint32 {
	x ^= x >> 16
	x *= 0x85ebca6b
	x ^= x >> 13
	x *= 0xc2b2ae35
	x ^= x >> 16
	return x
}

// BuildBuckets apportions a bucket table over eligible member IDs using the
// largest-remainder method (minimum 1 bucket per eligible member). Equal-weight
// sets return ids directly so flowHash % len(ids) produces an exact 1/N split
// without power-of-2 modulo distortion.
func BuildBuckets(ids []uint16, weights []uint16) []uint16 {
	if len(ids) == 0 {
		return nil
	}
	if len(ids) == 1 {
		return []uint16{ids[0]}
	}
	eff := make([]int, len(ids))
	sum := 0
	allEqual := true
	firstW := 0
	for i := range ids {
		w := 1
		if i < len(weights) && weights[i] > 0 {
			w = int(weights[i])
		}
		eff[i] = w
		sum += w
		if i == 0 {
			firstW = w
		} else if w != firstW {
			allEqual = false
		}
	}
	if allEqual {
		out := make([]uint16, len(ids))
		copy(out, ids)
		return out
	}

	n := defaultBuckets
	for n < sum && n < maxBuckets {
		n *= 2
	}
	if n < len(ids) {
		n = len(ids)
	}

	counts := make([]int, len(ids))
	rem := make([]int, len(ids))
	assigned := 0
	for i, w := range eff {
		q := (n * w) / sum
		r := (n * w) % sum
		if q == 0 {
			q = 1
			r = 0
		}
		counts[i] = q
		rem[i] = r
		assigned += q
	}
	for assigned < n {
		best := 0
		for i := 1; i < len(ids); i++ {
			if rem[i] > rem[best] {
				best = i
			}
		}
		counts[best]++
		rem[best] = -1
		assigned++
	}
	for assigned > n {
		best := -1
		for i := range ids {
			if counts[i] > 1 && (best < 0 || counts[i] > counts[best]) {
				best = i
			}
		}
		if best < 0 {
			break
		}
		counts[best]--
		assigned--
	}

	out := make([]uint16, 0, assigned)
	for i, c := range counts {
		for j := 0; j < c; j++ {
			out = append(out, ids[i])
		}
	}
	return out
}

// EffectiveWeight computes a member's effective weight given health and group degraded %.
func EffectiveWeight(base uint16, health HealthState, degradedPct uint8) uint16 {
	w := uint32(base)
	if w == 0 {
		w = 1
	}
	if health == HealthDegraded {
		pct := uint32(degradedPct)
		if pct == 0 || pct > 100 {
			pct = DefaultDegradedPct
		}
		w = (w * pct) / 100
		if w == 0 {
			w = 1
		}
	}
	if w > 0xffff {
		w = 0xffff
	}
	return uint16(w)
}

type compiledMember struct {
	ID           uint16
	Group        string
	Name         string
	NextHop      netip.Addr
	Interface    string
	ConfigWeight uint16
	EffWeight    uint16
	ConfigDrain  bool
	Admin        AdminState
	AdminReason  string
	Health       HealthState
	HealthReason string
	State        EffectiveState
	Live         bool
	Eligible     bool
	CanV4        bool
	CanV6        bool
	EligBound    bool
	EligExplicit bool
	EligTarget   netip.Addr
	EligTable    string
	EligTabIdx   uint8
	EligBit      uint32
}

type compiledGroup struct {
	Name              string
	Table             string
	EligTabIdx        uint8
	FallbackDrop      bool
	Gated             bool
	DegradedWeightPct uint8
	Members           []compiledMember
	Buckets4          []uint16
	Buckets6          []uint16
	Sel4, SelW4       []uint16
	Sel6, SelW6       []uint16
}

type compiledTerm struct {
	Name         string
	SrcPrefixes  []netip.Prefix
	DstPrefixes  []netip.Prefix
	Protocols    []uint8
	SrcPorts     []PortRange
	DstPorts     []PortRange
	Applications map[string]bool
	AppNames     []string
	AppIDs       []uint32
	Unmatched    bool
	GroupIndex   int // -1 for explicit fib
	GroupName    string
}

func (t *compiledTerm) matches(src, dst netip.Addr, proto uint8, hasL4 bool, sport, dport uint16, app string) bool {
	if t.Unmatched {
		return false
	}
	if len(t.SrcPrefixes) > 0 {
		matched := false
		for _, p := range t.SrcPrefixes {
			if p.Contains(src) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(t.DstPrefixes) > 0 {
		matched := false
		for _, p := range t.DstPrefixes {
			if p.Contains(dst) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(t.Protocols) > 0 {
		matched := false
		for _, pr := range t.Protocols {
			if pr == proto {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(t.SrcPorts) > 0 {
		if !hasL4 {
			return false
		}
		matched := false
		for _, r := range t.SrcPorts {
			if r.matches(sport) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(t.DstPorts) > 0 {
		if !hasL4 {
			return false
		}
		matched := false
		for _, r := range t.DstPorts {
			if r.matches(dport) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(t.Applications) > 0 {
		if app == "" || !t.Applications[strings.ToLower(app)] {
			return false
		}
	}
	return true
}

type compiledPolicy struct {
	Name       string
	Interfaces []string
	Terms      []compiledTerm
	HasApps    bool
}

type compiledProgram struct {
	Groups      []compiledGroup
	GroupByName map[string]int
	MemberByID  map[uint16]*compiledMember
	Policies    []compiledPolicy
	PolicyByIf  map[string]*compiledPolicy
	EligTargets map[string]map[netip.Addr]uint32
	TableIndex  map[string]uint8
}

type groupCounters struct {
	decisions atomic.Uint64
	fallbacks atomic.Uint64
	drops     atomic.Uint64
}

type memberCounters struct {
	packets atomic.Uint64
	bytes   atomic.Uint64
}

type termCounters struct {
	hits atomic.Uint64
}

// DataplaneStatsOverlay holds live dataplane counters read back from
// userspace-dp so State() and Prometheus metrics reflect real packet traffic.
type DataplaneStatsOverlay struct {
	Redecided    uint64
	AppResteered uint64
	NoMember     uint64
	Groups       map[string]GroupCounterOverlay
	Members      map[uint16]MemberCounterOverlay
}

// GroupCounterOverlay holds per-group dataplane counters.
type GroupCounterOverlay struct {
	Decisions uint64
	Fallbacks uint64
	Drops     uint64
}

// MemberCounterOverlay holds per-member dataplane counters.
type MemberCounterOverlay struct {
	Packets uint64
	Bytes   uint64
}

// Manager owns the forwarding-group control-plane state, runtime overrides,
// per-table eligibility views, and dataplane sync callbacks.
type Manager struct {
	mu sync.RWMutex
	// dpSyncMu serializes dataplane sync callbacks (onEligChanged, onProgramChanged)
	// outside mu so concurrent ApplyConfig/SetLinkHealth/UpdateMemberRuntime/
	// SetEligibility/SetEligibilityState pushes always re-snapshot the latest
	// committed state and never invert order in the helper (#19651).
	// Lock order: dpSyncMu -> mu (never acquire dpSyncMu while holding mu, and
	// never hold dpSyncMu across onTargetsChanged which may re-enter SetEligibility).
	dpSyncMu sync.Mutex

	cfg          ProgramConfig
	nextMemberID uint16
	memberIDs    map[string]uint16
	tableIDs     map[string]uint8

	adminOverrides map[MemberRef]adminOverride
	linkHealth     map[string]bool

	eligViews map[string]*EligView

	program atomic.Pointer[compiledProgram]

	groupCnt  map[string]*groupCounters
	memberCnt map[uint16]*memberCounters
	termCnt   map[string]*termCounters
	redecided atomic.Uint64
	appSteer  atomic.Uint64
	noMember  atomic.Uint64

	onTargetsChanged func(table string, targets map[netip.Addr]uint32)
	onProgramChanged func(snap ProgramDataplaneSpec)
	onEligChanged    func(tableIdx uint8, table string, entries []EligPrefixEntry, state EligState)
	dpStatsFn        func() *DataplaneStatsOverlay
}

// NewManager constructs an empty Manager.
func NewManager() *Manager {
	m := &Manager{
		nextMemberID:   MemberBaseID,
		memberIDs:      make(map[string]uint16),
		tableIDs:       make(map[string]uint8),
		adminOverrides: make(map[MemberRef]adminOverride),
		linkHealth:     make(map[string]bool),
		eligViews:      make(map[string]*EligView),
		groupCnt:       make(map[string]*groupCounters),
		memberCnt:      make(map[uint16]*memberCounters),
		termCnt:        make(map[string]*termCounters),
	}
	m.program.Store(&compiledProgram{
		GroupByName: make(map[string]int),
		MemberByID:  make(map[uint16]*compiledMember),
		PolicyByIf:  make(map[string]*compiledPolicy),
		EligTargets: make(map[string]map[netip.Addr]uint32),
		TableIndex:  make(map[string]uint8),
	})
	return m
}

// SetTargetsCallback registers a hook notified whenever a routing table's
// eligibility target bit assignments change.
func (m *Manager) SetTargetsCallback(fn func(table string, targets map[netip.Addr]uint32)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onTargetsChanged = fn
}

// SetDataplaneHooks registers callbacks to push compiled program and eligibility
// tables into userspace-dp and read back live dataplane counters.
func (m *Manager) SetDataplaneHooks(
	onProgram func(ProgramDataplaneSpec),
	onElig func(tableIdx uint8, table string, entries []EligPrefixEntry, state EligState),
	statsFn func() *DataplaneStatsOverlay,
) {
	m.mu.Lock()
	m.onProgramChanged = onProgram
	m.onEligChanged = onElig
	m.dpStatsFn = statsFn
	m.mu.Unlock()
}

type eligSyncItem struct {
	tabIdx  uint8
	table   string
	entries []EligPrefixEntry
	state   EligState
}

// allocTableIDLocked returns a stable uint8 slot for table within nextTableIDs,
// never shifting an existing table's slot when lexically earlier tables are
// added or removed (#19651). If all 256 slots were historically allocated, a
// slot no longer present in activeTables is recycled and reported via recycled.
func allocTableIDLocked(table string, nextTableIDs map[string]uint8, activeTables map[string]struct{}) (uint8, bool, error) {
	if id, ok := nextTableIDs[table]; ok {
		return id, false, nil
	}
	var used [256]bool
	for _, id := range nextTableIDs {
		used[id] = true
	}
	for i := 0; i < 256; i++ {
		if !used[i] {
			nextTableIDs[table] = uint8(i)
			return uint8(i), false, nil
		}
	}
	// Recycle the lowest slot owned by a table not in the new active set.
	var evictName string
	var evictSlot uint8
	found := false
	for name, id := range nextTableIDs {
		if _, active := activeTables[name]; active {
			continue
		}
		if !found || id < evictSlot {
			found = true
			evictName = name
			evictSlot = id
		}
	}
	if !found {
		return 0, false, fmt.Errorf("forwarding groups reference more than 256 routing tables")
	}
	delete(nextTableIDs, evictName)
	nextTableIDs[table] = evictSlot
	return evictSlot, true, nil
}

// activeTablesLocked returns the set of routing tables currently referenced by
// the live compiled program so allocTableIDLocked never evicts an active slot
// (such as slot 0 for inet.0) when allocating outside ApplyConfig (#19651).
func (m *Manager) activeTablesLocked() map[string]struct{} {
	prog := m.program.Load()
	if prog == nil || len(prog.TableIndex) == 0 {
		return nil
	}
	active := make(map[string]struct{}, len(prog.TableIndex))
	for tbl := range prog.TableIndex {
		active[tbl] = struct{}{}
	}
	return active
}

func (m *Manager) pushLatestProgramSerialized() {
	m.dpSyncMu.Lock()
	defer m.dpSyncMu.Unlock()

	m.mu.RLock()
	cbProg := m.onProgramChanged
	prog := m.program.Load()
	var dpSpec ProgramDataplaneSpec
	if cbProg != nil && prog != nil {
		dpSpec = buildProgramDataplaneSpec(prog)
	}
	m.mu.RUnlock()

	if cbProg != nil && prog != nil {
		cbProg(dpSpec)
	}
}

func (m *Manager) pushLatestEligSerialized(table string) {
	m.dpSyncMu.Lock()
	defer m.dpSyncMu.Unlock()

	m.mu.RLock()
	cbElig := m.onEligChanged
	tabIdx, ok := m.tableIDs[table]
	var entries []EligPrefixEntry
	state := EligOff
	if v, has := m.eligViews[table]; has && v != nil {
		entries = v.Table.Entries()
		state = v.State
	}
	m.mu.RUnlock()

	if cbElig != nil && ok {
		cbElig(tabIdx, table, entries, state)
	}
}

// ApplyConfig validates and compiles cfg atomically; on error the existing
// committed configuration and compiled program remain completely untouched.
func (m *Manager) ApplyConfig(cfg ProgramConfig) error {
	m.mu.Lock()
	nextTableIDs := make(map[string]uint8, len(m.tableIDs)+4)
	for k, v := range m.tableIDs {
		nextTableIDs[k] = v
	}
	prog, recycledSlots, err := m.compileWithConfigLocked(cfg, nextTableIDs)
	if err != nil {
		m.mu.Unlock()
		return err
	}
	m.cfg = cfg
	m.tableIDs = nextTableIDs
	m.program.Store(prog)
	cbTargets := m.onTargetsChanged
	targetsCopy := cloneAllTargets(prog.EligTargets)
	m.mu.Unlock()

	// Push eligibility and program under dpSyncMu BEFORE invoking cbTargets:
	// cbTargets may synchronously trigger BMP publish -> SetEligibility, which
	// must run after this apply's eligibility baseline (never inverted, never
	// deadlocked on dpSyncMu) (#19651).
	m.dpSyncMu.Lock()
	m.mu.RLock()
	cbElig := m.onEligChanged
	cbProg := m.onProgramChanged
	latestProg := m.program.Load()
	var dpSpec ProgramDataplaneSpec
	if cbProg != nil && latestProg != nil {
		dpSpec = buildProgramDataplaneSpec(latestProg)
	}
	var eligSync []eligSyncItem
	if cbElig != nil && latestProg != nil {
		tables := make([]string, 0, len(latestProg.TableIndex))
		for tbl := range latestProg.TableIndex {
			tables = append(tables, tbl)
		}
		sort.Strings(tables)
		for _, tbl := range tables {
			tabIdx := latestProg.TableIndex[tbl]
			if v, ok := m.eligViews[tbl]; ok && v != nil {
				eligSync = append(eligSync, eligSyncItem{
					tabIdx:  tabIdx,
					table:   tbl,
					entries: v.Table.Entries(),
					state:   v.State,
				})
			} else if recycledSlots[tabIdx] {
				eligSync = append(eligSync, eligSyncItem{
					tabIdx: tabIdx,
					table:  tbl,
					state:  EligOff,
				})
			}
		}
	}
	m.mu.RUnlock()
	if cbElig != nil {
		for _, es := range eligSync {
			cbElig(es.tabIdx, es.table, es.entries, es.state)
		}
	}
	if cbProg != nil && latestProg != nil {
		cbProg(dpSpec)
	}
	m.dpSyncMu.Unlock()

	if cbTargets != nil {
		for table, bits := range targetsCopy {
			cbTargets(table, bits)
		}
	}
	return nil
}

// SetLinkHealth updates the measured link health of an interface and recompiles
// (pushing updated live/eligible flags to the dataplane) if state changed.
func (m *Manager) SetLinkHealth(iface string, up bool) {
	m.mu.Lock()
	if cur, ok := m.linkHealth[iface]; ok && cur == up {
		m.mu.Unlock()
		return
	}
	m.linkHealth[iface] = up
	prog, _, err := m.compileWithConfigLocked(m.cfg, m.tableIDs)
	shouldPush := false
	if err == nil {
		m.program.Store(prog)
		shouldPush = m.onProgramChanged != nil
	}
	m.mu.Unlock()
	if shouldPush {
		m.pushLatestProgramSerialized()
	}
}

// SetEligibility installs a compiled per-destination eligibility table and
// freshness state for a routing table and pushes it to userspace-dp.
func (m *Manager) SetEligibility(table string, tab *EligTable, state EligState) {
	if table == "" {
		table = DefaultTable
	}
	v := &EligView{Table: tab, State: state}
	if tab != nil {
		v.All4 = tab.AllMask4
		v.All6 = tab.AllMask6
	}
	m.mu.Lock()
	m.eligViews[table] = v
	_, ok := m.tableIDs[table]
	if !ok {
		if _, _, err := allocTableIDLocked(table, m.tableIDs, m.activeTablesLocked()); err == nil {
			ok = true
		}
	}
	shouldPush := ok && m.onEligChanged != nil
	m.mu.Unlock()

	if shouldPush {
		m.pushLatestEligSerialized(table)
	}
}

// SetEligibilityState updates only the freshness label for a routing table.
func (m *Manager) SetEligibilityState(table string, state EligState) {
	if table == "" {
		table = DefaultTable
	}
	m.mu.Lock()
	cur := m.eligViews[table]
	if cur == nil {
		m.eligViews[table] = &EligView{State: state}
	} else {
		cp := *cur
		cp.State = state
		if state == EligOff || state == EligPending {
			cp.Table = nil
			cp.All4 = 0
			cp.All6 = 0
		}
		m.eligViews[table] = &cp
	}
	_, ok := m.tableIDs[table]
	if !ok {
		if _, _, err := allocTableIDLocked(table, m.tableIDs, m.activeTablesLocked()); err == nil {
			ok = true
		}
	}
	shouldPush := ok && m.onEligChanged != nil
	m.mu.Unlock()

	if shouldPush {
		m.pushLatestEligSerialized(table)
	}
}

// EligibilityTargets returns a copy of the bound target-to-bit map for a table.
func (m *Manager) EligibilityTargets(table string) map[netip.Addr]uint32 {
	if table == "" {
		table = DefaultTable
	}
	prog := m.program.Load()
	if prog == nil {
		return nil
	}
	src := prog.EligTargets[table]
	out := make(map[netip.Addr]uint32, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

// SetMemberAdmin sets the runtime administrative state (enabled/drain/disabled)
// for a configured member. Returns ErrConfigDrain when enabling a config-drained member.
func (m *Manager) SetMemberAdmin(group, member string, admin AdminState, note string) error {
	return m.UpdateMemberRuntime(group, member, true, admin, false, false, note, "")
}

// SetMemberDegraded sets or clears the operator-asserted degraded state for a member.
func (m *Manager) SetMemberDegraded(group, member string, degraded bool, note string) error {
	return m.UpdateMemberRuntime(group, member, false, AdminEnabled, true, degraded, "", note)
}

// UpdateMemberRuntime atomically validates and applies admin and/or degraded
// overrides so a 409 ErrConfigDrain conflict never leaves partial state mutated.
func (m *Manager) UpdateMemberRuntime(
	group, member string,
	setAdmin bool, admin AdminState,
	setDegraded bool, degraded bool,
	adminNote, degradedNote string,
) error {
	m.mu.Lock()
	ms, ok := m.findMemberConfigLocked(group, member)
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("forwarding group %q member %q not found", group, member)
	}
	ref := MemberRef{Group: group, Member: member}
	cur, had := m.adminOverrides[ref]
	prevAdmin := cur.Admin

	// Validate config-drain floor BEFORE applying any degraded or admin mutation
	// if no operator override is being lifted. If an operator override existed,
	// we still report ErrConfigDrain after clearing only when setAdmin requests Enabled.
	if setAdmin && admin == AdminEnabled && ms.Drain && (!had || prevAdmin == AdminEnabled) {
		m.mu.Unlock()
		return ErrConfigDrain{Group: group, Member: member, Cleared: false}
	}

	next := cur
	now := time.Now()
	if setDegraded {
		next.Degraded = degraded
		next.DegradedNote = degradedNote
		next.Since = now
	}
	if setAdmin {
		next.Admin = admin
		if admin == AdminEnabled {
			next.Note = ""
		} else {
			next.Note = adminNote
		}
		next.Since = now
	}

	if !next.Degraded && next.Admin == AdminEnabled {
		delete(m.adminOverrides, ref)
	} else {
		m.adminOverrides[ref] = next
	}

	shouldPush := false
	if prog, _, err := m.compileWithConfigLocked(m.cfg, m.tableIDs); err == nil {
		m.program.Store(prog)
		shouldPush = m.onProgramChanged != nil
	}
	m.mu.Unlock()

	if shouldPush {
		m.pushLatestProgramSerialized()
	}
	if setAdmin && admin == AdminEnabled && ms.Drain {
		return ErrConfigDrain{
			Group:   group,
			Member:  member,
			Cleared: had && prevAdmin != AdminEnabled,
		}
	}
	return nil
}

func (m *Manager) findMemberConfigLocked(group, member string) (MemberSpec, bool) {
	for _, g := range m.cfg.Groups {
		if g.Name != group {
			continue
		}
		for _, ms := range g.Members {
			if ms.Name == member {
				return ms, true
			}
		}
	}
	return MemberSpec{}, false
}

func (m *Manager) allocMemberIDLocked(group string, ms MemberSpec) (uint16, error) {
	key := fmt.Sprintf("%s/%s/%s/%s", group, ms.Name, ms.NextHop.String(), ms.Interface)
	if id, ok := m.memberIDs[key]; ok {
		return id, nil
	}
	if m.nextMemberID > MemberMaxID {
		return 0, fmt.Errorf("forwarding member ID space exhausted (max %d)", MemberMaxID)
	}
	id := m.nextMemberID
	m.nextMemberID++
	m.memberIDs[key] = id
	return id, nil
}

func (m *Manager) compileWithConfigLocked(cfg ProgramConfig, nextTableIDs map[string]uint8) (*compiledProgram, map[uint8]bool, error) {
	prog := &compiledProgram{
		GroupByName: make(map[string]int, len(cfg.Groups)),
		MemberByID:  make(map[uint16]*compiledMember),
		PolicyByIf:  make(map[string]*compiledPolicy),
		EligTargets: make(map[string]map[netip.Addr]uint32),
		TableIndex:  make(map[string]uint8),
	}

	// Stable table -> index mapping (0..255) that never renumbers an existing
	// table when unrelated lexically earlier tables are added or removed (#19651).
	tableNamesSet := make(map[string]struct{})
	tableTargets := make(map[string]map[netip.Addr]struct{})
	for _, g := range cfg.Groups {
		tbl := g.RoutingTable
		if tbl == "" {
			tbl = DefaultTable
		}
		tableNamesSet[tbl] = struct{}{}
		if !g.BGPEligibility {
			continue
		}
		if tableTargets[tbl] == nil {
			tableTargets[tbl] = make(map[netip.Addr]struct{})
		}
		for _, ms := range g.Members {
			tgt := ms.BGPNeighbor
			if !tgt.IsValid() {
				tgt = ms.NextHop
			}
			if tgt.IsValid() {
				tableTargets[tbl][tgt.Unmap()] = struct{}{}
			}
		}
	}
	tableNames := make([]string, 0, len(tableNamesSet))
	for tbl := range tableNamesSet {
		tableNames = append(tableNames, tbl)
	}
	sort.Strings(tableNames)
	if len(tableNames) > 256 {
		return nil, nil, fmt.Errorf("forwarding groups reference more than 256 routing tables")
	}
	recycledSlots := make(map[uint8]bool)
	for _, tbl := range tableNames {
		slot, recycled, err := allocTableIDLocked(tbl, nextTableIDs, tableNamesSet)
		if err != nil {
			return nil, nil, err
		}
		prog.TableIndex[tbl] = slot
		if recycled {
			recycledSlots[slot] = true
		}
	}

	for tbl, addrs := range tableTargets {
		if len(addrs) > EligMaxTargets {
			return nil, nil, fmt.Errorf("routing table %q exceeds maximum %d BGP eligibility targets (%d)",
				tbl, EligMaxTargets, len(addrs))
		}
		sorted := make([]netip.Addr, 0, len(addrs))
		for a := range addrs {
			sorted = append(sorted, a)
		}
		sort.Slice(sorted, func(i, j int) bool { return sorted[i].Less(sorted[j]) })
		bits := make(map[netip.Addr]uint32, len(sorted))
		for i, a := range sorted {
			bits[a] = uint32(1) << uint(i)
		}
		prog.EligTargets[tbl] = bits
	}

	for gi, g := range cfg.Groups {
		tbl := g.RoutingTable
		if tbl == "" {
			tbl = DefaultTable
		}
		tabIdx := prog.TableIndex[tbl]
		degPct := g.DegradedWeightPct
		if degPct == 0 || degPct > 100 {
			degPct = DefaultDegradedPct
		}
		cg := compiledGroup{
			Name:              g.Name,
			Table:             tbl,
			EligTabIdx:        tabIdx,
			FallbackDrop:      g.Fallback == FallbackDrop,
			Gated:             g.BGPEligibility,
			DegradedWeightPct: degPct,
		}
		if _, ok := m.groupCnt[g.Name]; !ok {
			m.groupCnt[g.Name] = &groupCounters{}
		}

		var elig4, w4, elig6, w6 []uint16
		for _, ms := range g.Members {
			id, err := m.allocMemberIDLocked(g.Name, ms)
			if err != nil {
				return nil, nil, err
			}
			if _, ok := m.memberCnt[id]; !ok {
				m.memberCnt[id] = &memberCounters{}
			}
			ref := MemberRef{Group: g.Name, Member: ms.Name}
			ov := m.adminOverrides[ref]

			admin := AdminEnabled
			adminReason := ""
			switch {
			case ov.Admin != AdminEnabled:
				admin = ov.Admin
				adminReason = "operator"
				if ov.Note != "" {
					adminReason = "operator: " + ov.Note
				}
			case ms.Drain:
				admin = AdminDrain
				adminReason = "config drain"
			}

			health := HealthHealthy
			healthReason := ""
			if ms.Interface != "" {
				if up, known := m.linkHealth[ms.Interface]; known && !up {
					health = HealthDown
					healthReason = "link down"
				}
			}
			if ov.Degraded && health == HealthHealthy {
				health = HealthDegraded
				healthReason = "operator"
				if ov.DegradedNote != "" {
					healthReason = "operator: " + ov.DegradedNote
				}
			}

			var effState EffectiveState
			var live, eligible bool
			switch {
			case admin == AdminDisabled:
				effState = StateDisabled
				live, eligible = false, false
			case health == HealthDown:
				effState = StateDown
				live, eligible = false, false
			case admin == AdminDrain:
				effState = StateDraining
				live, eligible = true, false
			case health == HealthDegraded:
				effState = StateDegraded
				live, eligible = true, true
			default:
				effState = StateActive
				live, eligible = true, true
			}

			baseW := ms.Weight
			if baseW == 0 {
				baseW = 1
			}
			effW := EffectiveWeight(baseW, health, degPct)

			canV4, canV6 := true, true
			if ms.NextHop.IsValid() {
				nh := ms.NextHop.Unmap()
				canV4 = nh.Is4()
				canV6 = nh.Is6()
			}

			var eligTarget netip.Addr
			var eligBit uint32
			eligBound := false
			eligExplicit := false
			if g.BGPEligibility {
				if ms.BGPNeighbor.IsValid() {
					eligTarget = ms.BGPNeighbor.Unmap()
					eligExplicit = true
				} else if ms.NextHop.IsValid() {
					eligTarget = ms.NextHop.Unmap()
				}
				if eligTarget.IsValid() {
					eligBit = prog.EligTargets[tbl][eligTarget]
					eligBound = eligBit != 0
				}
			}

			cm := compiledMember{
				ID:           id,
				Group:        g.Name,
				Name:         ms.Name,
				NextHop:      ms.NextHop,
				Interface:    ms.Interface,
				ConfigWeight: baseW,
				EffWeight:    effW,
				ConfigDrain:  ms.Drain,
				Admin:        admin,
				AdminReason:  adminReason,
				Health:       health,
				HealthReason: healthReason,
				State:        effState,
				Live:         live,
				Eligible:     eligible,
				CanV4:        canV4,
				CanV6:        canV6,
				EligBound:    eligBound,
				EligExplicit: eligExplicit,
				EligTarget:   eligTarget,
				EligTable:    tbl,
				EligTabIdx:   tabIdx,
				EligBit:      eligBit,
			}
			cg.Members = append(cg.Members, cm)
			if eligible {
				if canV4 {
					elig4 = append(elig4, id)
					w4 = append(w4, effW)
				}
				if canV6 {
					elig6 = append(elig6, id)
					w6 = append(w6, effW)
				}
			}
		}

		if cg.Gated {
			cg.Sel4, cg.SelW4 = elig4, w4
			cg.Sel6, cg.SelW6 = elig6, w6
		} else {
			cg.Buckets4 = BuildBuckets(elig4, w4)
			cg.Buckets6 = BuildBuckets(elig6, w6)
		}

		prog.Groups = append(prog.Groups, cg)
		prog.GroupByName[g.Name] = gi
	}

	for gi := range prog.Groups {
		for mi := range prog.Groups[gi].Members {
			cm := &prog.Groups[gi].Members[mi]
			prog.MemberByID[cm.ID] = cm
		}
	}

	seenAttach := make(map[string]string)
	for _, p := range cfg.Policies {
		for _, iface := range p.Interfaces {
			if prev, dup := seenAttach[iface]; dup {
				return nil, nil, fmt.Errorf("interface %q is attached to multiple forwarding policies (%q and %q)",
					iface, prev, p.Name)
			}
			seenAttach[iface] = p.Name
		}
		cp := compiledPolicy{
			Name:       p.Name,
			Interfaces: append([]string(nil), p.Interfaces...),
		}
		for _, term := range p.Terms {
			gi := -1
			if term.Group != "" {
				idx, ok := prog.GroupByName[term.Group]
				if !ok {
					return nil, nil, fmt.Errorf("forwarding policy %q term %q references unknown forwarding group %q",
						p.Name, term.Name, term.Group)
				}
				gi = idx
			}
			var apps map[string]bool
			var appNames []string
			if len(term.Applications) > 0 {
				apps = make(map[string]bool, len(term.Applications))
				for _, a := range term.Applications {
					la := strings.ToLower(a)
					apps[la] = true
					appNames = append(appNames, la)
				}
				cp.HasApps = true
			}
			cp.Terms = append(cp.Terms, compiledTerm{
				Name:         term.Name,
				SrcPrefixes:  append([]netip.Prefix(nil), term.SrcPrefixes...),
				DstPrefixes:  append([]netip.Prefix(nil), term.DstPrefixes...),
				Protocols:    append([]uint8(nil), term.Protocols...),
				SrcPorts:     append([]PortRange(nil), term.SrcPorts...),
				DstPorts:     append([]PortRange(nil), term.DstPorts...),
				Applications: apps,
				AppNames:     appNames,
				AppIDs:       append([]uint32(nil), term.AppIDs...),
				Unmatched:    term.Unmatched,
				GroupIndex:   gi,
				GroupName:    term.Group,
			})
			tk := p.Name + "/" + term.Name
			if _, ok := m.termCnt[tk]; !ok {
				m.termCnt[tk] = &termCounters{}
			}
		}
		prog.Policies = append(prog.Policies, cp)
	}
	for pi := range prog.Policies {
		cp := &prog.Policies[pi]
		for _, iface := range cp.Interfaces {
			prog.PolicyByIf[iface] = cp
		}
	}

	return prog, recycledSlots, nil
}

// SelectMember evaluates the policy for a packet/flow, updates counters, and
// returns the chosen member ID (or DecisionUseFIB / DecisionUseDrop / DecisionFallbackFIB).
// Uses a single eligibility trie lookup per destination.
func (m *Manager) SelectMember(iface string, src, dst netip.Addr, proto uint8, sport, dport uint16, app string) (uint16, *compiledMember) {
	if !src.IsValid() || !dst.IsValid() {
		return DecisionUseFIB, nil
	}
	src = src.Unmap()
	dst = dst.Unmap()
	if src.Is4() != dst.Is4() {
		return DecisionUseFIB, nil
	}
	prog := m.program.Load()
	if prog == nil {
		return DecisionUseFIB, nil
	}
	pol := prog.PolicyByIf[iface]
	if pol == nil {
		return DecisionUseFIB, nil
	}
	v6 := src.Is6()
	hasL4 := proto == 6 || proto == 17

	matchedIdx := -1
	for i := range pol.Terms {
		if pol.Terms[i].matches(src, dst, proto, hasL4, sport, dport, app) {
			matchedIdx = i
			break
		}
	}
	if matchedIdx < 0 {
		return DecisionUseFIB, nil
	}
	term := &pol.Terms[matchedIdx]
	m.mu.RLock()
	tc := m.termCnt[pol.Name+"/"+term.Name]
	var gc *groupCounters
	var eligView *EligView
	if term.GroupIndex >= 0 && term.GroupIndex < len(prog.Groups) {
		g := &prog.Groups[term.GroupIndex]
		gc = m.groupCnt[g.Name]
		eligView = m.eligViews[g.Table]
	}
	m.mu.RUnlock()

	if tc != nil {
		tc.hits.Add(1)
	}
	if term.GroupIndex < 0 || term.GroupIndex >= len(prog.Groups) {
		return DecisionUseFIB, nil
	}
	g := &prog.Groups[term.GroupIndex]

	var flowHash uint32
	if v6 {
		flowHash = FlowHash6(src.As16(), dst.As16(), proto, hasL4, sport, dport)
	} else {
		flowHash = FlowHash4(BE32Addr(src), BE32Addr(dst), proto, hasL4, sport, dport)
	}

	var chosen uint16
	if g.Gated {
		sel, selW := g.Sel4, g.SelW4
		if v6 {
			sel, selW = g.Sel6, g.SelW6
		}
		// Single trie lookup per routing table instead of 2*M lookups.
		dstMask := eligView.LookupMask(dst)
		var total uint32
		for i, id := range sel {
			cm := prog.MemberByID[id]
			if cm != nil && (!cm.EligBound || (dstMask&cm.EligBit) != 0) {
				total += uint32(selW[i])
			}
		}
		if total > 0 {
			pick := flowHash % total
			for i, id := range sel {
				cm := prog.MemberByID[id]
				if cm == nil || (cm.EligBound && (dstMask&cm.EligBit) == 0) {
					continue
				}
				w := uint32(selW[i])
				if pick < w {
					chosen = id
					break
				}
				pick -= w
			}
		}
	} else {
		buckets := g.Buckets4
		if v6 {
			buckets = g.Buckets6
		}
		if len(buckets) > 0 {
			chosen = buckets[flowHash%uint32(len(buckets))]
		}
	}

	if chosen == 0 {
		if g.FallbackDrop {
			if gc != nil {
				gc.drops.Add(1)
			}
			m.noMember.Add(1)
			return DecisionUseDrop, nil
		}
		if gc != nil {
			gc.fallbacks.Add(1)
		}
		return DecisionFallbackFIB, nil
	}
	if gc != nil {
		gc.decisions.Add(1)
	}
	return chosen, prog.MemberByID[chosen]
}

// RecordMemberTraffic increments per-member packet/byte counters.
func (m *Manager) RecordMemberTraffic(memberID uint16, pkts, bytes uint64) {
	m.mu.RLock()
	mc := m.memberCnt[memberID]
	m.mu.RUnlock()
	if mc != nil {
		mc.packets.Add(pkts)
		mc.bytes.Add(bytes)
	}
}

func cloneAllTargets(in map[string]map[netip.Addr]uint32) map[string]map[netip.Addr]uint32 {
	out := make(map[string]map[netip.Addr]uint32, len(in))
	for t, m := range in {
		cp := make(map[netip.Addr]uint32, len(m))
		for a, b := range m {
			cp[a] = b
		}
		out[t] = cp
	}
	return out
}
