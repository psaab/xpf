package daemon

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/snmp"
)

// snmpBindTimeout bounds how long startSNMPLocked waits for the listener
// goroutine to confirm it bound UDP/161 before treating the start as failed.
// The real bind (ResolveUDPAddr + ListenUDP) is a synchronous syscall that
// reports in microseconds, so this ceiling only fires if a serve seam wedges;
// it exists solely to keep the apply path — which holds snmpReconMu — from
// blocking forever on a misbehaving listener.
const snmpBindTimeout = 5 * time.Second

// snmpEnabled reports whether the committed config asks for a running SNMP
// agent. It is the SINGLE source of truth shared by the boot start block
// (daemon_run.go) and the day-2 reconcile (reconcileSNMP) so the two can never
// diverge on what "SNMP is on" means: an SNMP stanza with at least one
// community, v3 user, or trap group (#15232 A48-03: a trap-group-only
// config must still start the agent + link monitor or its configured
// linkUp/linkDown notifications are silently never sent), and the snmpd
// process not administratively disabled.
func snmpEnabled(cfg *config.Config) bool {
	if cfg == nil || cfg.System.SNMP == nil {
		return false
	}
	s := cfg.System.SNMP
	if len(s.Communities) == 0 && len(s.V3Users) == 0 && len(s.TrapGroups) == 0 {
		return false
	}
	return !isProcessDisabled(cfg, "snmpd")
}

// snmpConfigHash is a deterministic fingerprint of the live SNMP stanza and
// its management-VRF bind, used as the reconcile idempotence gate: unchanged
// inputs hash equal, so a commit that changes neither is a true no-op (no
// listener bounce, no in-place swap). It hashes the RAW secret-bearing fields
// (community strings, v3 passwords) directly rather than the redacting
// MarshalJSON surface, so a community rename or password rotation is detected.
// Maps are walked in sorted-key order so the hash is stable across map
// iteration order.
func snmpConfigHash(cfg *config.Config) uint64 {
	h := fnv.New64a()
	if cfg == nil || cfg.System.SNMP == nil {
		return h.Sum64()
	}
	s := cfg.System.SNMP
	write := func(str string) {
		var l [8]byte
		binary.LittleEndian.PutUint64(l[:], uint64(len(str)))
		_, _ = h.Write(l[:])
		_, _ = h.Write([]byte(str))
	}
	writeUint := func(n int) {
		var raw [8]byte
		binary.LittleEndian.PutUint64(raw[:], uint64(n))
		_, _ = h.Write(raw[:])
	}
	write("vrf-device")
	write(snmpVRFDeviceForConfig(cfg))

	write(s.Location)
	write(s.Contact)
	write(s.Description)

	commNames := make([]string, 0, len(s.Communities))
	for name := range s.Communities {
		commNames = append(commNames, name)
	}
	sort.Strings(commNames)
	write("communities")
	writeUint(len(commNames))
	for _, name := range commNames {
		c := s.Communities[name]
		write(name)
		if c != nil {
			write(c.Authorization)
			// #5105: the community `clients` source-IP allowlist and its
			// per-entry `restrict` (deny) bit are live authorization inputs
			// enforced by SNMPCommunity.AllowsSource. A day-2 edit that changes
			// ONLY the allowlist (same name + authorization) must NOT hash
			// equal, or reconcile takes the idempotent no-op path and the
			// running agent keeps the stale (possibly allow-all) source policy
			// while the commit reports success. Hash the allowlist in DOCUMENT
			// order (not sorted): AllowsSource resolves an equal-length prefix
			// tie as deny-wins (order-independent, #5523 C179-049), so element
			// order is NOT authorization-significant. Hashing in document order
			// is nonetheless retained as a CONSERVATIVE superset: it may
			// spuriously reconcile on an order-only reshuffle of two
			// contradictory equal-length prefixes, but it never MISSES a real
			// authorization change. Identical config text yields identical
			// order, so an unchanged stanza still hashes equal (no spurious
			// reconcile).
			write("clients")
			writeUint(len(c.Clients))
			for _, cl := range c.Clients {
				write(cl.Prefix)
				if cl.Restrict {
					write("restrict")
				} else {
					write("allow")
				}
			}
			// #9416: the authored `client-list-name` references, and this is
			// NOT redundant with the resolved Clients above.
			//
			// A community whose ONLY restriction is an UNRESOLVABLE reference
			// has an EMPTY Clients — the referenced list does not exist, or is
			// empty — and is quarantined to deny-all through clientNets, which
			// this hash cannot see (the #5833 quarantine deliberately overrides
			// only the derived cache, never the config surface). So without
			// this line, adding such a reference to a previously-unrestricted
			// community hashes EQUAL, the reconcile takes the idempotent no-op
			// path, and the running agent keeps serving every source while the
			// commit reports success. That is exactly the #5105 class this
			// block exists to close, reached through a new door.
			//
			// Document order, de-duplicated by the compiler, for the same
			// reason the allowlist above is hashed in document order: it is a
			// conservative superset that can reconcile spuriously on a
			// reshuffle but can never MISS an authorization change.
			write("client-list-names")
			writeUint(len(c.ClientListNames))
			for _, ref := range c.ClientListNames {
				write(ref)
			}
			// #18844: lenient cross-root compilation can quarantine only the
			// derived enforcement cache to deny-all while preserving Clients
			// and ClientListNames exactly as authored. Those config-surface
			// fields therefore still hash equal to the previous valid config;
			// include this effective-policy marker so reconcile cannot no-op
			// and leave the running agent serving the old allow policy.
			//
			// Encode policy as a tagged, unconditional boolean. The true/false
			// value prevents an authored reference with the tag's text from
			// impersonating the quarantine marker.
			write("source-restriction-quarantined")
			if c.SourceRestrictionQuarantined() {
				write("true")
			} else {
				write("false")
			}
		}
		write("end-community")
	}

	tgNames := make([]string, 0, len(s.TrapGroups))
	for name := range s.TrapGroups {
		tgNames = append(tgNames, name)
	}
	sort.Strings(tgNames)
	write("trap-groups")
	writeUint(len(tgNames))
	for _, name := range tgNames {
		tg := s.TrapGroups[name]
		write(name)
		if tg != nil {
			write(tg.Version)
			targets := append([]string(nil), tg.Targets...)
			sort.Strings(targets)
			writeUint(len(targets))
			for _, t := range targets {
				write(t)
			}
			// #5522: the trap-group `categories` filter is a live dispatch
			// input enforced by pkg/snmp groupWantsCategory. A day-2 edit that
			// changes ONLY the category scope (same name + version + targets)
			// must NOT hash equal, or reconcile takes the idempotent no-op path
			// and the running agent keeps sending traps in the removed category
			// while the commit reports success. Sort so a reordered-but-
			// equivalent list still hashes equal (dispatch is set membership,
			// order-insensitive).
			write("categories")
			cats := append([]string(nil), tg.Categories...)
			sort.Strings(cats)
			writeUint(len(cats))
			for _, c := range cats {
				write(c)
			}
		}
		write("end-trap-group")
	}

	userNames := make([]string, 0, len(s.V3Users))
	for name := range s.V3Users {
		userNames = append(userNames, name)
	}
	sort.Strings(userNames)
	write("v3-users")
	writeUint(len(userNames))
	for _, name := range userNames {
		u := s.V3Users[name]
		write(name)
		if u != nil {
			write(u.AuthProtocol)
			write(u.AuthPassword.Reveal())
			write(u.PrivProtocol)
			write(u.PrivPassword.Reveal())
		}
		write("end-v3-user")
	}
	clientListNames := make([]string, 0, len(s.ClientLists))
	for name := range s.ClientLists {
		clientListNames = append(clientListNames, name)
	}
	sort.Strings(clientListNames)
	write("client-lists")
	writeUint(len(clientListNames))
	for _, name := range clientListNames {
		clients := s.ClientLists[name]
		write(name)
		writeUint(len(clients))
		for _, cl := range clients {
			write(cl.Prefix)
			if cl.Restrict {
				write("restrict")
			} else {
				write("allow")
			}
		}
		write("end-client-list")
	}
	return h.Sum64()
}

// snmpLinkLister enumerates the kernel links buildSNMPIfData turns into the
// SNMP ifTable. It is a package-level seam (defaulting to netlink.LinkList) so a
// test can drive the netlink-failure path — a live RTM_GETLINK dump cannot be
// forced to fail from a unit test — and assert the failure is surfaced rather
// than silently reported as an empty ifTable (#5523 C179-123).
var snmpLinkLister = netlink.LinkList

// snmpIfDataWarnInterval bounds how often buildSNMPIfData emits its
// netlink-failure warning. buildSNMPIfData runs once per SNMP poll and a
// manager may poll several times a second, so a persistently failing
// RTM_GETLINK dump would otherwise write one warning line per poll and drown
// the journal (#6396 C179-123 residual).
const snmpIfDataWarnInterval = time.Minute

// snmpIfDataFailThrottle rate-limits buildSNMPIfData's netlink-failure warning.
var snmpIfDataFailThrottle warnThrottle

// warnThrottle emits at most one log per interval for a repeating condition,
// counting how many occurrences it suppressed between emitted logs. It is safe
// for concurrent use. The zero value is ready: the first occurrence always
// emits.
type warnThrottle struct {
	mu         sync.Mutex
	logged     bool // an emit has happened and no reset since
	lastLog    time.Time
	suppressed int
}

// shouldLog reports whether the caller should emit its warning for an
// occurrence at now, and how many prior occurrences were suppressed since the
// last emitted log. It emits on the first occurrence and then at most once per
// interval; occurrences inside the window are counted and suppressed.
func (t *warnThrottle) shouldLog(now time.Time, interval time.Duration) (emit bool, suppressed int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.logged || now.Sub(t.lastLog) >= interval {
		suppressed = t.suppressed
		t.suppressed = 0
		t.lastLog = now
		t.logged = true
		return true, suppressed
	}
	t.suppressed++
	return false, 0
}

// reset clears the throttle after the condition clears (e.g. a successful
// read), so the next occurrence logs immediately. It reports whether the
// condition had been active and how many occurrences were suppressed since the
// last emitted log, so the caller can note a recovery exactly once.
func (t *warnThrottle) reset() (wasActive bool, suppressed int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	wasActive = t.logged
	suppressed = t.suppressed
	t.logged = false
	t.suppressed = 0
	t.lastLog = time.Time{}
	return wasActive, suppressed
}

// snmpRethIndexBase is the base for synthetic ifIndexes of bondless
// RETH rows (#15232 A48-04). Kernel ifIndexes are small positive ints;
// 1<<24 is far above any real NIC count and stable across polls, so a
// rethN row always sorts after kernel rows and never collides.
const snmpRethIndexBase = 1 << 24

// snmpRethInfo describes one configured reth for ifTable synthesis.
type snmpRethInfo struct {
	Name            string // authored reth name, e.g. "reth0"
	Index           int    // numeric suffix, e.g. 0 for reth0
	RedundancyGroup int
	MemberName      string // Linux name of the owning local member
	Primary         bool   // this node is RG primary
}

// snmpRethSource supplies reth rows for standalone buildSNMPIfData callers and
// unit tests that have no Daemon. Production agents started in startSNMPLocked
// pass d.daemonSNMPRethInfos directly through the per-agent SetIfDataFn
// closure so concurrent daemons/tests do not share package-global state.
var snmpRethSource func() ([]snmpRethInfo, []snmp.IfData)

// snmpLastChangeTracker is the fallback ifLastChange tracker for standalone
// buildSNMPIfData callers/tests that have no Daemon/Agent (#15232). Every live
// agent started by Daemon.startSNMPLocked owns its own per-agent
// lastChangeTracker anchored to agent.StartTime() (#19513), so ifLastChange
// shares the agent's exact monotonic sysUpTime clock across boot, day-2
// enable, and VRF-rebind restarts (0 <= ifLastChange <= sysUpTime).
var snmpLastChangeTracker = newLastChangeTracker(time.Now())

type lastChangeTracker struct {
	mu       sync.Mutex
	epoch    time.Time
	prevOper map[int]int
	changed  map[int]uint32
	lastAt   map[int]time.Time
}

// snmpRethSourceMu guards snmpRethSource (fallback for standalone tests).
var snmpRethSourceMu sync.Mutex

func newLastChangeTracker(epoch time.Time) *lastChangeTracker {
	return &lastChangeTracker{
		epoch:    epoch,
		prevOper: map[int]int{},
		changed:  map[int]uint32{},
		lastAt:   map[int]time.Time{},
	}
}

// timeTicksSince returns elapsed hundredths of a second from epoch to now,
// clamped at 0 for non-positive deltas and wrapping modulo 2^32 per RFC 2578.
func timeTicksSince(epoch, now time.Time) uint32 {
	d := now.Sub(epoch)
	if d <= 0 {
		return 0
	}
	return uint32(d / (10 * time.Millisecond))
}

// observe records oper for ifIndex during initial seeding or SNMP polling and
// returns its ifLastChange value. A first observation seeds prevOper with
// ifLastChange=0 (RFC 2863: state entered prior to agent initialization); a
// later differing observation stamps now relative to the tracker's epoch.
// Stale snapshots captured before a newer live event (now < lastAt[ifIndex])
// return the current changed timestamp without clobbering newer state (#19513).
func (t *lastChangeTracker) observe(ifIndex, oper int, now time.Time) uint32 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if last, ok := t.lastAt[ifIndex]; ok && now.Before(last) {
		return t.changed[ifIndex]
	}
	if prev, ok := t.prevOper[ifIndex]; ok && prev != oper {
		t.changed[ifIndex] = timeTicksSince(t.epoch, now)
	}
	t.prevOper[ifIndex] = oper
	t.lastAt[ifIndex] = now
	return t.changed[ifIndex]
}

// recordTransition records a live post-seed link oper-status transition
// delivered by monitorLinkState or HA RG ownership change (#19513). Unlike
// observe, a previously-unseen ifIndex (a link created after agent start) is
// stamped at now rather than left at 0. If a newer observation was already
// recorded (now < lastAt[ifIndex]) or a concurrent poll already observed the
// new oper state, the existing timestamp is preserved.
func (t *lastChangeTracker) recordTransition(ifIndex, oper int, now time.Time) uint32 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if last, ok := t.lastAt[ifIndex]; ok && now.Before(last) {
		return t.changed[ifIndex]
	}
	if prev, ok := t.prevOper[ifIndex]; !ok || prev != oper {
		t.changed[ifIndex] = timeTicksSince(t.epoch, now)
	}
	t.prevOper[ifIndex] = oper
	t.lastAt[ifIndex] = now
	return t.changed[ifIndex]
}

// retire removes a deleted kernel link's ifLastChange state so historical
// ifindexes do not accumulate across link churn and a later link reusing the
// same ifIndex is treated as newly seen instead of inheriting a stale
// timestamp (#19751). If a newer event (lastAt[ifIndex] > now) has already
// been recorded, the entry is kept to preserve event ordering.
func (t *lastChangeTracker) retire(ifIndex int, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if last, ok := t.lastAt[ifIndex]; ok && now.Before(last) {
		return
	}
	delete(t.prevOper, ifIndex)
	delete(t.changed, ifIndex)
	delete(t.lastAt, ifIndex)
}

// pruneKernel deletes kernel ifindex entries (< snmpRethIndexBase) that are
// absent from live, preserving synthetic RETH identities (>= snmpRethIndexBase)
// and any entry whose latest recorded event is newer than now (#19751).
func (t *lastChangeTracker) pruneKernel(live map[int]struct{}, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for idx := range t.prevOper {
		if idx >= snmpRethIndexBase {
			continue
		}
		if _, ok := live[idx]; ok {
			continue
		}
		if last, ok := t.lastAt[idx]; ok && now.Before(last) {
			continue
		}
		delete(t.prevOper, idx)
		delete(t.changed, idx)
		delete(t.lastAt, idx)
	}
	for idx := range t.changed {
		if idx >= snmpRethIndexBase {
			continue
		}
		if _, ok := live[idx]; ok {
			continue
		}
		if last, ok := t.lastAt[idx]; ok && now.Before(last) {
			continue
		}
		delete(t.changed, idx)
		delete(t.lastAt, idx)
	}
	for idx, last := range t.lastAt {
		if idx >= snmpRethIndexBase {
			continue
		}
		if _, ok := live[idx]; ok {
			continue
		}
		if now.Before(last) {
			continue
		}
		delete(t.lastAt, idx)
	}
}

func (t *lastChangeTracker) reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.prevOper = map[int]int{}
	t.changed = map[int]uint32{}
	t.lastAt = map[int]time.Time{}
	// Move the epoch into the past so a transition observed immediately
	// after a reset yields a non-zero TimeTicks (a same-hundredth
	// transition would otherwise be indistinguishable from "never").
	t.epoch = time.Now().Add(-time.Second)
}

// resetSNMPLastChangeForTest clears ifLastChange state between tests.
func resetSNMPLastChangeForTest() { snmpLastChangeTracker.reset() }

// buildSNMPIfDataForTest is buildSNMPIfData (kept as a named seam in tests).
func buildSNMPIfDataForTest() []snmp.IfData { return buildSNMPIfData() }

// parseRethIndex extracts N from "rethN"; ok=false for other names.
func parseRethIndex(name string) (int, bool) {
	if len(name) <= 4 || name[:4] != "reth" {
		return 0, false
	}
	n := 0
	for _, c := range name[4:] {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

// daemonSNMPRethInfos resolves configured reths against the active
// config + cluster state. A reth is synthesized only when it has a
// local owning member (RethToPhysical) — bondless reths have no
// kernel device, so without synthesis they had no ifTable row at all.
func (d *Daemon) daemonSNMPRethInfos() []snmpRethInfo {
	if d == nil || d.store == nil {
		return nil
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil {
		return nil
	}
	rethToPhys := cfg.RethToPhysical()
	rethRGOwners := cfg.RethRGOwners() // #17086 SSOT
	names := make([]string, 0, len(rethToPhys))
	for name := range rethToPhys {
		names = append(names, name)
	}
	sort.Strings(names)
	var out []snmpRethInfo
	for _, name := range names {
		idx, ok := parseRethIndex(name)
		if !ok {
			continue
		}
		rg := rethRGOwners[name]
		primary := true // standalone / no cluster: locally active
		if d.cluster != nil && rg > 0 {
			primary = d.cluster.IsLocalPrimary(rg)
		}
		out = append(out, snmpRethInfo{
			Name: name, Index: idx, RedundancyGroup: rg,
			MemberName: config.LinuxIfName(rethToPhys[name]), Primary: primary,
		})
	}
	return out
}

// recordSNMPRethRGTransition updates synthetic bondless RETH ifLastChange
// timestamps when an RG's primary ownership changes in handleClusterEventMerged
// (#19513), and invalidates the owning member's cached ethtool link speed
// (#19512) so post-failover polls refresh without taking snmpReconMu.
func (d *Daemon) recordSNMPRethRGTransition(rg int, primary bool) {
	tracker := d.snmpLastChange.Load()
	speedCache := d.snmpSpeedCache.Load()
	if tracker == nil && speedCache == nil {
		return
	}
	now := time.Now()
	for _, r := range d.daemonSNMPRethInfos() {
		if r.RedundancyGroup != rg {
			continue
		}
		var memberLink netlink.Link
		if link, err := d.fabricLinkByName(r.MemberName); err == nil && link != nil && link.Attrs() != nil {
			memberLink = link
		}
		if speedCache != nil {
			if memberLink != nil && memberLink.Attrs().Index > 0 {
				attrs := memberLink.Attrs()
				speedCache.invalidate(attrs.Index)
				if attrs.ParentIndex > 0 {
					speedCache.invalidate(attrs.ParentIndex)
				}
				if attrs.MasterIndex > 0 {
					speedCache.invalidate(attrs.MasterIndex)
				}
			} else {
				speedCache.invalidateAll()
			}
		}
		if tracker != nil {
			rethOper := 2
			if primary && memberLink != nil && linkOperUp(memberLink.Attrs()) {
				rethOper = 1
			}
			tracker.recordTransition(snmpRethIndexBase+r.Index, rethOper, now)
		}
	}
}

// synthesizeRethRows appends one synthetic row per reth whose owning
// member is present in kernelRows. Counters/speed/MTU are copied from
// the owning member; oper = RG-primary && member-up; admin follows the
// member. Rows are appended (the agent sorts by IfIndex per PDU).
func synthesizeRethRows(kernelRows []snmp.IfData, reths []snmpRethInfo, now time.Time, tracker *lastChangeTracker) []snmp.IfData {
	if len(reths) == 0 {
		return kernelRows
	}
	if tracker == nil {
		tracker = snmpLastChangeTracker
	}
	byName := make(map[string]*snmp.IfData, len(kernelRows))
	for i := range kernelRows {
		byName[kernelRows[i].IfDescr] = &kernelRows[i]
	}
	out := kernelRows
	for _, r := range reths {
		member, ok := byName[r.MemberName]
		if !ok {
			continue
		}
		oper := 2
		if r.Primary && member.OperStatus == 1 {
			oper = 1
		}
		synthIndex := snmpRethIndexBase + r.Index
		row := *member // copy counters, speed, MTU, error/discard fields
		row.IfIndex = synthIndex
		row.IfDescr = r.Name
		row.IfName = r.Name
		row.IfType = 53 // propVirtual
		row.AdminStatus = member.AdminStatus
		row.OperStatus = oper
		row.IfAlias = ""
		row.LastChange = tracker.observe(synthIndex, oper, now)
		out = append(out, row)
	}
	return out
}

// snmpUserspaceBindingScopeSource is the lock-free userspace dataplane
// capability queried by Daemon.buildSNMPIfData to identify AF_XDP-bound
// physical parents and their logical children (#19458).
type snmpUserspaceBindingScopeSource interface {
	BindingIfindexScope() dpuserspace.BindingIfindexScope
}

var (
	_ snmpUserspaceBindingScopeSource = (*dpuserspace.LegacyDataPlaneAdapter)(nil)
	_ snmpUserspaceBindingScopeSource = (*dpuserspace.Manager)(nil)
)

func (d *Daemon) daemonSNMPBindingScope() dpuserspace.BindingIfindexScope {
	if d == nil {
		return dpuserspace.BindingIfindexScope{}
	}
	src, ok := d.dataplane().(snmpUserspaceBindingScopeSource)
	if !ok {
		return dpuserspace.BindingIfindexScope{}
	}
	return src.BindingIfindexScope()
}

// snmpLinkCountersUnavailable reports whether link's kernel rtnl_link_stats
// must be suppressed in SNMP ifTable/ifXTable because link is a logical child
// of a userspace AF_XDP-bound physical netdev (#19458).
//
// Under userspace AF_XDP, the native XDP shim attaches only to the parent
// physical netdev and intercepts transit frames before Linux L2 child demux
// (e.g., 8021q vlan_do_rcv / ipvlan / macvlan) while egress transmits directly
// on the parent's XSK TX ring (bypassing vlan_dev_hard_start_xmit). Kernel
// rtnl_link_stats on the child therefore see only host/slow-path traffic and
// would falsely present an active logical unit as near-zero idle. Aligning
// with #15656/#16646, SNMP suppresses traffic counters on those child rows
// while keeping identity/status/speed columns alive and leaving parent
// physical NICs, synthesized reth rows, non-AF_XDP children (e.g. fxp0
// VLANs), and eBPF deployments untouched.
func snmpLinkCountersUnavailable(link netlink.Link, byIndex map[int]netlink.Link, scope dpuserspace.BindingIfindexScope) bool {
	if link == nil || len(scope.BoundParents) == 0 {
		return false
	}
	attrs := link.Attrs()
	if attrs == nil || attrs.Index <= 0 {
		return false
	}
	if parentIdx, ok := scope.ChildParentByIfindex[attrs.Index]; ok && parentIdx > 0 && parentIdx != attrs.Index {
		if _, bound := scope.BoundParents[parentIdx]; bound {
			return true
		}
	}
	if !snmpLinkInheritsParentSpeed(link) || attrs.ParentIndex <= 0 || attrs.ParentIndex == attrs.Index {
		return false
	}
	const maxDepth = 8
	cur := attrs.ParentIndex
	for depth := 0; depth < maxDepth; depth++ {
		if cur <= 0 || cur == attrs.Index {
			return false
		}
		if _, bound := scope.BoundParents[cur]; bound {
			return true
		}
		parent, ok := byIndex[cur]
		if !ok || parent == nil || parent.Attrs() == nil || !snmpLinkInheritsParentSpeed(parent) {
			return false
		}
		next := parent.Attrs().ParentIndex
		if next <= 0 || next == cur {
			return false
		}
		cur = next
	}
	return false
}

// buildSNMPKernelIfData returns only kernel (netlink) rows, without
// reth synthesis. It is the member-row source for synthesizeRethRows.
func buildSNMPKernelIfData() []snmp.IfData {
	return buildSNMPIfDataWith(false, snmpLastChangeTracker, nil, nil, dpuserspace.BindingIfindexScope{})
}

// buildSNMPIfData returns the live interface table for the SNMP ifTable /
// ifXTable, read from netlink at call time, using the standalone fallback
// lastChangeTracker and snmpRethSource. Production agents wire
// d.buildSNMPIfData(tracker) via startSNMPLocked so each agent instance uses
// its own startTime-anchored tracker, bounded ethtool speed cache, and
// daemon-scoped reth resolver (#19513, #19512).
func buildSNMPIfData() []snmp.IfData {
	return buildSNMPIfDataWith(true, snmpLastChangeTracker, nil, nil, dpuserspace.BindingIfindexScope{})
}

// buildSNMPIfData returns the live interface table for this daemon's SNMP
// agent, anchored to tracker's agent-startTime epoch and this daemon's active
// config / cluster state and per-agent ethtool speed cache (#19513, #19512).
// When no agent speed cache is installed (stopped/unstarted daemon), it falls
// back to the one-shot reader without allocating a persistent genetlink FD.
func (d *Daemon) buildSNMPIfData(tracker *lastChangeTracker) []snmp.IfData {
	var speedCache *snmpLinkSpeedCache
	if d != nil {
		speedCache = d.snmpSpeedCache.Load()
	}
	return buildSNMPIfDataWith(true, tracker, speedCache, d.daemonSNMPRethInfos, d.daemonSNMPBindingScope())
}

func buildSNMPIfDataWith(withReth bool, tracker *lastChangeTracker, speedCache *snmpLinkSpeedCache, rethFn func() []snmpRethInfo, bindingScope dpuserspace.BindingIfindexScope) []snmp.IfData {
	if tracker == nil {
		tracker = snmpLastChangeTracker
	}
	now := time.Now()
	links, err := snmpLinkLister()
	if err != nil {
		// #5523 C179-123: a transient netlink failure must NOT masquerade as a
		// healthy 0-interface ifTable. The SetIfDataFn callback contract
		// (func() []snmp.IfData) has no error channel, so an empty slice is the
		// only value we can hand back — but returning it SILENTLY let a manager
		// read the box as having no interfaces while the poll still looked
		// successful. Log the failure so the empty table is diagnosable and
		// distinguishable from a genuine no-interface box; the next poll
		// re-reads netlink and self-heals a transient error.
		//
		// #6396: the warning is rate-limited (snmpIfDataWarnInterval) so a
		// PERSISTENT failure — buildSNMPIfData runs once per poll, and a manager
		// may poll several times a second — logs once per window instead of one
		// line per poll. The first failure always logs; subsequent ones inside
		// the window are counted and reported with the next emitted line.
		if emit, suppressed := snmpIfDataFailThrottle.shouldLog(time.Now(), snmpIfDataWarnInterval); emit {
			slog.Warn("SNMP ifTable read failed; reporting empty interface table",
				"err", err, "suppressed_since_last", suppressed)
		}
		return nil
	}
	// A successful read clears the throttle so a later failure logs promptly
	// again; note the recovery once if the table had been failing (#6396).
	if wasActive, suppressed := snmpIfDataFailThrottle.reset(); wasActive {
		slog.Info("SNMP ifTable read recovered",
			"suppressed_failures", suppressed)
	}
	var speedMbpsByIndex map[int]uint32
	if len(links) > 0 {
		if speedCache != nil {
			speedMbpsByIndex = speedCache.read(links, snmpLinkSpeedReader)
		} else if snmpLinkSpeedReader != nil {
			speedMbpsByIndex = snmpLinkSpeedReader(links)
		} else {
			speedMbpsByIndex = readSNMPLinkSpeeds(links)
		}
	}
	var linksByIndex map[int]netlink.Link
	if len(bindingScope.BoundParents) > 0 && len(links) > 0 {
		linksByIndex = make(map[int]netlink.Link, len(links))
		for _, link := range links {
			if link == nil || link.Attrs() == nil || link.Attrs().Index <= 0 {
				continue
			}
			linksByIndex[link.Attrs().Index] = link
		}
	}
	liveKernel := make(map[int]struct{}, len(links))
	var result []snmp.IfData
	for _, link := range links {
		attrs := link.Attrs()
		liveKernel[attrs.Index] = struct{}{}
		ifType := 6 // ethernetCsmacd
		switch link.Type() {
		case "vrf":
			ifType = 53 // propVirtual
		case "gre", "ip6tnl", "xfrm":
			ifType = 131 // tunnel
		case "veth":
			ifType = 53
		case "tuntap":
			// #20840: layer-3 TUN anchors (WireGuard, Tailscale, GRE) are
			// tunnels rather than Ethernet; layer-2 TAP preserves ethernetCsmacd.
			if tun, ok := link.(*netlink.Tuntap); ok && tun.Mode == netlink.TUNTAP_MODE_TUN {
				ifType = 131 // tunnel
			}
		}
		if attrs.Name == "lo" {
			ifType = 24 // softwareLoopback
		}
		admin := 2 // down
		if attrs.Flags&net.FlagUp != 0 {
			admin = 1
		}
		oper := 2 // down
		if linkOperUp(attrs) {
			oper = 1
		}
		ifSpeed, ifHighSpeed := snmpIfSpeedValues(speedMbpsByIndex[attrs.Index])
		var stats *netlink.LinkStatistics
		if attrs.Statistics != nil {
			stats = attrs.Statistics
		}
		entry := snmp.IfData{
			IfIndex:     attrs.Index,
			IfDescr:     attrs.Name,
			IfType:      ifType,
			IfMtu:       attrs.MTU,
			IfSpeed:     ifSpeed,
			AdminStatus: admin,
			OperStatus:  oper,
			IfName:      attrs.Name,
			IfHighSpeed: ifHighSpeed,
		}
		if snmpLinkCountersUnavailable(link, linksByIndex, bindingScope) {
			entry.CountersUnavailable = true
		} else if stats != nil {
			deriveIfCounters(&entry, stats)
		}
		entry.LastChange = tracker.observe(attrs.Index, oper, now)
		result = append(result, entry)
	}
	tracker.pruneKernel(liveKernel, now)
	if withReth {
		var reths []snmpRethInfo
		if rethFn != nil {
			reths = rethFn()
		} else {
			snmpRethSourceMu.Lock()
			src := snmpRethSource
			snmpRethSourceMu.Unlock()
			if src != nil {
				reths, _ = src()
			}
		}
		result = synthesizeRethRows(result, reths, now, tracker)
	}
	return result
}

// deriveIfCounters fills the IF-MIB packet/octet counter fields of entry from
// the Linux rtnl_link_stats the kernel exposes through netlink. It is factored
// out of buildSNMPIfData as a pure seam so the class-counter semantics can be
// unit-tested without a live netlink socket (#5050).
//
// IF-MIB class semantics (RFC 2863): ifInUcastPkts / ifHCInUcastPkts count
// packets that were NOT addressed to a multicast or broadcast address, and the
// unicast / multicast / broadcast columns must not overlap. Linux
// rtnl_link_stats reports total RxPackets/TxPackets plus a single RX
// `multicast` sub-count; it exposes no RX broadcast count and no TX
// multicast/broadcast breakdown at all. Copying RxPackets/TxPackets straight
// into the unicast counters (the old behavior) folded multicast+broadcast into
// unicast, so a manager summing the class columns double-counted them.
func deriveIfCounters(entry *snmp.IfData, stats *netlink.LinkStatistics) {
	entry.InOctets = uint32(stats.RxBytes)
	entry.OutOctets = uint32(stats.TxBytes)
	entry.HCInOctets = stats.RxBytes
	entry.HCOutOctets = stats.TxBytes

	// IN unicast = RxPackets - Multicast: the one non-unicast RX subset the
	// kernel gives us. Clamp at 0 in case a racy stats read observes
	// Multicast > RxPackets (the two counters are not sampled atomically).
	inUcast := stats.RxPackets
	if stats.Multicast > inUcast {
		inUcast = 0
	} else {
		inUcast -= stats.Multicast
	}
	entry.HCInUcastPkts = inUcast
	entry.InUcastPkts = uint32(inUcast)
	entry.InNonUcastPkts = uint32(stats.Multicast)
	entry.InErrors = uint32(stats.RxErrors)
	entry.InDiscards = uint32(stats.RxDropped)
	entry.InUnknownProtos = 0

	// OUT unicast: rtnl_link_stats exposes no TX multicast/broadcast
	// breakdown, so an exact TX unicast count is unavailable. TxPackets is
	// an upper bound; the (typically negligible on a routed firewall) TX
	// non-unicast residual cannot be separated and is not subtracted. This
	// is a documented approximation, not a relabelled total for a counter we
	// could otherwise split.
	entry.HCOutUcastPkts = stats.TxPackets
	entry.OutUcastPkts = uint32(stats.TxPackets)
	entry.OutNonUcastPkts = 0
	entry.OutErrors = uint32(stats.TxErrors)
	entry.OutDiscards = uint32(stats.TxDropped)

	// ifInMulticastPkts is the only non-unicast class Linux exposes. The
	// broadcast columns and the TX class columns stay 0 because
	// rtnl_link_stats does not report them — an honest zero is better than
	// folding those packets into the unicast counter.
	entry.InMulticastPkts = uint32(stats.Multicast)
}

// reconcileSNMP reconciles the running SNMP subsystem against the committed
// config on every apply (#3967). Before this, the agent + trap-group monitor
// were started ONCE at boot; a day-2 commit that enabled SNMP, added a
// community/trap target, or disabled SNMP sat inert in the config until a
// daemon restart. reconcileSNMP closes that gap by matching the live subsystem
// to the config on each commit:
//
//   - disabled -> enabled: create and start the agent listener and the
//     link-state monitor (which tracks ifLastChange and emits link traps
//     whenever trap groups are configured).
//   - enabled  -> disabled: stop the listener and the monitor.
//   - enabled  -> enabled (SNMP stanza changed only): swap the live
//     authorization / community / trap-target set in place via UpdateConfig
//     (no listener bounce).
//   - enabled  -> enabled (management-VRF bind changed): restart the listener
//     so the UDP socket and traps use the new routing context.
//   - enabled  -> enabled (stanza and bind unchanged): no-op (idempotence gate
//     on snmpConfigHash).
//
// It returns true when it changed the running subsystem. It runs BEFORE the
// dataplane apply in applyConfigLocked, mirroring the pre-#3967 UpdateConfig
// placement, so a committed change reaches the agent even on an apply that
// aborts early on a dataplane protocol-gate error.
//
// The START path requires d.snmpBootReady (set after the boot block) and
// d.daemonCtx. During the boot apply, snmpBootReady is still false so this
// no-ops the start and the boot block owns the first start (which respects
// config-only / bootstrap suppression). The UpdateConfig and disable paths do
// not depend on snmpBootReady, so an agent that IS running is always reconciled.
func (d *Daemon) reconcileSNMP(cfg *config.Config) bool {
	return d.reconcileSNMPWithOptions(cfg, false)
}

// reconcileSNMPPreVRF runs the early pre-VRF SNMP pass in applyConfigLocked
// (#19337). It immediately enforces every revocation and main-table lifecycle
// change (disable, in-place community/v3/trap updates, teardown of a stale or
// wrong-VRF listener, and main-table starts), while deferring starts/restarts
// that bind to vrf-mgmt until the post-applyVRFReconcile pass in the same
// apply so SO_BINDTODEVICE never races VRF creation or burns engineBoots on
// ENODEV.
func (d *Daemon) reconcileSNMPPreVRF(cfg *config.Config) bool {
	return d.reconcileSNMPWithOptions(cfg, true)
}

func (d *Daemon) reconcileSNMPWithOptions(cfg *config.Config, deferVRFStart bool) bool {
	d.snmpReconMu.Lock()
	defer d.snmpReconMu.Unlock()

	desired := snmpEnabled(cfg)

	// Disable path: stop a running agent; no-op when already stopped.
	if !desired {
		if d.snmpAgent == nil {
			return false
		}
		d.teardownSNMPLocked()
		d.snmpHash, d.snmpHashSet = 0, false
		slog.Info("SNMP agent stopped (configuration disabled)")
		return true
	}

	h := snmpConfigHash(cfg)
	vrfDevice := snmpVRFDeviceForConfig(cfg)
	// Enable path, no agent running: start it. Gated on the boot handoff, a
	// live uncancelled daemonCtx, and an unfenced daemon so neither the boot
	// apply nor a shutdown race can start a duplicate or zombie listener.
	if d.snmpAgent == nil {
		if !d.snmpStartAllowedLocked() {
			return false
		}
		if deferVRFStart && vrfDevice != "" {
			return false
		}
		// Record the desired hash ONLY on a confirmed-listening agent. If the
		// bind failed (e.g. transient UDP/161 conflict), startSNMPLocked has
		// already torn the half-started agent down and returned the error;
		// leaving snmpHash/snmpHashSet unchanged keeps d.snmpAgent nil, so the
		// NEXT identical apply re-enters this branch and RETRIES the bind
		// (self-heals a transient failure) instead of silently no-oping (#5110).
		if err := d.startSNMPLocked(cfg); err != nil {
			slog.Warn("SNMP agent start failed; leaving desired hash unrecorded so the next apply retries the bind",
				"err", err)
			return false
		}
		d.snmpHash, d.snmpHashSet = h, true
		return true
	}

	// #16626: SO_BINDTODEVICE resolves the VRF name to an ifindex when the
	// socket binds. Only a confirmed not-found lookup proves the device is
	// absent and forces a restart. Other netlink errors are transient/unknown,
	// so retain the healthy listener and last known index. A zero recorded
	// index cannot prove which ifindex the existing socket bound to; the first
	// successful lookup forces a restart/rebind before recording the live index.
	vrfIndexChanged := false
	if vrfDevice != "" && d.snmpVRFDevice == vrfDevice {
		live, err := d.fabricLinkByName(vrfDevice)
		liveIndex, liveIsVRF := snmpVRFIdentityIndex(live)
		if d.snmpVRFIndex == 0 {
			vrfIndexChanged = err == nil && liveIsVRF && liveIndex != 0
		} else if err != nil {
			vrfIndexChanged = isSNMPVRFLinkNotFound(err)
		} else if liveIsVRF && liveIndex != 0 {
			vrfIndexChanged = liveIndex != d.snmpVRFIndex
		}
	}

	// Agent already running: idempotent no-op when the stanza and management
	// VRF bind are unchanged.
	if d.snmpHashSet && h == d.snmpHash && d.snmpVRFDevice == vrfDevice && !vrfIndexChanged {
		return false
	}

	// A changed management-VRF bind cannot be applied in place: the listener
	// socket and trap senders are pinned to the device at agent start.
	if d.snmpVRFDevice != vrfDevice || vrfIndexChanged {
		d.teardownSNMPLocked()
		d.snmpHash, d.snmpHashSet = 0, false
		if d.daemonCtx == nil || d.daemonCtx.Err() != nil || d.applyFencedForBackground() {
			return true
		}
		if deferVRFStart && vrfDevice != "" && d.snmpStartAllowedLocked() {
			return true
		}
		if err := d.startSNMPLocked(cfg); err != nil {
			slog.Warn("SNMP agent restart for management-VRF change failed; next apply will retry",
				"err", err)
			return true
		}
		d.snmpHash, d.snmpHashSet = h, true
		slog.Info("SNMP agent restarted after management-VRF bind changed")
		return true
	}

	// Live in-place reconcile: swap authorization / community / trap targets
	// without dropping the UDP listener.
	d.snmpAgent.UpdateConfig(cfg.System.SNMP)

	// Ensure the link-state monitor is running whenever the agent is live
	// (startSNMPLocked launches it unconditionally for ifLastChange and traps;
	// this guard self-heals if a future path ever leaves it stopped).
	if !d.snmpMonitorRunning && d.snmpCtx != nil {
		d.startSNMPMonitorLocked()
	}

	d.snmpHash, d.snmpHashSet = h, true
	slog.Info("SNMP agent configuration reconciled")
	return true
}

func snmpVRFDeviceForConfig(cfg *config.Config) string {
	if len(managementVRFIfaceSet(cfg)) == 0 {
		return ""
	}
	return config.ManagementVRFDeviceName
}

func isSNMPVRFLinkNotFound(err error) bool {
	var notFound netlink.LinkNotFoundError
	return errors.As(err, &notFound)
}

// snmpVRFIdentityIndex recognizes only actual VRF links as authoritative
// management-VRF identities. Same-name links of another type are foreign
// occupants and must never steer SNMP rebinding.
func snmpVRFIdentityIndex(link netlink.Link) (int, bool) {
	vrf, ok := link.(*netlink.Vrf)
	if !ok || vrf == nil || vrf.Attrs() == nil {
		return 0, false
	}
	return vrf.Attrs().Index, true
}

// snmpStartAllowedLocked reports whether starting a new SNMP listener is
// permitted: boot handoff must have completed, the daemon lifetime context must
// be live (non-nil and uncancelled), and background applies must not be fenced
// for shutdown (#6788/#19337). The caller MUST hold snmpReconMu.
func (d *Daemon) snmpStartAllowedLocked() bool {
	return d.snmpBootReady &&
		d.daemonCtx != nil &&
		d.daemonCtx.Err() == nil &&
		!d.applyFencedForBackground()
}

// snmpVRFNeedsIndexReconcile reports whether the management-VRF SNMP listener
// needs a reconcile: either a running vrf-mgmt listener's recorded ifindex
// drifted/vanished (#16626/#17686), or a stopped SNMP agent should be started
// because SNMP + management interfaces are active and a real vrf-mgmt *netlink.Vrf
// now exists (#19337). Transient link-lookup failures, foreign non-VRF links,
// cancelled daemon contexts, and shutdown-fenced daemons return false.
func (d *Daemon) snmpVRFNeedsIndexReconcile() bool {
	d.snmpReconMu.Lock()
	agent := d.snmpAgent
	boundDevice := d.snmpVRFDevice
	boundIndex := d.snmpVRFIndex
	startAllowed := d.snmpStartAllowedLocked()
	fenced := d.applyFencedForBackground() || (d.daemonCtx != nil && d.daemonCtx.Err() != nil)
	d.snmpReconMu.Unlock()

	if fenced {
		return false
	}
	if agent == nil {
		if !startAllowed || d.store == nil {
			return false
		}
		cfg := d.store.ActiveConfig()
		if !snmpEnabled(cfg) || snmpVRFDeviceForConfig(cfg) != config.ManagementVRFDeviceName {
			return false
		}
		live, err := d.fabricLinkByName(config.ManagementVRFDeviceName)
		if err != nil {
			return false
		}
		liveIndex, liveIsVRF := snmpVRFIdentityIndex(live)
		return liveIsVRF && liveIndex != 0
	}
	if boundDevice != config.ManagementVRFDeviceName {
		return false
	}
	live, err := d.fabricLinkByName(boundDevice)
	if err != nil {
		return boundIndex != 0 && isSNMPVRFLinkNotFound(err)
	}
	liveIndex, liveIsVRF := snmpVRFIdentityIndex(live)
	return liveIsVRF && liveIndex != 0 &&
		(boundIndex == 0 || boundIndex != liveIndex)
}

// startSNMPLocked creates the SNMP agent for cfg and starts its UDP/161
// listener and netlink link-state monitor (tracking ifLastChange on the
// agent's sysUpTime clock and emitting traps when trap groups are configured)
// on a fresh lifetime context derived from d.daemonCtx. The caller MUST hold
// snmpReconMu and MUST have verified snmpEnabled(cfg). Shared by the boot start
// block and reconcileSNMP so both go through one implementation (#3967).
//
// It waits (bounded by snmpBindTimeout) for the listener goroutine to confirm
// it actually bound the socket before returning, and returns a non-nil error if
// the bind FAILED (or timed out). On that error path it has already rolled the
// half-started agent back via teardownSNMPLocked — no goroutine or socket is
// left behind and d.snmpAgent is nil again — so the caller must NOT publish the
// running-config hash and a later identical apply can retry a clean start. This
// closes #5110: the pre-fix serve closure discarded Agent.Start's bind error,
// so a transient UDP/161 failure left SNMP absent while the desired hash still
// recorded "applied", no-oping every subsequent identical commit.
func (d *Daemon) startSNMPLocked(cfg *config.Config) error {
	// A management VRF is created only when management interfaces are
	// configured. Keep SNMP on the main routing context otherwise. When the
	// management VRF is expected, refuse a known same-name foreign occupant;
	// its ifindex is not a safe SO_BINDTODEVICE target.
	vrfDevice := snmpVRFDeviceForConfig(cfg)
	if vrfDevice != "" {
		link, err := d.fabricLinkByName(vrfDevice)
		if err != nil && !isSNMPVRFLinkNotFound(err) {
			return fmt.Errorf("snmp: verify management VRF %q before binding: %w", vrfDevice, err)
		}
		if err == nil {
			if _, ok := snmpVRFIdentityIndex(link); !ok {
				return fmt.Errorf("snmp: management device %q is not a VRF link", vrfDevice)
			}
		}
	}
	ctx, cancel := context.WithCancel(d.daemonCtx)
	bootsPath, engineIDPath := d.snmpBootsPath, d.snmpEngineIDPath
	if bootsPath == "" {
		bootsPath = defaultSNMPBootsPath
	}
	if engineIDPath == "" {
		engineIDPath = defaultSNMPEngineIDPath
	}
	agent := snmp.NewAgentWithPaths(cfg.System.SNMP, bootsPath, engineIDPath)
	// #19513: anchor ifLastChange to THIS agent's exact monotonic StartTime
	// (sysUpTime.0 epoch) so 0 <= ifLastChange <= sysUpTime holds across boot,
	// day-2 enable, and VRF-rebind restarts, with pre-start states reading 0
	// per RFC 2863 and no cross-restart/cross-daemon tracker leakage.
	tracker := newLastChangeTracker(agent.StartTime())
	// #19512: per-agent TTL + event-invalidated ethtool link-speed cache with
	// a persistent genetlink connection scoped to this agent's lifetime/netns.
	speedCache := newSNMPLinkSpeedCache(snmpLinkSpeedCacheTTL)
	if vrfDevice == "" {
		slog.Warn("SNMP management VRF is not configured; serving from main routing table")
	}
	agent.SetVRFDevice(vrfDevice)
	agent.SetIfDataFn(func() []snmp.IfData {
		return d.buildSNMPIfData(tracker)
	})

	// The serve seam binds UDP/161 and then serves for the lifetime of ctx. It
	// reports the bind outcome on `ready` EXACTLY ONCE — nil once the listener
	// is bound (before entering the blocking serve loop), or the bind error if
	// it failed — so startSNMPLocked can gate hash publication on a real bind.
	// The default splits Agent.Bind (synchronous bind) from Agent.Serve (the
	// blocking loop); tests inject a seam that scripts the bind outcome without
	// touching a privileged socket.
	serve := d.snmpServe
	if serve == nil {
		serve = func(ctx context.Context, a *snmp.Agent, ready chan<- error) {
			if err := a.Bind(ctx); err != nil {
				ready <- err
				return
			}
			ready <- nil
			a.Serve()
		}
	}

	wg := &sync.WaitGroup{}
	d.snmpAgent = agent
	d.snmpLastChange.Store(tracker)
	if prevCache := d.snmpSpeedCache.Swap(speedCache); prevCache != nil {
		prevCache.close()
	}
	d.snmpCtx = ctx
	d.snmpCancel = cancel
	d.snmpWg = wg
	d.snmpMonitorRunning = false

	// Buffered so the listener goroutine never blocks on the send even if we
	// stopped waiting (timeout path) before it reported.
	ready := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		serve(ctx, agent, ready)
	}()

	var bindErr error
	select {
	case bindErr = <-ready:
	case <-time.After(snmpBindTimeout):
		bindErr = fmt.Errorf("snmp: listener did not confirm bind within %s", snmpBindTimeout)
	}
	if bindErr != nil {
		// Roll the partially-started agent back so the failure path leaks no
		// goroutine/socket and the next identical apply retries a clean start.
		d.teardownSNMPLocked()
		return bindErr
	}

	// After the listener reports bind success, confirm that the name still
	// resolves to an actual VRF. A foreign same-name replacement during bind
	// invalidates the start; an unresolved index remains unknown and will be
	// reconciled once a live VRF can be observed.
	liveVRFIndex := 0
	if vrfDevice != "" {
		link, err := d.fabricLinkByName(vrfDevice)
		if err != nil && !isSNMPVRFLinkNotFound(err) {
			d.teardownSNMPLocked()
			return fmt.Errorf("snmp: verify management VRF %q after binding: %w", vrfDevice, err)
		}
		if err == nil {
			var isVRF bool
			liveVRFIndex, isVRF = snmpVRFIdentityIndex(link)
			if !isVRF {
				d.teardownSNMPLocked()
				return fmt.Errorf("snmp: management device %q changed to a non-VRF link while binding", vrfDevice)
			}
		}
	}

	// Always run the netlink link-state monitor while the SNMP agent is live
	// (#19513): it seeds initial oper states at agent start and stamps
	// ifLastChange on live carrier/oper transitions (including between-poll
	// flaps), even when no trap groups are configured. Trap delivery itself
	// remains gated on cfg.TrapGroups inside Agent.sendLinkTraps.
	d.startSNMPMonitorLocked()
	d.snmpVRFDevice = vrfDevice
	// #16626: record only a VRF identity confirmed after bind. A missing link
	// or unknown index leaves 0 so the first later successful VRF check forces
	// a conservative restart/rebind before adopting that index.
	d.snmpVRFIndex = liveVRFIndex
	slog.Info("SNMP agent started",
		"communities", len(cfg.System.SNMP.Communities),
		"v3_users", len(cfg.System.SNMP.V3Users),
		"trap_groups", len(cfg.System.SNMP.TrapGroups))
	return nil
}

// startSNMPMonitorLocked launches the netlink link-state trap monitor on the
// agent's lifetime context. The caller MUST hold snmpReconMu, MUST have a
// running agent (d.snmpAgent != nil, d.snmpCtx != nil), and MUST check
// d.snmpMonitorRunning first so the monitor is never started twice.
func (d *Daemon) startSNMPMonitorLocked() {
	d.snmpMonitorRunning = true
	wg, ctx := d.snmpWg, d.snmpCtx
	wg.Add(1)
	go func() {
		defer wg.Done()
		d.monitorLinkState(ctx)
	}()
}

// teardownSNMPLocked cancels the agent's lifetime context, joins the listener
// and monitor goroutines, closes the UDP socket, and clears the per-agent
// handles. The caller MUST hold snmpReconMu. Joining before nilling d.snmpAgent
// and clearing d.snmpLastChange establishes a happens-before edge so the
// monitor goroutine's reads of d.snmpAgent (emitLinkStateTrap) and
// d.snmpLastChange never race the clear. Nil-safe / idempotent.
func (d *Daemon) teardownSNMPLocked() {
	if d.snmpCancel != nil {
		d.snmpCancel()
	}
	if d.snmpWg != nil {
		d.snmpWg.Wait()
	}
	if d.snmpAgent != nil {
		d.snmpAgent.Stop()
		enqueued, sent, dropped := d.snmpAgent.TrapStats()
		d.snmpTrapsEnqueued += enqueued
		d.snmpTrapsSent += sent
		d.snmpTrapsDropped += dropped
	}
	d.snmpAgent = nil
	d.snmpLastChange.Store(nil)
	if oldCache := d.snmpSpeedCache.Swap(nil); oldCache != nil {
		oldCache.close()
	}
	d.snmpCtx = nil
	d.snmpCancel = nil
	d.snmpWg = nil
	d.snmpMonitorRunning = false
	d.snmpVRFDevice = ""
	d.snmpVRFIndex = 0
}

// teardownSNMP stops the SNMP subsystem during daemon shutdown. The agent
// goroutines bind to d.daemonCtx (never cancelled in production), so an
// explicit teardown is needed to release UDP/161 and join the goroutines on
// stop. Nil-safe / idempotent.
func (d *Daemon) teardownSNMP() {
	d.snmpReconMu.Lock()
	defer d.snmpReconMu.Unlock()
	d.teardownSNMPLocked()
	d.snmpHash, d.snmpHashSet = 0, false
}

// defaultSNMPBootsPath and defaultSNMPEngineIDPath stand in for a Daemon's
// empty snmpBootsPath/snmpEngineIDPath. Empty means the snmp package default
// under /var/lib/xpf, which is production behaviour. The package TestMain
// points them at a temp dir so a test whose Daemon leaves the fields empty
// does not persist SNMP engine state into the host's /var/lib/xpf when run as
// real root (#19084).
var (
	defaultSNMPBootsPath    string
	defaultSNMPEngineIDPath string
)
