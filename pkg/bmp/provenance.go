package bmp

// Provenance lifecycle: turns a BMP feed into per-destination forwarding
// eligibility tables (*forwarding.EligTable), upholding:
//
//  1. A PARTIALLY REBUILT TABLE IS NEVER PUBLISHED.
//  2. Incremental withdrawals/PeerDowns cannot be starved under continuous churn
//     (bounded by maxDirtyAge).
//  3. Retarget clears removed target bits immediately in both building/live and
//     the already-published table (even while STALE) so reused bits never alias.
//  4. Per-peer Adj-RIB-In prefix counts are strictly bounded.

import (
	"net/netip"
	"sort"
	"time"

	"github.com/psaab/xpf/pkg/forwarding"
)

const (
	// DefaultSettle is how long a BMP feed must remain quiet after Peer Up before
	// a rebuild is considered complete and published.
	DefaultSettle = 2 * time.Second
	// DefaultExpiry is how long a stale table stays enforced after disconnect
	// before expiring to empty (triggering group fallback).
	DefaultExpiry = 5 * time.Minute
	// DefaultMaxRoutesPerPeer bounds per-peer Adj-RIB-In prefix storage.
	DefaultMaxRoutesPerPeer = 2_000_000
)

type store struct {
	masks     map[netip.Prefix]uint32
	peerCount map[uint32]int
	maxPer    int
}

func newStore(hint, maxPer int) *store {
	if hint < 0 {
		hint = 0
	}
	if maxPer <= 0 {
		maxPer = DefaultMaxRoutesPerPeer
	}
	return &store{
		masks:     make(map[netip.Prefix]uint32, hint),
		peerCount: make(map[uint32]int),
		maxPer:    maxPer,
	}
}

func (s *store) add(p netip.Prefix, bit uint32) bool {
	if bit == 0 || !p.IsValid() {
		return true
	}
	k := p.Masked()
	cur := s.masks[k]
	if cur&bit != 0 {
		return true
	}
	if s.peerCount[bit] >= s.maxPer {
		return false
	}
	s.masks[k] = cur | bit
	s.peerCount[bit]++
	return true
}

func (s *store) withdraw(p netip.Prefix, bit uint32) {
	if bit == 0 || !p.IsValid() {
		return
	}
	k := p.Masked()
	m, ok := s.masks[k]
	if !ok || m&bit == 0 {
		return
	}
	if s.peerCount[bit] > 0 {
		s.peerCount[bit]--
		if s.peerCount[bit] == 0 {
			delete(s.peerCount, bit)
		}
	}
	if m &^= bit; m == 0 {
		delete(s.masks, k)
	} else {
		s.masks[k] = m
	}
}

func (s *store) peerDown(removedMask uint32) {
	if removedMask == 0 {
		return
	}
	for k, m := range s.masks {
		cleared := m & removedMask
		if cleared == 0 {
			continue
		}
		for b := cleared; b != 0; {
			lsb := b & -b
			if s.peerCount[lsb] > 0 {
				s.peerCount[lsb]--
				if s.peerCount[lsb] == 0 {
					delete(s.peerCount, lsb)
				}
			}
			b &^= lsb
		}
		if m &^= removedMask; m == 0 {
			delete(s.masks, k)
		} else {
			s.masks[k] = m
		}
	}
}

func (s *store) len() int { return len(s.masks) }

func (s *store) compile() *forwarding.EligTable {
	b := forwarding.NewEligBuilder(len(s.masks))
	for p, m := range s.masks {
		b.Add(p, m)
	}
	return b.Build()
}

// Snapshot is handed across a receiver restart via Config.Adopt.
type Snapshot struct {
	Table       *forwarding.EligTable
	TableName   string
	Targets     map[netip.Addr]uint32
	CompletedAt time.Time
	StaleSince  time.Time
	State       forwarding.EligState
}

// ProvenanceEntry summarizes one prefix and the peer addresses holding it.
type ProvenanceEntry struct {
	Prefix string   `json:"prefix"`
	Peers  []string `json:"peers"`
}

type rawProvenanceRow struct {
	prefix netip.Prefix
	mask   uint32
}

// Tracker owns one routing table's BMP provenance lifecycle.
type Tracker struct {
	settle      time.Duration
	expiry      time.Duration
	maxDirtyAge time.Duration
	maxPerPeer  int

	building  *store
	lastMsg   time.Time
	sawPeerUp bool
	upBits    uint32
	eorBits   uint32
	eorAllAt  time.Time

	live        *store
	published   *forwarding.EligTable
	state       forwarding.EligState
	completedAt time.Time
	staleSince  time.Time
	dirty       bool
	dirtySince  time.Time

	routesDropped uint64
}

// NewTracker constructs a Tracker in EligPending state.
func NewTracker(settle, expiry time.Duration, maxRoutesPerPeer int) *Tracker {
	if settle <= 0 {
		settle = DefaultSettle
	}
	if expiry <= 0 {
		expiry = DefaultExpiry
	}
	if maxRoutesPerPeer <= 0 {
		maxRoutesPerPeer = DefaultMaxRoutesPerPeer
	}
	maxDirty := 2 * settle
	if maxDirty < 500*time.Millisecond {
		maxDirty = 500 * time.Millisecond
	}
	return &Tracker{
		settle:      settle,
		expiry:      expiry,
		maxDirtyAge: maxDirty,
		maxPerPeer:  maxRoutesPerPeer,
		state:       forwarding.EligPending,
	}
}

// Adopt inherits a previously published table and its completion timestamp
// across a receiver restart, marking it STALE so its expiry timer continues.
func (t *Tracker) Adopt(tab *forwarding.EligTable, completedAt time.Time) {
	t.AdoptWithStaleSince(tab, completedAt, completedAt)
}

// AdoptWithStaleSince inherits a previously published table across a receiver
// restart while preserving the first disconnect timestamp (staleSince) rather
// than measuring stale expiry from completedAt (#19649).
func (t *Tracker) AdoptWithStaleSince(tab *forwarding.EligTable, completedAt, staleSince time.Time) {
	if tab == nil {
		return
	}
	t.published = tab
	t.state = forwarding.EligStale
	t.completedAt = completedAt
	if !staleSince.IsZero() {
		t.staleSince = staleSince
	} else {
		t.staleSince = completedAt
	}
}

// Snapshot returns the currently published table and its timestamps for Adopt.
func (t *Tracker) Snapshot() Snapshot {
	return Snapshot{
		Table:       t.published,
		CompletedAt: t.completedAt,
		StaleSince:  t.staleSince,
		State:       t.state,
	}
}

// State returns the current freshness state.
func (t *Tracker) State() forwarding.EligState { return t.state }

// Building reports whether a replacement side-rebuild is currently in progress.
func (t *Tracker) Building() bool { return t.building != nil }

// Table returns the currently published table (nil if none). Never a partial rebuild.
func (t *Tracker) Table() *forwarding.EligTable { return t.published }

// RoutesDropped returns the cumulative routes dropped due to per-peer caps.
func (t *Tracker) RoutesDropped() uint64 { return t.routesDropped }

// PrefixCount returns the number of unique prefixes in the live store.
func (t *Tracker) PrefixCount() int {
	if t.live == nil {
		return 0
	}
	return t.live.len()
}

// PeerPrefixCount returns how many prefixes a target bit holds in the live store.
func (t *Tracker) PeerPrefixCount(bit uint32) int {
	if t.live == nil || bit == 0 {
		return 0
	}
	return t.live.peerCount[bit]
}

// snapshotProvenanceRows copies raw (prefix, mask) pairs quickly so callers can
// sort and format outside any mutex.
func (t *Tracker) snapshotProvenanceRows() []rawProvenanceRow {
	if t.live == nil || len(t.live.masks) == 0 {
		return nil
	}
	rows := make([]rawProvenanceRow, 0, len(t.live.masks))
	for p, m := range t.live.masks {
		rows = append(rows, rawProvenanceRow{prefix: p, mask: m})
	}
	return rows
}

func formatProvenanceRows(rows []rawProvenanceRow, bitToAddr map[uint32]netip.Addr, limit int) []ProvenanceEntry {
	if len(rows) == 0 {
		return nil
	}
	if limit <= 0 {
		limit = 256
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].prefix.Addr() != rows[j].prefix.Addr() {
			return rows[i].prefix.Addr().Less(rows[j].prefix.Addr())
		}
		return rows[i].prefix.Bits() < rows[j].prefix.Bits()
	})
	if len(rows) > limit {
		rows = rows[:limit]
	}
	out := make([]ProvenanceEntry, 0, len(rows))
	for _, r := range rows {
		var peers []string
		for m := r.mask; m != 0; {
			lsb := m & -m
			if a, ok := bitToAddr[lsb]; ok {
				peers = append(peers, a.String())
			}
			m &^= lsb
		}
		sort.Strings(peers)
		out = append(out, ProvenanceEntry{Prefix: r.prefix.String(), Peers: peers})
	}
	return out
}

// Provenance returns up to limit prefix->peers entries from the live store.
func (t *Tracker) Provenance(bitToAddr map[uint32]netip.Addr, limit int) []ProvenanceEntry {
	return formatProvenanceRows(t.snapshotProvenanceRows(), bitToAddr, limit)
}

// Connected starts a side-rebuild while keeping any prior published table in force.
func (t *Tracker) Connected(now time.Time) {
	t.building = newStore(t.hint(), t.maxPerPeer)
	t.sawPeerUp = false
	t.upBits = 0
	t.eorBits = 0
	t.eorAllAt = time.Time{}
	t.lastMsg = now
}

func (t *Tracker) hint() int {
	if t.live != nil {
		return t.live.len()
	}
	return 256
}

// Disconnected discards any in-progress partial rebuild and marks any published
// table STALE, recording the first stale-transition timestamp so expiry is
// measured from feed disconnect and incomplete reconnects cannot extend it
// (#19649).
func (t *Tracker) Disconnected(now time.Time) {
	t.building = nil
	t.sawPeerUp = false
	t.upBits = 0
	t.eorBits = 0
	t.eorAllAt = time.Time{}
	t.dirty = false
	t.dirtySince = time.Time{}
	if t.published != nil && t.state != forwarding.EligExpired {
		if t.state != forwarding.EligStale || t.staleSince.IsZero() {
			t.staleSince = now
		}
		t.state = forwarding.EligStale
	}
}

// PeerUp marks that at least one monitored BGP session came up on this feed.
func (t *Tracker) PeerUp(now time.Time) {
	t.PeerUpBit(0, now)
}

// PeerUpBit marks a BGP session up on this feed. When bit != 0 during an
// initial rebuild, it requires an End-of-RIB marker from that peer before
// EoR-driven initial publication can fire (preventing partial dumps while a
// second peer is still dumping) (#20044).
func (t *Tracker) PeerUpBit(bit uint32, now time.Time) {
	t.sawPeerUp = true
	if t.building != nil {
		t.lastMsg = now
		if bit != 0 {
			t.upBits |= bit
			t.eorBits &^= bit
			t.eorAllAt = time.Time{}
		}
	}
}

// EndOfRIB records a post-policy empty BGP UPDATE (RFC 4724 End-of-RIB) for a
// bound peer bit during initial rebuild. Once every up monitored peer has sent
// End-of-RIB, initial publication completes after one settle grace window even
// if subsequent route updates keep arriving faster than settle (#20044).
func (t *Tracker) EndOfRIB(bit uint32, now time.Time) {
	if t.building == nil || bit == 0 {
		return
	}
	t.sawPeerUp = true
	t.upBits |= bit
	t.eorBits |= bit
	if (t.upBits&t.eorBits) == t.upBits && t.eorAllAt.IsZero() {
		t.eorAllAt = now
	}
}

// Activity advances the initial-dump settle timer without modifying routes.
// Deliberately a no-op once live (`t.building == nil`) so non-route traffic
// (stats reports, pre-policy/unbound noise) can never starve incremental
// withdrawal publication.
func (t *Tracker) Activity(now time.Time) {
	if t.building != nil {
		t.lastMsg = now
	}
}

func (t *Tracker) markDirty(now time.Time) {
	if !t.dirty {
		t.dirty = true
		t.dirtySince = now
	}
}

// PeerDown clears all prefixes contributed by target bit.
func (t *Tracker) PeerDown(bit uint32, now time.Time) {
	t.lastMsg = now
	if t.building != nil {
		t.building.peerDown(bit)
		t.upBits &^= bit
		t.eorBits &^= bit
		if t.upBits == 0 {
			t.eorAllAt = time.Time{}
		} else if (t.upBits&t.eorBits) == t.upBits && t.eorAllAt.IsZero() {
			t.eorAllAt = now
		}
		return
	}
	if t.live != nil {
		t.live.peerDown(bit)
		t.markDirty(now)
	}
}

// Retarget clears removed target bits immediately in building, live, AND the
// already-published table (even while STALE) so reused bits never alias.
// Returns true if the published table changed and must be republished now.
func (t *Tracker) Retarget(removed uint32, now time.Time) bool {
	if removed == 0 {
		return false
	}
	if t.building != nil {
		t.building.peerDown(removed)
		t.upBits &^= removed
		t.eorBits &^= removed
		if t.upBits == 0 {
			t.eorAllAt = time.Time{}
		} else if (t.upBits&t.eorBits) == t.upBits && t.eorAllAt.IsZero() {
			t.eorAllAt = now
		}
	}
	if t.live != nil {
		t.live.peerDown(removed)
	}
	if t.published != nil {
		t.published = t.published.ClearBits(removed)
		return true
	}
	return false
}

// Route applies one prefix announcement or withdrawal. Returns false if dropped
// due to the per-peer route cap.
func (t *Tracker) Route(p netip.Prefix, bit uint32, withdraw bool, now time.Time) bool {
	t.lastMsg = now
	target := t.building
	incremental := false
	if target == nil {
		target, incremental = t.live, true
	}
	if target == nil {
		return true
	}
	if withdraw {
		target.withdraw(p, bit)
	} else {
		if !target.add(p, bit) {
			t.routesDropped++
			return false
		}
	}
	if incremental {
		t.markDirty(now)
	}
	return true
}

// Tick advances lifecycle timers and returns true if the published table or
// state changed.
func (t *Tracker) Tick(now time.Time) bool {
	if t.building != nil && t.sawPeerUp {
		quietSettled := now.Sub(t.lastMsg) >= t.settle
		eorSettled := !t.eorAllAt.IsZero() && t.upBits != 0 &&
			(t.upBits&t.eorBits) == t.upBits && now.Sub(t.eorAllAt) >= t.settle
		if quietSettled || eorSettled {
			t.live = t.building
			t.building = nil
			t.upBits = 0
			t.eorBits = 0
			t.eorAllAt = time.Time{}
			t.publish(now)
			return true
		}
	}
	if t.building == nil && t.dirty && t.live != nil && t.state == forwarding.EligFresh &&
		(now.Sub(t.lastMsg) >= t.settle || (!t.dirtySince.IsZero() && now.Sub(t.dirtySince) >= t.maxDirtyAge)) {
		t.publish(now)
		return true
	}
	if t.state == forwarding.EligStale {
		staleBase := t.staleSince
		if staleBase.IsZero() {
			staleBase = t.completedAt
		}
		if now.Sub(staleBase) >= t.expiry {
			t.state = forwarding.EligExpired
			t.published = forwarding.NewEligBuilder(0).Build()
			t.live = nil
			return true
		}
	}
	return false
}

func (t *Tracker) publish(now time.Time) {
	t.published = t.live.compile()
	t.state = forwarding.EligFresh
	t.completedAt = now
	t.staleSince = time.Time{}
	t.dirty = false
	t.dirtySince = time.Time{}
}
