package forwarding

// Per-destination forwarding eligibility multibit trie (16-8-8 IPv4, 16-8-...-8 IPv6).
//
// Each bound forwarding-group target (a BGP peer address inferred from a member's
// next-hop or explicitly configured via bgp-neighbor) is assigned one bit in a
// 31-bit mask (EligMaxTargets = 31). Bit 0 of each trie slot tags leaf-vs-ply:
//   - even (l&1 == 0): value leaf, target mask = l >> 1
//   - odd  (l&1 == 1): child ply index = l >> 1
//
// Tables are immutable after Build() and swapped atomically so hot-path lookups
// are completely lock-free. Prefixes are inserted shortest-first via counting
// sort; more-specific prefixes OR their mask with the covering ancestor mask so
// an aggregate/default peer stays eligible for every covered more-specific.

import (
	"net/netip"
)

// EligMaxTargets is the maximum number of distinct bound eligibility targets
// per routing table (31 bits fit in a uint32 leaf alongside the 1-bit ply tag).
const EligMaxTargets = 31

const eligMaskAll = uint32(1)<<EligMaxTargets - 1

// EligState describes the lifecycle freshness of a routing table's eligibility view.
type EligState uint8

const (
	// EligOff means no forwarding group in this table opted into BGP/BMP eligibility.
	EligOff EligState = iota
	// EligPending means eligibility is enabled, but no complete provenance dump
	// has settled yet. Bound members fail closed until verified.
	EligPending
	// EligFresh means the eligibility table is current from an active producer.
	EligFresh
	// EligStale means the provenance feed disconnected; the last complete table
	// remains enforced until the expiry timer fires.
	EligStale
	// EligExpired means the feed stayed gone past the expiry window; the table
	// is emptied and bound members fall back to the group's configured fallback.
	EligExpired
)

func (s EligState) String() string {
	switch s {
	case EligPending:
		return "pending"
	case EligFresh:
		return "fresh"
	case EligStale:
		return "stale"
	case EligExpired:
		return "expired"
	default:
		return "off"
	}
}

// Enforcing reports whether eligibility gating is active for this state.
func (s EligState) Enforcing() bool { return s != EligOff }

// EligCoverage summarizes how much of a routing table a bound target covers.
type EligCoverage uint8

const (
	EligCoverUnbound EligCoverage = iota
	EligCoverAll
	EligCoverPartial
	EligCoverNone
)

func (c EligCoverage) String() string {
	switch c {
	case EligCoverAll:
		return "all"
	case EligCoverPartial:
		return "partial"
	case EligCoverNone:
		return "none"
	default:
		return "unbound"
	}
}

// EligReason explains why a member is or is not eligible for a specific destination.
type EligReason uint8

const (
	EligReasonNotGated EligReason = iota
	EligReasonHasPath
	EligReasonNoData
	EligReasonNoPath
	EligReasonExpired
)

func (r EligReason) String() string {
	switch r {
	case EligReasonHasPath:
		return "has-path"
	case EligReasonNoData:
		return "no-eligibility-data"
	case EligReasonNoPath:
		return "no-path-to-destination"
	case EligReasonExpired:
		return "eligibility-expired"
	default:
		return "not-gated"
	}
}

// Eligible reports whether this reason allows selecting the member.
func (r EligReason) Eligible() bool {
	return r == EligReasonNotGated || r == EligReasonHasPath
}

// EligPrefixEntry is one raw (prefix, target-mask) pair retained for dataplane
// RPC export.
type EligPrefixEntry struct {
	Prefix netip.Prefix
	Mask   uint32
}

type eligPly struct {
	leaves [256]uint32
}

type eligTrie struct {
	root  []uint32
	plies []eligPly
}

func newEligTrie() *eligTrie {
	return &eligTrie{root: make([]uint32, 1<<16)}
}

func (t *eligTrie) lookup4(dst uint32) uint32 {
	l := t.root[dst>>16]
	if l&1 == 0 {
		return l >> 1
	}
	l = t.plies[l>>1].leaves[(dst>>8)&0xff]
	if l&1 == 0 {
		return l >> 1
	}
	return t.plies[l>>1].leaves[dst&0xff] >> 1
}

func (t *eligTrie) lookup6(dst [16]byte) uint32 {
	l := t.root[uint32(dst[0])<<8|uint32(dst[1])]
	for lvl := 2; l&1 == 1 && lvl < 16; lvl++ {
		l = t.plies[l>>1].leaves[dst[lvl]]
	}
	return l >> 1
}

func (t *eligTrie) childPlyRoot(rootIdx uint32) int {
	l := t.root[rootIdx]
	if l&1 == 1 {
		return int(l >> 1)
	}
	idx := len(t.plies)
	var p eligPly
	if l != 0 {
		for i := range p.leaves {
			p.leaves[i] = l
		}
	}
	t.plies = append(t.plies, p)
	t.root[rootIdx] = uint32(idx)<<1 | 1
	return idx
}

func (t *eligTrie) childPlyNested(parentIdx, slotIdx int) int {
	l := t.plies[parentIdx].leaves[slotIdx]
	if l&1 == 1 {
		return int(l >> 1)
	}
	idx := len(t.plies)
	var p eligPly
	if l != 0 {
		for i := range p.leaves {
			p.leaves[i] = l
		}
	}
	t.plies = append(t.plies, p)
	t.plies[parentIdx].leaves[slotIdx] = uint32(idx)<<1 | 1
	return idx
}

func (t *eligTrie) insert4(prefix uint32, plen uint8, val uint32) {
	leaf := (val & eligMaskAll) << 1
	switch {
	case plen <= 16:
		span := 1 << (16 - plen)
		base := prefix >> 16
		for i := 0; i < span; i++ {
			t.root[base+uint32(i)] = leaf
		}
	case plen <= 24:
		ply := t.childPlyRoot(prefix >> 16)
		span := 1 << (24 - plen)
		base := (prefix >> 8) & 0xff
		for i := 0; i < span; i++ {
			t.plies[ply].leaves[base+uint32(i)] = leaf
		}
	default:
		ply1 := t.childPlyRoot(prefix >> 16)
		ply2 := t.childPlyNested(ply1, int((prefix>>8)&0xff))
		span := 1 << (32 - plen)
		base := prefix & 0xff
		for i := 0; i < span; i++ {
			t.plies[ply2].leaves[base+uint32(i)] = leaf
		}
	}
}

func (t *eligTrie) insert6(prefix [16]byte, plen uint8, val uint32) {
	leaf := (val & eligMaskAll) << 1
	if plen <= 16 {
		span := 1 << (16 - plen)
		base := uint32(prefix[0])<<8 | uint32(prefix[1])
		for i := 0; i < span; i++ {
			t.root[base+uint32(i)] = leaf
		}
		return
	}
	ply := t.childPlyRoot(uint32(prefix[0])<<8 | uint32(prefix[1]))
	lvl := 2
	for ; uint8(lvl+1)*8 < plen; lvl++ {
		ply = t.childPlyNested(ply, int(prefix[lvl]))
	}
	span := 1 << (uint(lvl+1)*8 - uint(plen))
	base := int(prefix[lvl])
	for i := 0; i < span; i++ {
		t.plies[ply].leaves[base+i] = leaf
	}
}

// EligTable is an immutable compiled per-destination eligibility table covering
// both IPv4 and IPv6. Unused address families remain nil (zero memory overhead).
type EligTable struct {
	v4, v6 *eligTrie

	// AllMask4/AllMask6 contain targets that hold an accepted path to EVERY
	// destination in that address family (requires a non-zero /0 default route).
	AllMask4, AllMask6 uint32
	// AnyMask4/AnyMask6 contain targets that hold a path to at least one prefix.
	AnyMask4, AnyMask6 uint32

	Nets4, Nets6 int
	Pruned       int

	// entries retains the deduplicated, non-zero (prefix, mask) pairs so the
	// control plane can push the table to userspace-dp via RPC or rebuild with
	// a cleared target bit.
	entries []EligPrefixEntry
}

// Entries returns a copy of the non-zero (prefix, mask) entries in this table.
func (t *EligTable) Entries() []EligPrefixEntry {
	if t == nil || len(t.entries) == 0 {
		return nil
	}
	out := make([]EligPrefixEntry, len(t.entries))
	copy(out, t.entries)
	return out
}

// ClearBits returns a new EligTable with all bits in removedMask cleared.
func (t *EligTable) ClearBits(removedMask uint32) *EligTable {
	if t == nil || removedMask == 0 {
		return t
	}
	b := NewEligBuilder(len(t.entries))
	for _, e := range t.entries {
		m := e.Mask &^ removedMask
		if m != 0 {
			b.Add(e.Prefix, m)
		}
	}
	return b.Build()
}

// Lookup4 returns the 31-bit eligibility mask for an IPv4 address (host-order BE32).
func (t *EligTable) Lookup4(dst uint32) uint32 {
	if t == nil || t.v4 == nil {
		return 0
	}
	return t.v4.lookup4(dst)
}

// Lookup6 returns the 31-bit eligibility mask for an IPv6 address.
func (t *EligTable) Lookup6(dst [16]byte) uint32 {
	if t == nil || t.v6 == nil {
		return 0
	}
	return t.v6.lookup6(dst)
}

// LookupAddr returns the 31-bit eligibility mask for a netip.Addr.
func (t *EligTable) LookupAddr(dst netip.Addr) uint32 {
	if t == nil || !dst.IsValid() {
		return 0
	}
	dst = dst.Unmap()
	if dst.Is4() {
		return t.Lookup4(BE32Addr(dst))
	}
	return t.Lookup6(dst.As16())
}

// CoverageOf classifies a target bit's aggregate coverage for one address family.
func (t *EligTable) CoverageOf(bit uint32, v6 bool) EligCoverage {
	if bit == 0 {
		return EligCoverUnbound
	}
	if t == nil {
		return EligCoverNone
	}
	all, any := t.AllMask4, t.AnyMask4
	if v6 {
		all, any = t.AllMask6, t.AnyMask6
	}
	switch {
	case all&bit != 0:
		return EligCoverAll
	case any&bit != 0:
		return EligCoverPartial
	default:
		return EligCoverNone
	}
}

// EligBuilder accumulates (prefix, mask) pairs and compiles them into an
// immutable EligTable.
type EligBuilder struct {
	entries    []EligPrefixEntry
	hasDefault [2]bool // [0]=v4, [1]=v6; set ONLY for non-zero /0 masks
}

// NewEligBuilder creates a builder optionally pre-sized for hint entries.
func NewEligBuilder(hint int) *EligBuilder {
	if hint < 0 {
		hint = 0
	}
	return &EligBuilder{entries: make([]EligPrefixEntry, 0, hint)}
}

// Add records a prefix and its 31-bit target eligibility mask. Zero masks are
// ignored because no target holds a path (and a zero /0 must never mark the
// family as default-covered).
func (b *EligBuilder) Add(prefix netip.Prefix, mask uint32) {
	if !prefix.IsValid() {
		return
	}
	mask &= eligMaskAll
	if mask == 0 {
		return
	}
	p := prefix.Masked()
	if p.Bits() == 0 {
		if p.Addr().Is4() {
			b.hasDefault[0] = true
		} else {
			b.hasDefault[1] = true
		}
	}
	b.entries = append(b.entries, EligPrefixEntry{Prefix: p, Mask: mask})
}

// Len returns the number of added entries prior to Build().
func (b *EligBuilder) Len() int { return len(b.entries) }

// Build compiles the accumulated entries shortest-prefix-first with covering-
// prefix OR semantics and redundant-prefix pruning.
func (b *EligBuilder) Build() *EligTable {
	t := &EligTable{}
	sorted := sortEligEntries(b.entries)

	// Retain deduplicated raw entries for dataplane sync / retargeting.
	if len(sorted) > 0 {
		merged := make(map[netip.Prefix]uint32, len(sorted))
		for _, e := range sorted {
			merged[e.Prefix] |= e.Mask
		}
		t.entries = make([]EligPrefixEntry, 0, len(merged))
		for _, e := range sorted {
			if m, ok := merged[e.Prefix]; ok {
				t.entries = append(t.entries, EligPrefixEntry{Prefix: e.Prefix, Mask: m})
				delete(merged, e.Prefix)
			}
		}
	}

	all4, all6 := eligMaskAll, eligMaskAll
	var any4, any6 uint32
	for _, e := range t.entries {
		a := e.Prefix.Addr().Unmap()
		if a.Is4() {
			if t.v4 == nil {
				t.v4 = newEligTrie()
			}
			v := BE32Addr(a)
			// Shortest-first: OR with covering ancestor mask so a peer carrying
			// a covering aggregate/default remains eligible for more-specifics.
			cur := t.v4.lookup4(v)
			eff := (cur | e.Mask) & eligMaskAll
			if eff == cur {
				t.Pruned++
				continue
			}
			t.v4.insert4(v, uint8(e.Prefix.Bits()), eff)
			t.Nets4++
			all4 &= eff
			any4 |= eff
			continue
		}
		if t.v6 == nil {
			t.v6 = newEligTrie()
		}
		ip6 := a.As16()
		cur := t.v6.lookup6(ip6)
		eff := (cur | e.Mask) & eligMaskAll
		if eff == cur {
			t.Pruned++
			continue
		}
		t.v6.insert6(ip6, uint8(e.Prefix.Bits()), eff)
		t.Nets6++
		all6 &= eff
		any6 |= eff
	}
	if !b.hasDefault[0] || t.Nets4 == 0 {
		all4 = 0
	}
	if !b.hasDefault[1] || t.Nets6 == 0 {
		all6 = 0
	}
	t.AllMask4, t.AllMask6 = all4&eligMaskAll, all6&eligMaskAll
	t.AnyMask4, t.AnyMask6 = any4&eligMaskAll, any6&eligMaskAll
	b.entries = nil
	return t
}

func sortEligEntries(entries []EligPrefixEntry) []EligPrefixEntry {
	var offset [130]int
	for _, e := range entries {
		bits := e.Prefix.Bits()
		if bits < 0 || bits > 128 {
			continue
		}
		offset[bits+1]++
	}
	for i := 1; i < len(offset); i++ {
		offset[i] += offset[i-1]
	}
	out := make([]EligPrefixEntry, len(entries))
	for _, e := range entries {
		bits := e.Prefix.Bits()
		if bits < 0 || bits > 128 {
			continue
		}
		out[offset[bits]] = e
		offset[bits]++
	}
	return out
}

// BE32Addr packs an IPv4 netip.Addr into a big-endian uint32.
func BE32Addr(a netip.Addr) uint32 {
	b := a.Unmap().As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// EligView is a routing table's current eligibility snapshot.
type EligView struct {
	Table      *EligTable
	All4, All6 uint32
	State      EligState
}

// LookupMask resolves the complete 31-bit eligibility mask for dst in a single
// trie walk (or O(1) when Table is nil).
func (v *EligView) LookupMask(dst netip.Addr) uint32 {
	if v == nil || !dst.IsValid() {
		return 0
	}
	dst = dst.Unmap()
	if dst.Is4() {
		if v.Table == nil {
			return v.All4
		}
		return v.All4 | v.Table.Lookup4(BE32Addr(dst))
	}
	if v.Table == nil {
		return v.All6
	}
	return v.All6 | v.Table.Lookup6(dst.As16())
}

// EligibleFor reports whether target bit holds an accepted path to dst.
// bit == 0 means unbound (always eligible).
func (v *EligView) EligibleFor(bit uint32, dst netip.Addr) bool {
	if bit == 0 {
		return true
	}
	if v == nil || !dst.IsValid() {
		return false
	}
	dst = dst.Unmap()
	if dst.Is4() {
		if v.All4&bit != 0 {
			return true
		}
		return v.Table.Lookup4(BE32Addr(dst))&bit != 0
	}
	if v.All6&bit != 0 {
		return true
	}
	return v.Table.Lookup6(dst.As16())&bit != 0
}
