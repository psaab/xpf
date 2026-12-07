package userspace

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"net"
	"sort"

	"github.com/psaab/xpf/pkg/config"
)

// Address-book table building and CIDR content canonicalization.
// Split from policies.go (#4421) with no logic change.

// addressBookProbeLimit bounds the deterministic linear probe used to resolve
// a folded-hash collision when assigning a u32 address-book content ID. The
// folded FNV hash gives a starting slot; on a collision we walk forward by one
// slot at a time. The walk is bounded by the number of buckets actually being
// assigned plus a small fixed margin, NOT by a magic constant: with N distinct
// content buckets, at most N-1 prior IDs are taken, so a probe sequence of
// length N is guaranteed to land on a free slot in the 2^32 ID space (which is
// astronomically larger than any realistic N). Exceeding the bound therefore
// signals a builder logic error, not a credible accidental collision — and even
// then we return an error rather than panicking the daemon (#2514).
const addressBookProbeMargin = 8

// addressBookProbeLimit returns the maximum number of linear-probe steps
// allowed when resolving a folded-hash content-ID collision for nBuckets
// distinct content buckets. With at most nBuckets-1 IDs already taken, a
// forward probe of nBuckets steps is guaranteed to reach a free slot in the
// 2^32 space, so in production this bound is never reached — the
// AddressBookIDCollisionError it guards is the fail-safe, not a routine path.
// It is a package var so the #2514 fail-on-revert test can shrink the bound to
// deterministically drive the collision-exhaustion branch (proving it returns
// an error rather than panicking). Production code never reassigns it.
var addressBookProbeLimit = func(nBuckets int) int {
	return nBuckets + addressBookProbeMargin
}

// AddressBookIDCollisionError reports that the deterministic content-ID probe
// could not assign a unique u32 ID to every address-book content bucket. It is
// returned (never panicked) up the snapshot-build / apply path so a commit or
// apply rejects the offending config and the prior dataplane state is retained
// (fail-closed). FNV is not collision-resistant, so this is the defined
// failure mode for the (astronomically unlikely) case of unresolvable folded
// collisions among the configured address-book content buckets.
type AddressBookIDCollisionError struct {
	// BucketCount is the number of distinct content buckets being assigned.
	BucketCount int
	// Probes is the number of probe steps attempted before giving up.
	Probes int
}

func (e *AddressBookIDCollisionError) Error() string {
	return fmt.Sprintf(
		"address-book content-ID collision could not be resolved within %d probes (bucket count = %d); reject config, retain prior dataplane state",
		e.Probes, e.BucketCount)
}

// addressBookContentHash64 derives the FNV-1a/64 hash of an address-book
// content bucket's canonical bytes. It is a package var (not an inline call)
// solely so the #2514 fail-on-revert test can inject a degenerate hash that
// forces every bucket into the same folded-ID probe sequence — exercising the
// collision-exhaustion path that must return an AddressBookIDCollisionError
// instead of panicking. Production code never reassigns it.
var addressBookContentHash64 = func(canon []byte) uint64 {
	h := fnv.New64a()
	h.Write(canon)
	return h.Sum64()
}

// classifyPolicyAddresses splits the policy's address-token list
// into (book IDs, free-form CIDR literals). #1606. The returned
// bookIDs are sorted + deduped.
//
// Precedence, in order: a match-all keyword (`any`, `any4`, `any6`,
// `any-ipv4`, `any-ipv6`) is always a literal; then a known book name; then a
// free-form literal. #9523 moved the keyword test FIRST. Before it, an address,
// address-set or dynamic-address binding literally named `any` resolved to a
// book ID here, so every `match ... any` in every policy matched only that
// object's prefixes. Name-before-literal is kept for every other token (an
// entry named `10.0.1.0/24` with another value is still resolved by name).
func classifyPolicyAddresses(cfg *config.Config, nameToID map[string]uint32, addrs []string) ([]uint32, []string) {
	if len(addrs) == 0 {
		return nil, nil
	}
	bookSet := make(map[uint32]struct{}, len(addrs))
	literals := make([]string, 0, len(addrs))
	seen := make(map[string]struct{}, len(addrs))
	for _, tok := range addrs {
		if tok == "" {
			continue
		}
		if !config.IsPolicyAddressWildcardKeyword(tok) {
			if id, ok := nameToID[tok]; ok {
				bookSet[id] = struct{}{}
				continue
			}
		}
		// A match-all keyword, or not a known book name → a free-form literal.
		// #9574: a family keyword goes on the wire as its CIDR (`0.0.0.0/0` /
		// `::/0`), the form compilePolicy used to produce, so the snapshot is
		// byte-identical for every config with no object named after it.
		lit := config.PolicyAddressKeywordLiteral(tok)
		if _, dup := seen[lit]; dup {
			continue
		}
		seen[lit] = struct{}{}
		literals = append(literals, lit)
	}
	if len(bookSet) == 0 {
		return nil, literals
	}
	bookIDs := make([]uint32, 0, len(bookSet))
	for id := range bookSet {
		bookIDs = append(bookIDs, id)
	}
	sort.Slice(bookIDs, func(i, j int) bool { return bookIDs[i] < bookIDs[j] })
	return bookIDs, literals
}

// buildAddressBookTable builds the deduplicated #1606 address-book
// table for inclusion on the wire ConfigSnapshot. Returns the
// table + a map from each declared address-book name (Addresses
// and AddressSets) to its assigned u32 ID. Names that reference
// the same canonical CIDR content share an ID, except that
// helper-refused spellings are bucketed separately (#12852).
//
// HA determinism: names are iterated in lexicographic sorted order
// before any hashing/ID assignment. Content hashing buckets by
// canonical bytes (not by hash), and the bucket sort key is
// (hash64, canonical_bytes) so collision-resolution is fully
// deterministic across HA peers.
func buildAddressBookTable(cfg *config.Config) ([]AddressBookSnapshot, map[string]uint32, error) {
	return buildAddressBookTableWithFeeds(cfg, nil)
}

// buildAddressBookTableWithFeeds is buildAddressBookTable plus the
// dynamic-address feed-prefix overlay (#2049). feedOverlay maps an
// address-name (a `security dynamic-address address-name ... profile
// feed-name` binding) to the union of its live feed-backed CIDR strings
// (resolved by the daemon from feeds.Manager.SnapshotForBindings).
//
// For each overlay name the feed CIDRs are merged into that name's content
// bucket BEFORE canonicalize/dedup/sort/hash/ID-assign, so:
//   - the name gets an AddressBookSnapshot row carrying the feed prefixes,
//   - nameToID[name] is populated, so classifyPolicyAddresses routes a policy
//     token naming the feed into SourceBookIDs/DestinationBookIDs (it was a
//     no-match literal before #2049),
//   - a feed-backed name with identical content to a static book shares an ID
//     (the content-equality invariant is preserved — feed CIDRs flow through
//     the same expand/normalize/dedup path),
//   - a feed content change shifts the row → the snapshot content hash shifts
//     → the duplicate-publish gate (snapshotContentHash) lets the refresh
//     through. This is why the join MUST live in the snapshot builder.
//
// An overlay name that IS present but carries no prefixes still produces a
// (possibly empty) bucket and a nameToID entry, so the policy token routes as a
// book reference to an empty set (match-none). NOTE (#5645/#9689): the daemon
// omits such a present-but-empty entry for an UNREADY feed in the ordinary
// `retain`/default case (before its first successful fetch, after a
// hold-interval drop, or for an unknown feed), so the token is unresolved and
// the referencing policy fails CLOSED (unrepresentable ->
// __unsupported_address__ -> whole-snapshot reject; see buildPolicySnapshots'
// addrRepresentable and #3261). The explicit `fail-mode drop` +
// all-hold-dropped case intentionally DOES publish an empty entry: it is the
// operator's match-none DROP intent, including when the feed name is nested
// inside an address-set (#10014). Publishing an empty entry for any other
// unresolved case remains a DENY fail-open (match-none = the deny never
// fires). This empty-bucket path is therefore reachable for the deliberate
// drop case and for a non-daemon caller that hands in an explicit empty slice;
// it is retained as defensive, no-panic handling outside that provenance.
//
// When the static AddressBook is nil but a feed overlay is present, the table
// is still built from the overlay alone (the pre-#2049 early-return only fired
// because there were no static books to enumerate).
func buildAddressBookTableWithFeeds(cfg *config.Config, feedOverlay map[string][]string) ([]AddressBookSnapshot, map[string]uint32, error) {
	if cfg == nil {
		return nil, nil, nil
	}
	ab := cfg.Security.AddressBook
	if ab == nil && len(feedOverlay) == 0 {
		return nil, nil, nil
	}

	// Collect all unique names: static Addresses + AddressSets ∪ feed-overlay
	// names. A feed-backed name need not exist in the static book at all.
	nameSet := make(map[string]struct{})
	if ab != nil {
		for name := range ab.Addresses {
			nameSet[name] = struct{}{}
		}
		for name := range ab.AddressSets {
			nameSet[name] = struct{}{}
		}
	}
	for name := range feedOverlay {
		nameSet[name] = struct{}{}
	}
	allNames := make([]string, 0, len(nameSet))
	for name := range nameSet {
		allNames = append(allNames, name)
	}
	sort.Strings(allNames)

	type bucket struct {
		canonical []byte
		hash64    uint64
		names     []string // declaring names in this bucket, sorted
		v4        []string
		v6        []string
	}
	expansions := newAddressBookExpansionResolver(cfg.Security.AddressBook, feedOverlay, cfg.Security.DynamicAddress.AddressBindings)
	contentToBucket := make(map[string]*bucket)
	for _, name := range allNames {
		parsedV4, parsedV6 := expandBookNameToParsedCIDRsWithResolver(expansions, name)
		sortedV4 := addressBookCIDRStrings(parsedV4)
		sortedV6 := addressBookCIDRStrings(parsedV6)
		canon := canonicalizeParsedAddressBookContent(parsedV4, parsedV6)
		key := string(canon)
		b, exists := contentToBucket[key]
		if !exists {
			b = &bucket{canonical: canon, hash64: addressBookContentHash64(canon), v4: sortedV4, v6: sortedV6}
			contentToBucket[key] = b
		}
		b.names = append(b.names, name) // already in sorted-name order
	}

	// Sort buckets by (hash64, canonical_bytes) for deterministic
	// ID assignment.
	buckets := make([]*bucket, 0, len(contentToBucket))
	for _, b := range contentToBucket {
		buckets = append(buckets, b)
	}
	sort.Slice(buckets, func(i, j int) bool {
		if buckets[i].hash64 != buckets[j].hash64 {
			return buckets[i].hash64 < buckets[j].hash64
		}
		return bytes.Compare(buckets[i].canonical, buckets[j].canonical) < 0
	})

	// Assign u32 IDs via deterministic linear probe. ID 0 is
	// reserved.
	used := make(map[uint32]struct{})
	out := make([]AddressBookSnapshot, 0, len(buckets))
	nameToID := make(map[string]uint32)
	for _, b := range buckets {
		id := uint32(b.hash64 & 0xFFFFFFFF)
		if id == 0 {
			id = 1
		}
		if _, dup := used[id]; dup {
			// Linear probe (deterministic given bucket sort). The
			// walk is bounded by the number of buckets being
			// assigned plus a small margin: with N buckets at most
			// N-1 IDs are already taken, so a free slot is reached
			// within N probes in the 2^32 ID space. Exceeding the
			// bound returns an AddressBookIDCollisionError (#2514)
			// — config-shaped input must never panic a security
			// appliance. The caller rejects the config and retains
			// the prior dataplane state (fail-closed).
			folded := uint32(b.hash64 ^ (b.hash64 >> 32))
			probeLimit := addressBookProbeLimit(len(buckets))
			resolved := false
			for probe := 1; probe <= probeLimit; probe++ {
				cand := folded + uint32(probe)
				if cand == 0 {
					cand = 1
				}
				if _, dup := used[cand]; !dup {
					id = cand
					resolved = true
					break
				}
			}
			if !resolved {
				return nil, nil, &AddressBookIDCollisionError{
					BucketCount: len(buckets),
					Probes:      probeLimit,
				}
			}
		}
		used[id] = struct{}{}
		// Diagnostic name: smallest in this bucket.
		diagName := ""
		if len(b.names) > 0 {
			diagName = b.names[0]
		}
		out = append(out, AddressBookSnapshot{
			ID:         id,
			Name:       diagName,
			PrefixesV4: b.v4,
			PrefixesV6: b.v6,
		})
		for _, n := range b.names {
			nameToID[n] = id
		}
	}
	return out, nameToID, nil
}

// expandBookNameToCIDRs resolves a single address-book name
// (Address or AddressSet, recursively) into its v4 + v6 CIDR
// lists. Returns empty slices if name does not exist.
//
// Junos address-book values can be:
//   - CIDR strings (10.0.0.0/24)
//   - bare IPs (10.0.0.1, normalized to /32 or /128)
//   - "any" → both 0.0.0.0/0 and ::/0
//
// All three forms are surfaced here as canonical CIDRs so the wire
// row carries concrete prefixes.
//
// #3294: the walk is feed-aware. A dynamic-address feed binding name (whether
// top-level or nested inside an address-set) contributes its live overlay
// prefixes. Bare hosts and CIDRs are parsed and normalized once per distinct
// value by the resolver below.
func expandBookNameToCIDRs(cfg *config.Config, feedOverlay map[string][]string, name string) ([]string, []string) {
	if cfg == nil {
		return nil, nil
	}
	resolver := newAddressBookExpansionResolver(cfg.Security.AddressBook, feedOverlay, cfg.Security.DynamicAddress.AddressBindings)
	v4, v6 := expandBookNameToParsedCIDRsWithResolver(resolver, name)
	return addressBookCIDRStrings(v4), addressBookCIDRStrings(v6)
}

func expandBookNameToParsedCIDRsWithResolver(resolver *addressBookExpansionResolver, name string) ([]parsedAddressBookCIDR, []parsedAddressBookCIDR) {
	values, _ := resolver.expand(name, make(map[string]bool))
	if values.unknownMember {
		return nil, nil
	}
	return values.v4, values.v6
}

type addressBookParsedExpansion struct {
	v4            []parsedAddressBookCIDR
	v6            []parsedAddressBookCIDR
	unknownMember bool // the set or a nested member carried an unknown statement
}

type addressBookExpansionResolver struct {
	book           *config.AddressBook
	feeds          map[string][]string
	bindings       map[string]*config.AddressBinding
	cache          map[string]addressBookParsedExpansion
	parsedPrefixes map[string]parsedAddressBookCIDR
}

// dynamicAddressLookupName maps synthetic zone-local book names back to the
// authored name used by dynamic-address bindings and feed overlays.
func dynamicAddressLookupName(name string) string {
	if _, authored, ok := config.ZoneLocalUnqualify(name); ok {
		return authored
	}
	return name
}

func newAddressBookExpansionResolver(book *config.AddressBook, feeds map[string][]string, bindings map[string]*config.AddressBinding) *addressBookExpansionResolver {
	return &addressBookExpansionResolver{
		book: book, feeds: feeds, bindings: bindings, cache: make(map[string]addressBookParsedExpansion),
		parsedPrefixes: make(map[string]parsedAddressBookCIDR),
	}
}

func (r *addressBookExpansionResolver) expand(name string, visiting map[string]bool) (addressBookParsedExpansion, bool) {
	if visiting[name] {
		return addressBookParsedExpansion{}, true
	}
	if cached, ok := r.cache[name]; ok {
		return cached, false
	}
	if r.book != nil {
		if _, collision := r.book.CollidingNames[name]; collision {
			return addressBookParsedExpansion{unknownMember: true}, false
		}
	}
	visiting[name] = true
	defer delete(visiting, name)
	var out addressBookParsedExpansion
	feedName := dynamicAddressLookupName(name)
	feedValues, feedBound := r.feeds[feedName]
	if feedBound {
		for _, value := range feedValues {
			r.appendValue(&out, value)
		}
	}
	// An empty row for an explicit fail-mode drop is the binding's match-none
	// intent. Do not resurrect a same-named static alias after the feed drops.
	droppedBinding := feedBound && len(feedValues) == 0 &&
		r.bindings[feedName] != nil && r.bindings[feedName].FailMode == "drop"
	var cycle bool
	if !droppedBinding && r.book != nil {
		if addr, ok := r.book.Addresses[name]; ok {
			if addr != nil {
				for _, v := range addr.UsableValues() {
					r.appendValue(&out, v)
				}
			}
		} else if set, ok := r.book.AddressSets[name]; ok && set != nil {
			if len(set.UnknownMembers) > 0 {
				return addressBookParsedExpansion{unknownMember: true}, false
			}
			for _, member := range set.Addresses {
				values, childCycle := r.expand(member, visiting)
				if values.unknownMember {
					return addressBookParsedExpansion{unknownMember: true}, false
				}
				out.v4 = append(out.v4, values.v4...)
				out.v6 = append(out.v6, values.v6...)
				cycle = cycle || childCycle
			}
			for _, nested := range set.AddressSets {
				values, childCycle := r.expand(nested, visiting)
				if values.unknownMember {
					return addressBookParsedExpansion{unknownMember: true}, false
				}
				out.v4 = append(out.v4, values.v4...)
				out.v6 = append(out.v6, values.v6...)
				cycle = cycle || childCycle
			}
		}
	}
	sortParsedAddressBookCIDRs(out.v4)
	sortParsedAddressBookCIDRs(out.v6)
	out.v4 = dedupParsedAddressBookCIDRs(out.v4)
	out.v6 = dedupParsedAddressBookCIDRs(out.v6)

	if !cycle {
		r.cache[name] = out
	}
	return out, cycle
}

func (r *addressBookExpansionResolver) appendValue(out *addressBookParsedExpansion, value string) {
	if value == "" {
		return
	}
	if value == "any" {
		r.appendCIDR(out, "0.0.0.0/0")
		r.appendCIDR(out, "::/0")
		return
	}
	if ip := net.ParseIP(value); ip != nil {
		if ip.To4() != nil {
			r.appendCIDR(out, ip.String()+"/32")
		} else {
			r.appendCIDR(out, ip.String()+"/128")
		}
		return
	}
	r.appendCIDR(out, value)
}

func (r *addressBookExpansionResolver) appendCIDR(out *addressBookParsedExpansion, value string) {
	prefix, ok := r.parsedPrefixes[value]
	if !ok {
		_, network, err := parseAddressBookCIDR(value)
		if err == nil {
			prefix = parsedAddressBookCIDR{value: value, network: network, valid: true}
		}
		r.parsedPrefixes[value] = prefix
	}
	if !prefix.valid {
		return
	}
	if prefix.network.IP.To4() != nil {
		out.v4 = append(out.v4, prefix)
	} else if len(prefix.network.IP) == net.IPv6len {
		out.v6 = append(out.v6, prefix)
	}
}

// expandBookNameRecursive resolves static and feed-backed names while treating
// only path-local revisits as cycles. NAT lowering shares this traversal. The
// second result is true when any name in the expanded closure is unresolvable,
// so callers refuse the whole set instead of publishing a narrowed subset.
//
// #12216: this mirrors policy-path quarantine for colliding names, declared but
// unready feeds, unusable address values, and dangling members. A ready feed
// still contributes its live prefixes; a present-empty fail-mode-drop overlay
// remains an intentional match-none value (#10014) that takes precedence over
// a same-named static closure, exactly as the #12961 policy resolver gate
// does for book rows (#12965 keeps NAT lowering in that parity).
func expandBookNameRecursive(ab *config.AddressBook, feedOverlay map[string][]string, bindings map[string]*config.AddressBinding, name string, visited map[string]bool, _depth int) ([]string, bool) {
	if ab != nil {
		if _, collision := ab.CollidingNames[name]; collision {
			return nil, true
		}
	}
	if visited[name] {
		return nil, false
	}
	visited[name] = true
	defer func() { delete(visited, name) }()

	feedName := dynamicAddressLookupName(name)
	feeds, feedBound := feedOverlay[feedName]
	out := append([]string(nil), feeds...)
	if !feedBound && bindings[feedName] != nil {
		return nil, true
	}
	if ab == nil {
		if feedBound {
			return out, false
		}
		return nil, true
	}
	// #12965: a present-empty overlay for a declared fail-mode drop binding
	// is the binding's match-none intent — the same-named static closure must
	// not resurrect after the feed drops (parity with the #12961 policy
	// resolver gate in addressBookExpansionResolver.expand).
	if feedBound && len(feeds) == 0 && bindings[feedName] != nil && bindings[feedName].FailMode == "drop" {
		return out, false
	}
	if addr, ok := ab.Addresses[name]; ok {
		if values := addr.UsableValues(); len(values) > 0 {
			out = append(out, values...)
			return out, false
		}
		// #19445: authoritative successful-empty dns-name (NXDOMAIN, NODATA,
		// or opposite-family filtering) is intentional match-none, not a
		// poisoned closure (mirrors #12965 fail-mode-drop present-empty feeds).
		if addr != nil && addr.HasSuccessfulEmptyDNS() {
			return out, false
		}
		if feedBound {
			return out, false
		}
		return nil, true
	}
	if set, ok := ab.AddressSets[name]; ok {
		if set == nil || len(set.UnknownMembers) > 0 {
			return nil, true
		}
		if len(set.Addresses) == 0 && len(set.AddressSets) == 0 {
			if feedBound {
				return out, false
			}
			return nil, true
		}
		for _, member := range set.Addresses {
			values, unknownMember := expandBookNameRecursive(ab, feedOverlay, bindings, member, visited, 0)
			if unknownMember {
				return nil, true
			}
			out = append(out, values...)
		}
		for _, nested := range set.AddressSets {
			values, unknownMember := expandBookNameRecursive(ab, feedOverlay, bindings, nested, visited, 0)
			if unknownMember {
				return nil, true
			}
			out = append(out, values...)
		}
		return out, false
	}
	if feedBound {
		return out, false
	}
	return nil, true
}

type parsedAddressBookCIDR struct {
	value   string
	network *net.IPNet
	valid   bool
}

var parseAddressBookCIDR = net.ParseCIDR

func sortParsedAddressBookCIDRs(parsed []parsedAddressBookCIDR) {
	sort.Slice(parsed, func(i, j int) bool {
		a, b := parsed[i], parsed[j]
		if !a.valid || !b.valid {
			return a.value < b.value
		}
		if c := bytes.Compare(a.network.IP, b.network.IP); c != 0 {
			return c < 0
		}
		ma, _ := a.network.Mask.Size()
		mb, _ := b.network.Mask.Size()
		if ma != mb {
			return ma < mb
		}
		return a.value < b.value
	})
}

func addressBookCIDRStrings(parsed []parsedAddressBookCIDR) []string {
	out := make([]string, len(parsed))
	for i, prefix := range parsed {
		out[i] = prefix.value
	}
	return out
}

func dedupParsedAddressBookCIDRs(values []parsedAddressBookCIDR) []parsedAddressBookCIDR {
	if len(values) <= 1 {
		return values
	}
	out := values[:1]
	for i := 1; i < len(values); i++ {
		if values[i].value != out[len(out)-1].value {
			out = append(out, values[i])
		}
	}
	return out
}

func canonicalizeParsedAddressBookContent(v4, v6 []parsedAddressBookCIDR) []byte {
	var buf bytes.Buffer
	buf.WriteString("V4")
	binary.Write(&buf, binary.BigEndian, uint32(len(v4)))
	for _, prefix := range v4 {
		if !prefix.valid {
			continue
		}
		ones, _ := prefix.network.Mask.Size()
		buf.WriteByte(byte(ones))
		buf.Write(prefix.network.IP.To4())
	}
	buf.WriteString("V6")
	binary.Write(&buf, binary.BigEndian, uint32(len(v6)))
	for _, prefix := range v6 {
		if !prefix.valid {
			continue
		}
		ones, _ := prefix.network.Mask.Size()
		buf.WriteByte(byte(ones))
		buf.Write(prefix.network.IP.To16())
	}
	// Preserve existing IDs for ordinary canonical books. A helper-refused
	// padded mask has the same parsed network as its canonical spelling but
	// cannot be parsed by Rust, so keep those exact wire spellings distinct.
	var refused []string
	for _, prefixes := range [][]parsedAddressBookCIDR{v4, v6} {
		for _, prefix := range prefixes {
			if prefix.valid && config.CIDRMaskHelperRefusesPadding(prefix.value) {
				refused = append(refused, prefix.value)
			}
		}
	}
	if len(refused) > 0 {
		sort.Strings(refused)
		buf.WriteString("REFUSED")
		binary.Write(&buf, binary.BigEndian, uint32(len(refused)))
		for _, value := range refused {
			binary.Write(&buf, binary.BigEndian, uint32(len(value)))
			buf.WriteString(value)
		}
	}
	return buf.Bytes()
}
