package userspace

import (
	"net"

	"github.com/psaab/xpf/pkg/config"
)

// Address representability checks for the userspace matcher.
// Split from policies.go (#4421) with no logic change.

// allAddressTokensRepresentable reports whether EVERY token in a policy
// address list is representable by the userspace matcher (#3261). An empty list
// is "any" (representable). A single unrepresentable token taints the whole
// side so buildOneRuleSnapshot emits the address sentinel and the Rust
// integrity preflight rejects the snapshot (fail closed) instead of silently
// dropping that token and narrowing/collapsing the match.
func allAddressTokensRepresentable(addrRepresentable func(tok string) bool, addrs []string) bool {
	for _, tok := range addrs {
		if !addrRepresentable(tok) {
			return false
		}
	}
	return true
}

// tokenResolvesViaDNSResolutionUnavailable reports whether a policy address
// token fails representability ONLY because at least one untainted dns-name
// member in its closure has unavailable resolution (DNSLookupFailed or
// DNSUnresolved with no usable prefixes), with no static failure and no
// unready dynamic-feed binding in the closure. A stale answer retained by
// stale-while-error already has usable prefixes (so addrRepresentable returns
// true and DNSResolutionUnavailableOnly returns false). An authoritative
// empty lookup, a tainted form, and an undefined name are NOT this. A
// mixed static + unavailable-DNS address-set IS this (#19445), so expiring
// one dns-name member triggers #17722 per-rule quarantine rather than
// whole-snapshot __unsupported_address__ refusal.
func tokenResolvesViaDNSResolutionUnavailable(cfg *config.Config, feedOverlay map[string][]string, tok string) bool {
	if cfg == nil || cfg.Security.AddressBook == nil {
		return false
	}
	ab := cfg.Security.AddressBook
	if _, known := ab.Addresses[tok]; !known {
		if _, isSet := ab.AddressSets[tok]; !isSet {
			return false
		}
	}
	if !ab.DNSResolutionUnavailableOnly(tok) {
		return false
	}
	if closureHasUnreadyFeedBinding(ab, feedOverlay, cfg.Security.DynamicAddress.AddressBindings, tok) {
		return false
	}
	return true
}

// closureHasUnreadyFeedBinding reports whether tok's address-book closure
// reaches any declared dynamic-address binding that is absent from feedOverlay
// (unready feed, #5753). Such a closure must stay whole-snapshot fail-closed
// rather than downgrading to per-rule DNS quarantine.
func closureHasUnreadyFeedBinding(ab *config.AddressBook, feedOverlay map[string][]string, bindings map[string]*config.AddressBinding, tok string) bool {
	if len(bindings) == 0 {
		return false
	}
	visited := make(map[string]bool)
	var walk func(name string) bool
	walk = func(name string) bool {
		if name == "" || visited[name] {
			return false
		}
		visited[name] = true
		feedName := dynamicAddressLookupName(name)
		if bindings[feedName] != nil {
			if _, ready := feedOverlay[feedName]; !ready {
				return true
			}
		}
		if ab == nil {
			return false
		}
		if set := ab.AddressSets[name]; set != nil {
			for _, m := range set.Addresses {
				if walk(m) {
					return true
				}
			}
			for _, nested := range set.AddressSets {
				if walk(nested) {
					return true
				}
			}
		}
		return false
	}
	return walk(tok)
}

// ruleSideAddressTokens returns the tokens of one policy address side.
func ruleSideAddressTokens(pol *config.Policy, destination bool) []string {
	if destination {
		return pol.Match.DestinationAddresses
	}
	return pol.Match.SourceAddresses
}

// nameRepresentable reports whether an address-book name (Address or
// AddressSet, recursively) is FULLY representable by the userspace matcher
// (#3261). It is structural and content-independent: every resolved member must
// be a feed-bound name (resolved via the snapshot overlay, #2049), or an
// Address whose value parses to a concrete prefix (CIDR / bare IP / "any"), or
// an AddressSet all of whose members are representable AND that contributes at
// least one CONCRETE prefix. An Address with an empty or unparseable value (a
// Junos dns-name / wildcard-address / range-address that compiled to
// Value=="") or an undefined reference makes the name UNREPRESENTABLE — so
// buildOneRuleSnapshot emits the address sentinel and the Rust preflight
// rejects the whole snapshot rather than (A) widening an empty value to
// 0.0.0.0/0 match-any, or (B) silently dropping the unrepresentable member of
// an otherwise-populated book (deny narrowing). Because the check does not
// inspect the per-name feed-overlay merge, a DIRECT policy token that names a
// feed (not inside a set) stays representable (no false reject); the empty-feed
// = MatchNone semantics are by design (#2049).
//
// #3261 convergent MAJOR (Codex MAJOR 2 + Claude-SMR): the SET branch
// additionally requires that at least one recursively-resolved member
// contributes a concrete prefix. Without this an EMPTY address-set or a pure
// self-cycle (X -> X) would be VACUOUSLY representable — no sentinel emitted —
// yet compile to an EMPTY book row. An empty-row deny side decodes to MatchNone,
// so a `deny <empty/cycle set>` matches nothing and falls through to a later
// permit / default-permit — a deny fail-OPEN on the exact lenient-load /
// peer-sync path this mechanism guards (the strict commit gate is downgraded to
// a warning there).
//
// #3294 (A′): a feed-bound MEMBER of a set now contributes its live feed
// prefixes to the enclosing set's row (expandBookNameRecursive is feed-aware),
// so it IS a concrete contribution when the feed has >= 1 live prefix. A set
// MIXING a feed member and a concrete member is representable AND its row
// carries BOTH (the feed-portion under-deny is closed). A feed-ONLY set is
// representable+enforced when its feed is live, and #3261-rejected (sentinel,
// fail-closed) when an ordinary present-empty feed has no concrete prefix. The
// #10014 exception is a present-empty overlay for a declared `fail-mode drop`
// binding: that row is an explicit match-none DROP and is concrete for the
// enclosing set, while genuinely unresolved bindings remain absent and fail
// closed.
func nameRepresentable(ab *config.AddressBook, feedOverlay map[string][]string, bindings map[string]*config.AddressBinding, name string, visited map[string]bool) bool {
	// The closure must be BOTH structurally resolvable AND contribute >=1
	// concrete prefix, except for the explicit #10014 drop row described above.
	// The >=1-concrete requirement is enforced HERE, exactly once at the top,
	// mirroring strict's single `count==0` reject after resolve(name) succeeds.
	// An empty / pure-cycle / ordinary feed-only top-level set is structurally
	// resolvable (r=true) but has no concrete contribution (c=false) -> rejected;
	// a mutual-cycle-with-concrete set is (true,true) -> accepted. A declared
	// fail-mode drop member with a present-empty overlay is (true,true) because
	// the empty row is the operator's explicit drop.
	// (A direct feed name never reaches here — addrRepresentable short-circuits
	// it via feedOverlay, preserving the #2049 direct-feed exemption.)
	//
	// #5753: `bindings` (cfg.Security.DynamicAddress.AddressBindings) is threaded
	// into the recursion so that a DECLARED dynamic-address binding buried inside
	// a nested address-set whose feed is UNREADY (absent from feedOverlay) is
	// recognized as unresolved and fails CLOSED even when a static alias of the
	// same name exists — the nested-set arm of the #5645/#5751 partial-deny
	// fail-open. See nameRepresentability.
	r, c, _ := nameRepresentability(ab, feedOverlay, bindings, name, visited, make(map[string][2]bool))
	return r && c
}

// sideDNSMatchNone reports whether every token on a policy address side
// that fails representability does so ONLY because dns-name resolution is
// unavailable (lookup failed or has not run yet), and at least one token does.
// A side that is fully representable, or that fails for any static reason,
// is not this.
func sideDNSMatchNone(cfg *config.Config, feedOverlay map[string][]string, addrRepresentable func(string) bool, addrs []string) bool {
	unavailable := false
	for _, tok := range addrs {
		if addrRepresentable(tok) {
			continue
		}
		if !tokenResolvesViaDNSResolutionUnavailable(cfg, feedOverlay, tok) {
			return false
		}
		unavailable = true
	}
	return unavailable
}

// nameRepresentability returns (representable, concrete) for an address-book
// name as TWO INDEPENDENT bits — structural-resolvability is DECOUPLED from
// concrete-ness. For ordinary static/feed rows this is the parity contract
// with the strict commit validator `policyMatchAddressBookResolves`
// (pkg/config/compiler_validate_strict_policy.go): the dataplane's accept/reject
// decision must EXACTLY equal strict's so a commit-valid config never has its
// snapshot silently over-rejected (Codex MERGE-NEEDS-MAJOR). The #10014
// fail-mode-drop empty row is runtime provenance supplied by SnapshotForBindings
// and is intentionally the concrete DROP exception to the literal-prefix rule.
//
//   - `representable` (structurally resolvable) is false ONLY if a member is
//     structurally invalid: an empty-string ref, an Address with Value=="",
//     an undefined reference, OR a nested set that is itself unresolvable OR
//     EMPTY (hasMember==false). This mirrors strict's `resolve()==false`
//     poisoning the parent. Crucially, a mutual or self cycle does NOT taint a
//     set that ALSO has its own resolvable member — the cycle revisit returns
//     representable (strict's `if seen[ref] { return true }`).
//   - `concrete` reports whether the name contributes at least one CONCRETE
//     prefix to a book row: a CIDR / bare-IP / explicit-`any` Address, a
//     feed-bound name whose feed currently has >= 1 live prefix (#3294 (A′):
//     its prefixes ARE now merged into the enclosing set's row by
//     expandBookNameRecursive), or a nested set that itself has a concrete
//     contribution. A present-empty feed-bound name is normally
//     representable-but-NOT-concrete (an empty feed contributes no prefix),
//     except when its declared binding is `fail-mode drop` (#10014): that
//     empty row is an explicit match-none DROP and counts as concrete for its
//     enclosing set. A cycle revisit contributes nothing, matching
//     expandBookNameRecursive's nil-on-revisit.
//
// The SET branch returns (hasMember, anyConcrete): an empty set is
// (false,false) (matches strict's resolvedAny==false reject); a structurally
// valid set with >=1 member, all members representable, cycles OK, is
// representable EVEN IF its own concrete contribution is false (concrete then
// propagates separately up the stack). The >=1-concrete-in-closure requirement
// is NOT enforced here — it is checked EXACTLY ONCE at the top in
// nameRepresentable (`r && c`), mirroring strict's single top-level `count==0`
// reject AFTER resolve(name) succeeds. This decouple fixes the mutual-cycle-
// with-concrete over-reject: `A { address concrete; address-set B }`,
// `B { address-set A }` — when A is the entry, B's only member is the cycle
// revisit of A (representable, not concrete), so B is (true,false); the old
// `return anyConcrete, anyConcrete` made B (false,false), which poisoned A and
// discarded A's own concrete. strict ACCEPTS this config, so the dataplane now
// must too.
//
// The direct Address / direct feed-name paths do not require `concrete`
// (addrRepresentable short-circuits feed names BEFORE nameRepresentable, so a
// policy referencing a feed name directly never reaches the top `r && c` gate),
// preserving the #2049 direct-feed exemption.
//
// #5753: `bindings` is the declared dynamic-address binding set
// (cfg.Security.DynamicAddress.AddressBindings). It is consulted AFTER the
// feedOverlay branch and BEFORE the static ab.Addresses lookup — mirroring the
// top-level addrRepresentable ordering — so a member name that is a DECLARED
// binding whose feed is currently UNREADY (hence absent from feedOverlay) is
// treated as unresolvable (false, false) even when a static address-book alias
// of the same name exists. This closes the nested-set arm of the #5645/#5751
// partial-deny fail-open: without it, the walk would resolve the static alias
// and enforce only the partial static subset while the unready feed's prefixes
// go unmatched (a `deny` fail-OPEN). A READY feed is still in feedOverlay and
// resolves normally in the branch above (no regression); a static alias with NO
// declared binding of that name is untouched (no over-block).
func nameRepresentability(ab *config.AddressBook, feedOverlay map[string][]string, bindings map[string]*config.AddressBinding, name string, visited map[string]bool, memo map[string][2]bool) (representable, concrete, cycle bool) {
	if ab != nil {
		if _, collision := ab.CollidingNames[name]; collision {
			return false, false, false
		}
	}
	if name == "" {
		return false, false, false
	}
	if visited[name] {
		// Cycle revisit: matches expandBookNameRecursive's nil-on-revisit and
		// strict's `if seen[ref] { return true }` — representable (does NOT taint
		// the name), but contributes nothing concrete. The top-level
		// >=1-concrete gate in nameRepresentable is what rejects a pure cycle.
		return true, false, true
	}
	if cached, ok := memo[name]; ok {
		return cached[0], cached[1], false
	}
	feedName := dynamicAddressLookupName(name)
	if feeds, feedBound := feedOverlay[feedName]; feedBound {
		// Feed-bound name. #3294 (A′): expandBookNameRecursive now merges the
		// feed prefixes into an enclosing set's row, so a feed-bound member
		// with >= 1 live prefix IS a concrete contribution toward the set's
		// representability (a `deny <set>` enforces the feed portion).
		//
		// #10014: SnapshotForBindings intentionally publishes a PRESENT-but-
		// EMPTY overlay row only for a declared `fail-mode drop` binding after
		// every unready constituent has been hold-dropped. That empty row is
		// the operator's explicit drop intent: inside a nested set it must
		// count as a concrete DROP (the enclosing book row is empty/match-none),
		// not as an unresolved set that poisons the whole snapshot. A declared
		// binding absent from feedOverlay still takes the unresolved branch
		// below, preserving #5753/#5645 fail-closed behavior. Non-drop
		// present-empty entries remain representable-but-NOT-concrete.
		if len(feeds) > 0 || (bindings[feedName] != nil && bindings[feedName].FailMode == "drop") {
			memo[name] = [2]bool{true, true}
			return true, true, false
		}
		// An EMPTY feed (overlay key present without the explicit drop
		// provenance above) stays representable-but-NOT-concrete: match-none
		// by #2049 design, and a nested set with no concrete member must
		// refuse rather than silently under-enforce a deny.
		memo[name] = [2]bool{true, false}
		return true, false, false
	}
	// #5753: a DECLARED dynamic-address binding that is ABSENT from feedOverlay is
	// UNRESOLVED (at least one feed constituent has no installed snapshot yet —
	// SnapshotForBindings publishes a binding only when ALL feeds are ready). A
	// READY binding is in feedOverlay and already resolved by the branch above, so
	// reaching here means the feed is unready. It must fail CLOSED even when a
	// STATIC address-book entry of the SAME name exists (the ab.Addresses branch
	// below): otherwise a nested `deny <set-containing-name>` would enforce only
	// the partial static subset while the unready feed's prefixes go unmatched (a
	// deny fail-OPEN). Returning (false,false) here poisons the enclosing set so
	// buildOneRuleSnapshot emits the __unsupported_address__ sentinel and the Rust
	// preflight rejects the whole snapshot (previous-good retained / fresh-boot
	// default-deny) — the nested-set analogue of the top-level addrRepresentable
	// guard (#5751). Indexing a nil bindings map is safe (zero value nil).
	if bindings[feedName] != nil {
		memo[name] = [2]bool{false, false}
		return false, false, false
	}
	if ab == nil {
		return false, false, false
	}
	if addr, ok := ab.Addresses[name]; ok {
		// #9524/#15673: an entry is representable iff it has at least one
		// usable prefix (prefix, range/wildcard expansion, or DNS snapshot).
		for _, v := range addr.UsableValues() {
			if addressValueRepresentable(v) {
				memo[name] = [2]bool{true, true}
				return true, true, false
			}
		}
		// #19252/#19445: a successful DNS resolution with zero usable prefixes
		// (authoritative NXDOMAIN/NODATA or family-scoped opposite-family
		// filtering) is an authoritative match-none, NOT an unrepresentable
		// address form. Its book row is intentionally empty (MatchNone in both
		// families) and counts as concrete here, mirroring the #10014
		// fail-mode drop empty row above. Lookup failures and cold-cache
		// unresolved entries stay (false, false) so #16595/#17722
		// DNS-unavailable handling and quarantine continue to own them, and
		// tainted entries stay (false, false) so they still fail closed via
		// __unsupported_address__.
		if addr.HasSuccessfulEmptyDNS() {
			memo[name] = [2]bool{true, true}
			return true, true, false
		}
		memo[name] = [2]bool{false, false}
		return false, false, false
	}
	set, ok := ab.AddressSets[name]
	if !ok {
		// Neither a static address/set nor a feed-bound name: an undefined
		// reference is unrepresentable.
		memo[name] = [2]bool{false, false}
		return false, false, false
	}
	if set == nil || len(set.UnknownMembers) > 0 {
		memo[name] = [2]bool{false, false}
		return false, false, false
	}
	visited[name] = true
	defer delete(visited, name)
	hasMember := false
	anyConcrete := false
	for _, member := range set.Addresses {
		hasMember = true
		r, c, childCycle := nameRepresentability(ab, feedOverlay, bindings, member, visited, memo)
		if !r {
			// A structurally-invalid member poisons the parent — matches strict's
			// abort on resolve()==false (also fires when the member is an EMPTY
			// nested set, which returns hasMember=false here).
			return false, false, false
		}
		anyConcrete = anyConcrete || c
		cycle = cycle || childCycle
	}
	for _, nested := range set.AddressSets {
		hasMember = true
		r, c, childCycle := nameRepresentability(ab, feedOverlay, bindings, nested, visited, memo)
		if !r {
			return false, false, false
		}
		anyConcrete = anyConcrete || c
		cycle = cycle || childCycle
	}
	// Structural resolvability and concrete-ness are returned as INDEPENDENT
	// bits. A set with >=1 member, all representable (cycles OK), is structurally
	// resolvable even if its own concrete contribution is false; concrete
	// propagates separately. An EMPTY set is (false,false) — matches strict's
	// resolvedAny==false. The >=1-concrete-in-closure rule is enforced ONCE at
	// the top in nameRepresentable, NOT here.
	if !cycle {
		memo[name] = [2]bool{hasMember, anyConcrete}
	}
	return hasMember, anyConcrete, cycle
}

// addressValueRepresentable reports whether a single address-book entry VALUE
// resolves to a concrete matcher prefix. Mirrors the value handling in
// expandBookNameToCIDRs: "any" is match-any (representable); a CIDR or bare IP
// is representable; an empty value (#3261: a dns-name/wildcard/range sub-stanza
// that compiled to "") or any other unparseable token is NOT.
func addressValueRepresentable(value string) bool {
	switch value {
	case "any":
		return true
	case "":
		return false
	}
	if isV4CIDR(value) || isV6CIDR(value) {
		return true
	}
	return net.ParseIP(value) != nil
}

// isUserspaceLiteralAddress reports whether value is an explicit match-all
// keyword ("any") or a parseable literal CIDR / IP address. Empty strings are
// rejected so a malformed empty policy address token fails closed instead of
// widening to match-any (#17314).
func isUserspaceLiteralAddress(value string) bool {
	if value == "any" {
		return true
	}
	if _, _, err := net.ParseCIDR(value); err == nil {
		return true
	}
	return net.ParseIP(value) != nil
}

// emptyDroppedFeedReferences reports declared fail-mode drop bindings that are
// present-but-empty anywhere in the address-book expansion of addrs. The
// snapshot builder publishes those rows as match-none, but an excluded side
// treats a completely empty set as non-matching; the caller must reject that
// snapshot instead of letting an excluded DENY fall through.
func emptyDroppedFeedReferences(cfg *config.Config, feedOverlay map[string][]string, addrs []string) []string {
	if cfg == nil || len(feedOverlay) == 0 || len(cfg.Security.DynamicAddress.AddressBindings) == 0 {
		return nil
	}
	var refs []string
	seenRefs := make(map[string]bool)
	visited := make(map[string]bool)
	var visit func(string)
	visit = func(name string) {
		if name == "" || visited[name] {
			return
		}
		visited[name] = true
		defer delete(visited, name)

		feedName := dynamicAddressLookupName(name)
		if binding := cfg.Security.DynamicAddress.AddressBindings[feedName]; binding != nil && binding.FailMode == "drop" {
			if prefixes, published := feedOverlay[feedName]; published && len(prefixes) == 0 && !seenRefs[feedName] {
				seenRefs[feedName] = true
				refs = append(refs, feedName)
			}
		}
		if book := cfg.Security.AddressBook; book != nil {
			if set := book.AddressSets[name]; set != nil {
				for _, member := range set.Addresses {
					visit(member)
				}
				for _, nested := range set.AddressSets {
					visit(nested)
				}
			}
		}
	}
	for _, name := range addrs {
		visit(name)
	}
	return refs
}

// policyAddressSideHasConcretePrefix reports whether any token in an address
// side contributes a concrete address in either family. It is used only when
// an excluded side reaches a present-empty drop feed, so a populated sibling
// literal or book keeps its existing exclusion semantics.
func policyAddressSideHasConcretePrefix(cfg *config.Config, feedOverlay map[string][]string, nameToID map[string]uint32, addrs []string) bool {
	for _, token := range addrs {
		if token == "" {
			continue
		}
		// Match classifyPolicyAddresses precedence: wildcard keywords are always
		// literals; otherwise a known name resolves before literal parsing.
		if config.IsPolicyAddressWildcardKeyword(token) {
			return true
		}
		_, knownBook := nameToID[token]
		feedName := dynamicAddressLookupName(token)
		_, feedBound := feedOverlay[feedName]
		binding := cfg != nil && cfg.Security.DynamicAddress.AddressBindings[feedName] != nil
		if knownBook || feedBound || binding {
			v4, v6 := expandBookNameToCIDRs(cfg, feedOverlay, token)
			if len(v4) > 0 || len(v6) > 0 {
				return true
			}
			continue
		}
		if isUserspaceLiteralAddress(token) {
			return true
		}
		v4, v6 := expandBookNameToCIDRs(cfg, feedOverlay, token)
		if len(v4) > 0 || len(v6) > 0 {
			return true
		}
	}
	return false
}
