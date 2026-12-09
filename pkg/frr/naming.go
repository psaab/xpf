package frr

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

// FRR identifier naming for xpf-GENERATED objects (#5872, #12068, #16867).
//
// Generated inline route-filter prefix-lists (inlinePrefixListName) carry a
// bounded, namespaced, deterministically-hashed identifier so operator names
// never collide with or truncate-alias generated objects. Collision prechecks
// (inlinePrefixListNameCollision, frrNameAliasCollision, ripGateNameCollision16866)
// fail ApplyFull CLOSED if an operator name intrudes on a reserved namespace or
// two distinct operator identities alias to one FRR name.
//
// Note (#19330): the legacy #5730/#5872 `xpf-rf-` access-list naming path was
// retired when combined `from route-filter` + `from prefix-list` terms moved to
// Junos OR/longest-match lowering inside the term's per-family inline
// route-filter prefix-list.

const (
	// frrInlinePrefixListMaxLen bounds generated inline route-filter prefix-list
	// names well below FRR's 128-byte identifier limit.
	frrInlinePrefixListMaxLen = 96

	// inlinePrefixListNamespace is the reserved infix embedded in every
	// xpf-generated route-filter prefix-list name, between the readable
	// prefix and the 16-hex identity digest. Operator prefix-lists using it
	// are rejected by inlinePrefixListNameCollision.
	inlinePrefixListNamespace  = "-xpf-inline-"
	inlinePrefixListHashHexLen = 16
)

// prefixListFamilies returns the FRR address-family keyword(s) a prefix-list
// renders under: "ip" if it holds any IPv4 entry, "ipv6" if it holds any IPv6
// entry — BOTH (in that fixed, deterministic order) for a mixed v4+v6 list. A
// nil / empty list defaults to ["ip"] (the undefined/empty list then NOMATCHes
// every route, fail-closed).
//
// This is the per-family generalization of the pre-#2607 single-family selector
// and is the SINGLE source of the family decision used by fromPrefixListRefs. Binding BOTH families for a mixed referenced
// `from prefix-list` is the #2607 fix: the old collapse to one family
// ("ipv6 if any v6 entry") emitted only one `match ip|ipv6 address` line, so the
// other family's routes silently failed the term. A single-family (or empty)
// list still yields exactly one keyword, so its render is byte-identical to the
// pre-#2607 behavior.
func prefixListFamilies(pl *config.PrefixList) []string {
	// #7526: WHICH families a list holds is decided by config.PrefixListFamilies,
	// the single source the admission bound also reads. This function keeps only
	// the mapping to FRR's "ip"/"ipv6" match keywords, which are FRR spellings.
	//
	// The two used to derive it separately, and they disagreed: the renderer
	// emitted one match line per family while the bound counted one per NAME, so
	// a policy referencing mixed v4+v6 lists rendered up to twice the sequences
	// admission had approved. Sharing the predicate makes the counts equal by
	// construction rather than by two implementations agreeing.
	hasV4, hasV6 := config.PrefixListFamilies(pl)
	var fams []string
	if hasV4 {
		fams = append(fams, "ip")
	}
	if hasV6 {
		fams = append(fams, "ipv6")
	}
	// #7526: the nil / empty-list fallback to IPv4 lives in
	// config.PrefixListFamilies, not here. It used to be duplicated, and the
	// duplicate made the config-side normalization DEAD — a mutation removing
	// it changed no behaviour, because this fallback silently covered for it.
	// Two places deciding the same thing is exactly what this issue is about.
	return fams
}

// sanitizeFRRIdent maps an arbitrary (possibly operator-, peer-sync- or
// rollback-supplied) string to a safe, ASCII FRR-identifier FRAGMENT: every
// rune outside [A-Za-z0-9_] becomes '_'. It is deliberately lossy — the
// deterministic hash suffix, not this fragment, guarantees uniqueness, so the
// fragment only needs to be a readable, injection-safe, single-token hint. The
// output is pure ASCII (one byte per surviving/replaced rune boundary), so a
// later byte-length truncation can never split a multi-byte rune.
func sanitizeFRRIdent(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

// inlinePrefixListName derives a bounded FRR prefix-list name from the
// structured rendering identity. The readable portion preserves the historical
// `<policy>-<term>[_v4|_v6]` prefix; the reserved marker and digest keep
// operator lists and distinct contexts disjoint even when their readable
// prefixes truncate or their legacy concatenations alias.
func inlinePrefixListName(routeMapName, plPrefix, termName, familySuffix string) string {
	identity := make([]byte, 0, len(routeMapName)+len(plPrefix)+len(termName)+len(familySuffix)+4*8)
	identity = appendInlinePrefixListHashPart(identity, routeMapName)
	identity = appendInlinePrefixListHashPart(identity, plPrefix)
	identity = appendInlinePrefixListHashPart(identity, termName)
	identity = appendInlinePrefixListHashPart(identity, familySuffix)
	sum := sha256.Sum256(identity)
	var hashHex [inlinePrefixListHashHexLen]byte
	hex.Encode(hashHex[:], sum[:inlinePrefixListHashHexLen/2])

	readableBudget := frrInlinePrefixListMaxLen - len(inlinePrefixListNamespace) - inlinePrefixListHashHexLen
	readableCapacity := len(plPrefix) + 1 + len(termName) + len(familySuffix)
	if readableCapacity > readableBudget {
		readableCapacity = readableBudget
	}
	var name strings.Builder
	name.Grow(readableCapacity + len(inlinePrefixListNamespace) + inlinePrefixListHashHexLen)
	appendFRRInlineIdent(&name, plPrefix, readableBudget)
	if name.Len() < readableBudget {
		name.WriteByte('-')
		appendFRRInlineIdent(&name, termName, readableBudget)
	}
	if name.Len() < readableBudget {
		appendFRRInlineIdent(&name, familySuffix, readableBudget)
	}
	name.WriteString(inlinePrefixListNamespace)
	name.Write(hashHex[:])
	return name.String()
}

func appendInlinePrefixListHashPart(dst []byte, value string) []byte {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	dst = append(dst, length[:]...)
	return append(dst, value...)
}

func appendFRRInlineIdent(name *strings.Builder, value string, maxLen int) {
	for _, r := range value {
		if name.Len() == maxLen {
			return
		}
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
			name.WriteRune(r)
		default:
			name.WriteByte('_')
		}
	}
}

// frrNameAliasCollision fails the apply CLOSED when two distinct operator
// names in the same FRR object class render to the SAME final FRR name,
// or an operator name is spelled identically to another name's frrName
// alias (#16867). frrName is deliberately lossy — it aliases whitespace /
// control-bearing names and, since #16867, single-token names over FRR's
// 128-byte list-name bound — so a literal alias A = frrName(L) of an
// overlong (or unsafe) raw name L renders byte-identically to L itself.
// FRR keys prefix-lists, community-lists, as-path access-lists and
// route-maps by name within each class and MERGES same-named objects, so
// the pair would silently fuse two distinct policies into one. The
// commit gate makes the pair uncommittable (ValidateFRRObjectName
// rejects the reserved alias marker); this belt covers the tolerant
// load / peer-sync / rollback path, where both spellings can arrive
// already-persisted. Mirrors communityListCollision; deterministic
// sorted order so the first offending pair is reported stably.
func frrNameAliasCollision(po *config.PolicyOptionsConfig) error {
	if po == nil {
		return nil
	}
	classes := []struct {
		kind  string
		names []string
	}{
		{"prefix-list", sortedKeys16867(po.PrefixLists)},
		{"community", sortedKeys16867(po.Communities)},
		{"as-path", sortedKeys16867(po.ASPaths)},
		{"policy-statement", sortedKeys16867(po.PolicyStatements)},
	}
	for _, class := range classes {
		seen := make(map[string]string, len(class.names))
		for _, name := range class.names {
			final := frrName(name)
			if prev, ok := seen[final]; ok && prev != name {
				return fmt.Errorf(
					"%s names %q and %q render as the same FRR name %q; "+
						"FRR merges same-named objects and would silently fuse "+
						"two distinct policies (#16867) — refusing to render",
					class.kind, prev, name, final)
			}
			seen[final] = name
		}
	}
	return nil
}

// sortedKeys16867 returns the keys of a PolicyOptions name map in sorted
// order (deterministic first-error reporting for the collision belts).
func sortedKeys16867[V any](m map[string]V) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// inlinePrefixListNameCollision refuses operator prefix-lists intruding on
// the reserved inline namespace. Generated-vs-generated identity
// collisions need no gate: names embed a 64-bit digest over the full
// structured identity, so distinct identities collide with probability
// 2^-64 (Opus review, PR #12321).
func inlinePrefixListNameCollision(po *config.PolicyOptionsConfig) error {
	if po == nil {
		return nil
	}
	names := make([]string, 0, len(po.PrefixLists))
	for name := range po.PrefixLists {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		final := frrName(name)
		if strings.Contains(final, inlinePrefixListNamespace) {
			return fmt.Errorf(
				"prefix-list %q uses the reserved %q namespace xpf reserves for "+
					"generated inline route-filter prefix-lists; FRR merges same-named "+
					"prefix-lists, so an operator name in this namespace could shadow "+
					"a generated one and silently alter a routing policy — rename the "+
					"prefix-list without the reserved marker",
				name, inlinePrefixListNamespace)
		}
	}

	return nil
}

// ripGateNameCollision16866 refuses operator prefix-lists
// intruding on the generated RIP distribute-list gate
// namespace (config.ReservedRIPGatePrefix, `xpf-rip-…`).
// Generated gates are defined into the same flat FRR
// prefix-list object the operator's entries render into;
// FRR merges same-named lists by sequence, so a foreign
// permit could survive past the gate's entries (leak) or a
// deny-all gate could overwrite an unrelated policy.
// Defense-in-depth for the tolerant path, mirroring
// inlinePrefixListNameCollision; called from ApplyFull.
func ripGateNameCollision16866(po *config.PolicyOptionsConfig) error {
	if po == nil {
		return nil
	}
	names := make([]string, 0, len(po.PrefixLists))
	for name := range po.PrefixLists {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if strings.HasPrefix(frrName(name), config.ReservedRIPGatePrefix) {
			return fmt.Errorf(
				"prefix-list %q uses the reserved %q namespace xpf reserves for "+
					"generated RIP distribute-list gates (#16866); FRR merges "+
					"same-named prefix-lists, so an operator name in this namespace "+
					"could merge with a generated gate and silently alter RIP "+
					"advertisement — rename the prefix-list off the reserved prefix",
				name, config.ReservedRIPGatePrefix)
		}
	}
	return nil
}
