package config

import (
	"fmt"
	"strings"
)

// CommunityRegexChars are the characters whose presence in a community member
// forces pkg/frr to render the whole definition as an FRR `expanded`
// community-list rather than a `standard` one (#2643). This is the SSOT for
// that classification; pkg/frr's communityMemberIsRegex reads it so the render
// decision and the commit gate below cannot disagree about which members FRR
// will run through regcomp.
const CommunityRegexChars = `*.+?^$[]()|\{}`

// CommunityMemberIsRegex reports whether a member forces the expanded list
// kind. FRR does NOT allow one list name to be both standard and expanded, so
// the decision is per-DEFINITION: if any member is a regex, the ENTIRE
// definition renders as expanded and EVERY member is compiled as a POSIX ERE.
func CommunityMemberIsRegex(member string) bool {
	return strings.ContainsAny(member, CommunityRegexChars)
}

// ValidCommunityMember reports why a `policy-options community` member cannot
// be rendered into frr.conf, or nil when it can.
//
// xpf renders one `bgp community-list <kind> <name> permit <member>` line per
// member. Two values break that line rather than narrowing it:
//
//   - an EMPTY member renders the command with no argument, which FRR rejects
//     as incomplete;
//   - a member that forces the EXPANDED list kind but is not a valid POSIX
//     extended regular expression fails FRR's regcomp at config load.
//
// Either is a CMD_WARNING_CONFIG_FAILED, and a single such failure exits the
// whole vtysh add-batch non-zero — so it does not merely lose this one
// community-list, it fails the ENTIRE frr-reload and leaves every dynamic
// routing change stale. That is the reasoning #6686 recorded for as-path
// regexes; it applies here unchanged, and this is the sibling gate it never
// got (#8449).
//
// SCOPE, deliberately narrow. A member that renders and compiles today keeps
// committing: this gate rejects only what provably breaks the reload. It used
// not to enumerate the well-known community names, because that was a claim
// about ANOTHER PROGRAM'S grammar that nothing in this repo could verify, and a
// gate that over-approximates would false-reject working configs.
//
// #9490 retires that constraint with evidence rather than overriding it: FRR
// stable/10.6's own parser (bgpd/bgp_community.c community_gettoken and
// community_valid) is the source for frrStandardCommunityLiteral. So a non-regex
// member is now checked against exactly what that parser accepts, and an
// alphanumeric token FRR rejects (`xpfbogus9206`, the Junos-only
// `no-export-subconfed`, a large community A:B:C) no longer commits.
//
// What did NOT survive is the assumption that the excluded class was
// unreachable. The original note said "FRR would reject a bogus literal too"
// and deferred, citing #8449 as tracking the residual. #8449 is CLOSED, so the
// residual was documented here and tracked NOWHERE — and it is reachable
// today: the lexer rejects a bare `@` only in the UNQUOTED spelling, so
// `members "@evil"` commits clean and renders
// `bgp community-list standard C1 permit @evil` into frr.conf (#8934).
//
// So this gate also rejects a NON-REGEX member carrying a character that
// cannot appear in any community literal — see badLiteralCharCommunityMember.
// That is a claim about CHARACTERS, supportable from here, rather than a claim
// about FRR's accepted name set, which is not.
//
// The check is regexp.CompilePOSIX, Go's POSIX-ERE mode, the same dialect FRR
// compiles with REG_EXTENDED. Where the engines differ they differ in the SAFE
// direction: Go is stricter, so a pattern rejected here is at worst one glibc
// would have accepted with undefined semantics.
//
// Control characters are NOT re-checked here: the strict #1798 commit gate
// rejects them, and pkg/frr's sanitizeFRRValue is the render-side belt for the
// leniently-loaded case (#4097).
func ValidCommunityMember(member string) error {
	if strings.TrimSpace(member) == "" {
		return fmt.Errorf("empty community member")
	}
	if !CommunityMemberIsRegex(member) {
		// NON-REGEX members render as a `standard` community-list, which FRR
		// accepts only as a literal: ASN:VALUE, a large-community A:B:C, or a
		// well-known name. Those are spelled with alphanumerics, `:`, `-` and
		// `_`. A character outside that set cannot be part of any of them, so
		// the rendered line is a CMD_WARNING_CONFIG_FAILED and takes the whole
		// frr-reload with it.
		//
		// DELIBERATELY LIMITED TO NON-REGEX MEMBERS. In an `expanded` list the
		// same character is an ordinary literal inside a POSIX ERE and regcomp
		// accepts it, so rejecting it there would false-reject something FRR
		// takes -- the over-approximation this gate's scope note warns about.
		// The regex branch is covered by the CompilePOSIX check below.
		if bad, ok := badLiteralCharCommunityMember(member); ok {
			return fmt.Errorf("contains %q, which cannot appear in a community "+
				"literal (ASN:VALUE or a well-known name -- alphanumerics, `:`, "+
				"`-` and `_`). It carries no regex "+
				"metacharacter (%s) so it renders into an FRR `standard` "+
				"community-list, which FRR rejects at config load -- and a "+
				"single rejected line exits the whole vtysh add-batch non-zero, "+
				"failing the ENTIRE frr-reload and leaving every dynamic routing "+
				"change stale", bad, CommunityRegexChars)
		}
		// #9490: the character check admits any alphanumeric token, so
		// `members [ 65000:1 xpfbogus9206 ]` committed and rendered
		// `bgp community-list standard C permit xpfbogus9206`, which FRR
		// rejects. The note on badLiteralCharCommunityMember left the name
		// enumeration to "whoever has FRR's grammar in hand". It is now read
		// from FRR stable/10.6 bgpd/bgp_community.c (community_gettoken,
		// community_valid), and frrStandardCommunityLiteral mirrors it.
		if !frrStandardCommunityLiteral(member) {
			return fmt.Errorf("%q is not a community FRR accepts in a `standard` "+
				"community-list: each word must be ASN:VALUE with both parts "+
				"0..65535, or one of %s (FRR stable/10.6 community_gettoken). "+
				"A large community A:B:C or an extended community is neither, "+
				"and the rejected line fails the whole frr-reload",
				member, strings.Join(frrWellKnownCommunities, ", "))
		}
		return nil
	}
	// #16788 / #19332: Junos standard community wildcards (`65000:*`,
	// `*:100`, `*:*`) are translated to whole-token POSIX EREs before
	// raw POSIX compilation so leading `*` wildcards commit cleanly and
	// `65000:*` cannot over-match `N:65000` as POSIX `:*` repetition.
	// Ordinary regex members are checked with regexp.CompilePOSIX and
	// confined per-community; untranslatable or out-of-range members
	// must not commit, and the render belt omits the whole definition
	// so referencing terms fail closed.
	return ValidCommunityMemberRegex(member)
}

// ValidCommunityMemberPipe16776 is the #16776 pipe axis retained for
// the strict gate and render-belt call sites that predate #16788: it
// reports whether a regex member can be rendered without any "| ".
// Since #16788 (`TranslateCommunityMemberRegex`, now folded into
// ValidCommunityMember above), every regex member is confined
// per-community or refused, and the translator itself rejects "| "
// and any literal space — so the pipe-safe members are exactly the
// translatable ones, and this delegates to that shared predicate
// rather than maintaining a second grouping analysis. Kept as a
// named predicate so the #16776 refusal is attributable at its
// call sites (strict gate, and historically the render belt; since
// #16788 the belt's communityListRenderable subsumes it).
func ValidCommunityMemberPipe16776(member string) error {
	if !CommunityMemberIsRegex(member) {
		return nil
	}
	if _, err := TranslateCommunityMemberRegex(member); err != nil {
		return fmt.Errorf("%v — under #16776 FRR's vty pipe hook refuses any line "+
			"containing \"| \" with \"%% Unknown action\" while frr-reload.py exits 0, "+
			"so the list would silently never install; spell a literal space as [ ] "+
			"or remove the space after an alternation (\"a|b\")", err)
	}
	return nil
}

// FRRDescriptionPipeSafe16776 reports whether a BGP neighbor
// description can be rendered without hitting the #16776 vty pipe
// hook: descriptions are literal free text with no regex grouping,
// so any "| " is refused. Shared by the strict commit gate and the
// render belt so they cannot drift.
func FRRDescriptionPipeSafe16776(s string) bool {
	return !strings.Contains(s, "| ")
}

// badLiteralCharCommunityMember returns the first character of a NON-REGEX
// community member that cannot appear in an FRR community literal, and whether
// one was found.
//
// The allowed set is deliberately the union of the characters every literal
// form is SPELLED WITH, rather than an enumeration of the forms:
//
//   - `ASN:VALUE` -- digits and `:`
//   - well-known names (`no-export`, `no-advertise`, `no-export-subconfed`,
//     `local-AS`, `internet`, `graceful-shutdown`, ...) -- letters, `-`, `_`
//
// Naming the CHARACTERS was verifiable here when FRR's grammar was not, and it
// is strictly weaker than the enumeration: every literal FRR accepts is spelled
// from this set. It is kept as the first check because its message names the
// offending character. The enumeration it deferred is frrStandardCommunityLiteral
// (#9490), transcribed from FRR's parser.
func badLiteralCharCommunityMember(member string) (string, bool) {
	for _, r := range member {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == ':', r == '-', r == '_':
		// CONTROL CHARACTERS AND SPACE ARE DELIBERATELY NOT THIS GATE'S
		// BUSINESS. They already have dedicated handling that predates it: the
		// #1798 strict commit gate rejects control characters outright, and
		// pkg/frr's sanitizeFRRValue collapses them to a space at render time
		// so a leniently-loaded value cannot inject an frr.conf line (#4097).
		//
		// Claiming them here would not add protection, it would REPLACE that
		// behaviour -- an omitted definition instead of a sanitized rendered
		// one -- and #4097 asserts the sanitized line. Taking a decision that
		// another gate already made, in a change whose whole argument is
		// narrowness, is the wrong trade even when the outcome is defensible.
		case r < 0x20, r == 0x7f, r == ' ':
		default:
			return string(r), true
		}
	}
	return "", false
}

// frrWellKnownCommunities is the exact well-known name set FRR stable/10.6's
// community_gettoken recognises (bgpd/bgp_community.c). The match there is a
// prefix strncmp, but whatever follows the name is parsed as the next token,
// so `no-export-subconfed` (the Junos spelling) is rejected, and `internet` is
// not in the set at all.
var frrWellKnownCommunities = []string{
	"accept-own", "accept-own-nexthop", "blackhole", "graceful-shutdown",
	"llgr-stale", "local-AS", "no-advertise", "no-export", "no-llgr", "no-peer",
	"route-filter-translated-v4", "route-filter-translated-v6",
	"route-filter-v4", "route-filter-v6",
}

// frrStandardCommunityLiteral reports whether a non-regex member parses as
// FRR's `standard` community-list argument. That argument is one or more
// ASCII-whitespace-separated communities, each a well-known name or ASN:VALUE
// with exactly one `:` and both parts 0..65535 (community_valid). C0/DEL
// controls count as separators because sanitizeFRRValue replaces them with
// ASCII spaces at render; Unicode whitespace is not a separator in emitted
// FRR bytes and is deliberately rejected.
func frrStandardCommunityLiteral(member string) bool {
	start := -1
	hasWord := false
	for i, r := range member {
		if r < 0x20 || r == 0x7f || r == ' ' {
			if start >= 0 {
				if !frrCommunityWord(member[start:i]) {
					return false
				}
				start = -1
				hasWord = true
			}
		} else if start < 0 {
			start = i
		}
	}
	if start >= 0 {
		if !frrCommunityWord(member[start:]) {
			return false
		}
		hasWord = true
	}
	return hasWord
}

// ResolveCommunityValue prefers a single defined community name, expanding it
// to literal members; otherwise it accepts a valid FRR standard literal.
// It returns false for undefined names, empty definitions, and definitions
// containing regex or otherwise non-literal members. Community-list
// definitions can contain several members; FRR's `set community` accepts them
// as a space-separated value list.
func ResolveCommunityValue(po *PolicyOptionsConfig, value string) (string, bool) {
	if value == "" {
		return "", false
	}
	if po != nil && po.Communities != nil &&
		strings.IndexAny(value, " \t\n\r\v\f") < 0 {
		if cd, exists := po.Communities[value]; exists {
			if cd == nil || len(cd.Members) == 0 {
				return "", false
			}
			for _, member := range cd.Members {
				if !frrStandardCommunityLiteral(member) {
					return "", false
				}
			}
			return strings.Join(cd.Members, " "), true
		}
	}
	if frrStandardCommunityLiteral(value) {
		return value, true
	}
	return "", false
}

// ResolveCommunityValueTokens resolves a multi-token `then community
// add|set|<value>` operand per token (#15665): each whitespace-separated
// token is resolved independently — a defined community name expands to
// its literal members, a valid literal passes through — and the resolved
// literals are joined in authored order. This makes bracketed references
// such as `add [ C1 C2 ]` (flattened by the lexer to "C1 C2") resolve,
// where the whole-string lookup in ResolveCommunityValue treated
// "C1 C2" as a single name and failed. A token that is a DEFINED name
// whose definition cannot expand (empty / regex / non-literal members)
// fails the whole operand rather than falling through to literal
// acceptance, preserving the #12069 fail-closed rule. Any other
// unresolvable token also fails the whole operand.
func ResolveCommunityValueTokens(po *PolicyOptionsConfig, value string) (string, bool) {
	// Split only on the separators FRR's literal grammar recognises
	// (ASCII space / C0 / DEL, matching frrStandardCommunityLiteral):
	// strings.Fields would also split on Unicode whitespace, silently
	// accepting values the #12069 gate must reject.
	tokens := strings.FieldsFunc(value, func(r rune) bool {
		return r == ' ' || r < 0x20 || r == 0x7f
	})
	if len(tokens) == 0 {
		return "", false
	}
	if len(tokens) == 1 {
		return ResolveCommunityValue(po, value)
	}
	resolved := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		if po != nil && po.Communities != nil {
			if _, exists := po.Communities[tok]; exists {
				v, ok := ResolveCommunityValue(po, tok)
				if !ok {
					return "", false
				}
				resolved = append(resolved, v)
				continue
			}
		}
		if !frrStandardCommunityLiteral(tok) {
			return "", false
		}
		resolved = append(resolved, tok)
	}
	return strings.Join(resolved, " "), true
}

// ValidCommunityValueLiteral checks an already-resolved `then community`
// operand without consulting community names. Resolve authored names only in
// the compiler post-pass; strict validation and rendering use this predicate
// so a resolved literal that happens to equal another name is never expanded
// a second time.
func ValidCommunityValueLiteral(value string) bool {
	return frrStandardCommunityLiteral(value)
}

func frrCommunityWord(w string) bool {
	for _, n := range frrWellKnownCommunities {
		if w == n {
			return true
		}
	}
	asn, val, ok := strings.Cut(w, ":")
	return ok && communityPart16(asn) && communityPart16(val)
}

// communityPart16 reports whether p is a non-empty decimal 0..65535.
func communityPart16(p string) bool {
	_, ok := parseCommunityPart16(p)
	return ok
}

// parseCommunityPart16 parses a non-empty ASCII decimal 0..65535 without
// integer overflow. Shared by standard-literal validation (#9490) and
// Junos wildcard translation (#19332).
func parseCommunityPart16(p string) (int, bool) {
	if p == "" {
		return 0, false
	}
	n := 0
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
		if n > 65535 {
			return 0, false
		}
	}
	return n, true
}
