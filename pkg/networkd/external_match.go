package networkd

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"
)

// logicalUnitLines splits a systemd unit file into logical lines following
// systemd conf-parser.c continuation rules (#18615, #19909): blank and comment
// (# or ;) lines are skipped, a physical line ending in a literal backslash
// (before trimming right-side whitespace) joins the next non-comment line with
// a separating space, and each resulting logical line is trimmed.
func logicalUnitLines(data []byte) []string {
	rawLines := strings.Split(string(data), "\n")
	lines := make([]string, 0, len(rawLines))
	for i := 0; i < len(rawLines); i++ {
		raw := strings.TrimSuffix(rawLines[i], "\r")
		trimmedLeft := strings.TrimLeft(raw, " \t")
		if trimmedLeft == "" || strings.HasPrefix(trimmedLeft, "#") || strings.HasPrefix(trimmedLeft, ";") {
			continue
		}
		// Match systemd conf-parser.c: line continuation requires a literal
		// trailing backslash before trimming right-side whitespace.
		line := trimmedLeft
		for strings.HasSuffix(line, "\\") && i+1 < len(rawLines) {
			i++
			nextRaw := strings.TrimSuffix(rawLines[i], "\r")
			nextTrimmedLeft := strings.TrimLeft(nextRaw, " \t")
			if strings.HasPrefix(nextTrimmedLeft, "#") || strings.HasPrefix(nextTrimmedLeft, ";") {
				continue
			}
			line = strings.TrimSuffix(line, "\\") + " " + nextTrimmedLeft
		}
		// Strip a dangling continuation backslash at EOF (or followed only by
		// comments), matching systemd conf-parser.c. A backslash followed by
		// trailing whitespace is not a continuation and is preserved above.
		line = strings.TrimSuffix(line, "\\")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lines = append(lines, line)
	}
	return lines
}

// isUnmanagedAlwaysDownUnitFile reports whether path is an xpf-generated
// .network unit carrying `[Link] ActivationPolicy=always-down` (#19908). Used
// by ApplyWithPreserved when external ownership discovery is incomplete so
// pre-existing unmanaged lockdown units omitted by stripUnmanagedInterfaces
// are preserved rather than swept until a complete scan succeeds.
func isUnmanagedAlwaysDownUnitFile(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	inLink := false
	for _, line := range logicalUnitLines(data) {
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inLink = line == "[Link]"
			continue
		}
		if !inLink {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if strings.TrimSpace(key) == "ActivationPolicy" && strings.TrimSpace(val) == "always-down" {
			return true
		}
	}
	return false
}

// Test seams for external networkd directory/file discovery (#19908).
// Production code never mutates these; tests may inject ReadDir/ReadFile
// failures deterministically even when running as root.
var (
	readExternalNetworkDir  = os.ReadDir
	readExternalNetworkFile = os.ReadFile
)

// ExternalMatchSet describes non-xpf networkd [Match] rules that must remain
// outside xpf's unmanaged teardown. Apply uses a conservative supported-key
// match when other predicates are unknown; the compiler uses Matches so it
// never skips teardown based on an incomplete conjunction.
//
// When discovery could not read the directory or one or more candidate
// external .network files (#19908), incomplete is true and every negative-
// proof query (Matches, MatchesForApply, MatchesChildByName) fails closed by
// returning true so consumers defer destructive teardown / unmanaged-unit
// generation rather than treating unreadable evidence as proven absence.
type ExternalMatchSet struct {
	rules      []externalNetworkMatch
	incomplete bool
	scanErr    error
}

// Incomplete reports whether external ownership discovery encountered a
// directory or candidate-file read error and therefore cannot prove the
// absence of an external owner (#19908).
func (m ExternalMatchSet) Incomplete() bool {
	return m.incomplete
}

// Err returns the aggregated read error(s) that made the scan incomplete, or
// nil when discovery completed cleanly (#19908).
func (m ExternalMatchSet) Err() error {
	return m.scanErr
}

type externalNetworkMatch struct {
	namePatterns    []string
	macPatterns     []string
	permMACPatterns []string
	typePatterns    []string
	hasName         bool
	hasMAC          bool
	hasPermMAC      bool
	hasType         bool
	hasValidUnknown bool
	unsupported     bool
}

// isValidSystemdMatchKey reports whether key is a recognized systemd.network(5)
// [Match] predicate outside the explicitly parsed Name/MACAddress/
// PermanentMACAddress/Type keys. Unrecognized/typo keys (e.g. BogusKey=, Nmae=)
// are ignored by systemd (#14593) and must never widen MatchesForApply into a
// match-all (#20516).
func isValidSystemdMatchKey(key string) bool {
	switch key {
	case "OriginalName",
		"Path",
		"Driver",
		"Kind",
		"Property",
		"WLANInterfaceType",
		"SSID",
		"BSSID",
		"Host",
		"Virtualization",
		"KernelCommandLine",
		"KernelVersion",
		"Credential",
		"Architecture",
		"Firmware":
		return true
	default:
		return false
	}
}

// Matches reports whether a rule can be proven to match using only Name= and
// MACAddress=. Rules with unknown predicates or PermanentMACAddress= (when no
// permanent MAC is supplied) are not treated as matches.
// Returns true (fail-closed) when discovery was incomplete (#19908).
func (m ExternalMatchSet) Matches(name, mac string) bool {
	return m.MatchesWithPermMAC(name, mac, "")
}

// MatchesWithPermMAC reports whether a rule can be proven to match using
// Name=, MACAddress= (evaluated against running mac), and
// PermanentMACAddress= (evaluated against factory permMAC, #20693). Rules with
// unknown predicates, or PermanentMACAddress= when permMAC is empty, are not
// treated as strict matches. Returns true (fail-closed) when discovery was
// incomplete (#19908).
func (m ExternalMatchSet) MatchesWithPermMAC(name, mac, permMAC string) bool {
	if m.incomplete {
		return true
	}
	return m.matches(name, mac, permMAC, false)
}

// MatchesForApply conservatively preserves the durable protection Apply had
// before external matching was shared with the compiler. When supported
// predicates match, unknown additional [Match] keys do not cause xpf to write
// an always-down unit over a potentially-owned interface; rules consisting
// solely of valid Type= or unparsed systemd [Match] predicates (Driver=,
// Path=, PermanentMACAddress=, Kind=, Property=, Host=, etc.) are also
// preserved conservatively (#20516).
// Returns true (fail-closed) when discovery was incomplete (#19908).
func (m ExternalMatchSet) MatchesForApply(name, mac string) bool {
	return m.MatchesForApplyWithPermMAC(name, mac, "")
}

// MatchesForApplyWithPermMAC is MatchesForApply with distinct running (mac)
// and factory permanent (permMAC) identities (#20693). MACAddress= is evaluated
// against mac and PermanentMACAddress= against permMAC; when permMAC is empty
// (unavailable), PermanentMACAddress= falls back conservatively to true rather
// than comparing against the running MAC.
func (m ExternalMatchSet) MatchesForApplyWithPermMAC(name, mac, permMAC string) bool {
	if m.incomplete {
		return true
	}
	return m.matches(name, mac, permMAC, true)
}

// MatchesChildByName reports whether any external rule matches VLAN childName
// (with mac) via a child-specific positive Name= predicate (#19454). Like
// MatchesForApply, unknown [Match] keys (e.g. Driver=8021q, Path=, Kind=vlan)
// are tolerated conservatively so operator-managed VLANs are not deleted,
// while Type= is evaluated against "vlan" when present. Requiring both an
// overall Name= match (honoring !child vetoes) and at least one positive
// pattern matching childName but not parentName accepts explicit/wildcard
// child rules (Name=ge-0-0-1.999, Name=ge-0-0-1.*, Name=*.999,
// Name=ge-0-0-1 ge-0-0-1.999) while rejecting negated-parent catch-alls
// (Name=!ge-0-0-1, Name=* !ge-0-0-1) and parent-MAC-only rules.
// Returns true (fail-closed) when discovery was incomplete (#19908).
func (m ExternalMatchSet) MatchesChildByName(childName, parentName, mac string) bool {
	return m.MatchesChildByNameWithPermMAC(childName, parentName, mac, "")
}

// MatchesChildByNameWithPermMAC is MatchesChildByName with an explicit
// permanent MAC operand for PermanentMACAddress= predicates (#20693).
func (m ExternalMatchSet) MatchesChildByNameWithPermMAC(childName, parentName, mac, permMAC string) bool {
	if m.incomplete {
		return true
	}
	for _, rule := range m.rules {
		if !rule.hasName {
			continue
		}
		if rule.hasType && !externalPatternListMatches(rule.typePatterns, "vlan") {
			continue
		}
		if !externalPatternListMatches(rule.namePatterns, childName) {
			continue
		}
		if !externalPatternListHasChildSpecificPositive(rule.namePatterns, childName, parentName) {
			continue
		}
		if rule.hasMAC && !externalMACAddressListMatches(rule.macPatterns, mac) {
			continue
		}
		if rule.hasPermMAC && permMAC != "" && !externalMACAddressListMatches(rule.permMACPatterns, permMAC) {
			continue
		}
		return true
	}
	return false
}

func externalPatternListHasChildSpecificPositive(patterns []string, childName, parentName string) bool {
	for _, pattern := range patterns {
		if strings.HasPrefix(pattern, "!") {
			continue
		}
		if fnmatchInterfaceName(pattern, childName) && !fnmatchInterfaceName(pattern, parentName) {
			return true
		}
	}
	return false
}

func (m ExternalMatchSet) matches(name, mac, permMAC string, allowUnknown bool) bool {
	for _, rule := range m.rules {
		if (rule.unsupported || rule.hasType) && !allowUnknown {
			continue
		}
		if !rule.hasName && !rule.hasMAC && !rule.hasPermMAC {
			// Valid systemd [Match] rules carrying only Type= or recognized
			// unparsed predicates (Driver=, Path=, Kind=, Property=, Host=,
			// etc.) are NOT ignored by networkd (#20516): MatchesForApply
			// preserves them conservatively so Apply does not emit an
			// overriding 10-xpf always-down unit.
			if allowUnknown && (rule.hasType || rule.hasValidUnknown) {
				return true
			}
			continue
		}
		if rule.hasName && !externalPatternListMatches(rule.namePatterns, name) {
			continue
		}
		if rule.hasMAC && !externalMACAddressListMatches(rule.macPatterns, mac) {
			continue
		}
		if rule.hasPermMAC {
			if permMAC == "" {
				// Permanent MAC unavailable: strict Matches cannot prove a
				// match, while MatchesForApply stays conservative (#20693).
				if !allowUnknown {
					continue
				}
			} else if !externalMACAddressListMatches(rule.permMACPatterns, permMAC) {
				continue
			}
		}
		return true
	}
	return false
}

// FindExternallyManaged reads non-xpf .network files and retains supported
// [Match] predicates as well as valid unparsed/Type-only predicates (#20516).
// systemd applies all predicates in a section together; MatchesForApply
// conservatively protects interfaces matched by supported predicates plus
// unknown keys or by valid unknown-only/Type-only rules, while Matches
// requires the complete supported rule (Name=/MACAddress= only) to be
// sufficient.
//
// systemd ignores a file whose effective [Match] has no valid settings
// (#14593): an empty section, a key reset that clears the last predicate, or
// a MACAddress=/PermanentMACAddress= whose words are all unparseable leaves
// nothing to match, so the rule is dropped rather than treated as match-all.
// The explicit match-all spelling is Name=* (a real Name predicate). An
// all-unparsed MACAddress= is marked unsupported so Matches stays
// conservative.
func FindExternallyManaged(dir string) ExternalMatchSet {
	set, _ := FindExternallyManagedErr(dir)
	return set
}

// FindExternallyManagedErr is FindExternallyManaged and additionally returns
// any directory or candidate-file read error that made ownership discovery
// incomplete (#19908). A genuinely absent directory (os.ErrNotExist) returns a
// complete empty ExternalMatchSet and nil error.
func FindExternallyManagedErr(dir string) (ExternalMatchSet, error) {
	var result ExternalMatchSet
	entries, err := readExternalNetworkDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return result, nil
		}
		result.incomplete = true
		result.scanErr = fmt.Errorf("read networkd dir %s: %w", dir, err)
		slog.Warn("networkd: failed to read external unit directory; treating ownership scan as incomplete (#19908)",
			"dir", dir, "err", err)
		return result, result.scanErr
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || strings.HasPrefix(name, filePrefix) || !strings.HasSuffix(name, ".network") {
			continue
		}
		path := filepath.Join(dir, name)
		data, err := readExternalNetworkFile(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			result.incomplete = true
			result.scanErr = errors.Join(result.scanErr, fmt.Errorf("read external networkd file %s: %w", path, err))
			slog.Warn("networkd: failed to read external unit file; treating ownership scan as incomplete (#19908)",
				"path", path, "err", err)
			continue
		}
		var rule externalNetworkMatch
		unknownKeys := map[string]bool{}
		invalidMACUnsupported := false
		inMatch := false
		for _, line := range logicalUnitLines(data) {
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				inMatch = line == "[Match]"
				continue
			}
			if !inMatch {
				continue
			}
			key, value, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			value = strings.TrimSpace(value)
			switch strings.TrimSpace(key) {
			case "Name":
				if value == "" {
					rule.namePatterns = nil
					rule.hasName = false
					continue
				}
				lineNegated := strings.HasPrefix(value, "!")
				if lineNegated {
					value = value[1:]
				}
				for _, pattern := range strings.Fields(value) {
					if lineNegated {
						pattern = "!" + pattern
					}
					rule.namePatterns = append(rule.namePatterns, pattern)
				}
				rule.hasName = len(rule.namePatterns) > 0
			case "MACAddress":
				if value == "" {
					rule.macPatterns = nil
					rule.hasMAC = false
					continue
				}
				// Words are filtered with the same parser systemd
				// uses (config_parse_hw_addrs → parse_hw_addr_full
				// with expected_len 0): unparseable words are
				// dropped, IPv4/IPv6 literals are kept as 4/16-byte
				// tunnel hardware addresses (#16797). The #14701
				// per-assignment rebuild is retained: a later
				// assignment whose words are all dropped empties
				// macPatterns, so hasMAC clears and the reset is
				// visible to the gates below (systemd's set only
				// grows across non-empty assignments — its
				// reset-by-invalid-assignment shape is xpf's
				// conservative choice, kept and pinned).
				rule.macPatterns = nil
				validWords := 0
				for _, pattern := range strings.Fields(value) {
					if _, ok := parseExternalMACAddress(pattern); ok {
						rule.macPatterns = append(rule.macPatterns, pattern)
						validWords++
					}
				}
				rule.hasMAC = len(rule.macPatterns) > 0
				if validWords == 0 && !rule.hasName {
					// No valid setting remains yet: systemd would
					// ignore the file unless a later line adds a
					// valid predicate (#14593). Keep the rule
					// unsupported so Matches cannot claim it; the
					// gate below drops it if nothing valid follows.
					// An invalid MAC beside a valid Name stays inert,
					// matching master.
					invalidMACUnsupported = true
				}
			case "Type":
				if value == "" {
					rule.typePatterns = nil
					rule.hasType = false
					continue
				}
				lineNegated := strings.HasPrefix(value, "!")
				if lineNegated {
					value = value[1:]
				}
				for _, pattern := range strings.Fields(value) {
					if lineNegated {
						pattern = "!" + pattern
					}
					rule.typePatterns = append(rule.typePatterns, pattern)
				}
				rule.hasType = len(rule.typePatterns) > 0
			case "PermanentMACAddress":
				if value == "" {
					rule.permMACPatterns = nil
					rule.hasPermMAC = false
					continue
				}
				rule.permMACPatterns = nil
				validWords := 0
				for _, pattern := range strings.Fields(value) {
					if _, ok := parseExternalMACAddress(pattern); ok {
						rule.permMACPatterns = append(rule.permMACPatterns, pattern)
						validWords++
					}
				}
				rule.hasPermMAC = len(rule.permMACPatterns) > 0
				if validWords == 0 && !rule.hasName && !rule.hasMAC {
					invalidMACUnsupported = true
				}
			default:
				k := strings.TrimSpace(key)
				if !isValidSystemdMatchKey(k) {
					// Unrecognized/typo keys are ignored by systemd (#14593)
					// and must not mark the rule as matching every NIC (#20516).
					continue
				}
				if value == "" {
					delete(unknownKeys, k)
				} else {
					unknownKeys[k] = true
				}
			}
		}
		rule.hasValidUnknown = len(unknownKeys) > 0
		rule.unsupported = invalidMACUnsupported || rule.hasValidUnknown
		// Drop only rules whose effective [Match] has zero valid predicates
		// (#14593). Rules using Type=, PermanentMACAddress=, or recognized
		// unparsed systemd [Match] keys (Driver=, Path=, Kind=, Property=,
		// Host=, etc.) are retained so MatchesForApply conservatively prevents
		// always-down overrides (#20516).
		if rule.hasName || rule.hasMAC || rule.hasPermMAC || rule.hasType || rule.hasValidUnknown {
			result.rules = append(result.rules, rule)
		}
	}
	return result, result.scanErr
}

// externalPatternListMatches implements systemd's net_condition_test_strv
// (v262 src/shared/net-condition.c): exactly one leading "!" is the
// negation marker (invert = *q == '!'; q += invert) — a pattern stored
// as "!!eth1" is a NEGATED pattern "!eth1", not a veto of eth1. Any
// matching negative pattern vetoes; otherwise a positive must match if
// one exists, and an all-negative or empty pattern set matches by
// default. #16797: the #14701 "run of ! collapses" rule was wrong — the
// parser already prefixes "!" onto every word of a line-negated Name=
// (config_parse_match_ifnames), so Name=!eth0 !eth1 is stored as
// ["!eth0", "!!eth1"]; stripping one "!" leaves "!eth1", which fnmatches
// no real interface name, so eth1 is NOT vetoed and (all-negative) the
// file matches it — exactly what real networkd 262 does.
func externalPatternListMatches(patterns []string, value string) bool {
	hasPositive, positiveMatched := false, false
	for _, pattern := range patterns {
		negative := strings.HasPrefix(pattern, "!")
		if negative {
			pattern = pattern[1:]
		}
		if !negative {
			hasPositive = true
		}
		if !fnmatchInterfaceName(pattern, value) {
			continue
		}
		if negative {
			return false
		}
		positiveMatched = true
	}
	return !hasPositive || positiveMatched
}

type fnmatchNameTokenKind uint8

const (
	fnmatchNameNever fnmatchNameTokenKind = iota
	fnmatchNameLiteral
	fnmatchNameAny
	fnmatchNameStar
	fnmatchNameCharClass
)

type fnmatchNameToken struct {
	kind    fnmatchNameTokenKind
	literal rune
	class   fnmatchNameClass
}

type fnmatchNameClass struct {
	pattern      string
	contentStart int
	end          int
	negated      bool
}

// fnmatchInterfaceName implements libc fnmatch(..., flags=0) for interface
// name patterns. It deliberately does not route character classes through
// path.Match: fnmatch's first-position ] and edge-position - differ there.
func fnmatchInterfaceName(pattern, value string) bool {
	patternIndex, valueIndex := 0, 0
	starPattern, starValue := -1, -1
	for valueIndex < len(value) {
		token, next := fnmatchNameTokenAt(pattern, patternIndex)
		if token.kind == fnmatchNameStar {
			starPattern, starValue = next, valueIndex
			patternIndex = next
			continue
		}
		valueRune, valueSize := utf8.DecodeRuneInString(value[valueIndex:])
		matched := false
		switch token.kind {
		case fnmatchNameLiteral:
			matched = token.literal == valueRune
		case fnmatchNameAny:
			matched = true
		case fnmatchNameCharClass:
			var valid bool
			matched, valid = token.class.matches(valueRune)
			if !valid {
				return false
			}
		}
		if matched {
			patternIndex = next
			valueIndex += valueSize
			continue
		}
		if starPattern < 0 || starValue >= len(value) {
			return false
		}
		_, size := utf8.DecodeRuneInString(value[starValue:])
		starValue += size
		valueIndex = starValue
		patternIndex = starPattern
	}
	for patternIndex < len(pattern) {
		token, next := fnmatchNameTokenAt(pattern, patternIndex)
		if token.kind != fnmatchNameStar {
			return false
		}
		patternIndex = next
	}
	return true
}

func fnmatchNameTokenAt(pattern string, start int) (fnmatchNameToken, int) {
	if start >= len(pattern) {
		return fnmatchNameToken{kind: fnmatchNameNever}, start
	}
	switch pattern[start] {
	case '*':
		next := start + 1
		for next < len(pattern) && pattern[next] == '*' {
			next++
		}
		return fnmatchNameToken{kind: fnmatchNameStar}, next
	case '?':
		return fnmatchNameToken{kind: fnmatchNameAny}, start + 1
	case '\\':
		if start+1 >= len(pattern) {
			return fnmatchNameToken{kind: fnmatchNameNever}, len(pattern)
		}
		r, size := utf8.DecodeRuneInString(pattern[start+1:])
		return fnmatchNameToken{kind: fnmatchNameLiteral, literal: r}, start + 1 + size
	case '[':
		class, next, ok := parseFnmatchNameClass(pattern, start)
		if ok {
			return fnmatchNameToken{kind: fnmatchNameCharClass, class: class}, next
		}
		if fnmatchUnterminatedTrailingHyphenClass(pattern, start) {
			return fnmatchNameToken{kind: fnmatchNameNever}, len(pattern)
		}
		return fnmatchNameToken{kind: fnmatchNameLiteral, literal: '['}, start + 1
	default:
		r, size := utf8.DecodeRuneInString(pattern[start:])
		return fnmatchNameToken{kind: fnmatchNameLiteral, literal: r}, start + size
	}
}

func parseFnmatchNameClass(pattern string, start int) (fnmatchNameClass, int, bool) {
	i := start + 1
	class := fnmatchNameClass{pattern: pattern}
	if i < len(pattern) && (pattern[i] == '!' || pattern[i] == '^') {
		class.negated = true
		i++
	}
	class.contentStart = i
	first := true
	for i < len(pattern) {
		if pattern[i] == ']' {
			if first {
				i++
				first = false
				continue
			}
			class.end = i
			return class, i + 1, true
		}
		if pattern[i] == '\\' {
			i++
			if i >= len(pattern) {
				break
			}
			_, size := utf8.DecodeRuneInString(pattern[i:])
			i += size
			first = false
			continue
		}
		if pattern[i] == '[' && i+1 < len(pattern) && strings.ContainsRune(":.=", rune(pattern[i+1])) {
			if end := fnmatchBracketTermEnd(pattern, i, len(pattern), pattern[i+1]); end >= 0 {
				i = end + 2
				first = false
				continue
			}
		}
		_, size := utf8.DecodeRuneInString(pattern[i:])
		i += size
		first = false
	}
	return fnmatchNameClass{}, start + 1, false
}

// glibc treats an unterminated range with no upper endpoint as no-match.
func fnmatchUnterminatedTrailingHyphenClass(pattern string, start int) bool {
	end := len(pattern) - 1
	if end-start < 2 || pattern[end] != '-' {
		return false
	}
	backslashes := 0
	for i := end - 1; i > start && pattern[i] == '\\'; i-- {
		backslashes++
	}
	if backslashes%2 != 0 {
		return false
	}
	contentStart := start + 1
	if contentStart < end && (pattern[contentStart] == '!' || pattern[contentStart] == '^') {
		contentStart++
	}
	return contentStart < end
}

func fnmatchBracketTermEnd(pattern string, start, limit int, marker byte) int {
	for i := start + 2; i+1 < limit; i++ {
		if pattern[i] == marker && pattern[i+1] == ']' {
			return i
		}
	}
	return -1
}

type fnmatchClassAtomKind uint8

const (
	fnmatchClassLiteral fnmatchClassAtomKind = iota
	fnmatchClassNamed
	fnmatchClassCollating
)

type fnmatchClassAtom struct {
	kind    fnmatchClassAtomKind
	value   rune
	start   int
	end     int
	escaped bool
}

func (class fnmatchNameClass) matches(value rune) (bool, bool) {
	matched := false
	for i := class.contentStart; i < class.end; {
		atom, next, ok := fnmatchClassAtomAt(class, i)
		if !ok {
			return false, false
		}
		if atom.kind == fnmatchClassLiteral && atom.value == '-' && !atom.escaped {
			matched = matched || value == '-'
			i = next
			continue
		}
		if atom.kind == fnmatchClassLiteral {
			hyphen, afterHyphen, hasHyphen := fnmatchClassAtomAt(class, next)
			if hasHyphen && hyphen.kind == fnmatchClassLiteral && hyphen.value == '-' && !hyphen.escaped {
				high, afterHigh, hasHigh := fnmatchClassAtomAt(class, afterHyphen)
				if hasHigh {
					if high.kind != fnmatchClassLiteral {
						return false, false
					}
					if atom.value <= high.value {
						matched = matched || atom.value <= value && value <= high.value
					}
					i = afterHigh
					continue
				}
			}
		}
		atomMatches, valid := atom.matches(class.pattern, value)
		if !valid {
			return false, false
		}
		matched = matched || atomMatches
		i = next
	}
	if class.negated {
		return !matched, true
	}
	return matched, true
}

func fnmatchClassAtomAt(class fnmatchNameClass, start int) (fnmatchClassAtom, int, bool) {
	if start >= class.end {
		return fnmatchClassAtom{}, start, false
	}
	pattern := class.pattern
	if pattern[start] == '\\' {
		start++
		if start >= class.end {
			return fnmatchClassAtom{}, start, false
		}
		value, size := utf8.DecodeRuneInString(pattern[start:])
		return fnmatchClassAtom{kind: fnmatchClassLiteral, value: value, escaped: true}, start + size, true
	}
	if pattern[start] == '[' && start+1 < class.end && strings.ContainsRune(":.=", rune(pattern[start+1])) {
		marker := pattern[start+1]
		if end := fnmatchBracketTermEnd(pattern, start, class.end, marker); end >= 0 {
			kind := fnmatchClassCollating
			if marker == ':' {
				kind = fnmatchClassNamed
			}
			return fnmatchClassAtom{kind: kind, start: start + 2, end: end}, end + 2, true
		}
	}
	value, size := utf8.DecodeRuneInString(pattern[start:])
	return fnmatchClassAtom{kind: fnmatchClassLiteral, value: value}, start + size, true
}

func (atom fnmatchClassAtom) matches(pattern string, value rune) (bool, bool) {
	switch atom.kind {
	case fnmatchClassLiteral:
		return atom.value == value, true
	case fnmatchClassNamed:
		return fnmatchPOSIXCharacterClass(pattern[atom.start:atom.end], value)
	case fnmatchClassCollating:
		content := pattern[atom.start:atom.end]
		r, size := utf8.DecodeRuneInString(content)
		if size == len(content) {
			return r == value, true
		}
		return false, false
	default:
		return false, false
	}
}

func fnmatchPOSIXCharacterClass(name string, value rune) (bool, bool) {
	if value < 0 || value > 0x7f {
		return false, true
	}
	c := byte(value)
	alpha := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	digit := c >= '0' && c <= '9'
	switch name {
	case "alnum":
		return alpha || digit, true
	case "alpha":
		return alpha, true
	case "blank":
		return c == ' ' || c == '\t', true
	case "cntrl":
		return c < 0x20 || c == 0x7f, true
	case "digit":
		return digit, true
	case "graph":
		return c >= 0x21 && c <= 0x7e, true
	case "lower":
		return c >= 'a' && c <= 'z', true
	case "print":
		return c >= 0x20 && c <= 0x7e, true
	case "punct":
		return c >= 0x21 && c <= 0x7e && !alpha && !digit, true
	case "space":
		return c == ' ' || c >= '\t' && c <= '\r', true
	case "upper":
		return c >= 'A' && c <= 'Z', true
	case "xdigit":
		return digit || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F', true
	default:
		return false, false
	}
}

// externalMACAddressListMatches compares parsed hardware addresses.
// Unlike Name=, systemd's MACAddress= accepts address lists, not shell
// globs. Both the pattern words and the interface's address string go
// through parseExternalMACAddress, so an IPv4/IPv6 literal on either
// side compares as its raw 4/16 bytes (systemd parses MACAddress= with
// parse_hw_addr_full(word, 0, ...) — ltype 0 — which accepts the IP
// forms for tunnel hardware addresses, #16797).
func externalMACAddressListMatches(patterns []string, address string) bool {
	actual, ok := parseExternalMACAddress(address)
	if !ok {
		return false
	}
	for _, pattern := range patterns {
		candidate, ok := parseExternalMACAddress(pattern)
		if ok && bytes.Equal(candidate, actual) {
			return true
		}
	}
	return false
}

// parseExternalMACAddress parses one MACAddress= word (or an interface's
// hardware-address string) the way systemd 262's parse_hw_addr_full
// with expected_len 0 does (config_parse_hw_addrs, ltype 0): an IPv4 or
// IPv6 literal is a 4- or 16-byte hardware address (tunnel local
// addresses, e.g. ipgre's "192.0.2.1" shown by networkctl as
// c0:00:02:01); otherwise exactly 4/6/16/20-byte colon/hyphen forms, or
// the 6-byte dotted form of three variable-width 16-bit fields. Like
// systemd, a word that parses to any other length (separator-less hex)
// is dropped; the 8-group colon spelling is claimed by the IPv6 branch
// below as 16 bytes, never as 8 single bytes. A mixed-separator word
// is invalid. Negated "!" words never parse (systemd has no negation
// for MACAddress=), so they stay inert.
func parseExternalMACAddress(value string) ([]byte, bool) {
	// IPv4 literals ARE hardware addresses for tunnels: parse_hw_addr_full
	// tries in_addr_from_string(AF_INET) first when expected_len is 0,
	// so "192.0.2.1" is the 4-byte address [192 0 2 1] — the same bytes
	// as the colon form "c0:00:02:01" networkctl displays for gre1.
	// IPv6 likewise: inet_pton accepts EIGHT colon-separated hex groups
	// without "::" too — each group a 16-bit field, so
	// "52:54:00:aa:bb:cc:dd:ee" is a 16-byte IPv6-form address, not the
	// 8 single bytes its groups suggest. Return the 16 raw bytes; the
	// colon-group parser below independently accepts the same bytes
	// spelled as 16 single-byte groups, and a 6-byte caller's string
	// can never equal either form.
	if ip := net.ParseIP(value); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return []byte(ip4), true
		}
		return []byte(ip.To16()), true
	}
	// net.ParseMAC accepts separator-less hex and 8-byte EUI-64 values, but
	// systemd's MACAddress= does not accept either form. Require a separator.
	// Parse one- or two-digit colon/hyphen groups as systemd does.
	if !strings.ContainsAny(value, ":-.") {
		return nil, false
	}
	if hw, err := net.ParseMAC(value); err == nil && (len(hw) == 6 || len(hw) == 20) {
		return []byte(hw), true
	}
	// The six-byte dotted form groups bytes into three variable-width 16-bit fields.
	if strings.Contains(value, ".") {
		groups := strings.Split(value, ".")
		if len(groups) != 3 {
			return nil, false
		}
		hw := make([]byte, 6)
		for i, group := range groups {
			if len(group) == 0 || len(group) > 4 {
				return nil, false
			}
			for _, digit := range group {
				if !((digit >= '0' && digit <= '9') || (digit >= 'a' && digit <= 'f') || (digit >= 'A' && digit <= 'F')) {
					return nil, false
				}
			}
			n, err := strconv.ParseUint(group, 16, 16)
			if err != nil {
				return nil, false
			}
			hw[i*2] = byte(n >> 8)
			hw[i*2+1] = byte(n)
		}
		return hw, true
	}
	separator := byte(':')
	if strings.Contains(value, "-") {
		separator = '-'
	}
	groups := strings.Split(value, string(separator))
	// systemd accepts exactly 4 (IPv4 tunnel colon form, e.g.
	// c0:00:02:01), 6 (EUI-48), 16 (IPv6 tunnel colon form) or 20
	// (IPoIB) single-byte groups; every other count is dropped.
	if len(groups) != 4 && len(groups) != 6 && len(groups) != 16 && len(groups) != 20 {
		return nil, false
	}
	hw := make([]byte, len(groups))
	for i, group := range groups {
		if len(group) == 0 || len(group) > 2 {
			return nil, false
		}
		for _, digit := range group {
			if !((digit >= '0' && digit <= '9') || (digit >= 'a' && digit <= 'f') || (digit >= 'A' && digit <= 'F')) {
				return nil, false
			}
		}
		n, err := strconv.ParseUint(group, 16, 8)
		if err != nil {
			return nil, false
		}
		hw[i] = byte(n)
	}
	return hw, true
}

func (m *Manager) findExternallyManaged() ExternalMatchSet {
	return FindExternallyManaged(m.networkDir)
}
