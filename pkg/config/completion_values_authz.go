package config

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// #19371: Per-candidate configuration regex pricing for TAB completion.
//
// Previously, gRPC (pkg/grpcapi/authz_complete_14144.go) and CLI
// (pkg/cli/completion_authz_14988.go) adjudicated ValueHint calls only against
// the consumed cursor prefix and the bare 1-2 word HintRoots prefix
// ("security zones", "interfaces", "security address-book", ...). Any
// instance-level or deeper deny-configuration regex (such as
// "^security zones security-zone mgmt", "^interfaces fxp0",
// "^security address-book global", or "^security nat source pool cgn-") never
// matched the bare root, so ProvideValues enumerated every object in the map
// along with its configured description and CIDR at both home cursors and
// cross-hierarchy cursors.
//
// This file is the single shared config-candidate pricing implementation both
// frontends consult so gRPC and CLI cannot drift.

// EffectiveConfigPaths returns every config path spelling a *-configuration
// rule must adjudicate for path, recursively unwrapping leading
// `groups <name>` containers (#15942, #15994). Both the authored definition
// path and the effective unwrapped path are returned so a class denied either
// spelling cannot bypass it by completing under `groups <name> ...`.
func EffectiveConfigPaths(path []string) [][]string {
	if len(path) == 0 {
		return nil
	}
	out := [][]string{append([]string(nil), path...)}
	if len(path) >= 2 && path[0] == "groups" {
		for _, sub := range EffectiveConfigPaths(path[2:]) {
			out = append(out, sub)
		}
	}
	return out
}

// unwrapLeadingGroups strips every leading `groups <name>` pair from path so
// context scanners (e.g. policy zone-pair or interface-name extraction) do not
// misread a group literally named "global" or "interfaces" as a schema keyword.
func unwrapLeadingGroups(path []string) []string {
	for len(path) >= 2 && path[0] == "groups" {
		path = path[2:]
	}
	return path
}

// ConfigPathAllowed reports whether a configured object at canonical owning
// config path fullPath (under optional bare subtree rootPrefix) is permitted by
// rules.
//
// Both fullPath itself and every strict space-separated ancestor prefix (plus
// rootPrefix when distinct) are adjudicated using Junos precedence semantics:
//   - fullPath must itself be allowed by rules.Evaluate(fullPath) so a
//     $-anchored allow-configuration on a parent cannot leak deeper instances;
//   - every strict ancestor prefix (and rootPrefix) is passed to
//     rules.EvaluateForms(fullPath, ancestors...) so a $-anchored deny on any
//     ancestor (e.g. "^security zones$", "^interfaces fxp0$",
//     "^security address-book global$") still vetoes unless fullPath carries an
//     explicit deny-with-exceptions grant, while an allowlist-only miss on a
//     bare parent does not veto an explicitly permitted instance path.
func ConfigPathAllowed(rules CompiledLoginRegexes, fullPath, rootPrefix string) bool {
	if fullPath == "" {
		return false
	}
	if !rules.Evaluate(fullPath).Allowed {
		return false
	}
	ancestors := configPathAncestors(fullPath, rootPrefix)
	if len(ancestors) == 0 {
		return true
	}
	return rules.EvaluateForms(fullPath, ancestors[0], ancestors[1:]...).Allowed
}

// configPathAncestors returns every strict space-separated prefix of fullPath
// plus rootPrefix (when non-empty and not already present).
func configPathAncestors(fullPath, rootPrefix string) []string {
	var ancestors []string
	haveRoot := rootPrefix == "" || rootPrefix == fullPath
	for i := 0; i < len(fullPath); i++ {
		if fullPath[i] == ' ' && i > 0 {
			prefix := fullPath[:i]
			if prefix == rootPrefix {
				haveRoot = true
			}
			ancestors = append(ancestors, prefix)
		}
	}
	if !haveRoot {
		ancestors = append(ancestors, rootPrefix)
	}
	return ancestors
}

// ShowConfigCommandAllowed reports whether the operational `show configuration`
// command for path is permitted by opRules across every effective spelling
// (including recursive `groups <name>` unwrapping), pricing `"show"`,
// `"show configuration"`, and every strict intermediate prefix so `$`-anchored
// `deny-commands` rules veto both direct and group-unwrapped paths (#19502,
// #19371).
func ShowConfigCommandAllowed(opRules CompiledLoginRegexes, path []string) bool {
	if d := opRules.Evaluate("show"); !d.Allowed && d.DecidedBy == LoginRegexDeny {
		return false
	}
	if len(path) == 0 {
		return opRules.EvaluateForms("show configuration", "show configuration").Allowed
	}
	for _, spelling := range EffectiveConfigPaths(path) {
		if len(spelling) == 0 {
			if !opRules.Evaluate("show configuration").Allowed {
				return false
			}
			continue
		}
		full := "show configuration " + strings.Join(spelling, " ")
		if !opRules.EvaluateForms(full, "show configuration").Allowed {
			return false
		}
		if len(spelling) > 1 {
			ancestors := make([]string, 0, len(spelling))
			ancestors = append(ancestors, "show configuration")
			end := len("show configuration")
			for i := 0; i < len(spelling)-1; i++ {
				end += 1 + len(spelling[i])
				ancestors = append(ancestors, full[:end])
			}
			if !opRules.EvaluateForms(full, ancestors[0], ancestors[1:]...).Allowed {
				return false
			}
		}
	}
	return true
}

// ConfigCursorCandidateAllowed reports whether appending candidate to
// cursorPath is permitted by rules across every effective spelling
// (including `groups <name>` unwrapping). An empty cursorPath has no cursor
// context to price and returns true.
func ConfigCursorCandidateAllowed(rules CompiledLoginRegexes, cursorPath []string, candidate string) bool {
	if len(cursorPath) == 0 {
		return true
	}
	withCand := make([]string, len(cursorPath)+1)
	copy(withCand, cursorPath)
	withCand[len(cursorPath)] = candidate
	for _, spelling := range EffectiveConfigPaths(withCand) {
		if len(spelling) == 0 {
			continue
		}
		if !ConfigPathAllowed(rules, strings.Join(spelling, " "), "") {
			return false
		}
	}
	return true
}

// ZoneConfigPath returns the canonical configuration path owning zoneName
// ("security zones functional-zone <name>" for a functional zone, or
// "security zones security-zone <name>" otherwise).
func ZoneConfigPath(cfg *Config, zoneName string) string {
	if cfg != nil {
		if z := cfg.Security.Zones[zoneName]; z != nil && z.Functional {
			return "security zones functional-zone " + zoneName
		}
	}
	return "security zones security-zone " + zoneName
}

// InterfaceConfigPaths returns the canonical configuration path(s) owning an
// interface or unit reference (e.g. "fxp0" -> "interfaces fxp0",
// "fxp0.0" -> "interfaces fxp0 unit 0", honoring exact-declared precedence via
// SplitInterfaceUnitRef when cfg is non-nil and canonicalizing logical unit
// tokens via CanonicalLogicalUnit).
func InterfaceConfigPaths(cfg *Config, ref string) []string {
	if cfg != nil {
		split := cfg.SplitInterfaceUnitRef(ref)
		if split.HasUnit && split.UnitTok != "" {
			unitTok := split.UnitTok
			if _, canonUnit, err := CanonicalLogicalUnit(unitTok); err == nil {
				unitTok = canonUnit
			}
			return []string{"interfaces " + split.Base + " unit " + unitTok}
		}
		return []string{"interfaces " + ref}
	}
	if idx := strings.LastIndex(ref, "."); idx > 0 && idx+1 < len(ref) {
		unitTok := ref[idx+1:]
		if _, canonUnit, err := CanonicalLogicalUnit(unitTok); err == nil {
			unitTok = canonUnit
		}
		return []string{"interfaces " + ref[:idx] + " unit " + unitTok}
	}
	return []string{"interfaces " + ref}
}

// addressBookHasEntry reports whether ab defines entryName of the given kind
// ("address" or "address-set").
func addressBookHasEntry(ab *AddressBook, entryName, kind string) bool {
	if ab == nil {
		return false
	}
	switch kind {
	case "address":
		return ab.Addresses[entryName] != nil
	case "address-set":
		return ab.AddressSets[entryName] != nil
	default:
		return false
	}
}

// appendUniqueString appends s to dst only if dst does not already contain s.
func appendUniqueString(dst []string, s string) []string {
	if slices.Contains(dst, s) {
		return dst
	}
	return append(dst, s)
}

// AddressBookEntryConfigPaths returns the canonical configuration path(s)
// owning an address or address-set entry in cfg.Security.AddressBook.
//
// Folded zone-local entries ("zone-local/<zone>/<name>") are priced at:
//   - their owning zone's address book (`security zones <stanza> <zone>
//     address-book <kind> <authored>`) when present in that zone;
//   - EVERY attached named address book (`security address-book <book> <kind>
//     <authored>`) that defines <authored> (including conflict-merged
//     NamedAddressBooks where AttachedBookName alone records only the first
//     book, #19371);
//   - `security address-book global <kind> <name>` whenever the entry is a
//     literal `zone-local/...` global entry (no zone-local book defines it) or
//     collides with one in cfg.Security.AddressBook.CollidingNames.
//
// Ordinary global entries are priced under
// "security address-book global <kind> <name>".
func AddressBookEntryConfigPaths(cfg *Config, name, kind string) []string {
	if zone, authored, ok := ZoneLocalUnqualify(name); ok {
		if cfg == nil {
			return []string{
				"security zones security-zone " + zone + " address-book " + kind + " " + authored,
				"security address-book global " + kind + " " + name,
			}
		}
		var paths []string
		z := cfg.Security.Zones[zone]
		stanza := "security-zone"
		if z != nil && z.Functional {
			stanza = "functional-zone"
		}
		inZoneBook := z != nil && addressBookHasEntry(z.AddressBook, authored, kind)
		if inZoneBook {
			paths = appendUniqueString(paths, "security zones "+stanza+" "+zone+" address-book "+kind+" "+authored)
			if attached := z.AddressBook.AttachedBookName; attached != "" {
				if nb := cfg.Security.NamedAddressBooks[attached]; nb == nil || addressBookHasEntry(&nb.AddressBook, authored, kind) {
					paths = appendUniqueString(paths, "security address-book "+attached+" "+kind+" "+authored)
				}
			}
		}
		if len(cfg.Security.NamedAddressBooks) > 0 {
			bookNames := make([]string, 0, len(cfg.Security.NamedAddressBooks))
			for bookName := range cfg.Security.NamedAddressBooks {
				bookNames = append(bookNames, bookName)
			}
			sort.Strings(bookNames)
			for _, bookName := range bookNames {
				nb := cfg.Security.NamedAddressBooks[bookName]
				if nb == nil || !slices.Contains(nb.AttachedZones, zone) {
					continue
				}
				if addressBookHasEntry(&nb.AddressBook, authored, kind) {
					paths = appendUniqueString(paths, "security zones "+stanza+" "+zone+" address-book "+kind+" "+authored)
					paths = appendUniqueString(paths, "security address-book "+bookName+" "+kind+" "+authored)
				}
			}
		}
		var colliding bool
		if cfg.Security.AddressBook != nil {
			_, colliding = cfg.Security.AddressBook.CollidingNames[name]
		}
		if !inZoneBook || colliding || len(paths) == 0 {
			paths = appendUniqueString(paths, "security address-book global "+kind+" "+name)
		}
		return paths
	}
	return []string{"security address-book global " + kind + " " + name}
}

// applicationOwningPaths returns the canonical configuration path(s) owning an
// Application entry. Term-synthesized entries (`<parent>-<term>`) carry both
// their parent `applications application <parent>` path and their synthesized
// path so a deny on the parent application always blocks every generated term.
func applicationOwningPaths(app *Application) []string {
	paths := []string{"applications application " + app.Name}
	if app.parentAppName != "" && app.parentAppName != app.Name {
		paths = append(paths, "applications application "+app.parentAppName)
	}
	return paths
}

// applicationSetOwningPaths returns the canonical configuration path owning an
// ApplicationSet entry. Implicit sets synthesized from term-bearing
// `applications application <name>` stanzas are priced under
// `applications application <name>` rather than `application-set`.
func applicationSetOwningPaths(as *ApplicationSet) []string {
	if as.implicitTermApp {
		return []string{"applications application " + as.Name}
	}
	return []string{"applications application-set " + as.Name}
}

// configuredAppNameSet returns the union of all configured application names
// (including parent names of term-synthesized entries) and application-set
// names in cfg so denied configured overrides never leak back through the
// predefined application or application-set catalogues.
func configuredAppNameSet(cfg *Config) map[string]struct{} {
	names := make(map[string]struct{}, len(cfg.Applications.Applications)+len(cfg.Applications.ApplicationSets))
	for _, app := range cfg.Applications.Applications {
		if app == nil {
			continue
		}
		names[app.Name] = struct{}{}
		if app.parentAppName != "" {
			names[app.parentAppName] = struct{}{}
		}
	}
	for _, as := range cfg.Applications.ApplicationSets {
		if as == nil {
			continue
		}
		names[as.Name] = struct{}{}
	}
	return names
}

// ProvideValuesAuthorized returns live completion values for hint drawn from
// cfg, filtering every candidate against rules when restricted is true
// (#19371). When restricted is false, it delegates directly to ProvideValues.
//
// Each configured candidate is priced against BOTH its canonical owning config
// path(s) (with ancestor prefixes and matching HintRoots) and cursorPath +
// candidate (with `groups <name>` unwrapping). Built-in non-configured
// catalogue literals (any, any-ipv4, any-ipv6, predefined junos-*
// applications/sets) remain gated by HintRoots and cursorPath + candidate,
// preserving #14708 fail-closed behavior when an entire owning subtree is
// denied. Unknown hints fail closed (returning nil).
func ProvideValuesAuthorized(
	cfg *Config,
	hint ValueHint,
	path []string,
	catalogueSuppressed bool,
	rules CompiledLoginRegexes,
	restricted bool,
) []SchemaCompletion {
	if cfg == nil {
		return nil
	}
	if !restricted {
		return provideValuesWithFilter(cfg, hint, path, catalogueSuppressed, nil, nil)
	}
	if hint == ValueHintNone {
		return nil
	}
	roots, ok := HintRoots[hint]
	if !ok {
		return nil
	}
	primaryRoot := ""
	if len(roots) > 0 {
		primaryRoot = roots[0]
	}

	rootsAllowed := func() bool {
		for _, root := range roots {
			if !rules.Evaluate(root).Allowed {
				return false
			}
		}
		return true
	}
	owningAllowed := func(owningPaths []string) bool {
		if len(owningPaths) == 0 {
			return false
		}
		for _, op := range owningPaths {
			root := ""
			if primaryRoot != "" && (op == primaryRoot || strings.HasPrefix(op, primaryRoot+" ")) {
				root = primaryRoot
			}
			if !ConfigPathAllowed(rules, op, root) {
				return false
			}
		}
		for _, extraRoot := range roots[1:] {
			if !rules.Evaluate(extraRoot).Allowed {
				return false
			}
		}
		return true
	}
	candAllowed := func(name string, owningPaths []string) bool {
		return owningAllowed(owningPaths) && ConfigCursorCandidateAllowed(rules, path, name)
	}
	builtinAllowed := func(name string) bool {
		return rootsAllowed() && ConfigCursorCandidateAllowed(rules, path, name)
	}

	return provideValuesWithFilter(cfg, hint, path, catalogueSuppressed, candAllowed, builtinAllowed)
}

// provideValuesWithFilter is the single canonical live-value completion switch
// shared by ProvideValues (candAllowed == nil, builtinAllowed == nil) and
// ProvideValuesAuthorized (#16160, #19371, #20327).
func provideValuesWithFilter(
	cfg *Config,
	hint ValueHint,
	path []string,
	catalogueSuppressed bool,
	candAllowed func(name string, owningPaths []string) bool,
	builtinAllowed func(name string) bool,
) []SchemaCompletion {
	if cfg == nil {
		return nil
	}
	switch hint {
	case ValueHintZoneName:
		var out []SchemaCompletion
		for name, zone := range cfg.Security.Zones {
			if zone == nil {
				continue
			}
			if candAllowed != nil && !candAllowed(name, []string{ZoneConfigPath(cfg, name)}) {
				continue
			}
			desc := zone.Description
			if desc == "" {
				desc = "(configured)"
			}
			out = append(out, SchemaCompletion{Name: name, Desc: desc})
		}
		return out
	case ValueHintAddressName:
		return provideAuthorizedAddressBookValues(cfg, candAllowed)
	case ValueHintAppName:
		return provideAuthorizedAppValues(cfg, catalogueSuppressed, false, candAllowed, builtinAllowed)
	case ValueHintAppSetName:
		return provideAuthorizedAppSetValues(cfg, catalogueSuppressed, candAllowed, builtinAllowed)
	case ValueHintPoolName:
		var out []SchemaCompletion
		for name := range cfg.Security.NAT.SourcePools {
			if candAllowed != nil && !candAllowed(name, []string{"security nat source pool " + name}) {
				continue
			}
			out = append(out, SchemaCompletion{Name: name, Desc: "source pool"})
		}
		if cfg.Security.NAT.Destination != nil {
			for name := range cfg.Security.NAT.Destination.Pools {
				if candAllowed != nil && !candAllowed(name, []string{"security nat destination pool " + name}) {
					continue
				}
				out = append(out, SchemaCompletion{Name: name, Desc: "destination pool"})
			}
		}
		return out
	case ValueHintScreenProfile:
		var out []SchemaCompletion
		for name := range cfg.Security.Screen {
			if candAllowed != nil && !candAllowed(name, []string{"security screen ids-option " + name}) {
				continue
			}
			out = append(out, SchemaCompletion{Name: name, Desc: "screen profile"})
		}
		return out
	case ValueHintStreamName:
		var out []SchemaCompletion
		for name := range cfg.Security.Log.Streams {
			if candAllowed != nil && !candAllowed(name, []string{"security log stream " + name}) {
				continue
			}
			out = append(out, SchemaCompletion{Name: name, Desc: "log stream"})
		}
		return out
	case ValueHintInterfaceName:
		var out []SchemaCompletion
		for name, iface := range cfg.Interfaces.Interfaces {
			if iface == nil {
				continue
			}
			if candAllowed != nil && !candAllowed(name, InterfaceConfigPaths(cfg, name)) {
				continue
			}
			desc := iface.Description
			if desc == "" {
				desc = "(configured)"
			}
			out = append(out, SchemaCompletion{Name: name, Desc: desc})
		}
		return out
	case ValueHintPolicyAddress:
		var out []SchemaCompletion
		for _, lit := range []SchemaCompletion{
			{Name: "any", Desc: "Any IPv4 or IPv6 address"},
			{Name: "any-ipv4", Desc: "Any IPv4 address"},
			{Name: "any-ipv6", Desc: "Any IPv6 address"},
		} {
			if builtinAllowed == nil || builtinAllowed(lit.Name) {
				out = append(out, lit)
			}
		}
		out = append(out, provideAuthorizedAddressBookValues(cfg, candAllowed)...)
		return out
	case ValueHintPolicyApp:
		return provideAuthorizedAppValues(cfg, catalogueSuppressed, true, candAllowed, builtinAllowed)
	case ValueHintPolicyName:
		return provideAuthorizedPolicyNameValues(cfg, path, candAllowed)
	case ValueHintUnitNumber:
		return provideAuthorizedUnitNumberValues(cfg, path, candAllowed)
	}
	return nil
}

// provideAuthorizedAddressBookValues returns address and address-set
// candidates from cfg.Security.AddressBook, filtered by candAllowed when non-nil.
func provideAuthorizedAddressBookValues(
	cfg *Config,
	candAllowed func(name string, owningPaths []string) bool,
) []SchemaCompletion {
	if cfg.Security.AddressBook == nil {
		return nil
	}
	var out []SchemaCompletion
	for _, addr := range cfg.Security.AddressBook.Addresses {
		if addr == nil {
			continue
		}
		if candAllowed != nil && !candAllowed(addr.Name, AddressBookEntryConfigPaths(cfg, addr.Name, "address")) {
			continue
		}
		out = append(out, SchemaCompletion{Name: addr.Name, Desc: addr.Value})
	}
	for _, as := range cfg.Security.AddressBook.AddressSets {
		if as == nil {
			continue
		}
		if candAllowed != nil && !candAllowed(as.Name, AddressBookEntryConfigPaths(cfg, as.Name, "address-set")) {
			continue
		}
		out = append(out, SchemaCompletion{Name: as.Name, Desc: "address-set"})
	}
	return out
}

// provideAuthorizedAppValues returns application, application-set, and
// predefined catalogue candidates, filtered by candAllowed/builtinAllowed when
// non-nil. Configured names (across both Applications and ApplicationSets) are
// tracked in a single unified set so a custom override shadows either
// predefined catalogue entry consistently.
func provideAuthorizedAppValues(
	cfg *Config,
	catalogueSuppressed bool,
	includeAny bool,
	candAllowed func(name string, owningPaths []string) bool,
	builtinAllowed func(name string) bool,
) []SchemaCompletion {
	var out []SchemaCompletion
	if includeAny && !catalogueSuppressed && (builtinAllowed == nil || builtinAllowed("any")) {
		out = append(out, SchemaCompletion{Name: "any", Desc: "Any application"})
	}
	configuredNames := configuredAppNameSet(cfg)
	for _, app := range cfg.Applications.Applications {
		if app == nil {
			continue
		}
		if candAllowed != nil && !candAllowed(app.Name, applicationOwningPaths(app)) {
			continue
		}
		out = append(out, SchemaCompletion{Name: app.Name, Desc: app.Description})
	}
	for _, as := range cfg.Applications.ApplicationSets {
		if as == nil {
			continue
		}
		if candAllowed != nil && !candAllowed(as.Name, applicationSetOwningPaths(as)) {
			continue
		}
		out = append(out, SchemaCompletion{Name: as.Name, Desc: "application-set"})
	}
	if catalogueSuppressed {
		return out
	}
	emitted := make(map[string]struct{}, len(out)+len(PredefinedApplications)+len(PredefinedApplicationSets))
	for _, candidate := range out {
		emitted[candidate.Name] = struct{}{}
	}
	for name := range PredefinedApplications {
		if _, shadowed := configuredNames[name]; shadowed {
			continue
		}
		if builtinAllowed != nil && !builtinAllowed(name) {
			continue
		}
		out = append(out, SchemaCompletion{Name: name, Desc: "predefined"})
		emitted[name] = struct{}{}
	}
	for name := range PredefinedApplicationSets {
		if _, shadowed := configuredNames[name]; shadowed {
			continue
		}
		if _, exists := emitted[name]; exists {
			continue
		}
		if builtinAllowed != nil && !builtinAllowed(name) {
			continue
		}
		out = append(out, SchemaCompletion{Name: name, Desc: "predefined application-set"})
		emitted[name] = struct{}{}
	}
	return out
}

// provideAuthorizedAppSetValues returns application-set and predefined
// application-set candidates, filtered by candAllowed/builtinAllowed when
// non-nil. Implicit term-app sets are priced under
// `applications application <name>`, and predefined sets shadowed by any
// configured application or application-set name are omitted.
func provideAuthorizedAppSetValues(
	cfg *Config,
	catalogueSuppressed bool,
	candAllowed func(name string, owningPaths []string) bool,
	builtinAllowed func(name string) bool,
) []SchemaCompletion {
	var out []SchemaCompletion
	configuredNames := configuredAppNameSet(cfg)
	for _, as := range cfg.Applications.ApplicationSets {
		if as == nil {
			continue
		}
		if candAllowed != nil && !candAllowed(as.Name, applicationSetOwningPaths(as)) {
			continue
		}
		out = append(out, SchemaCompletion{Name: as.Name, Desc: "application-set"})
	}
	if catalogueSuppressed {
		return out
	}
	for name := range PredefinedApplicationSets {
		if _, shadowed := configuredNames[name]; shadowed {
			continue
		}
		if builtinAllowed != nil && !builtinAllowed(name) {
			continue
		}
		out = append(out, SchemaCompletion{Name: name, Desc: "predefined application-set"})
	}
	return out
}

// provideAuthorizedPolicyNameValues returns policy-name candidates for the
// zone pair or global policy list named by path (after stripping any leading
// `groups <name>` pairs), filtered by candAllowed when non-nil.
func provideAuthorizedPolicyNameValues(
	cfg *Config,
	path []string,
	candAllowed func(name string, owningPaths []string) bool,
) []SchemaCompletion {
	unwrapped := unwrapLeadingGroups(path)
	var policies []*Policy
	var owningPrefix string
	for i, tok := range unwrapped {
		if tok == "from-zone" && i+3 < len(unwrapped) && unwrapped[i+2] == "to-zone" {
			fromZone := unwrapped[i+1]
			toZone := unwrapped[i+3]
			owningPrefix = "security policies from-zone " + fromZone + " to-zone " + toZone + " policy "
			for _, zpp := range cfg.Security.Policies {
				if zpp == nil {
					continue
				}
				if zpp.FromZone == fromZone && zpp.ToZone == toZone {
					policies = zpp.Policies
					break
				}
			}
			break
		}
		if tok == "global" {
			owningPrefix = "security policies global policy "
			policies = cfg.Security.GlobalPolicies
			break
		}
	}
	if owningPrefix == "" {
		return nil
	}
	var out []SchemaCompletion
	for _, pol := range policies {
		if pol == nil {
			continue
		}
		if candAllowed != nil && !candAllowed(pol.Name, []string{owningPrefix + pol.Name}) {
			continue
		}
		desc := pol.Description
		if desc == "" {
			desc = "(configured)"
		}
		out = append(out, SchemaCompletion{Name: pol.Name, Desc: desc})
	}
	return out
}

// provideAuthorizedUnitNumberValues returns logical unit numbers for the
// interface named by path (after stripping any leading `groups <name>` pairs),
// filtered by candAllowed when non-nil.
func provideAuthorizedUnitNumberValues(
	cfg *Config,
	path []string,
	candAllowed func(name string, owningPaths []string) bool,
) []SchemaCompletion {
	unwrapped := unwrapLeadingGroups(path)
	var ifaceName string
	for i, tok := range unwrapped {
		if tok == "interfaces" && i+1 < len(unwrapped) {
			ifaceName = unwrapped[i+1]
			break
		}
	}
	if ifaceName == "" {
		return nil
	}
	iface := cfg.Interfaces.Interfaces[ifaceName]
	if iface == nil {
		return nil
	}
	var out []SchemaCompletion
	for num, unit := range iface.Units {
		if unit == nil {
			continue
		}
		numStr := fmt.Sprintf("%d", num)
		if candAllowed != nil && !candAllowed(numStr, []string{"interfaces " + ifaceName + " unit " + numStr}) {
			continue
		}
		desc := unit.Description
		if desc == "" {
			desc = "(configured)"
		}
		out = append(out, SchemaCompletion{Name: numStr, Desc: desc})
	}
	return out
}
