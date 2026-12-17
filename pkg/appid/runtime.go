package appid

import (
	"fmt"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

const Unknown = "UNKNOWN"

type builtinApp struct {
	proto uint8
	port  uint16
}

// Keep fallback heuristics intentionally narrow. Real AppID names should come
// from dataplane-assigned app_id values, not broad protocol-only guesses.
var builtinFallbacks = map[string]builtinApp{
	"junos-http":        {proto: 6, port: 80},
	"junos-https":       {proto: 6, port: 443},
	"junos-ssh":         {proto: 6, port: 22},
	"junos-telnet":      {proto: 6, port: 23},
	"junos-ftp":         {proto: 6, port: 21},
	"junos-smtp":        {proto: 6, port: 25},
	"junos-dns-tcp":     {proto: 6, port: 53},
	"junos-dns-udp":     {proto: 17, port: 53},
	"junos-bgp":         {proto: 6, port: 179},
	"junos-ntp":         {proto: 17, port: 123},
	"junos-snmp":        {proto: 17, port: 161},
	"junos-syslog":      {proto: 17, port: 514},
	"junos-dhcp-client": {proto: 17, port: 68},
	"junos-ike":         {proto: 17, port: 500},
	"junos-ike-nat":     {proto: 17, port: 4500},
}

// CatalogNames returns the set of application names that should be compiled.
// When includeAll is true, it includes all predefined and user-defined apps so
// session tracking can identify flows even when policies do not reference them.
func CatalogNames(cfg *config.Config, includeAll bool) ([]string, error) {
	if cfg == nil {
		return nil, nil
	}

	names := make(map[string]struct{})
	if includeAll {
		for name := range config.PredefinedApplications {
			names[name] = struct{}{}
		}
		for name := range cfg.Applications.Applications {
			names[name] = struct{}{}
		}
		return sortedNames(names), nil
	}

	// addAppRef records one `match application` reference (from a security
	// policy OR a NAT rule) into the catalog. An application-set is expanded to
	// its members; a bare application name is recorded directly. "" / "any" is
	// not a reference. This is the single per-reference resolver shared by the
	// policy and NAT walks so the two paths cannot diverge (#3626 L04).
	addAppRef := func(appName string) error {
		if appName == "" || appName == "any" {
			return nil
		}
		// Resolve a reference the SAME way the userspace policy path does
		// (resolveUserspaceApplicationNames, #4102): an application FIRST (user
		// then predefined), then an application-SET (user then predefined). The
		// set test MUST go through config.ResolveApplicationSet, which is
		// predefined-set-aware — a bare cfg.Applications.ApplicationSets map
		// membership check only sees USER-defined sets, so a strict predefined
		// bundle (junos-ms-rpc, junos-sun-rpc, junos-cifs,
		// junos-routing-inbound) referenced by a policy OR a NAT rule was
		// recorded as if the bundle NAME were itself an application (#5629). The
		// dataplane catalog then carried a set name with no resolvable
		// port/proto, diverging from the resolver's member expansion. Resolving
		// the application first keeps a user application that shadows a
		// predefined-set name winning (user definitions win, matching the policy
		// path); an unknown token still falls through to a bare record so the
		// catalog and the dataplane agree on the reference.
		if _, isApp := config.ResolveApplication(appName, cfg.Applications.Applications); isApp {
			names[appName] = struct{}{}
			return nil
		}
		// A present-but-nil USER set slot (#5179: the tolerant-load / peer-sync
		// path admits a null value) must still be treated as a set reference so
		// it fails CLOSED with a deterministic ExpandApplicationSet error rather
		// than being silently recorded as a bare app name. config.Resolve
		// ApplicationSet SKIPS a nil slot (returns false), so the raw user-map
		// membership test is kept for that case; ResolveApplicationSet ADDS the
		// predefined bundle awareness (#5629) a bare membership test misses.
		_, inUserSetMap := cfg.Applications.ApplicationSets[appName]
		_, isSet := config.ResolveApplicationSet(appName, cfg.Applications.ApplicationSets)
		if inUserSetMap || isSet {
			expanded, err := config.ExpandApplicationSet(appName, &cfg.Applications)
			if err != nil {
				return fmt.Errorf("expand application-set %q: %w", appName, err)
			}
			for _, expandedName := range expanded {
				names[expandedName] = struct{}{}
			}
			return nil
		}
		names[appName] = struct{}{}
		return nil
	}

	addPolicyApps := func(policies []*config.Policy) error {
		for _, pol := range policies {
			// #3622: a nil policy entry is admitted by the tolerant-load
			// path (#1960) and must fail closed, not panic. Match the strict
			// walker (compiler_validate_strict.go), which skips nil rules.
			if pol == nil {
				continue
			}
			for _, appName := range pol.Match.Applications {
				if err := addAppRef(appName); err != nil {
					return err
				}
			}
		}
		return nil
	}

	for _, zpp := range cfg.Security.Policies {
		// #3622: a nil zone-pair entry is admitted by the tolerant-load
		// path (#1960); skip it rather than deref zpp.Policies and panic.
		// Matches the strict walker (compiler_validate_strict.go).
		if zpp == nil {
			continue
		}
		if err := addPolicyApps(zpp.Policies); err != nil {
			return nil, err
		}
	}
	if err := addPolicyApps(cfg.Security.GlobalPolicies); err != nil {
		return nil, err
	}

	// #3626: a source/destination-NAT rule's `match application <name>` also
	// consumes the referenced app's port/proto (pkg/dataplane/userspace/nat.go
	// appPortsFromSpec). An app referenced ONLY by a NAT rule — with no
	// security policy referencing it — must still land in the compiled catalog,
	// or the dataplane cannot resolve it and session naming for that flow falls
	// back to tuple/numeric. Walk NAT rule references exactly as the strict
	// validator does (compiler_validate_strict.go applicationsToValidateStrict:
	// Source + Destination.RuleSets, skipping nil rule-sets/rules and walking each
	// value from rule.Match.ApplicationList()) so the runtime catalog and the
	// gate agree on the referenced-app set — TestStrictValidationSetMatches-
	// CatalogNames pins the two walks together. Static NAT carries no
	// application match, so only source and destination NAT are walked.
	addNATRuleSet := func(rs *config.NATRuleSet) error {
		if rs == nil {
			return nil
		}
		for _, rule := range rs.Rules {
			if rule == nil {
				continue
			}
			for _, appName := range rule.Match.ApplicationList() {
				if err := addAppRef(appName); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for _, rs := range cfg.Security.NAT.Source {
		if err := addNATRuleSet(rs); err != nil {
			return nil, err
		}
	}
	if cfg.Security.NAT.Destination != nil {
		for _, rs := range cfg.Security.NAT.Destination.RuleSets {
			if err := addNATRuleSet(rs); err != nil {
				return nil, err
			}
		}
	}

	return sortedNames(names), nil
}

// ResolveSessionName returns the session application name using the active
// AppID setting. When enabled, unknown sessions are reported as UNKNOWN rather
// than guessed from port heuristics. When disabled, the tuple fallback returns
// the same sentinel if neither a configured app nor a built-in guess matches.
//
// srcPort is the session source port; it is required so the tuple fallback can
// honor a configured `source-port` constraint (#3428). Both the source and the
// destination port are threaded through to the fallback matcher.
func ResolveSessionName(appNames map[config.AssignedAppID]string, cfg *config.Config, proto uint8, srcPort, dstPort uint16, appID config.AssignedAppID) string {
	return ResolveSessionNameWithIndex(appNames, cfg, nil, proto, srcPort, dstPort, appID)
}

// ResolveSessionNameWithIndex is ResolveSessionName with a per-config snapshot
// fallback index. Build the index once before rendering or matching a session
// batch; a nil index is accepted for one-off callers and creates a temporary
// index only if the disabled-path tie needs it.
func ResolveSessionNameWithIndex(appNames map[config.AssignedAppID]string, cfg *config.Config, fallback *FallbackIndex, proto uint8, srcPort, dstPort uint16, appID config.AssignedAppID) string {
	if appID != 0 {
		if name := appNames[appID]; name != "" {
			return name
		}
		if cfg != nil && cfg.Services.ApplicationIdentification {
			if name := resolveDPIAppNameWithIndex(cfg, fallback, appID); name != "" {
				return name
			}
		}
	}

	// #3438 L1: when AppID is enabled the contract
	// (docs/services-application-identification.md) is honest UNKNOWN, never a
	// port-heuristic guess. A session whose app_id is 0 (unstamped/legacy) OR
	// nonzero-but-absent from AppNames (a control/dataplane catalog skew,
	// including the #3438 H4 id wrap) must render UNKNOWN rather than masking the
	// skew with a tuple guess. Tuple fallback is kept ONLY for the disabled-knob
	// path below.
	if cfg != nil && cfg.Services.ApplicationIdentification {
		return Unknown
	}

	return resolveTupleFallbackWithIndex(proto, srcPort, dstPort, cfg, appNames, fallback)
}

// SessionMatches reports whether a session's resolved application name equals
// the operator's `show`/`clear ... application <name>` filter.
//
// The comparison is CASE-SENSITIVE exact equality (#5820). Application names
// are case-sensitive identifiers everywhere else in the stack — the parser,
// typed store, resolver, catalog, and AppID stamping all preserve and key on
// exact case, so `Payroll` and `payroll` are two distinct applications with
// distinct AppIDs and distinct session labels. A case-folded filter compare
// here (the pre-#5820 strings.EqualFold) was the sole inconsistency: it let a
// single-case filter collapse two distinct applications on the display path and
// — because the same predicate drives the destructive ClearSessions walk —
// broaden a filtered clear to delete sessions the operator did not name. Junos
// application filters are case-exact, so exact `==` here is the parity contract.
func SessionMatches(filter string, appNames map[config.AssignedAppID]string, cfg *config.Config, proto uint8, srcPort, dstPort uint16, appID config.AssignedAppID) bool {
	return SessionMatchesWithIndex(filter, appNames, cfg, nil, proto, srcPort, dstPort, appID)
}

// SessionMatchesWithIndex is SessionMatches with a per-config snapshot fallback
// index; see ResolveSessionNameWithIndex.
//
// #14725: when the exact check fails, a filter naming an application-set
// (including the implicit set the compiler mints for a multi-term
// application, user application-sets, and predefined sets) matches when the
// resolved leaf name is a member of that set, expanded with the same
// depth/cycle bounds as config.ExpandApplicationSet. The warmed exact path
// stays allocation-free; expansion is resolved once per distinct filter
// per index.
func SessionMatchesWithIndex(filter string, appNames map[config.AssignedAppID]string, cfg *config.Config, fallback *FallbackIndex, proto uint8, srcPort, dstPort uint16, appID config.AssignedAppID) bool {
	if filter == "" {
		return true
	}
	resolved := ResolveSessionNameWithIndex(appNames, cfg, fallback, proto, srcPort, dstPort, appID)
	if resolved == filter {
		return true
	}
	if resolved == "" || resolved == Unknown {
		return false
	}
	if fallback == nil {
		fallback = NewFallbackIndex(cfg)
	}
	members, ok := fallback.SetMembers(filter)
	if !ok {
		return false
	}
	_, hit := members[resolved]
	return hit
}

func sortedNames(names map[string]struct{}) []string {
	out := make([]string, 0, len(names))
	for name := range names {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

type fallbackSlot struct {
	firstName    string
	multiplicity uint8
}

// FallbackIndex is a per-config-snapshot cache for the AppID-disabled tuple
// fallback's collision work (#12225 F1). Both the collision predicate and the
// full-catalog reassignment map depend only on the configured name universe
// (predefined plus user applications), so recomputing them on every rendered
// session turns each same-tier tie into O(P+N) hashing — and each colliding
// tie into a full AssignStableAppIDsQuiet reassignment with 24-82 transient
// allocs. Callers that render sessions in a loop (REST/gRPC show, CLI filters,
// top-talkers) build one index per request and pass it to the index-taking
// resolver variants, amortizing that work to once per config snapshot.
//
// The index is a snapshot: mutating cfg.Applications.Applications after New-
// FallbackIndex (as some tests do in place) requires rebuilding the index.
// There is intentionally no package-global memo keyed by *config.Config — a
// shared cache would go stale on such in-place mutation. A single index is
// used single-threaded by one session scan; concurrent scans must use their
// own index (no mutex is held so the warmed path stays allocation-free).
// fallbackCandidate is one tuple-matching application in the winning
// specificity tier of a tuple-fallback ranking (#14725). predefined marks
// a candidate admitted from PredefinedApplications (vs a user app); the
// displaced-winner guard applies only to user-vs-user steals, so a
// catalogued predefined app does not block a catalogued user app.
type fallbackCandidate struct {
	name       string
	portBased  bool
	catalogued bool
	predefined bool
}

type FallbackIndex struct {
	// multiplicity counts distinct names per natural NaturalAppIDCandidate, capped at
	// two because the resolver only needs to know whether a slot collides.
	// It covers predefined and user names, including shadowed names and
	// present-but-nil user entries.
	slots map[config.AssignedAppID]fallbackSlot
	// names is the full-universe list for the lazy reassignment; the config
	// assignment helper deduplicates a name shadowing a predefined app.
	names []string
	// cfg is the snapshot the index was built from, retained so the lazy
	// set-expansion cache below and the predefined fallback read the same
	// config the slots were hashed from (#14725).
	cfg *config.Config
	// tierBuf is the reusable candidate buffer for one fallback ranking;
	// the index is single-threaded per scan by contract (#14725).
	tierBuf []fallbackCandidate
	// sets caches one filter-name expansion per request: filter -> member
	// set, with a nil set marking a filter that names no application-set.
	sets map[string]map[string]struct{}
	// fullIDs caches the AssignStableAppIDsQuiet result (or its error) on
	fullIDs map[string]config.AssignedAppID
	fullErr error
	fullOK  bool
	// dpiNames caches the per-request immutable DPI AppID -> name table on
	// first non-builtin miss so repeated file-defined session rows never reopen
	// and reparse protocols-file per row (#20872).
	dpiNames *DPIAppNameTable
	dpiCfg   *config.Config
}

func resolveDPIAppNameWithIndex(cfg *config.Config, fallback *FallbackIndex, appID config.AssignedAppID) string {
	if appID == 0 {
		return ""
	}
	if p, ok := builtinL7ByID[appID]; ok {
		return p.Name
	}
	if fallback != nil {
		if fallback.dpiNames == nil || fallback.dpiCfg != cfg {
			fallback.dpiNames = NewDPIAppNameTable(cfg)
			fallback.dpiCfg = cfg
		}
		return fallback.dpiNames.Lookup(appID)
	}
	return ResolveDPIAppName(cfg, appID)
}

// NewFallbackIndex builds the per-request collision index for cfg. A nil cfg
// yields a predefined-only universe, whose frozen IDs are collision-free;
// callers may also pass a nil *FallbackIndex to the index-taking resolvers,
// which defer index construction until a same-tier tie needs it.
func NewFallbackIndex(cfg *config.Config) *FallbackIndex {
	nameCount := len(config.PredefinedApplications)
	if cfg != nil {
		nameCount += len(cfg.Applications.Applications)
	}
	names := make([]string, 0, nameCount)
	ix := &FallbackIndex{
		slots: make(map[config.AssignedAppID]fallbackSlot, nameCount),
		cfg:   cfg,
	}
	add := func(name string) {
		names = append(names, name)
		id := config.NaturalAppIDCandidate(name)
		slot, exists := ix.slots[id]
		if !exists {
			slot.firstName = name
			slot.multiplicity = 1
		} else if slot.firstName != name && slot.multiplicity < 2 {
			slot.multiplicity++
		}
		ix.slots[id] = slot
	}
	for name := range config.PredefinedApplications {
		add(name)
	}
	if cfg != nil {
		for name := range cfg.Applications.Applications {
			add(name)
		}
	}
	ix.names = names
	return ix
}

// activeIDOf resolves name's active-catalog ID by scanning appNames once.
// It is donor-only: called at most once per tie when a catalogued winner
// is challenged, so the linear scan does not affect the warmed path. It
// exists because assignedIDForName falls back to the natural ID when a
// second name holds the natural slot, hiding a displaced catalogued ID
// (#14725 leg 3).
func activeIDOf(appNames map[config.AssignedAppID]string, name string) (config.AssignedAppID, bool) {
	for id, n := range appNames {
		if n == name {
			return id, true
		}
	}
	return 0, false
}

// Collides reports whether another full-catalog name shares name's natural
// NaturalAppIDCandidate slot. It is O(1) work with zero allocations: one NaturalAppIDCandidate
// hash plus one map load.
func (ix *FallbackIndex) Collides(name string) bool {
	if ix == nil {
		return false
	}
	return ix.slots[config.NaturalAppIDCandidate(name)].multiplicity > 1
}

// FullIDs returns the quiet full-universe name -> assigned-id map, building
// it once on first use. The error (a >65535-name catalog) is cached like the
// map so a pathological config cannot turn every colliding tie into a
// rebuild-and-error storm.
func (ix *FallbackIndex) FullIDs() (map[string]config.AssignedAppID, error) {
	if ix == nil {
		return nil, nil
	}
	if !ix.fullOK {
		ix.fullIDs, ix.fullErr = config.AssignStableAppIDsQuiet(ix.names)
		ix.fullOK = true
	}
	return ix.fullIDs, ix.fullErr
}

// SetMembers returns the leaf application names filter expands to when it
// names an application-set, resolving user sets (including the implicit
// multi-term parent set) and predefined sets with the same precedence and
// bounds as config.ExpandApplicationSet (#14725). ok is false when filter
// names no set (or expansion fails closed, e.g. a dangling member). The
// expansion — success or failure — is computed once per filter per index,
// so a batch scan pays it at most once per distinct filter.
func (ix *FallbackIndex) SetMembers(filter string) (map[string]struct{}, bool) {
	if ix == nil {
		return nil, false
	}
	if members, seen := ix.sets[filter]; seen {
		return members, members != nil
	}
	var out map[string]struct{}
	if ix.cfg != nil {
		if expanded, err := config.ExpandApplicationSet(filter, &ix.cfg.Applications); err == nil {
			out = make(map[string]struct{}, len(expanded))
			for _, name := range expanded {
				out[name] = struct{}{}
			}
		}
	} else if _, isSet := config.ResolveApplicationSet(filter, nil); isSet {
		// No config snapshot: only predefined sets can resolve. Expand
		// against an empty user config so predefined members still work.
		empty := &config.ApplicationsConfig{}
		if expanded, err := config.ExpandApplicationSet(filter, empty); err == nil {
			out = make(map[string]struct{}, len(expanded))
			for _, name := range expanded {
				out[name] = struct{}{}
			}
		}
	}
	if ix.sets == nil {
		ix.sets = make(map[string]map[string]struct{})
	}
	ix.sets[filter] = out
	return out, out != nil
}

// assignedIDForName resolves a catalog name's actual app_id and reports whether
// it is present. Most names retain their natural hash, so the common case is one
// map lookup. Only a collision-displaced name needs a scan to find its assigned
// id; returning presence alongside that result also avoids a duplicate scan for
// the #12225 referenced-tie gate.
func assignedIDForName(appNames map[config.AssignedAppID]string, name string) (config.AssignedAppID, bool) {
	naturalID := config.NaturalAppIDCandidate(name)
	if owner := appNames[naturalID]; owner == name {
		return naturalID, true
	} else if owner == "" {
		return naturalID, false
	}
	for assignedID, assignedName := range appNames {
		if assignedName == name {
			return assignedID, true
		}
	}
	return naturalID, false
}

// resolveTupleFallback keeps the one-off/internal test seam while batch
// callers use resolveTupleFallbackWithIndex to share the config-derived work.
func resolveTupleFallback(proto uint8, srcPort, dstPort uint16, cfg *config.Config, appNames map[config.AssignedAppID]string) string {
	return resolveTupleFallbackWithIndex(proto, srcPort, dstPort, cfg, appNames, nil)
}

func resolveTupleFallbackWithIndex(proto uint8, srcPort, dstPort uint16, cfg *config.Config, appNames map[config.AssignedAppID]string, fallback *FallbackIndex) string {
	if cfg != nil {
		// #2578: cfg.Applications.Applications is a Go map; iterating it and
		// returning the first match is non-deterministic. When BOTH a
		// port-constrained app (e.g. tcp/8443) and a protocol-only app (tcp)
		// match the same session, the more-specific port-based app must win,
		// deterministically. Scan all matches, prefer a port-constrained app
		// (a source-port and/or destination-port constraint) over a
		// protocol-only one, and break same-tier ties by LOWEST assigned app_id.
		//
		// #10722/#12225: use assigned IDs, not natural NaturalAppIDCandidate hashes, for
		// same-tier ties involving an uncatalogued candidate and a hash
		// collision. The per-request index makes that collision check O(1) and
		// lazily caches the full-universe assignment. Catalogued candidates use
		// the active OFF-catalog IDs so stamped and unstamped sessions agree.
		// Uncatalogued user apps remain available to fallback; builtin
		// candidates are admitted below only when the OFF catalog contains them
		// (#12731).
		// #14725: collect every matching candidate in the winning
		// specificity tier first, then rank the collected set once. The
		// old incremental ranking re-based bestID when the #12225
		// full-universe re-rank first activated, which let map order
		// decide mixed catalogued/uncatalogued ties and let an
		// uncatalogued collider steal a catalogued candidate's slot.
		var tier []fallbackCandidate
		if fallback != nil {
			tier = fallback.tierBuf[:0]
		}
		tierPortBased := false
		haveTier := false
		var considerFrom func(name string, app *config.Application, predefined bool)
		consider := func(name string, app *config.Application) {
			considerFrom(name, app, false)
		}
		considerPredefined := func(name string, app *config.Application) {
			considerFrom(name, app, true)
		}
		considerFrom = func(name string, app *config.Application, predefined bool) {
			// A nil app is tolerated by the lenient config path (#4865), and
			// the tuple matcher cannot model ICMP type/code constraints (#3781).
			// #14355: an application whose authored match constraint was
			// dropped on the tolerant load path so the compiled term is
			// wider than authored (config.ApplicationMatchWidened) must
			// stay inert here too, mirroring BuildCatalog — otherwise it
			// stamps every session of its protocol when AppID stamping
			// is off. Never-matching drops are not widened and need no
			// skip: their retained constraint already matches nothing.
			if app == nil || icmpTypeConstrained(app) ||
				config.ApplicationMatchWidened(app) ||
				!matchTuple(proto, srcPort, dstPort, app.Protocol, app.SourcePort, app.DestinationPort) {
				return
			}
			portBased := app.DestinationPort != "" || app.SourcePort != ""
			_, catalogued := assignedIDForName(appNames, name)
			cand := fallbackCandidate{name: name, portBased: portBased, catalogued: catalogued, predefined: predefined}
			if !haveTier || (portBased && !tierPortBased) {
				tier = tier[:0]
				tier = append(tier, cand)
				tierPortBased = portBased
				haveTier = true
			} else if portBased == tierPortBased {
				tier = append(tier, cand)
			}
		}
		// rankTier picks the deterministic winner of the collected tier:
		// (1) a catalogued candidate that shares its natural slot with an
		// uncatalogued candidate in the tier keeps its active slot — the
		// uncatalogued collider's displaced full ID must not steal it
		// (#14725 leg 3); (2) otherwise the lowest ranking ID wins, where
		// the ranking ID is the full-universe ID when the tie needs it
		// (#12225: a candidate collides with any full-universe name) and
		// the active ID otherwise, with catalogued candidates keeping
		// their active ID so AppID-on includeAll catalogs (whose active
		// IDs differ from full) rank by the catalog the sessions were
		// stamped with (#14355); name order breaks exact ID ties.
		rankTier := func() string {
			if fallback == nil {
				fallback = NewFallbackIndex(cfg)
			}
			fallback.tierBuf = tier
			needsFull := false
			for _, c := range tier {
				if fallback.Collides(c.name) {
					needsFull = true
					break
				}
			}
			var full map[string]config.AssignedAppID
			if needsFull {
				if ids, err := fallback.FullIDs(); err == nil {
					full = ids
				} else {
					needsFull = false
				}
			}
			rankID := func(c fallbackCandidate) config.AssignedAppID {
				if c.catalogued {
					if id, ok := activeIDOf(appNames, c.name); ok {
						return id
					}
				}
				if needsFull && full != nil {
					return full[c.name]
				}
				id, _ := assignedIDForName(appNames, c.name)
				return id
			}
			// Rule (1): a catalogued candidate that was DISPLACED in
			// the full universe (full[cat] != its natural ID, because
			// an uncatalogued collider took its slot there) keeps
			// its active slot when that collider is in this tier.
			// The collider's full ID (the displaced low ID) would
			// otherwise win the old re-rank. Direct and displaced
			// forms both satisfy: collider shares cat's natural slot
			// in the FULL placement (full[collider] is cat's natural
			// ID or the low displaced ID below full[cat]).
			// Guards (1)-(3) apply only when no catalogued PREDEFINED
			// candidate is in the tier. A catalogued predefined
			// candidate marks the predefined-inclusive case, where
			// the plain lowest-rankID ranking below must decide
			// (protocol-only predefined apps are not admitted at
			// all — see the predefined loop — so this only affects
			// port-constrained predefined vs user ties).
			hasPredefinedCatalogued := false
			for _, c := range tier {
				if c.catalogued && c.predefined {
					hasPredefinedCatalogued = true
					break
				}
			}
			if !hasPredefinedCatalogued && needsFull && full != nil {
				for _, c := range tier {
					if !c.catalogued {
						continue
					}
					natural := config.NaturalAppIDCandidate(c.name)
					if full[c.name] == natural {
						continue
					}
					for _, o := range tier {
						if !o.catalogued && (config.NaturalAppIDCandidate(o.name) == natural || full[o.name] < full[c.name]) {
							return c.name
						}
					}
				}
				for _, c := range tier {
					if !c.catalogued {
						continue
					}
					for _, o := range tier {
						if !o.catalogued && config.NaturalAppIDCandidate(o.name) == config.NaturalAppIDCandidate(c.name) {
							return c.name
						}
					}
				}
				for _, c := range tier {
					if !c.catalogued || c.predefined {
						continue
					}
					for _, o := range tier {
						if !o.catalogued && !o.predefined && full[o.name] != config.NaturalAppIDCandidate(o.name) && full[o.name] < full[c.name] {
							return c.name
						}
					}
				}
			}
			best := tier[0]
			bestRank := rankID(best)
			for _, c := range tier[1:] {
				r := rankID(c)
				if r < bestRank || (r == bestRank && c.name < best.name) {
					best, bestRank = c, r
				}
			}
			return best.name
		}
		for name, app := range cfg.Applications.Applications {
			consider(name, app)
		}
		// Rank only predefined apps present in the active stamping catalog.
		// An unreferenced predefined app has no stamped app_id in this mode;
		// guessing it here would give otherwise identical stamped and
		// unstamped sessions different labels (#12731). #14725: consider the
		// full PredefinedApplications table, not just the 15-entry
		// builtinFallbacks subset, so catalogued predefined apps (junos-rdp,
		// junos-irc, ...) label unstamped sessions. A non-nil user definition
		// shadows the predefined app; a present-but-nil entry (#4865) does
		// not — consider already skips the nil user entry, so the predefined
		// definition must still run.
		for name, predef := range config.PredefinedApplications {
			if cfg.Applications.Applications[name] != nil {
				continue
			}
			if predef.DestinationPort == "" && predef.SourcePort == "" {
				continue
			}
			if _, catalogued := assignedIDForName(appNames, name); !catalogued {
				continue
			}
			considerPredefined(name, predef)
		}
		if haveTier {
			return rankTier()
		}
	}
	if cfg == nil {
		for name, ba := range builtinFallbacks {
			if ba.proto == proto && ba.port == dstPort {
				return name
			}
		}
	}
	return Unknown
}

// matchTuple reports whether a session (proto, srcPort, dstPort) satisfies a
// configured application's protocol + source-port + destination-port
// constraints. An omitted protocol shares the catalog's TCP+UDP default (#11816);
// it is not an all-protocol wildcard. Empty appSrcPort / appDstPort is "no
// constraint" for that port. Source and destination constraints both hold when
// present (#3428).
func matchTuple(proto uint8, srcPort, dstPort uint16, appProto, appSrcPort, appDstPort string) bool {
	pn, ok := protocolNumber(appProto)
	protocols, protocolCount := appProtocolCandidates(appProto, pn, ok)
	protocolMatches := false
	for _, candidate := range protocols[:protocolCount] {
		if candidate == proto {
			protocolMatches = true
			break
		}
	}
	if !protocolMatches {
		return false
	}
	// #3428: a configured `source-port` constraint must be honored. Previously
	// only protocol + destination-port were compared, so a source-port-scoped
	// app (e.g. `protocol tcp source-port 12345 destination-port 8443`) was
	// matched on dst-port alone — ANY session to dst/8443 was mislabeled as that
	// app regardless of its source port. An empty source-port is unconstrained.
	if !portInSpec(srcPort, appSrcPort) {
		return false
	}
	// #2548: a custom application configured with a protocol but no
	// destination-port is PROTOCOL-ONLY (e.g. user-defined GRE/ESP/AH). The
	// protocol (and any source-port) match above is the whole constraint, so an
	// empty destination-port matches here instead of being rejected. A
	// port-only/port-ranged app (appDstPort != "") still requires the
	// destination port to match.
	return portInSpec(dstPort, appDstPort)
}

// portInSpec reports whether port satisfies an application port spec. An empty
// spec means "no constraint" and always matches. A "lo-hi" spec is an inclusive
// range; a bare value is an exact match. A malformed spec never matches.
//
// #3725 (H02/M05): the tuple fallback MUST parse a port token the same way the
// strict commit gate does (config.validatePortSpec via config.ParseCanonicalUint)
// and reject anything the strict path rejects, rather than mislabeling a real
// session as a malformed app. The old strconv.Atoi parse had two mislabel bugs
// on the tolerant-load / stale-persisted / peer-sync path (strict commit rejects
// these specs, but a leniently-loaded typed config still flows into this
// fallback):
//   - uint16 narrowing: strconv.Atoi("70000")==70000 and uint16(70000)==4464, so
//     portInSpec(4464,"70000") was true — a real session to port 4464 got labeled
//     as the malformed "70000" app.
//   - signed acceptance: strconv.Atoi("+80")==80, so a "+80" spec matched port 80
//     even though the canonical config parser rejects the signed spelling.
//
// canonicalPort (below) parses bare unsigned digits only and range-checks
// 1..65535, so a malformed spec is DROPPED (never matches / never mislabels)
// consistent with the strict path, the catalog parser, and the NAT parser.
func portInSpec(port uint16, spec string) bool {
	if spec == "" {
		return true
	}
	if strings.Contains(spec, "-") {
		parts := strings.SplitN(spec, "-", 2)
		lo, ok1 := canonicalRangePort(parts[0])
		hi, ok2 := canonicalRangePort(parts[1])
		// A reversed range (lo>hi) can never match any port; reject it here so
		// the fallback fails CLOSED rather than treating garbage bounds as a
		// live constraint (mirrors validatePortSpec's start>end rejection).
		// The (0,0) sentinel collision is rejected exactly as in the
		// catalog: an explicit range ending at 0 is unrepresentable.
		if !ok1 || !ok2 || lo > hi {
			return false
		}
		if _, _, ok := NormalizeExplicitPortRange(lo, hi); !ok {
			return false
		}
		return port >= lo && port <= hi
	}
	v, ok := canonicalPort(spec)
	return ok && v == port
}

// canonicalPort parses one canonical port token — a bare run of unsigned decimal
// digits, no sign and no surrounding whitespace — and requires it in the valid
// 1..65535 range. It returns ok=false for a signed ("+80"), non-numeric, or
// out-of-range ("70000") token so a malformed spec is dropped rather than
// sign-stripped or uint16-narrowed into a wrong-but-plausible port. This mirrors
// the strict commit gate config.validatePortSpec, which parses through
// config.ParseCanonicalUint and range-checks 1..65535 for a bare port.
func canonicalPort(s string) (uint16, bool) {
	n, err := config.ParseCanonicalUint(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, false
	}
	return uint16(n), true
}

// canonicalRangePort parses one endpoint of a "lo-hi" range. The strict gate
// (config.validatePortSpec) allows 0..65535 in a range — only a BARE port
// must be 1..65535 — and the catalog preserves an explicit 0-N range
// (NormalizeExplicitPortRange), so a range endpoint accepts 0. This keeps
// the tuple fallback in parity with the catalog for dst/src port 0 (#14355).
func canonicalRangePort(s string) (uint16, bool) {
	n, err := config.ParseCanonicalUint(s)
	if err != nil || n < 0 || n > 65535 {
		return 0, false
	}
	return uint16(n), true
}

// protocolNumber resolves a protocol token for app-id runtime tuple matching.
// #2124: delegates to the centralized ProtocolNumber so this path agrees with
// the policy capability gate and the catalog table on the full named set
// (previously this copy recognized only tcp/udp/icmp/icmpv6/gre by name, so a
// user-defined esp/ah/sctp application could never name-match here). The
// (uint8, bool) contract is preserved.
func protocolNumber(proto string) (uint8, bool) {
	return ProtocolNumber(proto)
}
