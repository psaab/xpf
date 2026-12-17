package showaudit

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

// family is one class of fail-closed snapshot exclusion: a config object the
// builder may refuse to install, the pkg/config predicates that carry that
// verdict, and the census of surfaces that render the object.
type family struct {
	// Name is the failure message's subject.
	Name string

	// Collections are substrings of a `for ... range <expr>` expression that
	// identify iteration over this family's config collection, matched after
	// one round of local alias expansion (so `pm := cfg.ForwardingOptions.
	// PortMirroring; for ... range pm.Instances` matches
	// "PortMirroring.Instances").
	Collections []string

	// BuilderPredicates are the pkg/config drop predicates the SNAPSHOT
	// BUILDER consults. TestEveryBuilderDropPredicateIsRegistered6534 asserts
	// the union of these is exactly what pkg/dataplane/userspace calls.
	BuilderPredicates []string

	// SurfacePredicates are the predicates a RENDERER may consult to learn the
	// same verdict. It is a superset of BuilderPredicates wherever the two
	// halves reach the verdict through differently-shaped helpers: source NAT
	// publishes the rule carrying a PoolUnusable marker rather than dropping
	// it, so the builder asks SourceNATPoolUnusableReason while the renderer
	// asks SourceNATPoolDisarmedReason / SourceNATDisarmReasonText.
	SurfacePredicates []string

	// Unannotated is the EXACT census of render functions that iterate this
	// family's collection, emit output, and do NOT reach a surface predicate.
	// Empty means the family is closed. Asserted exactly in both directions:
	// a new lying renderer reds, and so does a repaired one still listed.
	Unannotated []string

	// Successor names the issue tracking a non-empty Unannotated census.
	Successor string
}

// surfacePkgs are the operator-facing render packages: the local CLI, the gRPC
// ShowText server, the REST API, and the two shared formatter packages the
// first three delegate to.
var surfacePkgs = []string{
	"pkg/cli",
	"pkg/grpcapi",
	"pkg/api",
	"pkg/natshow",
	"pkg/dataplane/userspace/format",
}

// builderPkg is the snapshot builder whose exclusions this gate is about.
const builderPkg = "pkg/dataplane/userspace"

// family name constants used by both `families` and per-family `exemptRenderers`
// keys so typos fail at compile time (#19566).
const (
	familyPortMirroring         = "port-mirroring instance"
	familyCoS                   = "class-of-service classifier / rewrite-rule entry"
	familyStaticRoute           = "static route"
	familyFlowExport            = "flow-export collector (flow-server)"
	familyStaticNAT             = "static NAT / NPTv6 rule"
	familySourceNAT             = "source NAT rule"
	familyDestinationNAT        = "destination NAT rule"
	familySecurityZone          = "security zone"
	familySecurityZoneInterface = "security zone interface (duplicate membership)"
)

// rendererExemptionKey scopes an exemption to ONE (renderer, family) pair.
// Keying by renderer alone let a zone-reason exemption silently drop a
// renderer from unrelated NAT censuses (#19566).
type rendererExemptionKey struct {
	renderer string // "<pkg>/<file>:<func>"
	family   string // family.Name
}

// exemptRenderers are (renderer, family) pairs the collection scan reaches
// that do not render that family's enforcement state to an operator.
//
// Every entry MUST be live: TestExemptionsNameRealRenderers6534 fails if an
// entry names an unknown family or missing function, no longer iterates that
// family's collections, or already reaches one of that family's surface
// predicates. An exemption therefore cannot outlive the reason it existed or
// mask another family (#19566).
var exemptRenderers = map[rendererExemptionKey]string{
	// security zone (#10490 / #10530): functions whose AST hits Security.Zones
	// or .ZoneIDs (directly or via collectionReaderHelpers) without emitting a
	// zone identity or enforcement claim.
	{renderer: "pkg/api/api.go:allInterfaceNames", family: familySecurityZone}:                          "#10530 adjacency — internal interface-name lookup emits no zone value",
	{renderer: "pkg/api/api.go:interfaceZoneMap", family: familySecurityZone}:                           "#10530 adjacency — internal interface->zone lookup emits no zone value; consumers annotate",
	{renderer: "pkg/api/interfaces.go:writeInterfacesTerse", family: familySecurityZone}:                "#10530 adjacency — terse text view emits no zone value",
	{renderer: "pkg/api/metrics_counters.go:collectInterfaceCounters", family: familySecurityZone}:      "#10530 adjacency — per-interface telemetry emits counters, not zone identity",
	{renderer: "pkg/api/metrics_counters.go:collectInterfaceHWDrops", family: familySecurityZone}:       "#20874/#10530 adjacency — per-interface HW-drop telemetry emits counters, not zone identity",
	{renderer: "pkg/api/rates.go:collectRateRows", family: familySecurityZone}:                          "#20874/#10530 adjacency — per-interface rate telemetry emits counters, not zone identity",
	{renderer: "pkg/cli/apply.go:syslogZoneNameMap", family: familySecurityZone}:                        "#10530 adjacency — internal syslog ID map emits no zone text",
	{renderer: "pkg/grpcapi/server_helpers.go:allInterfaceNames", family: familySecurityZone}:           "#10530 adjacency — internal interface-name lookup emits no zone value",
	{renderer: "pkg/grpcapi/server_show_interfaces.go:showInterfacesTerse", family: familySecurityZone}: "#10530 adjacency — terse text view emits no zone value",

	// security zone interface (duplicate membership, #16556): functions whose
	// AST hits Security.Zones or .ZoneIDs without rendering zone interface
	// membership. Scoped ONLY to this family so functions like
	// collectZoneCounters and the screen renderers remain guarded by the
	// `security zone` census above (#19566).
	{renderer: "pkg/api/api.go:allInterfaceNames", family: familySecurityZoneInterface}:                                   "#16556 adjacency — internal interface-name lookup emits no zone membership",
	{renderer: "pkg/api/api.go:interfaceZoneMap", family: familySecurityZoneInterface}:                                    "#16556 adjacency — internal interface->zone lookup emits no zone membership; consumers annotate",
	{renderer: "pkg/api/interfaces.go:writeInterfacesTerse", family: familySecurityZoneInterface}:                         "#16556 adjacency — terse text view emits no zone membership",
	{renderer: "pkg/api/metrics_counters.go:collectInterfaceCounters", family: familySecurityZoneInterface}:               "#16556 adjacency — per-interface telemetry emits counters, not zone membership or enforcement state",
	{renderer: "pkg/api/metrics_counters.go:collectInterfaceHWDrops", family: familySecurityZoneInterface}:                "#20874/#16556 adjacency — per-interface HW-drop telemetry emits counters, not zone membership",
	{renderer: "pkg/api/rates.go:collectRateRows", family: familySecurityZoneInterface}:                                   "#20874/#16556 adjacency — per-interface rate telemetry emits counters, not zone membership",
	{renderer: "pkg/api/metrics_counters.go:collectZoneCounters", family: familySecurityZoneInterface}:                    "#16556 adjacency — per-zone counter gauge emits no interface membership",
	{renderer: "pkg/cli/apply.go:syslogZoneNameMap", family: familySecurityZoneInterface}:                                 "#16556 adjacency — internal syslog ID map emits no interface membership",
	{renderer: "pkg/cli/cli_show_security_screen.go:showScreen", family: familySecurityZoneInterface}:                     "#16556 adjacency — screen renderer qualifies zone names, emits no interface membership",
	{renderer: "pkg/cli/cli_show_security_screen.go:showScreenIdsOption", family: familySecurityZoneInterface}:            "#16556 adjacency — screen renderer qualifies zone names, emits no interface membership",
	{renderer: "pkg/cli/cli_show_security_screen.go:showScreenIdsOptionDetail", family: familySecurityZoneInterface}:      "#16556 adjacency — screen renderer qualifies zone names, emits no interface membership",
	{renderer: "pkg/cli/cli_show_security_screen.go:showScreenStatisticsAll", family: familySecurityZoneInterface}:        "#16556 adjacency — screen statistics qualify zone names, emit no interface membership",
	{renderer: "pkg/grpcapi/server_helpers.go:allInterfaceNames", family: familySecurityZoneInterface}:                    "#16556 adjacency — internal interface-name lookup emits no zone membership",
	{renderer: "pkg/grpcapi/server_show_interfaces.go:showInterfacesTerse", family: familySecurityZoneInterface}:          "#16556 adjacency — terse text view emits no zone membership",
	{renderer: "pkg/grpcapi/server_show_security_text.go:showScreen", family: familySecurityZoneInterface}:                "#16556 adjacency — screen renderer qualifies zone names, emits no interface membership",
	{renderer: "pkg/grpcapi/server_show_security_text.go:showScreenIDSOption", family: familySecurityZoneInterface}:       "#16556 adjacency — screen renderer qualifies zone names, emits no interface membership",
	{renderer: "pkg/grpcapi/server_show_security_text.go:showScreenIDSOptionDetail", family: familySecurityZoneInterface}: "#16556 adjacency — screen renderer qualifies zone names, emits no interface membership",
	{renderer: "pkg/grpcapi/server_show_security_text.go:showScreenStatisticsAll", family: familySecurityZoneInterface}:   "#16556 adjacency — screen statistics qualify zone names, emit no interface membership",
}

var families = []family{
	{
		Name:              familyPortMirroring,
		Collections:       []string{"PortMirroring.Instances"},
		BuilderPredicates: []string{"PortMirroringInstanceExcludedReason"},
		SurfacePredicates: []string{"PortMirroringInstanceExcludedReason"},
		Unannotated:       nil, // closed by this change
	},
	{
		Name: familyCoS,
		Collections: []string{
			"ClassOfService.DSCPClassifiers",
			"ClassOfService.IEEE8021Classifiers",
			"ClassOfService.INetPrecedenceClassifierDefs",
			"ClassOfService.DSCPRewriteRules",
			"ClassOfService.IEEE8021RewriteRules",
		},
		BuilderPredicates: []string{"CoSForwardingClassUndefined"},
		SurfacePredicates: []string{"CoSForwardingClassUndefined"},
		Unannotated:       nil, // closed by #7348
	},
	{
		// #7357 items 3-5, #5830 per-instance, #10000's unusable ordinary
		// destination, #11327's no-disposition route, #11328's no-install
		// option, and #11421's cross-family gateway.
		// buildRouteSnapshots drops eight classes of static route and the
		// `show routing-options` / `show routing-instances` renderers must not
		// print any of them as installed. Sharpest for `next-table`, whose
		// entire content IS a forwarding decision.
		//
		// This family has TWO builder predicates because one of the eight
		// reasons is order-dependent: the kernel caps global next-table leaks
		// at NextTableRuleWindow ip rules, so whether a route falls outside the
		// window depends on how many eligible ones precede it.
		// StaticRouteExcludedReason answers the seven per-route causes;
		// StaticRouteExclusions walks the whole config for the eighth.
		Name:        familyStaticRoute,
		Collections: []string{"RoutingOptions.StaticRoutes", "RoutingOptions.Inet6StaticRoutes"},
		// The builder calls the whole-config map, not the per-route helper:
		// the map owns the order-dependent window, so routing the builder
		// through it is what makes the window a SINGLE implementation.
		BuilderPredicates: []string{"StaticRouteExclusions"},
		SurfacePredicates: []string{"StaticRouteExclusions"},
		Unannotated:       nil, // closed by #7357
	},
	{
		// #6565 row 11 / #7422. Unlike its siblings this family is NOT a
		// lenient-path-only backstop: nothing validates a flow-server port at
		// commit time, so `flow-server 10.0.0.1` with no `port` commits
		// cleanly, is skipped by buildFlowExportSnapshots, and used to render
		// as `Collector: 10.0.0.1` — the `:0` suffix suppressed, so it read as
		// a healthy collector on the default port.
		Name:              familyFlowExport,
		Collections:       []string{"FlowServers"},
		BuilderPredicates: []string{"FlowServerExcludedReason"},
		SurfacePredicates: []string{"FlowServerExcludedReason"},
		Unannotated:       nil, // closed by #7422
	},
	{
		Name:              familyStaticNAT,
		Collections:       []string{"NAT.Static"},
		BuilderPredicates: []string{"StaticNATRuleExcludedReason", "NPTv6ScopeUnsupported"},
		SurfacePredicates: []string{"StaticNATRuleExcludedReason", "NPTv6ScopeUnsupported"},
		Unannotated:       nil, // closed by #7330 — every surface delegates to pkg/natshow
	},
	{
		Name:              familySourceNAT,
		Collections:       []string{"NAT.Source"},
		BuilderPredicates: []string{"SourceNATPoolUnusableReason", "SourceNATRuleExcludedReason"},
		// #7473: `SourceNATRuleNotInstalledReason` is the exported COMPOSITION
		// — which pool map to consult and what to answer when the pool is
		// absent — that pkg/cli, pkg/api and pkg/grpcapi now share instead of
		// each re-deriving. It carries the verdict, so a renderer reaching it
		// is annotated; without it here, moving that composition out of
		// pkg/cli would report three correct renderers as lying.
		SurfacePredicates: []string{"SourceNATPoolUnusableReason", "SourceNATPoolDisarmedReason", "SourceNATDisarmReasonText", "SourceNATRuleNotInstalledReason", "SourceNATRuleExcludedReason"},
		// #7473 closed the CLI text renderers (showNATSourceRuleAll,
		// showNATSourceRuleSet, showNATSourceSummary). What remains is the
		// STRUCTURED half: a JSON or protobuf rule object cannot be fixed by
		// appending a line, it needs a not_installed field, which is a wire
		// surface change; and collectNATPoolMetrics is a third shape again, a
		// Prometheus gauge computed over rules including the disarmed ones.
		// #7473 closed the STRUCTURED half: the JSON and protobuf rule/pool
		// objects now carry `not_installed` / `not_installed_reason` from the
		// same composition the text renderers use.
		//
		// `collectNATPoolMetrics` REMAINS, deliberately. It is a Prometheus
		// gauge, so there is no object to carry a field: its remedy is to omit
		// the sample, which #7473's first half did for `xpf_nat_pool_used_ports`
		// — but the gate cannot see that, because it reaches the verdict only
		// transitively through `SourceNATPoolReportablePorts` and
		// `reachesPredicate` does not follow calls into pkg/config. Registering
		// that helper here WOULD drop the entry, and was rejected: it would
		// delete the guard for the annotation work this surface still owes.
		Unannotated: []string{
			"pkg/api/metrics_nat.go:collectNATPoolMetrics",
		},
		// #7473 is closed; retained deliberately per #8185 so
		// SourceNATPoolReportablePorts is not added to SurfacePredicates.
		Successor: "#7473 (closed; retained per #8185 — transitive SourceNATPoolReportablePorts)",
	},
	{
		Name:              familyDestinationNAT,
		Collections:       []string{"NAT.Destination"},
		BuilderPredicates: []string{"DestinationNATRuleExcludedReason"},
		// #7473: plus the exported composition the three surfaces share — see
		// the source family's note.
		SurfacePredicates: []string{"DestinationNATRuleExcludedReason", "DestinationNATRuleNotInstalledReason"},
		// #7473 closed the five CLI text renderers and then the structured
		// half; every destination render surface now consults the verdict.
		Unannotated: nil, // closed by #7473
	},
	{
		// #10490: StableZoneID collisions quarantine the later-sorting zone
		// from the userspace snapshot while cfg.Security.Zones still carries
		// the authored object. Scan both config-backed and compiled .ZoneIDs
		// surfaces (leading dot avoids false substring matches on unrelated
		// *SlottedZoneIDs counter-slot slices, #19566) so either
		// representation cannot silently lie.
		Name:              familySecurityZone,
		Collections:       []string{"Security.Zones", ".ZoneIDs"},
		BuilderPredicates: []string{"ZoneQuarantineExclusions"},
		// #19565: InterfaceZoneBindings composes ZoneQuarantineExclusionsForConfig
		// and ZoneQuarantineExcludedReason for the structured interface handlers
		// (gRPC GetInterfaces, REST /api/v1/interfaces, REST /api/v1/statistics/interfaces),
		// following the #7473 shared-composition rule.
		SurfacePredicates: []string{"ZoneQuarantineExclusions", "ZoneQuarantineExcludedReason", "InterfaceZoneBindings"},
		Unannotated:       nil, // every remaining census member is annotated or exempted above
	},
	{
		// #16556: an interface claimed by two zones is quarantined from
		// BOTH runtime zone maps (bound to neither, no XDP shim, fails
		// closed) while cfg.Security.Zones still lists it under each
		// claimant. The builder (authoredZoneRefs / InterfaceZoneMap via
		// pkg/dataplane/userspace) consults
		// ZoneInterfaceQuarantineExclusions; every renderer of a zone's
		// member list or an interface's zone must consult the same verdict
		// (per-member ZoneInterfaceQuarantineReason / Claimants) instead of
		// printing the authored claim as bound.
		Name:              familySecurityZoneInterface,
		Collections:       []string{"Security.Zones", ".ZoneIDs"},
		BuilderPredicates: []string{"ZoneInterfaceQuarantineExclusions"},
		SurfacePredicates: []string{"ZoneInterfaceQuarantineExclusions", "ZoneInterfaceQuarantineReason", "ZoneInterfaceQuarantineClaimants", "ZoneInterfaceQuarantineClaimantsForRows", "InterfaceZoneBindings"},
		// #19566: these three session-view/filter builders feed raw
		// zone.Interfaces into zoneIfaces (used by zoneDisplayIface /
		// soleZoneIface / zoneBindsIface) without consulting
		// ZoneInterfaceQuarantine*. Track them as unannotated rather than
		// hiding them in exemptRenderers.
		Unannotated: []string{
			"pkg/api/sessions.go:buildSessionView",
			"pkg/cli/session_filter.go:populateIfaceMaps",
			"pkg/grpcapi/server_sessions.go:buildSessionFilter",
		},
		Successor: "#19566 follow-up (session zoneIfaces duplicate-membership quarantine)",
	},
}

// dropPredicateName matches the naming family the repo uses for a shared
// fail-closed verdict. The convention is what makes the population
// enumerable, so the gate enforces it rather than trusting it: a builder
// exclusion spelled outside this family has no row and no test.
//
// #7357 added the `*Exclusions` shape, and it is a WIDENING of what this gate
// sees rather than a loosening. Every name matched before is still matched; a
// builder call to a new `*Exclusions` function now also REQUIRES a registry
// row, where previously it would have passed unseen.
//
// The shape exists because one verdict in the static-route family is
// ORDER-DEPENDENT — whether a next-table route falls outside the kernel's
// capped ip-rule window depends on how many eligible routes precede it — so it
// cannot be a `func(x) string` over a single object. A whole-config walk
// returning a per-object map is the only form that can express it, and the
// alternative was to implement the window TWICE (once in the builder's loop,
// once for the renderer) and bind the pair with a test. One implementation the
// gate can see beats two implementations it cannot.
var dropPredicateName = regexp.MustCompile(`(?:Excluded|Unusable|Disarmed)Reason$|Exclusions$|Unsupported$|Undefined$`)

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// TestEveryBuilderDropPredicateIsRegistered6534 is the anti-recurrence gate.
//
// It asserts EXACT equality between the drop predicates pkg/dataplane/userspace
// actually calls and the union of the registry's BuilderPredicates. A new
// fail-closed exclusion wired into the builder therefore cannot land without a
// registry row, and the row forces its author to declare which surfaces render
// the object — which is the step every previous instance of this bug skipped.
//
// Equality, not containment, on purpose: containment would let a row rot in
// place after its predicate was deleted, and a registry describing a predicate
// that no longer exists is worse than no registry, because the family it claims
// to cover would read as covered.
func TestEveryBuilderDropPredicateIsRegistered6534(t *testing.T) {
	pkgs := parsePackage(t, builderPkg)
	called := map[string]bool{}
	for _, fn := range pkgs.order {
		for _, sym := range configCallsIn(pkgs.fset, pkgs.funcs[fn].fd) {
			if dropPredicateName.MatchString(sym) {
				called[sym] = true
			}
		}
	}
	// Non-vacuity. A scan that parsed nothing, or a regexp that stopped
	// matching, would otherwise report an empty set that trivially equals an
	// empty registry and read as "no drift".
	if len(pkgs.order) < 100 {
		t.Fatalf("scan of %s found only %d functions; the gate is not reading the "+
			"builder it claims to audit", builderPkg, len(pkgs.order))
	}
	if len(called) == 0 {
		t.Fatalf("scan of %s found ZERO drop predicates. Either every fail-closed "+
			"exclusion stopped using a shared pkg/config verdict, or "+
			"dropPredicateName no longer matches the naming convention. Both are "+
			"a broken gate, not a clean tree.", builderPkg)
	}

	registered := map[string]bool{}
	for _, f := range families {
		for _, p := range f.BuilderPredicates {
			registered[p] = true
		}
	}

	for _, sym := range sortedKeys(called) {
		if !registered[sym] {
			t.Errorf("pkg/dataplane/userspace calls config.%s to decide a "+
				"fail-closed exclusion, but no #6534 registry row covers it.\n"+
				"Add a family to `families` naming the config collection it "+
				"drops and the surfaces that render it — otherwise the object "+
				"keeps rendering from config as though the dataplane installed "+
				"it, which is the entire defect #6534 exists for.", sym)
		}
	}
	for _, sym := range sortedKeys(registered) {
		if !called[sym] {
			t.Errorf("#6534 registry declares config.%s as a builder drop "+
				"predicate, but no non-test file in %s calls it. Either the "+
				"builder stopped consulting the shared verdict (the two halves "+
				"can now disagree) or the row is stale and must be removed.",
				sym, builderPkg)
		}
	}
}

// TestEveryFamilyHasABuilderAndASurfaceCaller6534 is EXISTENCE closure: the
// weak half, asserted because its absence is unambiguous. A family whose
// predicate no surface consults at all is a builder that knows the object is
// disarmed and an operator who is never told.
//
// This is deliberately NOT the property the class needs — see
// TestSurfaceAnnotationCensusIsExact6534 for guardedness — and it is stated
// separately so a reader cannot mistake one for the other.
func TestEveryFamilyHasABuilderAndASurfaceCaller6534(t *testing.T) {
	builder := parsePackage(t, builderPkg)
	for _, f := range families {
		for _, p := range f.BuilderPredicates {
			if !packageCallsPredicate(builder, p) {
				t.Errorf("%s: no non-test file in %s calls config.%s",
					f.Name, builderPkg, p)
			}
		}
		found := ""
		for _, dir := range surfacePkgs {
			pkg := parsePackage(t, dir)
			for _, p := range f.SurfacePredicates {
				if packageCallsPredicate(pkg, p) {
					found = dir + " -> config." + p
				}
			}
		}
		if found == "" {
			t.Errorf("%s: the builder consults a drop verdict for this object "+
				"and NO surface package does. Every render of a dropped %s is a "+
				"lie the operator has no way to detect.", f.Name, f.Name)
		} else {
			t.Logf("%s: surface caller %s", f.Name, found)
		}
	}
}

// TestSurfaceAnnotationCensusIsExact6534 is GUARDEDNESS closure, and it is the
// test that would have caught cli.showForwardingOptions.
//
// For every family it enumerates the render functions across all surface
// packages — a function that iterates the family's config collection itself
// or through a registered same-package collection reader — and partitions
// them by whether they reach one of the family's surface predicates, directly
// or through a same-package helper. The unannotated partition must equal the
// registry's declared census EXACTLY.
//
// Both directions matter and they fail for opposite reasons:
//
//   - an unlisted unannotated renderer is a NEW instance of #6534;
//   - a listed renderer that now annotates means the census is describing a
//     defect that no longer exists, which is how a deferral list quietly
//     becomes a permanent allowlist.
func TestSurfaceAnnotationCensusIsExact6534(t *testing.T) {
	for _, f := range families {
		t.Run(strings.ReplaceAll(f.Name, " ", "_"), func(t *testing.T) {
			var population, unannotated []string
			for _, dir := range surfacePkgs {
				pkg := parsePackage(t, dir)
				for _, key := range pkg.order {
					id, member, annotated := surfaceEntry(pkg, key, dir, f)
					if !member {
						continue
					}
					population = append(population, id)
					if !annotated {
						unannotated = append(unannotated, id)
					}
				}
			}
			sort.Strings(population)
			sort.Strings(unannotated)
			// #17710: the API detail renderer iterates zone-derived interface
			// names returned by exempt helpers, so direct-range admission used
			// to omit it entirely. Keep it an explicit census member: deleting
			// its ZoneQuarantineExcludedReason call must be visible as an
			// unannotated renderer, not disappear behind helper exemptions.
			if f.Name == familySecurityZone &&
				!contains(population, "pkg/api/interfaces.go:writeInterfacesDetail") {
				t.Errorf("security-zone census omitted pkg/api/interfaces.go:writeInterfacesDetail; " +
					"its config collection is reached through interfaceZoneMap/allInterfaceNames")
			}

			for _, w := range f.Unannotated {
				if !contains(unannotated, w) {
					if !contains(population, w) {
						t.Errorf("%s: census names %s but no such render function "+
							"was found. It was renamed, moved or deleted; update "+
							"the census so it keeps describing the tree.", f.Name, w)
						continue
					}
					t.Errorf("%s: census names %s as unannotated, but it now "+
						"consults the drop verdict. Remove it from the census — "+
						"a list of known-lying surfaces that outlives the lie is "+
						"an allowlist, and the next unannotated renderer would "+
						"hide inside it.", f.Name, w)
				}
			}
			for _, actual := range unannotated {
				if !contains(f.Unannotated, actual) {
					t.Errorf("%s: renderer %s is unexpectedly unannotated; "+
						"add it to the exact census or annotate the surface",
						f.Name, actual)
				}
			}
			if len(unannotated) > 0 && f.Successor == "" {
				t.Errorf("%s: %d render functions still do not annotate and the "+
					"registry names no successor issue tracking them: %v",
					f.Name, len(unannotated), unannotated)
			}
			t.Logf("%s: %d render functions, %d annotated, %d not (%s)",
				f.Name, len(population), len(population)-len(unannotated),
				len(unannotated), f.Successor)
		})
	}
}

// surfaceEntry applies the admission, exemption, and annotation rules shared
// by the production census and focused mutation regressions. Indirect reads
// are followed only through the explicitly registered same-package collection
// readers, limiting false collection matches.
func surfaceEntry(p *parsedPkg, key, dir string, f family) (id string, member, annotated bool) {
	return surfaceEntryWithExemptions(p, key, dir, f, exemptRenderers)
}

func surfaceEntryWithExemptions(p *parsedPkg, key, dir string, f family, exemptions map[rendererExemptionKey]string) (id string, member, annotated bool) {
	rec := p.funcs[key]
	if rec == nil || !rangesOverAnyIncludingCollectionHelpers(p, key, f.Collections) {
		return "", false, false
	}
	id = dir + "/" + filepath.Base(rec.file) + ":" + rec.fd.Name.Name
	if _, ok := exemptions[rendererExemptionKey{renderer: id, family: f.Name}]; ok {
		return id, false, false
	}
	return id, true, reachesPredicate(p, key, f.SurfacePredicates, 3, map[string]bool{})
}

type surfaceFnRef struct {
	pkg *parsedPkg
	key string
}

func sortedExemptionKeys(m map[rendererExemptionKey]string) []rendererExemptionKey {
	out := make([]rendererExemptionKey, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].family != out[j].family {
			return out[i].family < out[j].family
		}
		return out[i].renderer < out[j].renderer
	})
	return out
}

// auditExemptions validates every (renderer, family) exemption and every
// collectionReaderHelpers entry against the live AST of surfacePkgs.
// Every failure string describes a stale, unknown, non-member, or already-
// annotated exemption so expired entries fail loudly instead of lingering
// silently (#19566).
func auditExemptions(
	pkgs map[string]*parsedPkg,
	fams []family,
	exemptions map[rendererExemptionKey]string,
	helpers map[string]bool,
) []string {
	famByName := make(map[string]family, len(fams))
	for _, f := range fams {
		famByName[f.Name] = f
	}
	fnLookup := map[string][]surfaceFnRef{}
	for _, dir := range sortedKeys(pkgs) {
		pkg := pkgs[dir]
		for _, key := range pkg.order {
			rec := pkg.funcs[key]
			id := dir + "/" + filepath.Base(rec.file) + ":" + rec.fd.Name.Name
			fnLookup[id] = append(fnLookup[id], surfaceFnRef{pkg: pkg, key: key})
		}
	}

	var errs []string
	for _, k := range sortedExemptionKeys(exemptions) {
		reason := exemptions[k]
		if strings.TrimSpace(reason) == "" {
			errs = append(errs, fmt.Sprintf(
				"exemptRenderers entry (%s, %q) has an empty reason",
				k.renderer, k.family))
		}
		fam, famOK := famByName[k.family]
		if !famOK {
			errs = append(errs, fmt.Sprintf(
				"exemptRenderers names unknown family %q for %s (%q)",
				k.family, k.renderer, reason))
			continue
		}
		refs := fnLookup[k.renderer]
		if len(refs) == 0 {
			errs = append(errs, fmt.Sprintf(
				"exemptRenderers names (%s, %q) (%q) but no such function exists",
				k.renderer, k.family, reason))
			continue
		}
		if len(refs) > 1 {
			errs = append(errs, fmt.Sprintf(
				"exemptRenderers names (%s, %q) (%q) which matches %d same-file declarations; disambiguate instead of exempting an ambiguous symbol",
				k.renderer, k.family, reason, len(refs)))
			continue
		}
		ref := refs[0]
		if !rangesOverAnyWithCollectionHelpers(ref.pkg, ref.key, fam.Collections, helpers) {
			errs = append(errs, fmt.Sprintf(
				"exemptRenderers entry (%s, %q) (%q) is stale: function does not iterate any %s collection (%v); remove it",
				k.renderer, k.family, reason, fam.Name, fam.Collections))
			continue
		}
		if reachesPredicateWithHelpers(ref.pkg, ref.key, fam.SurfacePredicates, 3, map[string]bool{}, helpers) {
			errs = append(errs, fmt.Sprintf(
				"exemptRenderers entry (%s, %q) (%q) is expired: function already reaches a %s surface predicate; remove it so regressions cannot hide behind the exemption",
				k.renderer, k.family, reason, fam.Name))
		}
	}

	for _, id := range sortedKeys(helpers) {
		if !helpers[id] {
			errs = append(errs, fmt.Sprintf(
				"collectionReaderHelpers sets %s to false; remove dead entry instead of disabling it in place", id))
			continue
		}
		refs := fnLookup[id]
		if len(refs) == 0 {
			errs = append(errs, fmt.Sprintf(
				"collectionReaderHelpers names %s but no such function exists", id))
			continue
		}
		if len(refs) > 1 {
			errs = append(errs, fmt.Sprintf(
				"collectionReaderHelpers names %s which matches %d same-file declarations; collection readers must be unambiguous package-level functions",
				id, len(refs)))
			continue
		}
		ref := refs[0]
		if ref.pkg.funcs[ref.key].fd.Recv != nil {
			errs = append(errs, fmt.Sprintf(
				"collectionReaderHelpers names %s which is a method (has receiver); collectionReaderHelpers only follows package-level calls via samePackageCalleeNames", id))
			continue
		}
		matchedAny := false
		for _, f := range fams {
			if !rangesOverAny(ref.pkg.fset, ref.pkg.funcs[ref.key].fd, f.Collections) {
				continue
			}
			matchedAny = true
			if reachesPredicateWithHelpers(ref.pkg, ref.key, f.SurfacePredicates, 3, map[string]bool{}, helpers) {
				errs = append(errs, fmt.Sprintf(
					"collectionReaderHelpers names %s, which already reaches a %s surface predicate; an annotated helper would mask unannotated callers (#17710/#19566)",
					id, f.Name))
				continue
			}
			if _, ok := exemptions[rendererExemptionKey{renderer: id, family: f.Name}]; !ok {
				errs = append(errs, fmt.Sprintf(
					"collectionReaderHelpers names %s, which ranges %s, but has no (%s, %q) entry in exemptRenderers",
					id, f.Name, id, f.Name))
			}
		}
		if !matchedAny {
			errs = append(errs, fmt.Sprintf(
				"collectionReaderHelpers names %s, but it ranges no registered family's collections", id))
		}
	}
	return errs
}

// TestExemptionsNameRealRenderers6534 keeps the exemption table from outliving
// what it exempts. Every (renderer, family) entry must name an existing family
// and function that still iterates that family's collections and is not yet
// annotated; stale or already-fixed entries fail loudly (#19566).
func TestExemptionsNameRealRenderers6534(t *testing.T) {
	pkgs := make(map[string]*parsedPkg, len(surfacePkgs))
	seen := map[string]bool{}
	for _, dir := range surfacePkgs {
		pkg := parsePackage(t, dir)
		pkgs[dir] = pkg
		for _, key := range pkg.order {
			rec := pkg.funcs[key]
			seen[dir+"/"+filepath.Base(rec.file)+":"+rec.fd.Name.Name] = true
		}
	}
	if len(seen) < 200 {
		t.Fatalf("surface scan found only %d functions across %v; the gate is "+
			"not reading the packages it claims to audit", len(seen), surfacePkgs)
	}
	for _, errMsg := range auditExemptions(pkgs, families, exemptRenderers, collectionReaderHelpers) {
		t.Error(errMsg)
	}
}

// ---------------------------------------------------------------------------
// Source scanning
//
// Every parse discards comments (parser.ParseFile with mode 0), so no
// assertion in this file can be satisfied by prose — including the prose in
// this file. The gate keys on call expressions and range expressions only.
// ---------------------------------------------------------------------------

type fnRec struct {
	fd   *ast.FuncDecl
	file string
}

type parsedPkg struct {
	dir   string
	fset  *token.FileSet
	funcs map[string]*fnRec
	order []string
}

var pkgCache = map[string]*parsedPkg{}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, self, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller(0) failed; cannot locate the repository root")
	}
	return filepath.Dir(filepath.Dir(filepath.Dir(self)))
}

func parsePackage(t *testing.T, dir string) *parsedPkg {
	t.Helper()
	if p, ok := pkgCache[dir]; ok {
		return p
	}
	files, err := filepath.Glob(filepath.Join(repoRoot(t), dir, "*.go"))
	if err != nil {
		t.Fatalf("glob %s: %v", dir, err)
	}
	if len(files) == 0 {
		t.Fatalf("no Go files under %s — the gate's package list is stale", dir)
	}
	sort.Strings(files)
	p := &parsedPkg{dir: dir, fset: token.NewFileSet(), funcs: map[string]*fnRec{}}
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(p.fset, path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			key := fd.Name.Name
			if _, dup := p.funcs[key]; dup {
				key = fmt.Sprintf("%s#%d", fd.Name.Name, len(p.order))
			}
			p.funcs[key] = &fnRec{fd: fd, file: path}
			p.order = append(p.order, key)
		}
	}
	pkgCache[dir] = p
	return p
}

// configCallsIn returns the `config.X` selector names called in fd.
func configCallsIn(fset *token.FileSet, fd *ast.FuncDecl) []string {
	var out []string
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		ce, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		se, ok := ce.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := se.X.(*ast.Ident); ok && id.Name == "config" {
			out = append(out, se.Sel.Name)
		}
		return true
	})
	return out
}

func packageCallsPredicate(p *parsedPkg, pred string) bool {
	for _, key := range p.order {
		for _, sym := range configCallsIn(p.fset, p.funcs[key].fd) {
			if sym == pred {
				return true
			}
		}
		// A package may declare the predicate itself (pkg/config) or call it
		// unqualified from within that package.
		if callsUnqualified(p.funcs[key].fd, pred) {
			return true
		}
	}
	return false
}

func callsUnqualified(fd *ast.FuncDecl, name string) bool {
	found := false
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		ce, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if id, ok := ce.Fun.(*ast.Ident); ok && id.Name == name {
			found = true
		}
		return true
	})
	return found
}

// reachesPredicate reports whether fn, or a same-package function it calls
// within `depth` hops, consults one of preds. The hop budget exists because
// both shared formatters delegate the verdict to a private helper
// (natshow.staticRuleNotInstalledReason, format.noteUninstalledCoSEntries); a
// direct-call-only check would report those correct renderers as lying.
// Calls into registered collectionReaderHelpers are NOT traversed so an
// internal reader helper can never credit a caller as annotated (#17710/#19566).
func reachesPredicate(p *parsedPkg, key string, preds []string, depth int, seen map[string]bool) bool {
	return reachesPredicateWithHelpers(p, key, preds, depth, seen, collectionReaderHelpers)
}

func reachesPredicateWithHelpers(p *parsedPkg, key string, preds []string, depth int, _ map[string]bool, skipHelpers map[string]bool) bool {
	bestDepth := make(map[string]int)
	return reachesPredicateAtDepth(p, key, preds, depth, bestDepth, skipHelpers)
}

func reachesPredicateAtDepth(p *parsedPkg, key string, preds []string, depth int, bestDepth map[string]int, skipHelpers map[string]bool) bool {
	if depth < 0 {
		return false
	}
	// #20877: track the greatest remaining hop budget explored for each
	// function so a deeper/longer branch exhausting budget at a shared helper
	// cannot block a later shorter branch with remaining hops.
	if prev, ok := bestDepth[key]; ok && prev >= depth {
		return false
	}
	bestDepth[key] = depth
	rec := p.funcs[key]
	if rec == nil {
		return false
	}
	for _, sym := range configCallsIn(p.fset, rec.fd) {
		for _, pred := range preds {
			if sym == pred {
				return true
			}
		}
	}
	for _, pred := range preds {
		if callsUnqualified(rec.fd, pred) {
			return true
		}
	}
	for _, calleeKey := range localCalleeKeys(p, rec.fd) {
		if cRec := p.funcs[calleeKey]; cRec != nil {
			cID := p.dir + "/" + filepath.Base(cRec.file) + ":" + cRec.fd.Name.Name
			if skipHelpers[cID] {
				continue
			}
		}
		if reachesPredicateAtDepth(p, calleeKey, preds, depth-1, bestDepth, skipHelpers) {
			return true
		}
	}
	return false
}

func funcReceiverInfo(fd *ast.FuncDecl) (paramName, typeName string) {
	if fd == nil || fd.Recv == nil || len(fd.Recv.List) == 0 {
		return "", ""
	}
	field := fd.Recv.List[0]
	if len(field.Names) > 0 && field.Names[0] != nil {
		paramName = field.Names[0].Name
	}
	expr := field.Type
	for {
		switch t := expr.(type) {
		case *ast.StarExpr:
			expr = t.X
		case *ast.IndexExpr:
			expr = t.X
		case *ast.IndexListExpr:
			expr = t.X
		case *ast.Ident:
			return paramName, t.Name
		default:
			return paramName, ""
		}
	}
}

// localCalleeKeys returns the exact p.funcs keys for provably same-package
// calls inside fd (#20874):
//   - unqualified `Foo(...)` resolves only to a package-level function (no
//     receiver) declared in p;
//   - receiver-scoped `r.Bar(...)` where `r` is fd's own receiver parameter
//     resolves only to a method named `Bar` declared on that exact receiver
//     type in p.
//
// Imported-package selectors (e.g. `other.Format()`) and methods on unrelated
// receiver types are never collapsed to bare names, preventing false
// annotation credit on name collisions.
func localCalleeKeys(p *parsedPkg, fd *ast.FuncDecl) []string {
	recvParam, recvType := funcReceiverInfo(fd)
	funcByName := make(map[string]string, len(p.funcs))
	methodByRecv := make(map[string]map[string]string)
	for k, rec := range p.funcs {
		if rec == nil || rec.fd == nil {
			continue
		}
		_, rt := funcReceiverInfo(rec.fd)
		if rt == "" {
			funcByName[rec.fd.Name.Name] = k
		} else {
			if methodByRecv[rt] == nil {
				methodByRecv[rt] = make(map[string]string)
			}
			methodByRecv[rt][rec.fd.Name.Name] = k
		}
	}
	var out []string
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		ce, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch f := ce.Fun.(type) {
		case *ast.Ident:
			if k, ok := funcByName[f.Name]; ok {
				out = append(out, k)
			}
		case *ast.SelectorExpr:
			if recvParam == "" || recvType == "" {
				return true
			}
			if id, ok := f.X.(*ast.Ident); ok && id.Name == recvParam {
				if k, ok := methodByRecv[recvType][f.Sel.Name]; ok {
					out = append(out, k)
				}
			}
		}
		return true
	})
	return out
}

// rangesOverAny reports whether fd iterates a collection named by any of subs,
// after expanding local aliases: `pm := cfg.ForwardingOptions.PortMirroring`
// followed by `for ... range pm.Instances` must match "PortMirroring.Instances".
func rangesOverAny(fset *token.FileSet, fd *ast.FuncDecl, subs []string) bool {
	alias := map[string]string{}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
			return true
		}
		id, ok := as.Lhs[0].(*ast.Ident)
		if !ok || id.Name == "_" {
			return true
		}
		if _, dup := alias[id.Name]; dup {
			return true // first binding wins; a rebound name is ambiguous
		}
		rhs := exprString(fset, as.Rhs[0])
		// A self-referential binding (x := f(x), x = append(x, ...)) would
		// make the substitution loop grow the string without converging.
		if regexp.MustCompile(`\b` + regexp.QuoteMeta(id.Name) + `\b`).MatchString(rhs) {
			return true
		}
		alias[id.Name] = rhs
		return true
	})
	// Substitution is global, not prefix-only: the shared CoS formatter ranges
	// over `sortedMapKeys(cos.DSCPClassifiers)`, so the alias sits INSIDE a
	// call expression and a prefix-anchored expansion would miss it — and miss
	// it silently, reporting the family as having no renderers at all.
	expand := func(s string) string {
		for i := 0; i < 4; i++ {
			changed := false
			for _, v := range sortedKeys(alias) {
				re := regexp.MustCompile(`\b` + regexp.QuoteMeta(v) + `\.`)
				if next := re.ReplaceAllString(s, alias[v]+"."); next != s {
					s = next
					changed = true
				}
			}
			if !changed {
				break
			}
		}
		return strings.ReplaceAll(strings.ReplaceAll(s, "&", ""), "*", "")
	}
	found := false
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		rs, ok := n.(*ast.RangeStmt)
		if !ok {
			return true
		}
		s := expand(exprString(fset, rs.X))
		for _, sub := range subs {
			if strings.Contains(s, sub) {
				found = true
			}
		}
		return true
	})
	return found
}

// collectionReaderHelpers lists the package-local collection builders whose
// callers are renderer consumers even though the helper itself is exempt from
// enforcement rendering. The list is explicit: walking every call edge would
// misclassify unrelated functions that transitively call a generic helper.
var collectionReaderHelpers = map[string]bool{
	"pkg/api/api.go:allInterfaceNames":                true,
	"pkg/api/api.go:interfaceZoneMap":                 true,
	"pkg/grpcapi/server_helpers.go:allInterfaceNames": true,
}

// rangesOverAnyIncludingCollectionHelpers reports whether fd directly ranges
// a tracked collection or calls one of the explicitly registered collection
// readers above. This closes the #17710 gap without treating every transitive
// collection read as a renderer.
func rangesOverAnyIncludingCollectionHelpers(p *parsedPkg, key string, subs []string) bool {
	return rangesOverAnyWithCollectionHelpers(p, key, subs, collectionReaderHelpers)
}

func rangesOverAnyWithCollectionHelpers(p *parsedPkg, key string, subs []string, helpers map[string]bool) bool {
	rec := p.funcs[key]
	if rec == nil {
		return false
	}
	if rangesOverAny(p.fset, rec.fd, subs) {
		return true
	}
	for _, callee := range samePackageCalleeNames(p, rec.fd) {
		helper := p.funcs[callee]
		if helper == nil {
			continue
		}
		helperID := p.dir + "/" + filepath.Base(helper.file) + ":" + helper.fd.Name.Name
		if helpers[helperID] && rangesOverAny(p.fset, helper.fd, subs) {
			return true
		}
	}
	return false
}

// samePackageCalleeNames returns direct calls to functions declared in p.
// Selector calls are methods or imported-package functions and cannot be
// resolved safely by name alone, so this collection-reach scan excludes them.
func samePackageCalleeNames(p *parsedPkg, fd *ast.FuncDecl) []string {
	var out []string
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		id, ok := call.Fun.(*ast.Ident)
		if ok && p.funcs[id.Name] != nil {
			out = append(out, id.Name)
		}
		return true
	})
	return out
}

func exprString(fset *token.FileSet, e ast.Expr) string {
	var b bytes.Buffer
	if err := printer.Fprint(&b, fset, e); err != nil {
		return ""
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func contains(hay []string, needle string) bool {
	for _, h := range hay {
		if h == needle {
			return true
		}
	}
	return false
}
