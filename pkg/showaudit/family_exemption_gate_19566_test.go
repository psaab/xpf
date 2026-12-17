package showaudit

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

func familyByName19566(t *testing.T, name string) family {
	t.Helper()
	for _, f := range families {
		if f.Name == name {
			return f
		}
	}
	t.Fatalf("family %q not found in families registry", name)
	return family{}
}

func allSurfacePkgs19566(t *testing.T) map[string]*parsedPkg {
	t.Helper()
	pkgs := make(map[string]*parsedPkg, len(surfacePkgs))
	for _, dir := range surfacePkgs {
		pkgs[dir] = parsePackage(t, dir)
	}
	return pkgs
}

func parseSyntheticPkg19566(t *testing.T, dir, filename, src string) *parsedPkg {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, src, 0)
	if err != nil {
		t.Fatalf("parse synthetic %s/%s: %v", dir, filename, err)
	}
	p := &parsedPkg{dir: dir, fset: fset, funcs: map[string]*fnRec{}}
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		key := fd.Name.Name
		if _, dup := p.funcs[key]; dup {
			key = fmt.Sprintf("%s#%d", fd.Name.Name, len(p.order))
		}
		p.funcs[key] = &fnRec{fd: fd, file: filename}
		p.order = append(p.order, key)
	}
	return p
}

// stripCallsInMemory19566 re-parses rec.file into a fresh AST, rewrites every
// call whose identifier or selector name matches any entry in callNames to a
// benign dummy call, and returns a shallow-copied parsedPkg with only key
// replaced. No file on disk is touched.
func stripCallsInMemory19566(t *testing.T, pkg *parsedPkg, key string, callNames ...string) *parsedPkg {
	t.Helper()
	rec := pkg.funcs[key]
	if rec == nil {
		t.Fatalf("%s no longer declares %s", pkg.dir, key)
	}
	src, err := os.ReadFile(rec.file)
	if err != nil {
		t.Fatalf("read %s: %v", rec.file, err)
	}
	fileAST, err := parser.ParseFile(pkg.fset, rec.file, src, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", rec.file, err)
	}
	var target *ast.FuncDecl
	for _, decl := range fileAST.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if ok && fd.Name.Name == rec.fd.Name.Name && fd.Body != nil {
			target = fd
			break
		}
	}
	if target == nil {
		t.Fatalf("re-parsed %s no longer contains %s", rec.file, rec.fd.Name.Name)
	}
	replaced := 0
	ast.Inspect(target.Body, func(n ast.Node) bool {
		ce, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fn := ce.Fun.(type) {
		case *ast.Ident:
			if contains(callNames, fn.Name) {
				ce.Fun = ast.NewIdent("__stripped_predicate__")
				replaced++
			}
		case *ast.SelectorExpr:
			if contains(callNames, fn.Sel.Name) {
				ce.Fun = ast.NewIdent("__stripped_predicate__")
				replaced++
			}
		}
		return true
	})
	if replaced == 0 {
		t.Fatalf("control failed: %s:%s contained none of %v to strip",
			rec.file, key, callNames)
	}

	mutated := &parsedPkg{
		dir:   pkg.dir,
		fset:  pkg.fset,
		funcs: make(map[string]*fnRec, len(pkg.funcs)),
		order: append([]string(nil), pkg.order...),
	}
	for k, v := range pkg.funcs {
		mutated.funcs[k] = v
	}
	mutated.funcs[key] = &fnRec{fd: target, file: rec.file}
	return mutated
}

// #19566: exemptRenderers MUST be keyed by (renderer, family). A zone-family
// exemption must never hide a renderer from an unrelated family, and retired
// exemptions on GetZones / zonesHandler must stay gone so reverting either
// quarantine check reds the census.
func TestExemptionsScopedByFamilyDoesNotMaskOtherFamilies19566(t *testing.T) {
	t.Run("synthetic_exemption_exempts_own_family_but_not_other_family", func(t *testing.T) {
		apiPkg := parsePackage(t, "pkg/api")
		zoneFam := familyByName19566(t, familySecurityZone)
		ifaceFam := familyByName19566(t, familySecurityZoneInterface)
		const zoneID = "pkg/api/metrics_counters.go:collectZoneCounters"

		// Positive scoped-exemption control: exempting (collectZoneCounters,
		// familySecurityZone) suppresses ONLY familySecurityZone while
		// familySecurityZoneInterface still admits it as unannotated.
		zoneOnly := map[rendererExemptionKey]string{
			{renderer: zoneID, family: familySecurityZone}: "synthetic zone-only exemption",
		}
		gotID, member, annotated := surfaceEntryWithExemptions(apiPkg, "collectZoneCounters", "pkg/api", zoneFam, zoneOnly)
		if gotID != zoneID || member || annotated {
			t.Fatalf("scoped exemption failed to suppress %s in its own family %s: got (id=%q, member=%v, annotated=%v), want (%q, false, false)",
				zoneID, zoneFam.Name, gotID, member, annotated, zoneID)
		}
		gotID, member, annotated = surfaceEntryWithExemptions(apiPkg, "collectZoneCounters", "pkg/api", ifaceFam, zoneOnly)
		if gotID != zoneID || !member || annotated {
			t.Fatalf("scoped exemption for %s unexpectedly masked %s in %s: got (id=%q, member=%v, annotated=%v), want (%q, true, false)",
				zoneFam.Name, zoneID, ifaceFam.Name, gotID, member, annotated, zoneID)
		}

		// Cross-family isolation: a zone exemption on showNATSourceSummary
		// never masks it from source NAT.
		cliPkg := parsePackage(t, "pkg/cli")
		srcNAT := familyByName19566(t, familySourceNAT)
		const natID = "pkg/cli/cli_show_nat.go:showNATSourceSummary"
		natZoneExempt := map[rendererExemptionKey]string{
			{renderer: natID, family: familySecurityZoneInterface}: "synthetic zone-only exemption",
		}
		gotID, member, annotated = surfaceEntryWithExemptions(cliPkg, "showNATSourceSummary", "pkg/cli", srcNAT, natZoneExempt)
		if gotID != natID || !member || !annotated {
			t.Fatalf("zone-only exemption masked %s from %s: got (id=%q, member=%v, annotated=%v), want (%q, true, true)",
				natID, srcNAT.Name, gotID, member, annotated, natID)
		}
	})

	t.Run("production_zone_interface_exemption_does_not_mask_security_zone", func(t *testing.T) {
		pkg := parsePackage(t, "pkg/api")
		zoneFam := familyByName19566(t, familySecurityZone)
		ifaceFam := familyByName19566(t, familySecurityZoneInterface)
		const key = "collectZoneCounters"
		const id = "pkg/api/metrics_counters.go:collectZoneCounters"

		// Exempt in duplicate-membership family...
		if gotID, member, _ := surfaceEntry(pkg, key, "pkg/api", ifaceFam); gotID != id || member {
			t.Fatalf("control: %s must be exempt in %s: got (id=%q, member=%v)", id, ifaceFam.Name, gotID, member)
		}
		// ...but still admitted and annotated in security-zone family.
		if gotID, member, annotated := surfaceEntry(pkg, key, "pkg/api", zoneFam); gotID != id || !member || !annotated {
			t.Fatalf("%s must remain an annotated member of %s despite its %s exemption: got (id=%q, member=%v, annotated=%v)",
				id, zoneFam.Name, ifaceFam.Name, gotID, member, annotated)
		}
		// Fail-on-revert: stripping its zone quarantine check reds security zone.
		mutated := stripCallsInMemory19566(t, pkg, key, "ZoneQuarantineExcludedReason")
		if gotID, member, annotated := surfaceEntry(mutated, key, "pkg/api", zoneFam); gotID != id || !member || annotated {
			t.Fatalf("stripping ZoneQuarantineExcludedReason from %s did not red %s: got (id=%q, member=%v, annotated=%v)",
				id, zoneFam.Name, gotID, member, annotated)
		}
	})

	t.Run("GetZones_and_zonesHandler_are_guarded_in_both_zone_families", func(t *testing.T) {
		zoneFam := familyByName19566(t, familySecurityZone)
		ifaceFam := familyByName19566(t, familySecurityZoneInterface)
		cases := []struct {
			dir string
			key string
			id  string
		}{
			{dir: "pkg/grpcapi", key: "GetZones", id: "pkg/grpcapi/server_show_zones.go:GetZones"},
			{dir: "pkg/api", key: "zonesHandler", id: "pkg/api/security.go:zonesHandler"},
		}
		for _, tc := range cases {
			pkg := parsePackage(t, tc.dir)
			for _, fam := range []family{zoneFam, ifaceFam} {
				if _, ok := exemptRenderers[rendererExemptionKey{renderer: tc.id, family: fam.Name}]; ok {
					t.Fatalf("%s must not be exempted in %s (#19566)", tc.id, fam.Name)
				}
				if gotID, member, annotated := surfaceEntry(pkg, tc.key, tc.dir, fam); gotID != tc.id || !member || !annotated {
					t.Fatalf("%s must be an annotated member of %s: got (id=%q, member=%v, annotated=%v)",
						tc.id, fam.Name, gotID, member, annotated)
				}
			}
			// Fail-on-revert for security zone quarantine.
			mutZone := stripCallsInMemory19566(t, pkg, tc.key, "ZoneQuarantineExclusions")
			if gotID, member, annotated := surfaceEntry(mutZone, tc.key, tc.dir, zoneFam); gotID != tc.id || !member || annotated {
				t.Fatalf("stripping ZoneQuarantineExclusions from %s did not red %s: got (id=%q, member=%v, annotated=%v)",
					tc.id, zoneFam.Name, gotID, member, annotated)
			}
			// Fail-on-revert for duplicate-membership quarantine.
			mutIface := stripCallsInMemory19566(t, pkg, tc.key, "ZoneInterfaceQuarantineReason")
			if gotID, member, annotated := surfaceEntry(mutIface, tc.key, tc.dir, ifaceFam); gotID != tc.id || !member || annotated {
				t.Fatalf("stripping ZoneInterfaceQuarantineReason from %s did not red %s: got (id=%q, member=%v, annotated=%v)",
					tc.id, ifaceFam.Name, gotID, member, annotated)
			}
		}
	})

	t.Run("session_zoneIfaces_builders_tracked_unannotated_not_exempted", func(t *testing.T) {
		zoneFam := familyByName19566(t, familySecurityZone)
		ifaceFam := familyByName19566(t, familySecurityZoneInterface)
		cases := []struct {
			dir string
			key string
			id  string
		}{
			{dir: "pkg/api", key: "buildSessionView", id: "pkg/api/sessions.go:buildSessionView"},
			{dir: "pkg/cli", key: "populateIfaceMaps", id: "pkg/cli/session_filter.go:populateIfaceMaps"},
			{dir: "pkg/grpcapi", key: "buildSessionFilter", id: "pkg/grpcapi/server_sessions.go:buildSessionFilter"},
		}
		for _, tc := range cases {
			pkg := parsePackage(t, tc.dir)
			for _, fam := range []family{zoneFam, ifaceFam} {
				if _, ok := exemptRenderers[rendererExemptionKey{renderer: tc.id, family: fam.Name}]; ok {
					t.Fatalf("%s must not be exempted in %s (#19566)", tc.id, fam.Name)
				}
			}
			if gotID, member, annotated := surfaceEntry(pkg, tc.key, tc.dir, zoneFam); gotID != tc.id || !member || !annotated {
				t.Fatalf("%s must be an annotated member of %s: got (id=%q, member=%v, annotated=%v)",
					tc.id, zoneFam.Name, gotID, member, annotated)
			}
			if gotID, member, annotated := surfaceEntry(pkg, tc.key, tc.dir, ifaceFam); gotID != tc.id || !member || annotated {
				t.Fatalf("%s must be an unannotated member of %s (tracked in Unannotated, not exempted): got (id=%q, member=%v, annotated=%v)",
					tc.id, ifaceFam.Name, gotID, member, annotated)
			}
			if !contains(ifaceFam.Unannotated, tc.id) {
				t.Fatalf("%s missing from %s.Unannotated", tc.id, ifaceFam.Name)
			}
		}
	})

	t.Run("dot_ZoneIDs_avoids_slotted_slice_false_collisions", func(t *testing.T) {
		zoneFam := familyByName19566(t, familySecurityZone)
		ifaceFam := familyByName19566(t, familySecurityZoneInterface)
		empty := map[rendererExemptionKey]string{}

		nonMembers := []struct {
			dir string
			key string
		}{
			{dir: "pkg/api", key: "emitZoneFloodCounters"},
			{dir: "pkg/cli", key: "zoneCounterSlotted"},
			{dir: "pkg/grpcapi", key: "zoneCounterSlotted"},
		}
		for _, tc := range nonMembers {
			pkg := parsePackage(t, tc.dir)
			for _, fam := range []family{zoneFam, ifaceFam} {
				if gotID, member, _ := surfaceEntryWithExemptions(pkg, tc.key, tc.dir, fam, empty); member {
					t.Fatalf("%s falsely matched %s via *SlottedZoneIDs (got id=%q)", tc.key, fam.Name, gotID)
				}
			}
		}

		// Positive control: real cr.ZoneIDs rangers still match .ZoneIDs.
		realZoneIDMembers := []struct {
			dir string
			key string
			id  string
		}{
			{dir: "pkg/cli", key: "showScreenStatisticsAll", id: "pkg/cli/cli_show_security_screen.go:showScreenStatisticsAll"},
			{dir: "pkg/grpcapi", key: "showScreenStatisticsAll", id: "pkg/grpcapi/server_show_security_text.go:showScreenStatisticsAll"},
		}
		for _, tc := range realZoneIDMembers {
			pkg := parsePackage(t, tc.dir)
			if gotID, member, annotated := surfaceEntry(pkg, tc.key, tc.dir, zoneFam); gotID != tc.id || !member || !annotated {
				t.Fatalf("real cr.ZoneIDs ranger %s must remain an annotated member of %s: got (id=%q, member=%v, annotated=%v)",
					tc.id, zoneFam.Name, gotID, member, annotated)
			}
		}
	})
}

// #19566: expired, unused, unknown, ambiguous, or already-annotated exemptions
// and collectionReaderHelpers entries MUST fail loudly instead of lingering
// silently.
func TestAuditExemptionsRejectsStaleAndExpiredEntries19566(t *testing.T) {
	pkgs := allSurfacePkgs19566(t)

	cloneExemptions := func() map[rendererExemptionKey]string {
		out := make(map[rendererExemptionKey]string, len(exemptRenderers)+2)
		for k, v := range exemptRenderers {
			out[k] = v
		}
		return out
	}

	cloneHelpers := func() map[string]bool {
		out := make(map[string]bool, len(collectionReaderHelpers)+2)
		for k, v := range collectionReaderHelpers {
			out[k] = v
		}
		return out
	}

	assertSingleErrContains := func(t *testing.T, errs []string, wantSubstrings ...string) {
		t.Helper()
		if len(errs) != 1 {
			t.Fatalf("expected exactly 1 audit error containing %v, got %d: %v",
				wantSubstrings, len(errs), errs)
		}
		for _, sub := range wantSubstrings {
			if !strings.Contains(errs[0], sub) {
				t.Fatalf("audit error %q does not contain expected substring %q", errs[0], sub)
			}
		}
	}

	t.Run("production_table_is_clean", func(t *testing.T) {
		if errs := auditExemptions(pkgs, families, exemptRenderers, collectionReaderHelpers); len(errs) > 0 {
			t.Fatalf("production exemptRenderers has %d liveness errors:\n  %s",
				len(errs), strings.Join(errs, "\n  "))
		}
	})

	t.Run("rejects_unknown_family", func(t *testing.T) {
		m := cloneExemptions()
		k := rendererExemptionKey{
			renderer: "pkg/api/interfaces.go:writeInterfacesTerse",
			family:   "nonexistent family",
		}
		m[k] = "stale reason"
		errs := auditExemptions(pkgs, families, m, collectionReaderHelpers)
		assertSingleErrContains(t, errs, "unknown family", k.family, k.renderer)
	})

	t.Run("rejects_missing_function", func(t *testing.T) {
		m := cloneExemptions()
		k := rendererExemptionKey{
			renderer: "pkg/api/interfaces.go:doesNotExist19566",
			family:   familySecurityZone,
		}
		m[k] = "stale reason"
		errs := auditExemptions(pkgs, families, m, collectionReaderHelpers)
		assertSingleErrContains(t, errs, "no such function exists", k.renderer, k.family)
	})

	t.Run("rejects_empty_reason", func(t *testing.T) {
		m := cloneExemptions()
		k := rendererExemptionKey{
			renderer: "pkg/api/interfaces.go:writeInterfacesTerse",
			family:   familySecurityZone,
		}
		m[k] = "   "
		errs := auditExemptions(pkgs, families, m, collectionReaderHelpers)
		assertSingleErrContains(t, errs, "empty reason", k.renderer, k.family)
	})

	t.Run("rejects_non_member_of_family", func(t *testing.T) {
		// Exact stale shapes from #19566: NAT renderers no longer iterate
		// .ZoneIDs (moved to survivorZoneNames16) and completion valueProvider
		// delegates to config.ProvideValues.
		staleKeys := []rendererExemptionKey{
			{renderer: "pkg/grpcapi/server_nat.go:GetNATDestination", family: familySecurityZone},
			{renderer: "pkg/grpcapi/server_nat.go:GetNATPoolStats", family: familySecurityZone},
			{renderer: "pkg/api/nat.go:natPoolStatsHandler", family: familySecurityZone},
			{renderer: "pkg/cli/completion.go:valueProvider", family: familySourceNAT},
		}
		for _, k := range staleKeys {
			m := cloneExemptions()
			m[k] = "stale exemption"
			errs := auditExemptions(pkgs, families, m, collectionReaderHelpers)
			assertSingleErrContains(t, errs, "does not iterate", k.renderer, k.family)
		}
	})

	t.Run("rejects_already_annotated_renderer", func(t *testing.T) {
		// Exact expired shapes from #19566: GetZones / zonesHandler are now
		// annotated in both zone families, and showNATSourceSummary is
		// annotated in source NAT.
		expiredKeys := []rendererExemptionKey{
			{renderer: "pkg/grpcapi/server_show_zones.go:GetZones", family: familySecurityZone},
			{renderer: "pkg/grpcapi/server_show_zones.go:GetZones", family: familySecurityZoneInterface},
			{renderer: "pkg/api/security.go:zonesHandler", family: familySecurityZone},
			{renderer: "pkg/api/security.go:zonesHandler", family: familySecurityZoneInterface},
			{renderer: "pkg/cli/cli_show_nat.go:showNATSourceSummary", family: familySourceNAT},
		}
		for _, k := range expiredKeys {
			m := cloneExemptions()
			m[k] = "expired exemption"
			errs := auditExemptions(pkgs, families, m, collectionReaderHelpers)
			assertSingleErrContains(t, errs, "already reaches a", k.renderer, k.family)
		}
	})

	t.Run("rejects_collection_reader_helper_missing_family_exemption", func(t *testing.T) {
		m := cloneExemptions()
		k := rendererExemptionKey{
			renderer: "pkg/api/api.go:interfaceZoneMap",
			family:   familySecurityZoneInterface,
		}
		delete(m, k)
		errs := auditExemptions(pkgs, families, m, collectionReaderHelpers)
		assertSingleErrContains(t, errs, "collectionReaderHelpers names", k.renderer, k.family)
	})

	t.Run("rejects_missing_collection_reader_helper", func(t *testing.T) {
		helpers := cloneHelpers()
		const missingID = "pkg/api/api.go:noSuchHelper19566"
		helpers[missingID] = true
		errs := auditExemptions(pkgs, families, exemptRenderers, helpers)
		assertSingleErrContains(t, errs, "no such function exists", missingID)
	})

	t.Run("rejects_false_collection_reader_helper", func(t *testing.T) {
		helpers := cloneHelpers()
		const disabledID = "pkg/api/api.go:allInterfaceNames"
		helpers[disabledID] = false
		errs := auditExemptions(pkgs, families, exemptRenderers, helpers)
		foundDisabled := false
		for _, e := range errs {
			if strings.Contains(e, disabledID) && strings.Contains(e, "to false") {
				foundDisabled = true
				break
			}
		}
		if !foundDisabled {
			t.Fatalf("expected false-entry error for %s, got: %v", disabledID, errs)
		}
	})

	t.Run("rejects_method_receiver_collection_reader_helper", func(t *testing.T) {
		helpers := cloneHelpers()
		const methodID = "pkg/api/security.go:zonesHandler"
		helpers[methodID] = true
		errs := auditExemptions(pkgs, families, exemptRenderers, helpers)
		assertSingleErrContains(t, errs, "has receiver", methodID)
	})

	t.Run("rejects_stale_collection_reader_helper_ranging_no_family", func(t *testing.T) {
		helpers := cloneHelpers()
		const staleHelper = "pkg/api/api.go:restInterfaceZoneQuarantine"
		helpers[staleHelper] = true
		errs := auditExemptions(pkgs, families, exemptRenderers, helpers)
		assertSingleErrContains(t, errs, "ranges no registered family", staleHelper)
	})

	t.Run("rejects_ambiguous_same_file_symbol_in_exemptions_and_helpers", func(t *testing.T) {
		synPkg := parseSyntheticPkg19566(t, "pkg/syn", "dup.go", `package syn
type a struct{}
type b struct{}
func (a) Dup(cfg any) { for range cfg.Security.Zones {} }
func (b) Dup(cfg any) { for range cfg.Security.Zones {} }
`)
		synPkgs := map[string]*parsedPkg{"pkg/syn": synPkg}
		zoneFam := []family{familyByName19566(t, familySecurityZone)}
		const dupID = "pkg/syn/dup.go:Dup"

		ex := map[rendererExemptionKey]string{
			{renderer: dupID, family: familySecurityZone}: "ambiguous exemption",
		}
		errs := auditExemptions(synPkgs, zoneFam, ex, map[string]bool{})
		assertSingleErrContains(t, errs, "matches 2 same-file declarations", dupID, familySecurityZone)

		helpers := map[string]bool{dupID: true}
		errs = auditExemptions(synPkgs, zoneFam, map[rendererExemptionKey]string{}, helpers)
		assertSingleErrContains(t, errs, "matches 2 same-file declarations", dupID)
	})

	t.Run("rejects_annotated_collection_reader_helper_and_blocks_caller_credit", func(t *testing.T) {
		synPkg := parseSyntheticPkg19566(t, "pkg/syn", "reader.go", `package syn
func annotatedReader(cfg any) map[string]string {
	for name := range cfg.Security.Zones {
		_ = config.ZoneQuarantineExcludedReason(name, cfg)
	}
	return nil
}
func callerRenderer(cfg any) {
	_ = annotatedReader(cfg)
}
`)
		synPkgs := map[string]*parsedPkg{"pkg/syn": synPkg}
		zoneFam := familyByName19566(t, familySecurityZone)
		const readerID = "pkg/syn/reader.go:annotatedReader"
		helpers := map[string]bool{readerID: true}

		errs := auditExemptions(synPkgs, []family{zoneFam}, map[rendererExemptionKey]string{}, helpers)
		assertSingleErrContains(t, errs, "already reaches a", readerID, familySecurityZone)

		// Even if an annotated reader helper existed, callerRenderer must NOT
		// inherit annotation through it (#17710/#19566).
		if !rangesOverAnyWithCollectionHelpers(synPkg, "callerRenderer", zoneFam.Collections, helpers) {
			t.Fatal("control: callerRenderer must be admitted via annotatedReader")
		}
		if reachesPredicateWithHelpers(synPkg, "callerRenderer", zoneFam.SurfacePredicates, 3, map[string]bool{}, helpers) {
			t.Fatal("callerRenderer inherited annotation through a collectionReaderHelper")
		}
	})

	t.Run("honors_passed_helpers_parameter_not_global", func(t *testing.T) {
		// writeInterfacesTerse only reaches Security.Zones via
		// allInterfaceNames. Passing an empty helpers map into auditExemptions
		// must therefore flag writeInterfacesTerse as not iterating any
		// security-zone collection rather than consulting global
		// collectionReaderHelpers.
		ex := map[rendererExemptionKey]string{
			{renderer: "pkg/api/interfaces.go:writeInterfacesTerse", family: familySecurityZone}: "relies on allInterfaceNames",
		}
		errs := auditExemptions(pkgs, families, ex, map[string]bool{})
		assertSingleErrContains(t, errs, "does not iterate", "pkg/api/interfaces.go:writeInterfacesTerse", familySecurityZone)
	})
}

// #19566: the six annotated NAT renderers that were silently dropped from the
// source/destination NAT censuses by global zone exemptions MUST remain active
// members of their NAT censuses, and stripping their NAT verdict call must red
// the census.
func TestSixAnnotatedNATRenderersCoveredByNATCensuses19566(t *testing.T) {
	cases := []struct {
		dir        string
		key        string
		id         string
		familyName string
		stripCalls []string
	}{
		{
			dir:        "pkg/grpcapi",
			key:        "GetNATPoolStats",
			id:         "pkg/grpcapi/server_nat.go:GetNATPoolStats",
			familyName: familySourceNAT,
			stripCalls: []string{"SourceNATDisarmReasonText"},
		},
		{
			dir:        "pkg/api",
			key:        "natPoolStatsHandler",
			id:         "pkg/api/nat.go:natPoolStatsHandler",
			familyName: familySourceNAT,
			stripCalls: []string{"SourceNATDisarmReasonText"},
		},
		{
			dir:        "pkg/cli",
			key:        "showNATSourceSummary",
			id:         "pkg/cli/cli_show_nat.go:showNATSourceSummary",
			familyName: familySourceNAT,
			stripCalls: []string{"sourceNATPoolNotInstalledRuntime", "natNotInstalledLine"},
		},
		{
			dir:        "pkg/grpcapi",
			key:        "GetNATDestination",
			id:         "pkg/grpcapi/server_nat.go:GetNATDestination",
			familyName: familyDestinationNAT,
			stripCalls: []string{"DestinationNATRuleNotInstalledReason"},
		},
		{
			dir:        "pkg/cli",
			key:        "showNATDestinationSummary",
			id:         "pkg/cli/cli_show_nat.go:showNATDestinationSummary",
			familyName: familyDestinationNAT,
			stripCalls: []string{"destNATRuleNotInstalled", "destNATPoolsNotInstalled"},
		},
		{
			dir:        "pkg/natshow",
			key:        "RenderDestRuleDetail",
			id:         "pkg/natshow/dest.go:RenderDestRuleDetail",
			familyName: familyDestinationNAT,
			stripCalls: []string{"DestinationNATRuleExcludedReason"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.key, func(t *testing.T) {
			fam := familyByName19566(t, tc.familyName)
			pkg := parsePackage(t, tc.dir)

			if _, ok := exemptRenderers[rendererExemptionKey{renderer: tc.id, family: fam.Name}]; ok {
				t.Fatalf("%s must not be exempted from %s (#19566)", tc.id, fam.Name)
			}
			gotID, member, annotated := surfaceEntry(pkg, tc.key, tc.dir, fam)
			if gotID != tc.id || !member || !annotated {
				t.Fatalf("%s must be an annotated member of %s: got (id=%q, member=%v, annotated=%v)",
					tc.id, fam.Name, gotID, member, annotated)
			}

			// Fail-on-revert: deleting the NAT predicate calls must surface
			// the renderer as an UNANNOTATED member of its NAT census.
			mutated := stripCallsInMemory19566(t, pkg, tc.key, tc.stripCalls...)
			gotID, member, annotated = surfaceEntry(mutated, tc.key, tc.dir, fam)
			if gotID != tc.id || !member {
				t.Fatalf("mutated %s disappeared from %s census instead of being reported unannotated: got (id=%q, member=%v)",
					tc.id, fam.Name, gotID, member)
			}
			if annotated {
				t.Fatalf("stripping %v from %s did not make it an unannotated %s member",
					tc.stripCalls, tc.id, fam.Name)
			}
		})
	}
}
