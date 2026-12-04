package dataplane

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/netip"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// compileNATPhases runs the production shared-staging NAT + NAT64 composition
// (#14679, #17307): one natPersistentStaging passed to compileNATWithStaging
// and compileNAT64WithStaging, committed once only after both phases succeed.
func compileNATPhases(dp DataPlane, cfg *config.Config, result *CompileResult) error {
	staging := newNATPersistentStaging(dp)
	if err := compileNATWithStaging(dp, cfg, result, staging); err != nil {
		return err
	}
	if err := compileNAT64WithStaging(dp, cfg, result, staging); err != nil {
		return err
	}
	staging.commit()
	return nil
}

// #17307: compileNATWithStaging and compileNAT64WithStaging must fail closed on
// nil staging rather than falling back to a standalone commit mode.
func TestCompileNATWithStagingRejectsNilStaging17307(t *testing.T) {
	cfg := &config.Config{}
	result := newValidationResult()
	if err := compileNATWithStaging(idProbeDP{}, cfg, result, nil); err == nil {
		t.Fatal("compileNATWithStaging(nil staging) succeeded; want fail-closed error")
	}
	if err := compileNAT64WithStaging(idProbeDP{}, cfg, result, nil); err == nil {
		t.Fatal("compileNAT64WithStaging(nil staging) succeeded; want fail-closed error")
	}
}

// #17307: Regression guard for the exact #15001 divergence carried by the
// deleted standalone stageExistingSNATPersistentPools14679 mirror.
//
// When a pool is referenced by both a #15001-skipped undefined-zone SNAT
// rule-set (with no persistent NAT) and a live SNAT rule-set (with rule-level
// persistent NAT), AND a NAT64 rule-set also compiles:
//   - under the old standalone mirror, compileNAT64 re-walked every SNAT
//     rule-set without the #15001 skip, let the skipped rule-set claim the pool
//     with no persistence, and wiped the live registration on its second commit;
//   - under the single shared staging (compileNATPhases), the skipped rule-set
//     is ignored once, the live SNAT registration and NAT64 pool registration
//     are both preserved in one commit, and a pool referenced ONLY by a skipped
//     rule-set is never registered.
func TestCompileNATPhasesSharedStagingSkipsLenientUndefinedZoneRuleSet17307(t *testing.T) {
	tree := &config.ConfigTree{}
	for _, cmd := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security nat source pool p-shared address 198.51.100.10/32",
		"set security nat source pool p-skipped-only address 198.51.100.11/32",
		"set security nat source pool p-skipped-only persistent-nat permit any-remote-host",
		"set security nat source pool p-skipped-only persistent-nat inactivity-timeout 600",
		"set security nat source pool p64 address 198.51.100.20/32",
		"set security nat source pool p64 persistent-nat permit target-host",
		"set security nat source pool p64 persistent-nat inactivity-timeout 300",
		"set security nat source rule-set rs-skipped from zone ghost-zone",
		"set security nat source rule-set rs-skipped to zone untrust",
		"set security nat source rule-set rs-skipped rule r-skip-shared match source-address 10.0.0.0/24",
		"set security nat source rule-set rs-skipped rule r-skip-shared then source-nat pool p-shared",
		"set security nat source rule-set rs-skipped rule r-skip-only match source-address 10.0.1.0/24",
		"set security nat source rule-set rs-skipped rule r-skip-only then source-nat pool p-skipped-only",
		"set security nat source rule-set rs-live from zone trust",
		"set security nat source rule-set rs-live to zone untrust",
		"set security nat source rule-set rs-live rule r-live-shared match source-address 10.1.0.0/24",
		"set security nat source rule-set rs-live rule r-live-shared then source-nat pool p-shared persistent-nat permit any-remote-host inactivity-timeout 600",
		"set security nat nat64 rule-set rs64 prefix 64:ff9b::/96",
		"set security nat nat64 rule-set rs64 source-pool p64",
	} {
		path, err := config.ParseSetCommand(cmd)
		if err != nil {
			t.Fatalf("ParseSetCommand(%q): %v", cmd, err)
		}
		if err := tree.SetPath(path); err != nil {
			t.Fatalf("SetPath(%q): %v", cmd, err)
		}
	}

	cfg, err := config.CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient: %v", err)
	}
	if !cfg.LenientNATUndefinedZoneRuleSets[config.NATRuleSetRef{Kind: "source", Name: "rs-skipped"}] {
		t.Fatalf("precondition: rs-skipped must be recorded in LenientNATUndefinedZoneRuleSets, got %v", cfg.LenientNATUndefinedZoneRuleSets)
	}

	pnat := NewPersistentNATTable()
	dp := &persistentPoolDP14110{pnat: pnat}
	result := newValidationResult()
	assignZoneIDs(result, cfg)

	if err := compileNATPhases(dp, cfg, result); err != nil {
		t.Fatalf("compileNATPhases: %v", err)
	}

	pool, info, ok := pnat.LookupPool(netip.MustParseAddr("198.51.100.10"))
	if !ok || pool != "p-shared" {
		t.Fatalf("LookupPool(198.51.100.10) = %q, ok=%v; want p-shared", pool, ok)
	}
	if info.Timeout != 600*time.Second || info.Permit != config.PersistentNATPermitAnyRemoteHost {
		t.Fatalf("p-shared info = %+v; want timeout=600s permit=any-remote-host", info)
	}

	pool64, info64, ok := pnat.LookupPool(netip.MustParseAddr("198.51.100.20"))
	if !ok || pool64 != "p64" {
		t.Fatalf("LookupPool(198.51.100.20) = %q, ok=%v; want p64", pool64, ok)
	}
	if info64.Timeout != 300*time.Second || info64.Permit != config.PersistentNATPermitTargetHost {
		t.Fatalf("p64 info = %+v; want timeout=300s permit=target-host", info64)
	}

	if skippedPool, _, ok := pnat.LookupPool(netip.MustParseAddr("198.51.100.11")); ok {
		t.Fatalf("LookupPool(198.51.100.11) = %q; pool referenced only by #15001-skipped rule-set must not be registered", skippedPool)
	}
}

// #17307: Structural AST guard ensuring the standalone NAT compile wrappers,
// ownStaging self-commit arms, and divergent SNAT staging mirror cannot be
// reintroduced into production compiler_nat.go.
func TestNoStandaloneNATCompileModeInCompilerNAT17307(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "compiler_nat.go", nil, 0)
	if err != nil {
		t.Fatalf("parse compiler_nat.go: %v", err)
	}

	forbiddenDecls := map[string]bool{
		"compileNAT":                            true,
		"compileNAT64":                          true,
		"stageExistingSNATPersistentPools14679": true,
	}
	seenPhases := map[string]bool{}

	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Recv != nil {
			continue
		}
		if forbiddenDecls[fn.Name.Name] {
			t.Errorf("forbidden standalone NAT compile declaration %q reintroduced in compiler_nat.go (#17307)", fn.Name.Name)
		}
		if fn.Name.Name != "compileNATWithStaging" && fn.Name.Name != "compileNAT64WithStaging" {
			continue
		}
		seenPhases[fn.Name.Name] = true
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.Ident:
				if x.Name == "ownStaging" {
					t.Errorf("%s references forbidden ownStaging mode (#17307)", fn.Name.Name)
				}
			case *ast.CallExpr:
				if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "newNATPersistentStaging" {
					t.Errorf("%s must not construct its own staging (#17307)", fn.Name.Name)
				}
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "commit" {
					t.Errorf("%s must not self-commit staging (#17307)", fn.Name.Name)
				}
			}
			return true
		})
	}
	for _, want := range []string{"compileNATWithStaging", "compileNAT64WithStaging"} {
		if !seenPhases[want] {
			t.Fatalf("expected %s in compiler_nat.go — AST guard is blind", want)
		}
	}
}
