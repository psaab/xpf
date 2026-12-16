package config

import (
	"strings"
	"testing"
)

// TestBGPGeneratedChainCollisionRejectedStrict_20113 verifies that distinct
// BGP policy chains deriving the same generated route-map name in final
// rendered space (import aliases such as [A B] vs [A-B], composed chains such
// as [A B-C] vs [A-B C], and cross-family composed-vs-import-alias pairs) are
// rejected at strict commit while tolerant load warns (#1960).
func TestBGPGeneratedChainCollisionRejectedStrict_20113(t *testing.T) {
	t.Run("import_alias_AB_vs_A_B_rejected_strict_warns_lenient", func(t *testing.T) {
		src := `policy-options {
    policy-statement A {
        term t1 { from { protocol static; } then accept; }
    }
    policy-statement B {
        term t1 { then accept; }
    }
    policy-statement A-B {
        term t1 { from { protocol ospf; } then accept; }
    }
}
protocols {
    bgp {
        local-as 65001;
        group g1 {
            neighbor 10.0.0.2 { peer-as 65002; import [ A B ]; }
            neighbor 10.0.0.3 { peer-as 65003; import [ A-B ]; }
        }
    }
}`
		tree, errs := NewParser(src).Parse()
		if len(errs) != 0 {
			t.Fatalf("parse: %v", errs)
		}
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatal("strict CompileConfig accepted colliding BGP import alias chains [A B] and [A-B]")
		}
		wantName := "A-B" + BGPImportAliasSuffix
		if !strings.Contains(err.Error(), wantName) || !strings.Contains(err.Error(), "rename") {
			t.Fatalf("strict rejection = %v, want generated name %q and rename guidance", err, wantName)
		}

		lcfg, lerr := CompileConfigLenient(tree)
		if lerr != nil {
			t.Fatalf("CompileConfigLenient must boot (#1960): %v", lerr)
		}
		foundWarn := false
		for _, w := range lcfg.Warnings {
			if strings.Contains(w, wantName) {
				foundWarn = true
				break
			}
		}
		if !foundWarn {
			t.Fatalf("expected lenient warning naming %q, got %v", wantName, lcfg.Warnings)
		}
	})

	t.Run("composed_export_chain_A_BC_vs_AB_C_rejected_strict", func(t *testing.T) {
		src := `policy-options {
    policy-statement A { term t1 { then accept; } }
    policy-statement B-C { term t1 { then accept; } }
    policy-statement A-B { term t1 { then accept; } }
    policy-statement C { term t1 { then accept; } }
}
protocols {
    bgp {
        local-as 65001;
        group g1 {
            neighbor 10.0.0.2 { peer-as 65002; export [ A B-C ]; }
            neighbor 10.0.0.3 { peer-as 65003; export [ A-B C ]; }
        }
    }
}`
		tree, errs := NewParser(src).Parse()
		if len(errs) != 0 {
			t.Fatalf("parse: %v", errs)
		}
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatal("strict CompileConfig accepted colliding composed BGP chains [A B-C] and [A-B C]")
		}
		if !strings.Contains(err.Error(), "A-B-C"+ReservedChainSuffix) {
			t.Fatalf("strict rejection = %v, want A-B-C%s", err, ReservedChainSuffix)
		}
	})

	t.Run("cross_family_composed_vs_import_alias_rejected_strict", func(t *testing.T) {
		src := `policy-options {
    policy-statement A {
        term t1 { from { protocol static; } then accept; }
    }
    policy-statement xpf-bgp-in {
        term t1 { then accept; }
    }
}
protocols {
    bgp {
        local-as 65001;
        group g1 {
            neighbor 10.0.0.2 { peer-as 65002; import A; }
            neighbor 10.0.0.3 { peer-as 65003; export [ A xpf-bgp-in ]; }
        }
    }
}`
		tree, errs := NewParser(src).Parse()
		if len(errs) != 0 {
			t.Fatalf("parse: %v", errs)
		}
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatal("strict CompileConfig accepted cross-family collision between import alias [A] and composed chain [A xpf-bgp-in]")
		}
		if !strings.Contains(err.Error(), "A"+BGPImportAliasSuffix) {
			t.Fatalf("strict rejection = %v, want A%s", err, BGPImportAliasSuffix)
		}
	})

	t.Run("carved_only_import_chain_composed_collision_rejected_strict", func(t *testing.T) {
		// #20113 Seat 2: import [ A B-C ] has no `from protocol`, so FRR still
		// registers it in the shared composed-chain namespace alongside
		// export [ A-B C ], even though carving also requires an import alias.
		src := `policy-options {
    policy-statement A { term t1 { then accept; } }
    policy-statement B-C { term t1 { then accept; } }
    policy-statement A-B { term t1 { from { protocol static; } then accept; } }
    policy-statement C { term t1 { then accept; } }
}
protocols {
    bgp {
        local-as 65001;
        group g1 {
            neighbor 10.0.0.2 { peer-as 65002; export [ A-B C ]; }
            neighbor 10.0.0.3 { peer-as 65003; import [ A B-C ]; }
        }
    }
}`
		tree, errs := NewParser(src).Parse()
		if len(errs) != 0 {
			t.Fatalf("parse: %v", errs)
		}
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatal("strict CompileConfig accepted carved-only import [ A B-C ] colliding with composed export [ A-B C ]")
		}
		if !strings.Contains(err.Error(), "A-B-C"+ReservedChainSuffix) {
			t.Fatalf("strict rejection = %v, want A-B-C%s", err, ReservedChainSuffix)
		}
	})

	t.Run("active_bare_token_default_export_collision_rejected_strict", func(t *testing.T) {
		// #20202 + #20113: global `protocols bgp export static` with sibling
		// origination reserves `xpf-default-export-static-xpf-chain`. A
		// composed chain `[ xpf default-export-static ]` joins into that exact
		// name and must fail strict commit.
		src := `policy-options {
    policy-statement xpf { term t1 { from { protocol direct; } then accept; } }
    policy-statement default-export-static { term t1 { then accept; } }
}
protocols {
    bgp {
        local-as 65001;
        export static;
        group g1 {
            neighbor 10.0.0.2 { peer-as 65002; export [ xpf default-export-static ]; }
            neighbor 10.0.0.3 { peer-as 65003; }
        }
    }
}`
		tree, errs := NewParser(src).Parse()
		if len(errs) != 0 {
			t.Fatalf("parse: %v", errs)
		}
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatal("strict CompileConfig accepted [ xpf default-export-static ] colliding with active xpf-default-export-static-xpf-chain")
		}
		want := "xpf-default-export-static" + ReservedChainSuffix
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("strict rejection = %v, want %q", err, want)
		}
	})

	t.Run("non_colliding_controls_commit_clean", func(t *testing.T) {
		// Identical chain reused across two peers is NOT a collision.
		src := `policy-options {
    policy-statement A {
        term t1 { from { protocol static; } then accept; }
    }
    policy-statement B {
        term t1 { then accept; }
    }
}
protocols {
    bgp {
        local-as 65001;
        group g1 {
            neighbor 10.0.0.2 { peer-as 65002; import [ A B ]; }
            neighbor 10.0.0.3 { peer-as 65003; import [ A B ]; }
        }
    }
}`
		tree, errs := NewParser(src).Parse()
		if len(errs) != 0 {
			t.Fatalf("parse: %v", errs)
		}
		if _, err := CompileConfig(tree); err != nil {
			t.Fatalf("identical chain reused by two peers was wrongly rejected: %v", err)
		}

		// [A B] vs [A-B] where neither needs an import alias (no from-protocol,
		// not carved): [A B] uses A-B-xpf-chain while [A-B] uses bare A-B.
		srcNoAlias := `policy-options {
    policy-statement A { term t1 { then accept; } }
    policy-statement B { term t1 { then accept; } }
    policy-statement A-B { term t1 { then accept; } }
}
protocols {
    bgp {
        local-as 65001;
        group g1 {
            neighbor 10.0.0.2 { peer-as 65002; import [ A B ]; }
            neighbor 10.0.0.3 { peer-as 65003; import [ A-B ]; }
        }
    }
}`
		tree2, errs2 := NewParser(srcNoAlias).Parse()
		if len(errs2) != 0 {
			t.Fatalf("parse: %v", errs2)
		}
		if _, err := CompileConfig(tree2); err != nil {
			t.Fatalf("non-aliased [A B] vs [A-B] was wrongly rejected: %v", err)
		}
	})
}
