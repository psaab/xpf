package config

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func extractPolicyOrderFromJSON20605(t *testing.T, raw string, path ...string) []string {
	t.Helper()
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("unmarshal JSON: %v\n%s", err, raw)
	}
	var cur interface{} = doc
	for _, k := range path {
		m, ok := cur.(map[string]interface{})
		if !ok {
			t.Fatalf("expected object at %q in %v", k, cur)
		}
		cur, ok = m[k]
		if !ok {
			t.Fatalf("missing key %q in %v", k, m)
		}
	}
	arr, ok := cur.([]interface{})
	if !ok {
		t.Fatalf("expected ordered array at %v, got %T: %s", path, cur, raw)
	}
	names := make([]string, 0, len(arr))
	for _, elem := range arr {
		m, ok := elem.(map[string]interface{})
		if !ok || len(m) != 1 {
			t.Fatalf("expected singleton policy object, got %#v", elem)
		}
		for k := range m {
			names = append(names, k)
		}
	}
	return names
}

// TestUnqualifiedPolicyContainerOrderedJSON20605 pins #20605: separately
// braced `policy { p1 { ... } p2 { ... } }` containers must project to the
// same ordered JSON array as directly qualified `policy p1 { ... }`, merge
// repeated names across spellings without dropping children, and never clobber
// when interleaved in either order (whole and scoped JSON, zone and global).
func TestUnqualifiedPolicyContainerOrderedJSON20605(t *testing.T) {
	pBody := func(term string) string {
		return `{ match { source-address any; destination-address any; application any; } then { ` + term + `; } }`
	}

	t.Run("zone-policies-mixed-and-unqualified", func(t *testing.T) {
		qualified := parseHierText(t, `security { policies { from-zone trust to-zone untrust {
			policy z-last `+pBody("deny")+`
			policy m-mid `+pBody("permit")+`
			policy a-first `+pBody("deny")+`
		} } }`)
		separate := parseHierText(t, `security { policies { from-zone trust to-zone untrust {
			policy {
				z-last `+pBody("deny")+`
				m-mid `+pBody("permit")+`
				a-first `+pBody("deny")+`
			}
		} } }`)
		interleaved1 := parseHierText(t, `security { policies { from-zone trust to-zone untrust {
			policy {
				z-last `+pBody("deny")+`
			}
			policy m-mid `+pBody("permit")+`
			policy {
				a-first `+pBody("deny")+`
			}
		} } }`)
		interleaved2 := parseHierText(t, `security { policies { from-zone trust to-zone untrust {
			policy z-last `+pBody("deny")+`
			policy {
				m-mid `+pBody("permit")+`
				a-first `+pBody("deny")+`
			}
		} } }`)

		wantNames := []string{"z-last", "m-mid", "a-first"}
		wantJSON := qualified.FormatJSON()
		for _, tc := range []struct {
			name string
			tree *ConfigTree
		}{
			{"qualified", qualified},
			{"separate", separate},
			{"interleaved-container-first", interleaved1},
			{"interleaved-qualified-first", interleaved2},
		} {
			gotWhole := tc.tree.FormatJSON()
			assertJSONEqual11371(t, gotWhole, wantJSON)
			if gotNames := extractPolicyOrderFromJSON20605(t, gotWhole, "security", "policies", "from-zone", "trust to-zone untrust", "policy"); !reflect.DeepEqual(gotNames, wantNames) {
				t.Fatalf("%s whole order = %v, want %v", tc.name, gotNames, wantNames)
			}
			gotScoped := tc.tree.FormatPathJSON([]string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy"})
			if gotNames := extractPolicyOrderFromJSON20605(t, gotScoped, "policy"); !reflect.DeepEqual(gotNames, wantNames) {
				t.Fatalf("%s scoped order = %v, want %v", tc.name, gotNames, wantNames)
			}
		}
	})

	t.Run("global-policies-and-repeated-name-merge-across-spellings", func(t *testing.T) {
		tree := parseHierText(t, `security { policies { global {
			policy {
				z-shared { match { source-address any; } }
				a-other `+pBody("permit")+`
			}
			policy z-shared { match { destination-address any; application any; } then { deny; } }
		} } }`)
		raw := tree.FormatJSON()
		names := extractPolicyOrderFromJSON20605(t, raw, "security", "policies", "global", "policy")
		if !reflect.DeepEqual(names, []string{"z-shared", "a-other"}) {
			t.Fatalf("merged global policy order = %v, want [z-shared a-other]", names)
		}
		if !strings.Contains(raw, `"source-address"`) || !strings.Contains(raw, `"destination-address"`) || !strings.Contains(raw, `"deny"`) {
			t.Fatalf("repeated-name merge dropped children:\n%s", raw)
		}
	})

	t.Run("inactive-policy-inside-unqualified-container-matches-qualified", func(t *testing.T) {
		qualifiedInactive := parseHierText(t, `security { policies { from-zone trust to-zone untrust {
			inactive: policy p1 `+pBody("deny")+`
			policy p2 `+pBody("permit")+`
		} } }`)
		containerInactive := parseHierText(t, `security { policies { from-zone trust to-zone untrust {
			policy {
				inactive: p1 `+pBody("deny")+`
				p2 `+pBody("permit")+`
			}
		} } }`)

		wantJSON := qualifiedInactive.FormatJSON()
		gotJSON := containerInactive.FormatJSON()
		if !strings.Contains(gotJSON, `"policy p1 @inactive": "inactive"`) {
			t.Fatalf("container inactive policy missing @inactive marker:\n%s", gotJSON)
		}
		assertJSONEqual11371(t, gotJSON, wantJSON)
	})
}

// TestOrderedPolicyJSONLinearLookup20891 pins #20891: ordered policy JSON
// projection must scale linearly O(P) in identity lookup steps rather than
// quadratically O(P^2), while preserving repeated-name merges across contexts.
func TestOrderedPolicyJSONLinearLookup20891(t *testing.T) {
	buildPolicies := func(n int) *ConfigTree {
		var b strings.Builder
		b.WriteString("security { policies { from-zone trust to-zone untrust {\n")
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "policy p%03d { match { source-address any; destination-address any; application any; } then { permit; } }\n", i)
		}
		b.WriteString("} } }\n")
		return parseHierText(t, b.String())
	}

	measure := func(n int) (int64, string) {
		tree := buildPolicies(n)
		before := orderedPolicyJSONProbes.Load()
		out := tree.FormatJSON()
		return orderedPolicyJSONProbes.Load() - before, out
	}

	p100, _ := measure(100)
	p200, _ := measure(200)
	if p100 != 100 || p200 != 200 {
		t.Fatalf("orderedPolicyJSONProbes = (100->%d, 200->%d), want exact linear (100, 200) (#20891)", p100, p200)
	}

	// Repeated name across two zone contexts keeps first position and combined children.
	rep := parseHierText(t, `security { policies {
		from-zone trust to-zone untrust {
			policy p-first { match { source-address any; } }
			policy p-second { match { source-address any; destination-address any; application any; } then { permit; } }
		}
		from-zone trust to-zone untrust {
			policy p-first { match { destination-address any; application any; } then { deny; } }
		}
	} }`)
	out := rep.FormatJSON()
	names := extractPolicyOrderFromJSON20605(t, out, "security", "policies", "from-zone", "trust to-zone untrust", "policy")
	if !reflect.DeepEqual(names, []string{"p-first", "p-second"}) {
		t.Fatalf("repeated context order = %v, want [p-first p-second]", names)
	}
	if !strings.Contains(out, `"source-address"`) || !strings.Contains(out, `"deny"`) {
		t.Fatalf("repeated context merge lost children:\n%s", out)
	}

	t.Run("mixed-bare-leaf-and-braced-policies-same-block", func(t *testing.T) {
		tree := parseHierText(t, `security { policies { from-zone trust to-zone untrust {
			policy p1 { match { source-address any; } then { permit; } }
			policy p2;
			policy p3 { match { source-address any; } then { deny; } }
		} } }`)
		raw := tree.FormatJSON()
		var doc map[string]interface{}
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatalf("unmarshal: %v\n%s", err, raw)
		}
		arr := doc["security"].(map[string]interface{})["policies"].(map[string]interface{})["from-zone"].(map[string]interface{})["trust to-zone untrust"].(map[string]interface{})["policy"].([]interface{})
		if len(arr) != 3 {
			t.Fatalf("same-block mixed policy len = %d, want flat 3: %s", len(arr), raw)
		}
		if _, ok := arr[0].(map[string]interface{})["p1"]; !ok {
			t.Fatalf("arr[0] = %#v, want p1 object", arr[0])
		}
		if arr[1] != "p2" {
			t.Fatalf("arr[1] = %#v, want bare leaf \"p2\"", arr[1])
		}
		if _, ok := arr[2].(map[string]interface{})["p3"]; !ok {
			t.Fatalf("arr[2] = %#v, want p3 object", arr[2])
		}
	})

	t.Run("mixed-bare-leaf-and-braced-policies-cross-block", func(t *testing.T) {
		// Bare leaf first, braced second across repeated zone-pair blocks.
		bareFirst := parseHierText(t, `security { policies {
			from-zone trust to-zone untrust { policy p1; }
			from-zone trust to-zone untrust { policy p2 { match { source-address any; } then { permit; } } }
		} }`)
		raw1 := bareFirst.FormatJSON()
		var doc1 map[string]interface{}
		if err := json.Unmarshal([]byte(raw1), &doc1); err != nil {
			t.Fatalf("unmarshal bareFirst: %v\n%s", err, raw1)
		}
		arr1 := doc1["security"].(map[string]interface{})["policies"].(map[string]interface{})["from-zone"].(map[string]interface{})["trust to-zone untrust"].(map[string]interface{})["policy"].([]interface{})
		if len(arr1) != 2 || arr1[0] != "p1" {
			t.Fatalf("cross-block bareFirst = %#v, want [\"p1\", {p2: ...}]: %s", arr1, raw1)
		}
		if _, ok := arr1[1].(map[string]interface{})["p2"]; !ok {
			t.Fatalf("cross-block bareFirst[1] = %#v, want p2 object", arr1[1])
		}

		// Braced first, bare leaf second across repeated zone-pair blocks.
		bracedFirst := parseHierText(t, `security { policies {
			from-zone trust to-zone untrust { policy p1 { match { source-address any; } then { permit; } } }
			from-zone trust to-zone untrust { policy p2; }
		} }`)
		raw2 := bracedFirst.FormatJSON()
		var doc2 map[string]interface{}
		if err := json.Unmarshal([]byte(raw2), &doc2); err != nil {
			t.Fatalf("unmarshal bracedFirst: %v\n%s", err, raw2)
		}
		arr2 := doc2["security"].(map[string]interface{})["policies"].(map[string]interface{})["from-zone"].(map[string]interface{})["trust to-zone untrust"].(map[string]interface{})["policy"].([]interface{})
		if len(arr2) != 2 || arr2[1] != "p2" {
			t.Fatalf("cross-block bracedFirst = %#v, want [{p1: ...}, \"p2\"]: %s", arr2, raw2)
		}
		if _, ok := arr2[0].(map[string]interface{})["p1"]; !ok {
			t.Fatalf("cross-block bracedFirst[0] = %#v, want p1 object", arr2[0])
		}

		// Bare leaf followed by braced in same block (tests getOrCreateOrderedPolicyListJSON promotion).
		sameBareFirst := parseHierText(t, `security { policies { from-zone trust to-zone untrust {
			policy p1;
			policy p2 { match { source-address any; } then { deny; } }
		} } }`)
		raw3 := sameBareFirst.FormatJSON()
		var doc3 map[string]interface{}
		if err := json.Unmarshal([]byte(raw3), &doc3); err != nil {
			t.Fatalf("unmarshal sameBareFirst: %v\n%s", err, raw3)
		}
		arr3 := doc3["security"].(map[string]interface{})["policies"].(map[string]interface{})["from-zone"].(map[string]interface{})["trust to-zone untrust"].(map[string]interface{})["policy"].([]interface{})
		if len(arr3) != 2 || arr3[0] != "p1" {
			t.Fatalf("same-block bareFirst = %#v, want [\"p1\", {p2: ...}]: %s", arr3, raw3)
		}
		if _, ok := arr3[1].(map[string]interface{})["p2"]; !ok {
			t.Fatalf("same-block bareFirst[1] = %#v, want p2 object", arr3[1])
		}
	})
}

// TestProtocolsMPLSMultipleContainers20607 pins #20607: multiple sibling
// `protocols mpls` blocks (inside one `protocols` root or across separate
// `protocols` roots) must all contribute routes and LSPs to cfg.Protocols.MPLS
// while preserving conflicting duplicate action diagnostics.
func TestProtocolsMPLSMultipleContainers20607(t *testing.T) {
	oneBody := parseHierText(t, `
protocols {
    mpls {
        label-route 100 { swap 200; next-hop 10.0.0.2; }
        label-route 101 { swap 201; next-hop 10.0.0.3; }
        label-switched-path lsp-a { to 10.1.0.1/32; label 300; next-hop 10.0.0.2; }
        label-switched-path lsp-b { to 10.2.0.1/32; label 301; next-hop 10.0.0.3; }
    }
}`)
	siblingBodies := parseHierText(t, `
protocols {
    mpls {
        label-route 100 { swap 200; next-hop 10.0.0.2; }
        label-switched-path lsp-a { to 10.1.0.1/32; label 300; next-hop 10.0.0.2; }
    }
    mpls {
        label-route 101 { swap 201; next-hop 10.0.0.3; }
        label-switched-path lsp-b { to 10.2.0.1/32; label 301; next-hop 10.0.0.3; }
    }
}`)
	twoRoots := parseHierText(t, `
protocols {
    mpls {
        label-route 100 { swap 200; next-hop 10.0.0.2; }
        label-switched-path lsp-a { to 10.1.0.1/32; label 300; next-hop 10.0.0.2; }
    }
}
protocols {
    mpls {
        label-route 101 { swap 201; next-hop 10.0.0.3; }
        label-switched-path lsp-b { to 10.2.0.1/32; label 301; next-hop 10.0.0.3; }
    }
}`)

	wantCfg, err := CompileConfig(oneBody)
	if err != nil {
		t.Fatalf("oneBody CompileConfig: %v", err)
	}
	for _, tc := range []struct {
		name string
		tree *ConfigTree
	}{
		{"sibling-mpls-bodies", siblingBodies},
		{"two-protocols-roots", twoRoots},
	} {
		gotCfg, err := CompileConfig(tc.tree)
		if err != nil {
			t.Fatalf("%s CompileConfig: %v", tc.name, err)
		}
		if !reflect.DeepEqual(gotCfg.Protocols.MPLS, wantCfg.Protocols.MPLS) {
			t.Fatalf("%s MPLS = %+v, want %+v (#20607)", tc.name, gotCfg.Protocols.MPLS, wantCfg.Protocols.MPLS)
		}
	}

	// Conflicting duplicate actions across sibling mpls blocks must still error.
	conflict := parseHierText(t, `
protocols {
    mpls {
        label-route 100 { swap 200; next-hop 10.0.0.2; }
    }
    mpls {
        label-route 100 { php; next-hop 10.0.0.2; }
    }
}`)
	if _, err := CompileConfig(conflict); err == nil {
		t.Fatal("conflicting duplicate actions across sibling mpls blocks compiled without error")
	}
}

// TestSplitMPLSLabelRouteActionDeferred20721 pins #20721: splitting a
// label-route's next-hop and swap action across two top-level `mpls` roots
// must compile identically in either root order, while an actionless route
// still fails strict compilation with the missing-action diagnostic.
func TestSplitMPLSLabelRouteActionDeferred20721(t *testing.T) {
	single := parseHierText(t, `
mpls {
    label-route 100 {
        next-hop 10.0.0.2;
        swap 200;
    }
}`)
	nextHopFirst := parseHierText(t, `
mpls {
    label-route 100 {
        next-hop 10.0.0.2;
    }
}
mpls {
    label-route 100 {
        swap 200;
    }
}`)
	swapFirst := parseHierText(t, `
mpls {
    label-route 100 {
        swap 200;
    }
}
mpls {
    label-route 100 {
        next-hop 10.0.0.2;
    }
}`)
	wantCfg, err := CompileConfig(single)
	if err != nil {
		t.Fatalf("single CompileConfig: %v", err)
	}
	for _, tc := range []struct {
		name string
		tree *ConfigTree
	}{
		{"next-hop-first", nextHopFirst},
		{"swap-first", swapFirst},
	} {
		gotCfg, err := CompileConfig(tc.tree)
		if err != nil {
			t.Fatalf("%s CompileConfig: %v (#20721)", tc.name, err)
		}
		if !reflect.DeepEqual(gotCfg.Protocols.MPLS, wantCfg.Protocols.MPLS) {
			t.Fatalf("%s MPLS = %+v, want %+v", tc.name, gotCfg.Protocols.MPLS, wantCfg.Protocols.MPLS)
		}
	}

	// Genuinely actionless route still fails strict compile with the exact diagnostic.
	actionless := parseHierText(t, `
mpls {
    label-route 100 {
        next-hop 10.0.0.2;
    }
}`)
	_, err = CompileConfig(actionless)
	if err == nil || !strings.Contains(err.Error(), "must specify one of swap, php, pop, or vrf") {
		t.Fatalf("actionless label-route error = %v, want missing-action diagnostic", err)
	}
}

// TestMPLSCompileLinearIdentityLookup20906 pins #20906: compiling N distinct
// label-routes and LSPs across top-level `mpls` and `protocols mpls` must
// perform O(1) identity lookups per entry while retaining sorted output,
// conflict checks, and stack-depth limits.
func TestMPLSCompileLinearIdentityLookup20906(t *testing.T) {
	buildMPLS := func(n int) *ConfigTree {
		var b strings.Builder
		b.WriteString("protocols { mpls {\n")
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "label-route %d { swap %d; next-hop 10.0.0.2; }\n", 1000+i, 2000+i)
			fmt.Fprintf(&b, "label-switched-path lsp-%03d { to 10.1.%d.0/24; label %d; next-hop 10.0.0.2; }\n", i, i%250, 3000+i)
		}
		b.WriteString("} }\n")
		return parseHierText(t, b.String())
	}

	measure := func(n int) (int64, *MPLSConfig) {
		tree := buildMPLS(n)
		before := mplsIdentityLookups.Load()
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig(%d): %v", n, err)
		}
		return mplsIdentityLookups.Load() - before, cfg.Protocols.MPLS
	}

	l100, cfg100 := measure(100)
	l200, cfg200 := measure(200)
	if len(cfg100.LabelRoutes) != 100 || len(cfg100.LSPs) != 100 || len(cfg200.LabelRoutes) != 200 || len(cfg200.LSPs) != 200 {
		t.Fatalf("unexpected compiled MPLS counts")
	}
	if l100 != 200 || l200 != 400 {
		t.Fatalf("mplsIdentityLookups = (100->%d, 200->%d), want exact linear (200, 400) (#20906)", l100, l200)
	}
	// Verify deterministic sorted output order.
	for i := 1; i < len(cfg200.LabelRoutes); i++ {
		if cfg200.LabelRoutes[i-1].InLabel >= cfg200.LabelRoutes[i].InLabel {
			t.Fatalf("LabelRoutes not strictly sorted at %d", i)
		}
	}
	for i := 1; i < len(cfg200.LSPs); i++ {
		if cfg200.LSPs[i-1].Name >= cfg200.LSPs[i].Name {
			t.Fatalf("LSPs not strictly sorted at %d", i)
		}
	}
	// Verify stack-depth error is preserved across split merges.
	var firstHalf, secondHalf []string
	for i := 0; i < MaxMPLSStackDepth; i++ {
		firstHalf = append(firstHalf, fmt.Sprintf("%d", 100+i))
	}
	secondHalf = append(secondHalf, fmt.Sprintf("%d", 100+MaxMPLSStackDepth))
	deepStack := parseHierText(t, fmt.Sprintf(`
protocols {
    mpls {
        label-switched-path too-deep { to 10.1.0.1/32; out-labels [ %s ]; next-hop 10.0.0.2; }
    }
    mpls {
        label-switched-path too-deep { out-labels [ %s ]; }
    }
}`, strings.Join(firstHalf, " "), strings.Join(secondHalf, " ")))
	if _, err := CompileConfig(deepStack); err == nil || !strings.Contains(err.Error(), "label stack depth") {
		t.Fatalf("deep stack error = %v, want label stack depth error", err)
	}
}
