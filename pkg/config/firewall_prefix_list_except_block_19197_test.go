package config

import (
	"reflect"
	"strings"
	"testing"
)

// #19197: valid Junos hierarchical `source-prefix-list { PL except; }` and
// `destination-prefix-list { PL except; }` were refused at commit by the
// #16535 multi-token block child check even though firewallPrefixListRefs
// (#3843) explicitly compiles `<name> except` block children.

func TestFirewallPrefixListExceptBlock19197(t *testing.T) {
	const prefixLists = `policy-options { prefix-list PL { 10.0.0.0/8; } prefix-list PL2 { 192.0.2.0/24; } prefix-list PL6 { 2001:db8::/32; } prefix-list PL6B { 2001:db8:1::/48; } prefix-list PLANY { 10.0.0.0/8; 2001:db8::/32; } prefix-list PLANY2 { 192.0.2.0/24; 2001:db8:1::/48; } } `

	wrapFilter := func(family, leaf, body string) string {
		switch family {
		case "implicit":
			return prefixLists + `firewall { filter F { term T { from { ` + leaf + ` ` + body + ` } then { discard; } } } }`
		default:
			return prefixLists + `firewall { family ` + family + ` { filter F { term T { from { ` + leaf + ` ` + body + ` } then { discard; } } } } }`
		}
	}

	readRefs := func(t *testing.T, cfg *Config, family, leaf string) []PrefixListRef {
		t.Helper()
		extract := func(f *FirewallFilter, label string) []PrefixListRef {
			if f == nil || len(f.Terms) != 1 {
				t.Fatalf("family %s (%s) filter F missing or wrong term count: %+v", family, label, f)
			}
			if leaf == "source-prefix-list" {
				return f.Terms[0].SourcePrefixLists
			}
			return f.Terms[0].DestPrefixLists
		}
		switch family {
		case "inet", "implicit":
			return extract(cfg.Firewall.FiltersInet["F"], "inet")
		case "inet6":
			return extract(cfg.Firewall.FiltersInet6["F"], "inet6")
		case "any":
			v4 := extract(cfg.Firewall.FiltersInet["F"], "inet")
			v6 := extract(cfg.Firewall.FiltersInet6["F"], "inet6")
			if !reflect.DeepEqual(v4, v6) {
				t.Fatalf("family any filter F diverged between inet (%+v) and inet6 (%+v)", v4, v6)
			}
			return v4
		default:
			t.Fatalf("unexpected family %q", family)
			return nil
		}
	}

	families := []struct {
		name string
		pl1  string
		pl2  string
	}{
		{"inet", "PL", "PL2"},
		{"inet6", "PL6", "PL6B"},
		{"any", "PLANY", "PLANY2"},
		{"implicit", "PL", "PL2"},
	}

	for _, fam := range families {
		for _, leaf := range []string{"source-prefix-list", "destination-prefix-list"} {
			t.Run(fam.name+"/"+leaf+"/block_except", func(t *testing.T) {
				src := wrapFilter(fam.name, leaf, `{ `+fam.pl1+` except; }`)
				tr, perrs := NewParser(src).Parse()
				if len(perrs) > 0 {
					t.Fatalf("parse: %v", perrs)
				}
				if err := SchemaValidate(tr); err != nil {
					t.Fatalf("SchemaValidate refused valid %s { %s except; }: %v", leaf, fam.pl1, err)
				}
				strictCfg, err := CompileConfig(tr)
				if err != nil {
					t.Fatalf("CompileConfig refused valid %s { %s except; }: %v", leaf, fam.pl1, err)
				}
				trL, _ := NewParser(src).Parse()
				lenientCfg, err := CompileConfigLenient(trL)
				if err != nil {
					t.Fatalf("CompileConfigLenient failed: %v", err)
				}
				want := []PrefixListRef{{Name: fam.pl1, Except: true}}
				if got := readRefs(t, strictCfg, fam.name, leaf); !reflect.DeepEqual(got, want) {
					t.Fatalf("strict refs = %+v, want %+v", got, want)
				}
				if got := readRefs(t, lenientCfg, fam.name, leaf); !reflect.DeepEqual(got, want) {
					t.Fatalf("lenient refs = %+v, want %+v", got, want)
				}
				// Compare against single-line leaf spelling for exact parity.
				leafSrc := wrapFilter(fam.name, leaf, fam.pl1+` except;`)
				trLeaf, _ := NewParser(leafSrc).Parse()
				if err := SchemaValidate(trLeaf); err != nil {
					t.Fatalf("SchemaValidate leaf control: %v", err)
				}
				leafCfg, err := CompileConfig(trLeaf)
				if err != nil {
					t.Fatalf("CompileConfig leaf control: %v", err)
				}
				if got := readRefs(t, leafCfg, fam.name, leaf); !reflect.DeepEqual(got, want) {
					t.Fatalf("leaf control refs = %+v, want %+v", got, want)
				}
			})

			t.Run(fam.name+"/"+leaf+"/block_multi_except", func(t *testing.T) {
				src := wrapFilter(fam.name, leaf, `{ `+fam.pl1+` except; `+fam.pl2+` except; }`)
				tr, perrs := NewParser(src).Parse()
				if len(perrs) > 0 {
					t.Fatalf("parse: %v", perrs)
				}
				if err := SchemaValidate(tr); err != nil {
					t.Fatalf("SchemaValidate refused multi-except block: %v", err)
				}
				cfg, err := CompileConfig(tr)
				if err != nil {
					t.Fatalf("CompileConfig refused multi-except block: %v", err)
				}
				want := []PrefixListRef{
					{Name: fam.pl1, Except: true},
					{Name: fam.pl2, Except: true},
				}
				if got := readRefs(t, cfg, fam.name, leaf); !reflect.DeepEqual(got, want) {
					t.Fatalf("multi-except block refs = %+v, want %+v", got, want)
				}
			})

			t.Run(fam.name+"/"+leaf+"/block_mixed_plain_and_except_syntax_admitted", func(t *testing.T) {
				// `{ PL1; PL2 except; }` is valid Junos block syntax accepted by
				// SchemaValidate and compiled by firewallPrefixListRefs on lenient
				// load (strict CompileConfig separately rejects combining a
				// positive and negated prefix-list in a single term).
				src := wrapFilter(fam.name, leaf, `{ `+fam.pl1+`; `+fam.pl2+` except; }`)
				tr, perrs := NewParser(src).Parse()
				if len(perrs) > 0 {
					t.Fatalf("parse: %v", perrs)
				}
				if err := SchemaValidate(tr); err != nil {
					t.Fatalf("SchemaValidate refused valid mixed block syntax: %v", err)
				}
				cfg, err := CompileConfigLenient(tr)
				if err != nil {
					t.Fatalf("CompileConfigLenient failed on mixed block: %v", err)
				}
				want := []PrefixListRef{
					{Name: fam.pl1, Except: false},
					{Name: fam.pl2, Except: true},
				}
				if got := readRefs(t, cfg, fam.name, leaf); !reflect.DeepEqual(got, want) {
					t.Fatalf("mixed block refs = %+v, want %+v", got, want)
				}
			})

			t.Run(fam.name+"/"+leaf+"/block_plain_control", func(t *testing.T) {
				src := wrapFilter(fam.name, leaf, `{ `+fam.pl1+`; }`)
				tr, perrs := NewParser(src).Parse()
				if len(perrs) > 0 {
					t.Fatalf("parse: %v", perrs)
				}
				if err := SchemaValidate(tr); err != nil {
					t.Fatalf("SchemaValidate refused plain control: %v", err)
				}
				cfg, err := CompileConfig(tr)
				if err != nil {
					t.Fatalf("CompileConfig refused plain control: %v", err)
				}
				want := []PrefixListRef{{Name: fam.pl1, Except: false}}
				if got := readRefs(t, cfg, fam.name, leaf); !reflect.DeepEqual(got, want) {
					t.Fatalf("plain control refs = %+v, want %+v", got, want)
				}
			})
		}
	}

	// Negative controls: invalid multi-token block children MUST remain refused.
	refused := []struct {
		name string
		src  string
		sub  string
	}{
		{
			name: "source-prefix-list bogus second token",
			src:  wrapFilter("inet", "source-prefix-list", `{ PL bogus; }`),
			sub:  "only one value per statement",
		},
		{
			name: "destination-prefix-list bogus second token",
			src:  wrapFilter("inet", "destination-prefix-list", `{ PL bogus; }`),
			sub:  "only one value per statement",
		},
		{
			name: "source-prefix-list except extra third token",
			src:  wrapFilter("inet", "source-prefix-list", `{ PL except extra; }`),
			sub:  "only one value per statement",
		},
		{
			name: "destination-prefix-list except extra third token",
			src:  wrapFilter("inet6", "destination-prefix-list", `{ PL6 except extra; }`),
			sub:  "only one value per statement",
		},
		{
			name: "reversed except before name",
			src:  wrapFilter("inet", "source-prefix-list", `{ except PL; }`),
			sub:  "only one value per statement",
		},
		{
			name: "quoted except is a value not modifier",
			src:  wrapFilter("inet", "source-prefix-list", `{ PL "except"; }`),
			sub:  "only one value per statement",
		},
		{
			name: "nested block under PL except refused",
			src:  wrapFilter("inet", "source-prefix-list", `{ PL except { nested; } }`),
			sub:  "nested content",
		},
		{
			name: "non-prefix-list leaf still refuses except",
			src:  prefixLists + `firewall { family inet { filter F { term T { from { protocol { tcp except; } } then { discard; } } } } }`,
			sub:  "only one value per statement",
		},
	}

	for _, tc := range refused {
		t.Run("refused/"+tc.name, func(t *testing.T) {
			tr, perrs := NewParser(tc.src).Parse()
			if len(perrs) > 0 {
				t.Fatalf("parse: %v", perrs)
			}
			err := SchemaValidate(tr)
			if err == nil {
				t.Fatalf("SchemaValidate accepted invalid shape %q", tc.name)
			}
			if !strings.Contains(err.Error(), tc.sub) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.sub)
			}
		})
	}

	// Undefined prefix-list with `except` in a block must still fail closed at strict compile.
	t.Run("undefined_prefix_list_except_refused_strict", func(t *testing.T) {
		src := wrapFilter("inet", "source-prefix-list", `{ NOSUCH except; }`)
		tr, perrs := NewParser(src).Parse()
		if len(perrs) > 0 {
			t.Fatalf("parse: %v", perrs)
		}
		if err := SchemaValidate(tr); err != nil {
			t.Fatalf("SchemaValidate should allow syntax before ref-check: %v", err)
		}
		if _, err := CompileConfig(tr); err == nil {
			t.Fatal("CompileConfig accepted undefined prefix-list NOSUCH with except")
		}
	})
}
