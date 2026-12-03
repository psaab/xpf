package config

import (
	"reflect"
	"sort"
	"testing"
)

// #19203: one-line packed named address books under `security/address-book/*`
// committed cleanly and compiled EMPTY (or kept only `attach` while dropping
// `address`), because the wildcard node asked compactNormalizeInScope with the
// operator's book name ("b1") instead of `"address-book"`, so packedStatements
// never ran.

func TestNamedAddressBookPackedRun19203(t *testing.T) {
	const zonesPrefix = `security { zones { security-zone trust { } security-zone untrust { } } `

	compileBook := func(t *testing.T, src string) (*Config, *Config) {
		t.Helper()
		tr, perrs := NewParser(src).Parse()
		if len(perrs) > 0 {
			t.Fatalf("parse(%q): %v", src, perrs)
		}
		if err := SchemaValidate(tr); err != nil {
			t.Fatalf("SchemaValidate(%q): %v", src, err)
		}
		strictCfg, err := CompileConfig(tr)
		if err != nil {
			t.Fatalf("CompileConfig(%q): %v", src, err)
		}
		trL, _ := NewParser(src).Parse()
		lenientCfg, err := CompileConfigLenient(trL)
		if err != nil {
			t.Fatalf("CompileConfigLenient(%q): %v", src, err)
		}
		return strictCfg, lenientCfg
	}

	bookSummary := func(cfg *Config, name string) (addrs map[string]string, sets map[string][]string, attached []string) {
		nb := cfg.Security.NamedAddressBooks[name]
		if nb == nil {
			return nil, nil, nil
		}
		addrs = make(map[string]string, len(nb.Addresses))
		for k, v := range nb.Addresses {
			addrs[k] = v.Value
		}
		sets = make(map[string][]string, len(nb.AddressSets))
		for k, v := range nb.AddressSets {
			m := append([]string(nil), v.Addresses...)
			sort.Strings(m)
			sets[k] = m
		}
		attached = append([]string(nil), nb.AttachedZones...)
		sort.Strings(attached)
		return addrs, sets, attached
	}

	// EMPTY baseline row (zones only, no named address-book): proves non-vacuity
	// on both strict and lenient compile paths.
	t.Run("empty_baseline_has_no_named_book", func(t *testing.T) {
		emptySrc := zonesPrefix + `}`
		eStrict, eLenient := compileBook(t, emptySrc)
		if eStrict.Security.NamedAddressBooks["b1"] != nil {
			t.Fatalf("EMPTY strict row unexpectedly compiled NamedAddressBooks[b1]: %+v", eStrict.Security.NamedAddressBooks["b1"])
		}
		if eLenient.Security.NamedAddressBooks["b1"] != nil {
			t.Fatalf("EMPTY lenient row unexpectedly compiled NamedAddressBooks[b1]: %+v", eLenient.Security.NamedAddressBooks["b1"])
		}
	})

	t.Run("packed_address_and_address_set_matches_braced", func(t *testing.T) {
		bracedSrc := `security { address-book { b1 { address a1 10.0.0.1/32; address-set s1 { address a1; } } } }`
		packedSrc := `security { address-book { b1 address a1 10.0.0.1/32 address-set s1 address a1; } }`

		bStrict, bLenient := compileBook(t, bracedSrc)
		pStrict, pLenient := compileBook(t, packedSrc)

		wantAddrs, wantSets, wantAttach := bookSummary(bStrict, "b1")
		gotAddrs, gotSets, gotAttach := bookSummary(pStrict, "b1")
		if len(wantAddrs) == 0 || len(wantSets) == 0 {
			t.Fatalf("vacuous braced control: addrs=%v sets=%v", wantAddrs, wantSets)
		}
		if !reflect.DeepEqual(gotAddrs, wantAddrs) || !reflect.DeepEqual(gotSets, wantSets) || !reflect.DeepEqual(gotAttach, wantAttach) {
			t.Fatalf("strict packed named book mismatch (#19203):\n got: addrs=%v sets=%v attach=%v\nwant: addrs=%v sets=%v attach=%v",
				gotAddrs, gotSets, gotAttach, wantAddrs, wantSets, wantAttach)
		}

		wantLAddrs, wantLSets, wantLAttach := bookSummary(bLenient, "b1")
		gotLAddrs, gotLSets, gotLAttach := bookSummary(pLenient, "b1")
		if len(wantLAddrs) == 0 || len(wantLSets) == 0 {
			t.Fatalf("vacuous lenient braced control: addrs=%v sets=%v", wantLAddrs, wantLSets)
		}
		if !reflect.DeepEqual(gotLAddrs, wantLAddrs) || !reflect.DeepEqual(gotLSets, wantLSets) || !reflect.DeepEqual(gotLAttach, wantLAttach) {
			t.Fatalf("lenient packed named book mismatch (#19203):\n got: addrs=%v sets=%v attach=%v\nwant: addrs=%v sets=%v attach=%v",
				gotLAddrs, gotLSets, gotLAttach, wantLAddrs, wantLSets, wantLAttach)
		}
	})

	t.Run("packed_attach_then_address_keeps_both", func(t *testing.T) {
		bracedSrc := zonesPrefix + `address-book { b1 { attach { zone trust; } address a1 10.0.0.1/32; } } }`
		packedSrc := zonesPrefix + `address-book { b1 attach zone trust address a1 10.0.0.1/32; } }`

		bStrict, bLenient := compileBook(t, bracedSrc)
		pStrict, pLenient := compileBook(t, packedSrc)

		wantAddrs, wantSets, wantAttach := bookSummary(bStrict, "b1")
		if len(wantAddrs) == 0 || len(wantAttach) == 0 {
			t.Fatalf("vacuous braced strict control: addrs=%v attach=%v", wantAddrs, wantAttach)
		}
		gotAddrs, gotSets, gotAttach := bookSummary(pStrict, "b1")
		if !reflect.DeepEqual(gotAddrs, wantAddrs) || !reflect.DeepEqual(gotSets, wantSets) || !reflect.DeepEqual(gotAttach, wantAttach) {
			t.Fatalf("packed attach+address mismatch (#19203):\n got: addrs=%v sets=%v attach=%v\nwant: addrs=%v sets=%v attach=%v",
				gotAddrs, gotSets, gotAttach, wantAddrs, wantSets, wantAttach)
		}
		if z := pStrict.Security.Zones["trust"]; z == nil || z.AddressBook == nil || z.AddressBook.Addresses["a1"] == nil {
			t.Fatalf("attached zone trust did not receive folded address a1: %+v", z)
		}
		wantLAddrs, _, wantLAttach := bookSummary(bLenient, "b1")
		if len(wantLAddrs) == 0 || len(wantLAttach) == 0 {
			t.Fatalf("vacuous braced lenient control: addrs=%v attach=%v", wantLAddrs, wantLAttach)
		}
		gotLAddrs, _, gotLAttach := bookSummary(pLenient, "b1")
		if !reflect.DeepEqual(gotLAddrs, wantLAddrs) || !reflect.DeepEqual(gotLAttach, wantLAttach) {
			t.Fatalf("lenient packed attach+address mismatch: addrs=%v attach=%v", gotLAddrs, gotLAttach)
		}
	})

	t.Run("packed_two_addresses_and_two_attaches", func(t *testing.T) {
		bracedSrc := zonesPrefix + `address-book { b1 { attach { zone trust; zone untrust; } address a1 10.0.0.1/32; address a2 10.0.0.2/32; } } }`
		packedSrc := zonesPrefix + `address-book { b1 attach zone trust attach zone untrust address a1 10.0.0.1/32 address a2 10.0.0.2/32; } }`
		bStrict, _ := compileBook(t, bracedSrc)
		pStrict, _ := compileBook(t, packedSrc)
		wantAddrs, _, wantAttach := bookSummary(bStrict, "b1")
		gotAddrs, _, gotAttach := bookSummary(pStrict, "b1")
		if len(wantAddrs) != 2 || len(wantAttach) != 2 {
			t.Fatalf("vacuous braced control: addrs=%v attach=%v", wantAddrs, wantAttach)
		}
		if !reflect.DeepEqual(gotAddrs, wantAddrs) || !reflect.DeepEqual(gotAttach, wantAttach) {
			t.Fatalf("packed multi-statement mismatch:\n got: addrs=%v attach=%v\nwant: addrs=%v attach=%v",
				gotAddrs, gotAttach, wantAddrs, wantAttach)
		}
	})

	t.Run("valid_description_and_apply_groups_preserved", func(t *testing.T) {
		src := `groups { G { security { address-book { b1 { address a1 10.0.0.1/32; } } } } } apply-groups G; ` +
			zonesPrefix + `address-book { b1 description corp-book; b1 { attach { zone trust; } } } }`
		tr, perrs := NewParser(src).Parse()
		if len(perrs) > 0 {
			t.Fatalf("parse: %v", perrs)
		}
		if err := SchemaValidate(tr); err != nil {
			t.Fatalf("SchemaValidate rejected valid named book description/apply-groups: %v", err)
		}
	})

	// Negative controls: unknown keywords in packed named address-book runs
	// MUST be refused at strict commit (no silent fail-open drop).
	for _, tc := range []struct {
		name string
		src  string
	}{
		{
			name: "unknown_head_bogus_1",
			src:  zonesPrefix + `address-book { b1 bogus 1; } }`,
		},
		{
			name: "unknown_head_before_address",
			src:  zonesPrefix + `address-book { b1 bogus 1 address a1 10.0.0.1/32; } }`,
		},
		{
			name: "unknown_keyword_under_attach",
			src:  zonesPrefix + `address-book { b1 attach bogus trust; } }`,
		},
		{
			name: "unknown_trailing_keyword_after_address",
			src:  zonesPrefix + `address-book { b1 address a1 10.0.0.1/32 bogus 1; } }`,
		},
	} {
		t.Run("refused/"+tc.name, func(t *testing.T) {
			tr, perrs := NewParser(tc.src).Parse()
			if len(perrs) > 0 {
				t.Fatalf("parse: %v", perrs)
			}
			sErr := SchemaValidate(tr)
			_, cErr := CompileConfig(tr)
			if sErr == nil && cErr == nil {
				t.Fatalf("both SchemaValidate and CompileConfig accepted invalid packed named book %q (%s)", tc.name, tc.src)
			}
		})
	}

	t.Run("refused_undefined_attached_zone_in_packed_run", func(t *testing.T) {
		badSrc := zonesPrefix + `address-book { b1 attach zone nosuchzone address a1 10.0.0.1/32; } }`
		tr, perrs := NewParser(badSrc).Parse()
		if len(perrs) > 0 {
			t.Fatalf("parse: %v", perrs)
		}
		if _, err := CompileConfig(tr); err == nil {
			t.Fatal("CompileConfig accepted packed named book attaching undefined zone")
		}
	})

	t.Run("refused_undefined_address_set_member_in_packed_run", func(t *testing.T) {
		badSrc := zonesPrefix + `address-book { b1 attach zone trust address a1 10.0.0.1/32 address-set s1 address nosuchaddr; } }`
		tr, perrs := NewParser(badSrc).Parse()
		if len(perrs) > 0 {
			t.Fatalf("parse: %v", perrs)
		}
		if _, err := CompileConfig(tr); err == nil {
			t.Fatal("CompileConfig accepted packed named book with undefined address-set member")
		}
	})
}
