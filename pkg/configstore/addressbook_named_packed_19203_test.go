package configstore

import (
	"reflect"
	"sort"
	"testing"
)

// #19203: end-to-end strict commit (`CheckText`) verification for one-line
// packed named address books (`security/address-book/*`): valid packed runs
// compile identically to braced, and unknown keywords in packed runs are
// refused fail-closed (`packedTail: true` on `security/address-book/*` and
// `security/address-book/*/attach`).
func TestNamedAddressBookPackedCheckText19203(t *testing.T) {
	const zonesPrefix = `security { zones { security-zone trust { } security-zone untrust { } } `

	// EMPTY baseline row: zones only, no named address-book.
	emptyCfg, err := CheckText(zonesPrefix+`}`, -1)
	if err != nil {
		t.Fatalf("EMPTY baseline CheckText failed: %v", err)
	}
	if emptyCfg.Security.NamedAddressBooks["b1"] != nil {
		t.Fatalf("EMPTY baseline unexpectedly compiled NamedAddressBooks[b1]: %+v", emptyCfg.Security.NamedAddressBooks["b1"])
	}

	// Valid packed runs compile identically to braced through CheckText.
	validPairs := []struct {
		name   string
		braced string
		packed string
	}{
		{
			name:   "address_and_address_set",
			braced: `security { address-book { b1 { address a1 10.0.0.1/32; address-set s1 { address a1; } } } }`,
			packed: `security { address-book { b1 address a1 10.0.0.1/32 address-set s1 address a1; } }`,
		},
		{
			name:   "attach_and_address",
			braced: zonesPrefix + `address-book { b1 { attach { zone trust; } address a1 10.0.0.1/32; } } }`,
			packed: zonesPrefix + `address-book { b1 attach zone trust address a1 10.0.0.1/32; } }`,
		},
		{
			name:   "description_control",
			braced: zonesPrefix + `address-book { b1 { description corp; address a1 10.0.0.1/32; } } }`,
			packed: zonesPrefix + `address-book { b1 description corp; b1 { address a1 10.0.0.1/32; } } }`,
		},
	}

	for _, tc := range validPairs {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			bCfg, err := CheckText(tc.braced, -1)
			if err != nil {
				t.Fatalf("braced CheckText failed: %v", err)
			}
			pCfg, err := CheckText(tc.packed, -1)
			if err != nil {
				t.Fatalf("packed CheckText failed: %v", err)
			}
			bBook := bCfg.Security.NamedAddressBooks["b1"]
			pBook := pCfg.Security.NamedAddressBooks["b1"]
			if bBook == nil || pBook == nil {
				t.Fatalf("missing named book b1: braced=%+v packed=%+v", bBook, pBook)
			}
			if len(bBook.Addresses) == 0 {
				t.Fatalf("vacuous braced control: no addresses compiled")
			}
			if !reflect.DeepEqual(pBook.Addresses, bBook.Addresses) || !reflect.DeepEqual(pBook.AddressSets, bBook.AddressSets) {
				t.Fatalf("packed book mismatch:\n got: addrs=%+v sets=%+v\nwant: addrs=%+v sets=%+v",
					pBook.Addresses, pBook.AddressSets, bBook.Addresses, bBook.AddressSets)
			}
			gotZones := append([]string(nil), pBook.AttachedZones...)
			wantZones := append([]string(nil), bBook.AttachedZones...)
			sort.Strings(gotZones)
			sort.Strings(wantZones)
			if !reflect.DeepEqual(gotZones, wantZones) {
				t.Fatalf("attached zones = %v, want %v", gotZones, wantZones)
			}
		})
	}

	// Negative controls: unknown keywords in packed named address-book runs
	// MUST be refused fail-closed by CheckText.
	refused := []struct {
		name string
		src  string
	}{
		{"unknown_head_bogus_1", zonesPrefix + `address-book { b1 bogus 1; } }`},
		{"unknown_head_before_address", zonesPrefix + `address-book { b1 bogus 1 address a1 10.0.0.1/32; } }`},
		{"unknown_keyword_under_attach", zonesPrefix + `address-book { b1 attach bogus trust; } }`},
		{"unknown_trailing_keyword_after_address", zonesPrefix + `address-book { b1 address a1 10.0.0.1/32 bogus 1; } }`},
	}
	for _, tc := range refused {
		t.Run("refused/"+tc.name, func(t *testing.T) {
			if _, err := CheckText(tc.src, -1); err == nil {
				t.Fatalf("CheckText accepted invalid packed named book %q (%s)", tc.name, tc.src)
			}
		})
	}
}
