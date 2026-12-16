package config

import (
	"reflect"
	"sort"
	"testing"
)

func sortCompletions20327(in []SchemaCompletion) []SchemaCompletion {
	out := append([]SchemaCompletion(nil), in...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Desc < out[j].Desc
	})
	return out
}

// TestProvideValuesAndAuthorizedParity_20327 verifies that ProvideValues and
// allow-all ProvideValuesAuthorized share one canonical switch and return
// identical candidate sets across groups literally named "global" and
// "interfaces", shadowed predefined application names, and tolerant-path
// nil entries without panicking.
func TestProvideValuesAndAuthorizedParity_20327(t *testing.T) {
	cfg := &Config{
		Security: SecurityConfig{
			Zones: map[string]*ZoneConfig{
				"trust":   {Name: "trust", Description: "LAN"},
				"nilzone": nil,
			},
			AddressBook: &AddressBook{
				Addresses: map[string]*Address{
					"host-a":  {Name: "host-a", Value: "10.0.0.1/32"},
					"niladdr": nil,
				},
				AddressSets: map[string]*AddressSet{
					"set-a":  {Name: "set-a"},
					"nilset": nil,
				},
			},
			Policies: []*ZonePairPolicies{
				nil,
				{
					FromZone: "trust",
					ToZone:   "untrust",
					Policies: []*Policy{
						nil,
						{Name: "allow-web", Description: "web egress"},
					},
				},
			},
			GlobalPolicies: []*Policy{
				nil,
				{Name: "global-allow", Description: "global rule"},
			},
		},
		Applications: ApplicationsConfig{
			Applications: map[string]*Application{
				"junos-ssh":  {Name: "junos-ssh", Description: "custom ssh override"},
				"custom-app": {Name: "custom-app", Description: "app"},
				"nilapp":     nil,
			},
			ApplicationSets: map[string]*ApplicationSet{
				"custom-set": {Name: "custom-set"},
				"nilappset":  nil,
			},
		},
		Interfaces: InterfacesConfig{
			Interfaces: map[string]*InterfaceConfig{
				"ge-0/0/1": {
					Name:        "ge-0/0/1",
					Description: "wan",
					Units: map[int]*InterfaceUnit{
						0:  {Number: 0, Description: "main"},
						10: nil,
					},
				},
				"niliface": nil,
			},
		},
	}

	allowAll := compileConfRules19371(t, ".*", true, "", false)

	t.Run("group_named_global_resolves_zone_pair_policies", func(t *testing.T) {
		path := []string{"groups", "global", "security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy"}
		plain := sortCompletions20327(ProvideValues(cfg, ValueHintPolicyName, path, false))
		authz := sortCompletions20327(ProvideValuesAuthorized(cfg, ValueHintPolicyName, path, false, allowAll, true))
		want := []SchemaCompletion{{Name: "allow-web", Desc: "web egress"}}
		if !reflect.DeepEqual(plain, want) {
			t.Fatalf("ProvideValues = %+v, want %+v", plain, want)
		}
		if !reflect.DeepEqual(authz, want) {
			t.Fatalf("ProvideValuesAuthorized = %+v, want %+v", authz, want)
		}
	})

	t.Run("group_named_interfaces_resolves_unit_numbers", func(t *testing.T) {
		path := []string{"groups", "interfaces", "interfaces", "ge-0/0/1", "unit"}
		plain := sortCompletions20327(ProvideValues(cfg, ValueHintUnitNumber, path, false))
		authz := sortCompletions20327(ProvideValuesAuthorized(cfg, ValueHintUnitNumber, path, false, allowAll, true))
		want := []SchemaCompletion{{Name: "0", Desc: "main"}}
		if !reflect.DeepEqual(plain, want) {
			t.Fatalf("ProvideValues = %+v, want %+v", plain, want)
		}
		if !reflect.DeepEqual(authz, want) {
			t.Fatalf("ProvideValuesAuthorized = %+v, want %+v", authz, want)
		}
	})

	t.Run("nil_entries_and_shadowed_predefined_parity", func(t *testing.T) {
		cases := []struct {
			hint ValueHint
			path []string
		}{
			{ValueHintZoneName, []string{"security", "zones", "security-zone"}},
			{ValueHintAddressName, []string{"security", "address-book", "global", "address-set"}},
			{ValueHintPolicyAddress, []string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-web", "match", "source-address"}},
			{ValueHintAppName, []string{"applications", "application"}},
			{ValueHintAppSetName, []string{"applications", "application-set"}},
			{ValueHintPolicyApp, []string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-web", "match", "application"}},
			{ValueHintInterfaceName, []string{"interfaces"}},
		}
		for _, tc := range cases {
			plain := sortCompletions20327(ProvideValues(cfg, tc.hint, tc.path, false))
			authz := sortCompletions20327(ProvideValuesAuthorized(cfg, tc.hint, tc.path, false, allowAll, true))
			if !reflect.DeepEqual(plain, authz) {
				t.Fatalf("hint %v diverged: plain=%+v authz=%+v", tc.hint, plain, authz)
			}
			if tc.hint == ValueHintAppName || tc.hint == ValueHintPolicyApp {
				count := 0
				for _, c := range plain {
					if c.Name == "junos-ssh" {
						count++
						if c.Desc != "custom ssh override" {
							t.Fatalf("hint %v emitted shadowed predefined junos-ssh: %+v", tc.hint, c)
						}
					}
				}
				if count != 1 {
					t.Fatalf("hint %v: expected exactly 1 junos-ssh entry, got %d", tc.hint, count)
				}
			}
		}
	})
}
