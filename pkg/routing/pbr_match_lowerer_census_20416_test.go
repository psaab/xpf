package routing

import (
	"reflect"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestPBRFilterMatchLowererCensus20416 proves #20416 for the kernel FBF/PBR
// lowerer (BuildPBRRules / pbrTermL4).
//
// For EVERY match field on config.FirewallFilterTerm, setting that field
// alongside a representable source-address and RoutingInstance MUST NOT emit
// the exact same widened kernel PBRRule as the baseline source-address-only
// term: BuildPBRRules must either encode the field into the emitted PBRRule or
// fail closed (emit 0 rules and return a non-nil degraded error).
func TestPBRFilterMatchLowererCensus20416(t *testing.T) {
	nonMatchFields := map[string]bool{
		"Name":                          true,
		"unknownChildren":               true,
		"nameless":                      true,
		"Action":                        true,
		"TerminalActions":               true,
		"routingInstanceTargetFirst":    true,
		"routingInstanceTargetConflict": true,
		"UnknownActions":                true,
		"RejectMessageType":             true,
		"NextTerm":                      true,
		"RoutingInstance":               true,
		"Log":                           true,
		"Syslog":                        true,
		"Count":                         true,
		"ForwardingClass":               true,
		"LossPriority":                  true,
		"DSCPRewrite":                   true,
		"Policer":                       true,
		"CrossFamilyMatchSpellings":     true,
		"UncoveredFamilyExcept16001":    true,
	}

	makeCfg := func(term *config.FirewallFilterTerm) *config.Config {
		return &config.Config{
			RoutingInstances: []*config.RoutingInstanceConfig{
				{Name: "wan-alt", InstanceType: "forwarding"},
			},
			PolicyOptions: config.PolicyOptionsConfig{
				PrefixLists: map[string]*config.PrefixList{
					"pl-v4": {Name: "pl-v4", Prefixes: []string{"198.51.100.0/24"}},
				},
			},
			Interfaces: config.InterfacesConfig{
				Interfaces: map[string]*config.InterfaceConfig{
					"ge-0/0/0": {
						Name: "ge-0/0/0",
						Units: map[int]*config.InterfaceUnit{
							0: {
								Number:        0,
								Addresses:     []string{"192.0.2.1/24"},
								FilterInputV4: "fbf-in",
							},
						},
					},
				},
			},
			Firewall: config.FirewallConfig{
				FiltersInet: map[string]*config.FirewallFilter{
					"fbf-in": {
						Name:  "fbf-in",
						Terms: []*config.FirewallFilterTerm{term},
					},
				},
			},
		}
	}

	baseTerm := func() *config.FirewallFilterTerm {
		return &config.FirewallFilterTerm{
			Name:            "t1",
			SourceAddresses: []string{"192.0.2.0/24"},
			RoutingInstance: "wan-alt",
		}
	}
	baseRules, err := BuildPBRRules(makeCfg(baseTerm()))
	if err != nil || len(baseRules) != 1 {
		t.Fatalf("baseline BuildPBRRules = (%d rules, %v), want (1, nil)", len(baseRules), err)
	}

	termType := reflect.TypeOf(config.FirewallFilterTerm{})
	seen := make(map[string]bool, termType.NumField())
	for i := range termType.NumField() {
		seen[termType.Field(i).Name] = true
	}
	for name := range nonMatchFields {
		if !seen[name] {
			t.Fatalf("stale entry %q in nonMatchFields (no longer on config.FirewallFilterTerm)", name)
		}
	}
	for i := range termType.NumField() {
		f := termType.Field(i)
		if nonMatchFields[f.Name] || f.Name == "SourceAddresses" {
			continue
		}
		t.Run(f.Name, func(t *testing.T) {
			term := baseTerm()
			fv := reflect.ValueOf(term).Elem().Field(i)
			populatePBRCensusField(t, f.Name, fv)

			rules, err := BuildPBRRules(makeCfg(term))
			if err == nil && reflect.DeepEqual(rules, baseRules) {
				t.Fatalf("BuildPBRRules silently dropped FirewallFilterTerm.%s and emitted the widened baseline rule %+v", f.Name, rules)
			}
			// If a field is unsupported, it must never emit partial rules.
			if err != nil && len(rules) != 0 {
				t.Fatalf("BuildPBRRules returned error %v for FirewallFilterTerm.%s yet still emitted %d rules", err, f.Name, len(rules))
			}
		})
	}
}

func populatePBRCensusField(t *testing.T, fieldName string, fv reflect.Value) {
	t.Helper()
	switch fieldName {
	case "DestAddresses":
		fv.Set(reflect.ValueOf([]string{"198.51.100.0/24"}))
	case "SourcePrefixLists", "DestPrefixLists":
		fv.Set(reflect.ValueOf([]config.PrefixListRef{{Name: "pl-v4"}}))
	case "DSCPs":
		fv.Set(reflect.ValueOf([]string{"ef"}))
	case "Protocols":
		fv.Set(reflect.ValueOf([]string{"tcp"}))
	case "SourcePorts", "DestinationPorts", "SourcePortsExcept", "DestPortsExcept":
		fv.Set(reflect.ValueOf([]string{"443"}))
	case "TCPFlags":
		fv.Set(reflect.ValueOf([]string{"syn"}))
	case "ICMPTypes", "ICMPCodes":
		fv.Set(reflect.ValueOf([]int{8}))
	case "FlexMatchRangeNames":
		fv.Set(reflect.ValueOf([]string{"r1", "r2"}))
	default:
		switch fv.Type() {
		case reflect.TypeOf([]string(nil)):
			fv.Set(reflect.ValueOf([]string{"US"}))
		case reflect.TypeOf([]int(nil)):
			fv.Set(reflect.ValueOf([]int{100}))
		case reflect.TypeOf([]uint32(nil)):
			fv.Set(reflect.ValueOf([]uint32{65001}))
		case reflect.TypeOf(false):
			fv.SetBool(true)
		case reflect.TypeOf((*config.FlexMatchConfig)(nil)):
			fv.Set(reflect.ValueOf(&config.FlexMatchConfig{
				MatchStart: "layer-3",
				ByteOffset: 0,
				BitLength:  8,
				Value:      0x45,
				Mask:       0xff,
				ValueSet:   true,
				MaskSet:    true,
			}))
		default:
			t.Fatalf("unhandled match field type %s (%s) — update populatePBRCensusField", fieldName, fv.Type())
		}
	}
}
