package daemon

import (
	"reflect"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestLo0FilterMatchLowererCensus20416 proves #20416 for BOTH kernel lo0
// lowerers (toNftLo0Term for netlink and nftRulesFromTerm for the text oracle).
//
// For EVERY match field on config.FirewallFilterTerm, setting that field
// alongside a representable source-address and Action=accept MUST NOT produce
// the same bare source-address accept rule as the baseline term: BOTH lowerers
// must either carry/render a specific predicate for that field OR explicitly
// refuse the term fail-closed. Adding a new match field to FirewallFilterTerm
// without handling or refusing it in both lo0 lowerers fails this test.
func TestLo0FilterMatchLowererCensus20416(t *testing.T) {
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

	pl := map[string]*config.PrefixList{
		"pl-v4": {Name: "pl-v4", Prefixes: []string{"198.51.100.0/24"}},
		"pl-v6": {Name: "pl-v6", Prefixes: []string{"2001:db8:1::/48"}},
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

	families := []struct {
		family   string
		baseSrc  string
		destAddr string
		plName   string
	}{
		{family: "ip", baseSrc: "192.0.2.1/32", destAddr: "198.51.100.2/32", plName: "pl-v4"},
		{family: "ip6", baseSrc: "2001:db8::1/128", destAddr: "2001:db8:1::2/128", plName: "pl-v6"},
	}

	for _, fam := range families {
		t.Run(fam.family, func(t *testing.T) {
			baseTerm := func() *config.FirewallFilterTerm {
				return &config.FirewallFilterTerm{
					Name:            "base",
					SourceAddresses: []string{fam.baseSrc},
					Action:          config.FilterActionAccept,
				}
			}
			baseDTO := toNftLo0Term(baseTerm(), pl)
			baseOracle := strings.Join(nftRulesFromTerm(baseTerm(), fam.family, pl), "\n")

			for i := range termType.NumField() {
				f := termType.Field(i)
				if nonMatchFields[f.Name] || f.Name == "SourceAddresses" {
					continue
				}

				t.Run(f.Name, func(t *testing.T) {
					term := baseTerm()
					fv := reflect.ValueOf(term).Elem().Field(i)
					populateLo0CensusField(t, f.Name, fv, fam.destAddr, fam.plName)

					dto := toNftLo0Term(term, pl)
					oracleRules := nftRulesFromTerm(term, fam.family, pl)
					oracleText := strings.Join(oracleRules, "\n")

					// Netlink side: must differ from baseline DTO (either carries the
					// predicate field or sets a refusal marker).
					if reflect.DeepEqual(dto, baseDTO) {
						t.Fatalf("toNftLo0Term(%s) silently dropped FirewallFilterTerm.%s (DTO identical to baseline accept)", fam.family, f.Name)
					}
					// Text oracle side: must differ from baseline oracle rule (either
					// renders a predicate or emits a refusal sentinel).
					if oracleText == baseOracle {
						t.Fatalf("nftRulesFromTerm(%s) silently dropped FirewallFilterTerm.%s (oracle output identical to baseline %q)", fam.family, f.Name, baseOracle)
					}
				})
			}
		})
	}
}

func populateLo0CensusField(t *testing.T, fieldName string, fv reflect.Value, destAddr, plName string) {
	t.Helper()
	switch fieldName {
	case "DestAddresses":
		fv.Set(reflect.ValueOf([]string{destAddr}))
	case "SourcePrefixLists", "DestPrefixLists":
		fv.Set(reflect.ValueOf([]config.PrefixListRef{{Name: plName}}))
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
			t.Fatalf("unhandled match field type %s (%s) — update populateLo0CensusField", fieldName, fv.Type())
		}
	}
}
