package daemon

import (
	"reflect"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// TestPlainPolicyRematchDetectsGeoASNL7Changes20239 proves #20239:
// under plain `policy-rematch` (PolicyRematch=true, PolicyRematchExtensive=false),
// changing any GeoIP country/ASN predicate, exclusion sense, dynamic-application,
// or application-category on a surviving policy returns its old runtime ID so
// existing sessions are invalidated; pure set reordering does not invalidate.
func TestPlainPolicyRematchDetectsGeoASNL7Changes20239(t *testing.T) {
	compile := func(t *testing.T, extra []string) *config.Config {
		t.Helper()
		cmds := []string{
			"set services application-identification max-packets 16",
			"set security policies policy-rematch",
			"set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24",
			"set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.1/24",
			"set security zones security-zone trust interfaces ge-0/0/0.0",
			"set security zones security-zone untrust interfaces ge-0/0/1.0",
			"set security policies from-zone trust to-zone untrust policy p0 match source-address any",
			"set security policies from-zone trust to-zone untrust policy p0 match destination-address any",
			"set security policies from-zone trust to-zone untrust policy p0 match application any",
			"set security policies from-zone trust to-zone untrust policy p0 then permit",
			"set security policies from-zone trust to-zone untrust policy p1 match source-address any",
			"set security policies from-zone trust to-zone untrust policy p1 match destination-address any",
			"set security policies from-zone trust to-zone untrust policy p1 match application any",
			"set security policies from-zone trust to-zone untrust policy p1 then permit",
		}
		cmds = append(cmds, extra...)
		tree := &config.ConfigTree{}
		for _, cmd := range cmds {
			if err := tree.SetPath(strings.Fields(cmd)[1:]); err != nil {
				t.Fatalf("SetPath(%q): %v", cmd, err)
			}
		}
		cfg, err := config.CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		return cfg
	}

	cases := []struct {
		name      string
		oldExtra  []string
		newExtra  []string
		wantClear bool
	}{
		{
			name: "dynamic-application-narrowed",
			oldExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match dynamic-application junos:tls",
				"set security policies from-zone trust to-zone untrust policy p1 match dynamic-application junos:http",
			},
			newExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match dynamic-application junos:http",
			},
			wantClear: true,
		},
		{
			name: "dynamic-application-reordered-no-clear",
			oldExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match dynamic-application junos:tls",
				"set security policies from-zone trust to-zone untrust policy p1 match dynamic-application junos:http",
			},
			newExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match dynamic-application junos:http",
				"set security policies from-zone trust to-zone untrust policy p1 match dynamic-application junos:tls",
			},
			wantClear: false,
		},
		{
			name: "application-category-changed",
			oldExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match application-category web",
			},
			newExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match application-category mail",
			},
			wantClear: true,
		},
		{
			name: "source-country-changed",
			oldExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match source-country US",
				"set security policies from-zone trust to-zone untrust policy p1 match source-country CA",
			},
			newExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match source-country US",
			},
			wantClear: true,
		},
		{
			name: "source-country-reordered-no-clear",
			oldExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match source-country US",
				"set security policies from-zone trust to-zone untrust policy p1 match source-country CA",
			},
			newExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match source-country CA",
				"set security policies from-zone trust to-zone untrust policy p1 match source-country US",
			},
			wantClear: false,
		},
		{
			name: "source-country-excluded-flipped",
			oldExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match source-country US",
			},
			newExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match source-country US",
				"set security policies from-zone trust to-zone untrust policy p1 match source-country-excluded",
			},
			wantClear: true,
		},
		{
			name: "destination-country-changed",
			oldExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match destination-country DE",
			},
			newExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match destination-country FR",
			},
			wantClear: true,
		},
		{
			name: "destination-country-excluded-flipped",
			oldExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match destination-country DE",
			},
			newExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match destination-country DE",
				"set security policies from-zone trust to-zone untrust policy p1 match destination-country-excluded",
			},
			wantClear: true,
		},
		{
			name: "source-asn-changed",
			oldExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match source-asn 65001",
				"set security policies from-zone trust to-zone untrust policy p1 match source-asn 65002",
			},
			newExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match source-asn 65001",
			},
			wantClear: true,
		},
		{
			name: "source-asn-reordered-no-clear",
			oldExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match source-asn 65001",
				"set security policies from-zone trust to-zone untrust policy p1 match source-asn 65002",
			},
			newExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match source-asn 65002",
				"set security policies from-zone trust to-zone untrust policy p1 match source-asn 65001",
			},
			wantClear: false,
		},
		{
			name: "source-asn-excluded-flipped",
			oldExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match source-asn 65001",
			},
			newExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match source-asn 65001",
				"set security policies from-zone trust to-zone untrust policy p1 match source-asn-excluded",
			},
			wantClear: true,
		},
		{
			name: "destination-asn-changed",
			oldExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match destination-asn 65100",
			},
			newExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match destination-asn 65200",
			},
			wantClear: true,
		},
		{
			name: "destination-asn-excluded-flipped",
			oldExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match destination-asn 65100",
			},
			newExtra: []string{
				"set security policies from-zone trust to-zone untrust policy p1 match destination-asn 65100",
				"set security policies from-zone trust to-zone untrust policy p1 match destination-asn-excluded",
			},
			wantClear: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			oldCfg := compile(t, tc.oldExtra)
			newCfg := compile(t, tc.newExtra)
			if !newCfg.Security.PolicyRematch || newCfg.Security.PolicyRematchExtensive {
				t.Fatalf("test fixture must have PolicyRematch=true, Extensive=false (got %v/%v)",
					newCfg.Security.PolicyRematch, newCfg.Security.PolicyRematchExtensive)
			}
			oldIDs := dpuserspace.PolicyIDsByStableKey(oldCfg)
			p1ID, ok := oldIDs["trust->untrust/p1"]
			if !ok || p1ID == 0 {
				t.Fatalf("expected non-zero policy ID for trust->untrust/p1, got %v", oldIDs)
			}
			got := changedPolicyRuntimeIDs(oldCfg, newCfg, nil, nil)
			_, cleared := got[p1ID]
			if cleared != tc.wantClear {
				t.Fatalf("changedPolicyRuntimeIDs cleared=%v (got=%v), want %v", cleared, got, tc.wantClear)
			}
		})
	}
}

// TestPolicyMatchOrActionChangedCensus20239 ensures every field on
// config.PolicyMatch is compared by policyMatchOrActionChanged so future match
// predicates cannot silently escape plain policy-rematch.
func TestPolicyMatchOrActionChangedCensus20239(t *testing.T) {
	matchType := reflect.TypeOf(config.PolicyMatch{})
	for i := range matchType.NumField() {
		f := matchType.Field(i)
		t.Run(f.Name, func(t *testing.T) {
			oldPol := &config.Policy{Name: "p1", Action: config.PolicyPermit}
			newPol := &config.Policy{Name: "p1", Action: config.PolicyPermit}
			fv := reflect.ValueOf(&newPol.Match).Elem().Field(i)
			switch fv.Type() {
			case reflect.TypeOf([]string(nil)):
				fv.Set(reflect.ValueOf([]string{"a"}))
			case reflect.TypeOf([]uint32(nil)):
				fv.Set(reflect.ValueOf([]uint32{65001}))
			case reflect.TypeOf(false):
				fv.SetBool(true)
			default:
				t.Fatalf("unhandled PolicyMatch field type %s (%s)", f.Name, fv.Type())
			}
			if !policyMatchOrActionChanged(oldPol, newPol) {
				t.Fatalf("policyMatchOrActionChanged ignored PolicyMatch.%s (#20239)", f.Name)
			}
		})
	}
}
