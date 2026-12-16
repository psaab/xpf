package config

import (
	"strings"
	"testing"
)

// TestJunosHostGeoASNL7NotProjectedAsWildcard20003 proves #20003:
// junos-host policies carrying GeoIP country, ASN, or L7 dynamic-application/
// application-category predicates must NEVER project as wildcard SrcAny/DstAny
// kernel drops (or unconditional permit returns ahead of a deny). The whole
// zone kernel program is withheld and the direct-delivery commit warning is
// retained.
func TestJunosHostGeoASNL7NotProjectedAsWildcard20003(t *testing.T) {
	cases := []struct {
		name      string
		extraCmd  string
		extraCmds []string
		action    string
		withDeny  bool
	}{
		{
			name:     "deny-source-country",
			extraCmd: "set security policies from-zone untrust to-zone junos-host policy p1 match source-country CN",
			action:   "deny",
		},
		{
			name:     "deny-destination-country",
			extraCmd: "set security policies from-zone untrust to-zone junos-host policy p1 match destination-country US",
			action:   "deny",
		},
		{
			name: "deny-source-country-excluded",
			extraCmds: []string{
				"set security policies from-zone untrust to-zone junos-host policy p1 match source-country US",
				"set security policies from-zone untrust to-zone junos-host policy p1 match source-country-excluded",
			},
			action: "deny",
		},
		{
			name:     "deny-source-asn",
			extraCmd: "set security policies from-zone untrust to-zone junos-host policy p1 match source-asn 65001",
			action:   "deny",
		},
		{
			name:     "deny-destination-asn",
			extraCmd: "set security policies from-zone untrust to-zone junos-host policy p1 match destination-asn 65002",
			action:   "deny",
		},
		{
			name: "deny-source-asn-excluded",
			extraCmds: []string{
				"set security policies from-zone untrust to-zone junos-host policy p1 match source-asn 65001",
				"set security policies from-zone untrust to-zone junos-host policy p1 match source-asn-excluded",
			},
			action: "deny",
		},
		{
			name:     "deny-dynamic-application",
			extraCmd: "set security policies from-zone untrust to-zone junos-host policy p1 match dynamic-application junos:ssh",
			action:   "deny",
		},
		{
			name:     "deny-application-category",
			extraCmd: "set security policies from-zone untrust to-zone junos-host policy p1 match application-category web",
			action:   "deny",
		},
		{
			name:     "permit-source-country-before-deny",
			extraCmd: "set security policies from-zone untrust to-zone junos-host policy p1 match source-country US",
			action:   "permit",
			withDeny: true,
		},
		{
			name:     "permit-dynamic-application-before-deny",
			extraCmd: "set security policies from-zone untrust to-zone junos-host policy p1 match dynamic-application junos:ssh",
			action:   "permit",
			withDeny: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmds := []string{
				"set services application-identification max-packets 16",
				"set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24",
				"set security zones security-zone untrust interfaces ge-0/0/0.0",
				"set security zones security-zone untrust host-inbound-traffic system-services ssh",
				"set security policies from-zone untrust to-zone junos-host policy p1 match source-address any",
				"set security policies from-zone untrust to-zone junos-host policy p1 match destination-address any",
				"set security policies from-zone untrust to-zone junos-host policy p1 match application any",
				"set security policies from-zone untrust to-zone junos-host policy p1 then " + tc.action,
			}
			if tc.extraCmd != "" {
				cmds = append(cmds, tc.extraCmd)
			}
			cmds = append(cmds, tc.extraCmds...)
			if tc.withDeny {
				cmds = append(cmds,
					"set security policies from-zone untrust to-zone junos-host policy p2 match source-address any",
					"set security policies from-zone untrust to-zone junos-host policy p2 match destination-address any",
					"set security policies from-zone untrust to-zone junos-host policy p2 match application any",
					"set security policies from-zone untrust to-zone junos-host policy p2 then deny",
				)
			}
			cfg := compileSetStrict(t, cmds...)
			proj := BuildJunosHostDenyProjection(cfg)
			for _, prog := range proj.Programs {
				if prog.Representable || len(prog.RulesV4) > 0 || len(prog.RulesV6) > 0 {
					t.Fatalf("expected whole kernel program withheld (Representable=false, 0 rules), got %+v", prog)
				}
			}
			p1Key := JunosHostZonePairPolicyKey("untrust", "p1")
			if proj.RenderedPolicyKeys[p1Key] {
				t.Fatalf("unprojectable policy %s must not be marked in RenderedPolicyKeys", p1Key)
			}
			warns := validateJunosHostDirectDeliveryWarnings(cfg)
			foundWarn := false
			for _, w := range warns {
				if strings.Contains(w, `"p1"`) {
					foundWarn = true
					break
				}
			}
			if !foundWarn {
				t.Fatalf("expected commit warning for unprojected policy p1, got warnings=%v", warns)
			}
		})
	}
}

func TestJunosHostPlainDenyStillProjects20003(t *testing.T) {
	cfg := compileSetStrict(t,
		"set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24",
		"set security zones security-zone untrust interfaces ge-0/0/0.0",
		"set security zones security-zone untrust host-inbound-traffic system-services ssh",
		"set security address-book global address bad-src 198.51.100.10/32",
		"set security policies from-zone untrust to-zone junos-host policy p1 match source-address bad-src",
		"set security policies from-zone untrust to-zone junos-host policy p1 match destination-address any",
		"set security policies from-zone untrust to-zone junos-host policy p1 match application any",
		"set security policies from-zone untrust to-zone junos-host policy p1 then deny",
	)
	proj := BuildJunosHostDenyProjection(cfg)
	if len(proj.Programs) != 1 || len(proj.Programs[0].RulesV4) == 0 {
		t.Fatalf("control address-only deny must still project to kernel, got %+v", proj.Programs)
	}
}
