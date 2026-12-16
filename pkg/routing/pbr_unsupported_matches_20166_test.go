package routing

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestBuildPBRRulesRefusesUnsupportedAdvancedMatches20166 proves #20166:
// FBF/PBR filter terms carrying country, ASN, packet-length, or L7 dynamic
// application/category matches (whether combined with a representable selector
// or standalone) must never emit a widened kernel `ip rule`. Each case emits 0
// rules and returns a degraded error naming the unsupported predicate.
func TestBuildPBRRulesRefusesUnsupportedAdvancedMatches20166(t *testing.T) {
	cases := []struct {
		name     string
		matchCmd string
		wantDim  string
	}{
		{
			name:     "source-country",
			matchCmd: "set firewall family inet filter fbf-in term t1 from source-country US",
			wantDim:  "source-country",
		},
		{
			name:     "destination-country",
			matchCmd: "set firewall family inet filter fbf-in term t1 from destination-country DE",
			wantDim:  "destination-country",
		},
		{
			name:     "source-country-except",
			matchCmd: "set firewall family inet filter fbf-in term t1 from source-country-except US",
			wantDim:  "source-country-except",
		},
		{
			name:     "destination-country-except",
			matchCmd: "set firewall family inet filter fbf-in term t1 from destination-country-except DE",
			wantDim:  "destination-country-except",
		},
		{
			name:     "source-asn",
			matchCmd: "set firewall family inet filter fbf-in term t1 from source-asn 65001",
			wantDim:  "source-asn",
		},
		{
			name:     "destination-asn",
			matchCmd: "set firewall family inet filter fbf-in term t1 from destination-asn 65002",
			wantDim:  "destination-asn",
		},
		{
			name:     "source-asn-except",
			matchCmd: "set firewall family inet filter fbf-in term t1 from source-asn-except 65001",
			wantDim:  "source-asn-except",
		},
		{
			name:     "destination-asn-except",
			matchCmd: "set firewall family inet filter fbf-in term t1 from destination-asn-except 65002",
			wantDim:  "destination-asn-except",
		},
		{
			name:     "packet-length",
			matchCmd: "set firewall family inet filter fbf-in term t1 from packet-length 64-128",
			wantDim:  "packet-length",
		},
		{
			name:     "dynamic-application",
			matchCmd: "set firewall family inet filter fbf-in term t1 from dynamic-application junos:SSH",
			wantDim:  "dynamic-application",
		},
		{
			name:     "application-category",
			matchCmd: "set firewall family inet filter fbf-in term t1 from application-category web",
			wantDim:  "application-category",
		},
	}

	for _, withAddr := range []bool{true, false} {
		mode := "standalone"
		if withAddr {
			mode = "with-source-address"
		}
		for _, tc := range cases {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				cmds := []string{
					"set services application-identification max-packets 16",
					"set routing-instances wan-alt instance-type forwarding",
					"set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24",
					"set interfaces ge-0/0/0 unit 0 family inet filter input fbf-in",
					tc.matchCmd,
					"set firewall family inet filter fbf-in term t1 then routing-instance wan-alt",
				}
				if withAddr {
					cmds = append(cmds, "set firewall family inet filter fbf-in term t1 from source-address 192.0.2.0/24")
				}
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
				rules, err := BuildPBRRules(cfg)
				if len(rules) != 0 {
					t.Fatalf("expected 0 widened PBR rules, got %d: %+v", len(rules), rules)
				}
				if err == nil {
					t.Fatalf("expected degraded error naming %q, got nil", tc.wantDim)
				}
				if !strings.Contains(err.Error(), tc.wantDim) {
					t.Fatalf("degraded error %q does not name %q", err.Error(), tc.wantDim)
				}
			})
		}
	}
}

func TestBuildPBRRulesRepresentableControlStillInstalls20166(t *testing.T) {
	cmds := []string{
		"set routing-instances wan-alt instance-type forwarding",
		"set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24",
		"set interfaces ge-0/0/0 unit 0 family inet filter input fbf-in",
		"set firewall family inet filter fbf-in term t1 from source-address 192.0.2.0/24",
		"set firewall family inet filter fbf-in term t1 from protocol tcp",
		"set firewall family inet filter fbf-in term t1 from destination-port 443",
		"set firewall family inet filter fbf-in term t1 then routing-instance wan-alt",
	}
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
	rules, err := BuildPBRRules(cfg)
	if err != nil {
		t.Fatalf("BuildPBRRules control returned unexpected error: %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("expected 1 PBR rule, got %d", len(rules))
	}
}
