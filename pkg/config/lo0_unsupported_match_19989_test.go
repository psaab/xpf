package config

import (
	"strings"
	"testing"
)

// TestLo0UnsupportedMatchStrictReject19989 proves #19989: lo0 input filters
// carrying kernel-unrepresentable match dimensions (packet-length, GeoIP
// country/ASN positive or except, dynamic-application, application-category)
// are rejected pre-promotion on strict commit and downgraded to a warning on
// tolerant load, while transit filters remain allowed.
func TestLo0UnsupportedMatchStrictReject19989(t *testing.T) {
	cases := []struct {
		name     string
		family   string
		matchCmd string
		wantDim  string
	}{
		{
			name:     "inet-packet-length",
			family:   "inet",
			matchCmd: "set firewall family inet filter re-in term t1 from packet-length 64-128",
			wantDim:  "packet-length",
		},
		{
			name:     "inet-source-country",
			family:   "inet",
			matchCmd: "set firewall family inet filter re-in term t1 from source-country US",
			wantDim:  "source-country",
		},
		{
			name:     "inet-destination-country",
			family:   "inet",
			matchCmd: "set firewall family inet filter re-in term t1 from destination-country DE",
			wantDim:  "destination-country",
		},
		{
			name:     "inet-source-country-except",
			family:   "inet",
			matchCmd: "set firewall family inet filter re-in term t1 from source-country-except US",
			wantDim:  "source-country-except",
		},
		{
			name:     "inet-destination-country-except",
			family:   "inet",
			matchCmd: "set firewall family inet filter re-in term t1 from destination-country-except DE",
			wantDim:  "destination-country-except",
		},
		{
			name:     "inet-source-asn",
			family:   "inet",
			matchCmd: "set firewall family inet filter re-in term t1 from source-asn 65001",
			wantDim:  "source-asn",
		},
		{
			name:     "inet-destination-asn",
			family:   "inet",
			matchCmd: "set firewall family inet filter re-in term t1 from destination-asn 65002",
			wantDim:  "destination-asn",
		},
		{
			name:     "inet-source-asn-except",
			family:   "inet",
			matchCmd: "set firewall family inet filter re-in term t1 from source-asn-except 65001",
			wantDim:  "source-asn-except",
		},
		{
			name:     "inet-destination-asn-except",
			family:   "inet",
			matchCmd: "set firewall family inet filter re-in term t1 from destination-asn-except 65002",
			wantDim:  "destination-asn-except",
		},
		{
			name:     "inet-dynamic-application",
			family:   "inet",
			matchCmd: "set firewall family inet filter re-in term t1 from dynamic-application junos:SSH",
			wantDim:  "dynamic-application",
		},
		{
			name:     "inet-application-category",
			family:   "inet",
			matchCmd: "set firewall family inet filter re-in term t1 from application-category web",
			wantDim:  "application-category",
		},
		{
			name:     "inet6-source-country",
			family:   "inet6",
			matchCmd: "set firewall family inet6 filter re-in term t1 from source-country US",
			wantDim:  "source-country",
		},
		{
			name:     "inet6-packet-length",
			family:   "inet6",
			matchCmd: "set firewall family inet6 filter re-in term t1 from packet-length 1280",
			wantDim:  "packet-length",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmds := []string{
				"set services application-identification max-packets 16",
				tc.matchCmd,
				"set firewall family " + tc.family + " filter re-in term t1 then accept",
				"set interfaces lo0 unit 0 family " + tc.family + " filter input re-in",
			}
			tree := &ConfigTree{}
			for _, cmd := range cmds {
				if err := tree.SetPath(strings.Fields(cmd)[1:]); err != nil {
					t.Fatalf("SetPath(%q): %v", cmd, err)
				}
			}
			_, err := CompileConfig(tree)
			if err == nil {
				t.Fatalf("strict CompileConfig unexpectedly succeeded for lo0 %s match %q", tc.family, tc.wantDim)
			}
			if !strings.Contains(err.Error(), tc.wantDim) {
				t.Fatalf("strict error %q does not name unsupported dimension %q", err.Error(), tc.wantDim)
			}

			cfg, err := CompileConfigLenient(tree)
			if err != nil {
				t.Fatalf("CompileConfigLenient failed: %v", err)
			}
			foundWarn := false
			for _, w := range cfg.Warnings {
				if strings.Contains(w, tc.wantDim) && strings.Contains(w, "xpf_lo0") {
					foundWarn = true
					break
				}
			}
			if !foundWarn {
				t.Fatalf("lenient warnings %v missing xpf_lo0 warning naming %q", cfg.Warnings, tc.wantDim)
			}
		})
	}
}

func TestLo0UnsupportedMatchTransitControlAllowed19989(t *testing.T) {
	cmds := []string{
		"set services application-identification max-packets 16",
		"set firewall family inet filter transit-in term t1 from source-country US",
		"set firewall family inet filter transit-in term t1 from packet-length 64-128",
		"set firewall family inet filter transit-in term t1 from source-asn 65001",
		"set firewall family inet filter transit-in term t1 from dynamic-application junos:ssh",
		"set firewall family inet filter transit-in term t1 then accept",
		"set interfaces ge-0/0/0 unit 0 family inet filter input transit-in",
	}
	tree := &ConfigTree{}
	for _, cmd := range cmds {
		if err := tree.SetPath(strings.Fields(cmd)[1:]); err != nil {
			t.Fatalf("SetPath(%q): %v", cmd, err)
		}
	}
	if _, err := CompileConfig(tree); err != nil {
		t.Fatalf("transit filter with advanced matches must still compile cleanly: %v", err)
	}
}
